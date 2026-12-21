use std::{
    collections::HashMap,
    io::{self, Cursor},
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use tokio::{
    io::{
        AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf,
        duplex, split,
    },
    net::TcpStream,
    sync::Mutex as AsyncMutex,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{Codec, EOF, PIPE, PULL, SESSION, UPLOAD, decode_lines};
use crate::tunnel::{
    BoxedProxyStream,
    sudoku::{
        Server, Stream,
        http_mask::{
            self, Rejection,
            Rejection::{BadRequest, NotFound},
            contains, header,
        },
        invalid_data, websocket,
    },
};

const TTL: Duration = Duration::from_secs(120);
const PULL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UPLOAD: usize = 1 << 20;
const NEWLINE: &[u8] = b"1\r\n\n\r\n";

type Sessions = Arc<Mutex<HashMap<String, Arc<Session>>>>;

pub(crate) struct Tunnels {
    mode: String,
    root: String,
    sessions: Sessions,
    fallback: bool,
}

struct Session {
    active: Mutex<Activity>,
    upload: AsyncMutex<Upload>,
    pull: AsyncMutex<Pull>,
    closed: CancellationToken,
}

struct Activity {
    last: Instant,
    fin: bool,
    eof: bool,
    lease: CancellationToken,
}

struct Upload {
    writer: WriteHalf<DuplexStream>,
    next: u64,
}

struct Pull {
    reader: ReadHalf<DuplexStream>,
    pending: Vec<u8>,
}

impl Session {
    fn new(pipe: DuplexStream) -> Self {
        let (reader, writer) = split(pipe);
        Self {
            active: Mutex::new(Activity {
                last: Instant::now(),
                fin: false,
                eof: false,
                lease: CancellationToken::new(),
            }),
            upload: AsyncMutex::new(Upload { writer, next: 1 }),
            pull: AsyncMutex::new(Pull {
                reader,
                pending: Vec::new(),
            }),
            closed: CancellationToken::new(),
        }
    }

    fn touch(&self) {
        self.active.lock().unwrap().last = Instant::now();
    }

    fn half_close(&self, uplink: bool) -> bool {
        let mut state = self.active.lock().unwrap();
        state.last = Instant::now();
        state.fin |= uplink;
        state.eof |= !uplink;
        state.fin && state.eof
    }

    async fn push(&self, sequence: u64, data: &[u8]) -> u16 {
        let mut upload = self.upload.lock().await;
        if self.closed.is_cancelled() {
            return 410;
        }
        self.touch();
        match sequence.cmp(&upload.next) {
            std::cmp::Ordering::Less => return 200,
            std::cmp::Ordering::Greater => return 409,
            _ => {}
        }
        let write = timeout(Duration::from_secs(30), upload.writer.write_all(data));
        tokio::select! {
            _ = self.closed.cancelled() => return 410,
            result = write => if !matches!(result, Ok(Ok(()))) {return 410;}
        }
        upload.next += 1;
        200
    }

    async fn pull(&self, socket: &mut TcpStream, codec: Codec) -> io::Result<bool> {
        let cancel = self.closed.child_token();
        {
            let mut state = self.active.lock().unwrap();
            state.last = Instant::now();
            state.lease.cancel();
            state.lease = cancel.clone();
        }
        // A new pull cancels the old reader before taking the pipe lock.
        let mut pull = self.pull.lock().await;
        start_response(socket, true).await?;
        let mut buf = vec![0; 32 * 1024];
        loop {
            if pull.pending.is_empty() {
                let read = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    read = timeout(PULL_TIMEOUT, pull.reader.read(&mut buf)) => read,
                };
                match read {
                    Err(_) => {
                        if codec == Codec::Poll {
                            socket.write_all(NEWLINE).await?;
                            self.touch();
                        }
                        break;
                    }
                    Ok(Ok(0)) => {
                        socket
                            .write_all(format!("0\r\n{EOF}: 1\r\n\r\n").as_bytes())
                            .await?;
                        return Ok(self.half_close(false));
                    }
                    Ok(n) => pull.pending.extend_from_slice(&buf[..n?]),
                }
            }
            self.touch();
            // Keep the payload for the next pull if writing this frame fails.
            let frame = chunk(&pull.pending, codec);
            tokio::select! {
                _ = cancel.cancelled() => return Ok(false),
                result = timeout(PULL_TIMEOUT,socket.write_all(&frame)) => result??,
            }
            pull.pending.clear();
        }
        socket.write_all(b"0\r\n\r\n").await?;
        Ok(false)
    }
}

fn chunk(data: &[u8], codec: Codec) -> Vec<u8> {
    let encoded;
    let bytes = if codec == Codec::Poll {
        encoded = STANDARD.encode(data);
        encoded.as_bytes()
    } else {
        data
    };
    let mut frame = format!("{:x}\r\n", bytes.len()).into_bytes();
    frame.extend_from_slice(bytes);
    frame.extend_from_slice(b"\r\n");
    if codec == Codec::Poll {
        frame.extend_from_slice(NEWLINE);
    }
    frame
}

async fn start_response(socket: &mut TcpStream, pull: bool) -> io::Result<()> {
    let trailer = if pull {
        format!("Trailer: {EOF}\r\n")
    } else {
        String::new()
    };
    socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n{trailer}Cache-Control: no-store\r\nPragma: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n").as_bytes()).await
}

async fn reply(socket: &mut TcpStream, code: u16, body: &str) -> io::Result<()> {
    let status = axum::http::StatusCode::from_u16(code).expect("HTTP status");
    let body = if body.is_empty() {
        match code {
            200 => "OK",
            403 => "forbidden",
            409 => "sequence gap",
            410 => "gone",
            413 => "too large",
            _ => "bad request",
        }
    } else {
        body
    };
    socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await
}

enum Body {
    Chunked,
    Raw(u64),
}

impl Body {
    fn parse(headers: &[httparse::Header<'_>]) -> Result<Self, Rejection> {
        if contains(header(headers, "Transfer-Encoding"), "chunked") {
            return Ok(Self::Chunked);
        }
        match header(headers, "Content-Length") {
            "" => Ok(Self::Raw(u64::MAX)),
            value => value.parse::<u64>().map(Self::Raw).map_err(|_| BadRequest),
        }
    }

    // One HTTP request per connection. Stop reading as soon as an upload is
    // too large, even when the sender has not finished its first chunk.
    async fn copy(
        self,
        socket: impl tokio::io::AsyncRead + Unpin,
        buffered: Vec<u8>,
        mut dest: impl tokio::io::AsyncWrite + Unpin,
        limit: u64,
    ) -> io::Result<u64> {
        let mut input = BufReader::new(Cursor::new(buffered).chain(socket));
        if let Body::Raw(size) = self {
            let n = tokio::io::copy(&mut input.take(size.min(limit)), &mut dest).await?;
            if size != u64::MAX && n < size.min(limit) {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            return Ok(n);
        }
        let mut total = 0;
        let mut line = Vec::new();
        loop {
            line.clear();
            (&mut input).take(4096).read_until(b'\n', &mut line).await?;
            let httparse::Status::Complete((_, size)) =
                httparse::parse_chunk_size(&line).map_err(|_| invalid_data("invalid chunk"))?
            else {
                return Err(invalid_data("incomplete chunk size"));
            };
            if size == 0 {
                return Ok(total);
            }
            let want = size.min(limit - total);
            let n = tokio::io::copy(&mut (&mut input).take(want), &mut dest).await?;
            total += n;
            if total == limit {
                return Ok(total);
            }
            let mut crlf = [0; 2];
            input.read_exact(&mut crlf).await?;
            if n != want || crlf != *b"\r\n" {
                return Err(invalid_data("incomplete chunk"));
            }
        }
    }
}

enum Action {
    Upgrade(websocket::Upgrade),
    Session(Option<http_mask::Early>),
    Pull(String, Codec),
    Upload(String, Codec, u64, Body),
    Finish(String, bool),
    Single(Body),
    MissingToken,
}

pub(crate) struct Prepared(Action);

impl Tunnels {
    pub fn new(mode: String, root: &str, fallback: bool) -> Self {
        Self {
            mode,
            root: http_mask::path_root(root),
            fallback,
            sessions: Sessions::default(),
        }
    }

    fn find(&self, token: &str) -> Option<Arc<Session>> {
        self.sessions.lock().unwrap().get(token).cloned()
    }

    fn remove(&self, token: &str) {
        if let Some(session) = self.sessions.lock().unwrap().remove(token) {
            session.closed.cancel();
        }
    }

    fn register(&self, socket: DuplexStream) -> String {
        let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>());
        let session = Arc::new(Session::new(socket));
        self.sessions
            .lock()
            .unwrap()
            .insert(token.clone(), session.clone());
        let table = Arc::downgrade(&self.sessions);
        let key = token.clone();
        let closed = session.closed.clone();
        let weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            let mut next = Instant::now() + TTL;
            loop {
                tokio::select! {
                    _ = closed.cancelled() => break,
                    _ = tokio::time::sleep_until(next) => {}
                }
                let (Some(table), Some(session)) = (table.upgrade(), weak.upgrade()) else {
                    break;
                };
                let mut sessions = table.lock().unwrap();
                next = session.active.lock().unwrap().last + TTL;
                if next <= Instant::now() {
                    sessions.remove(&key);
                    closed.cancel();
                    break;
                }
            }
        });
        token
    }

    pub async fn prepare(
        &self,
        server: &Server,
        raw: &[u8],
        deadline: Instant,
    ) -> Result<Prepared, Rejection> {
        // The tunnel parser skips colonless lines and trims field names.
        // Never join continuations to a previous header or alter fallback bytes.
        let mut lines = raw.split_inclusive(|&byte| byte == b'\n');
        let first = lines.next().ok_or(BadRequest)?;
        let filtered;
        let raw = if lines.clone().all(|line| {
            matches!(line, b"\r\n" | b"\n")
                || (line.contains(&b':') && !line[0].is_ascii_whitespace())
        }) {
            raw
        } else {
            let mut bytes = first.to_vec();
            for line in lines {
                if let Some(colon) = line.iter().position(|&b| b == b':') {
                    let name = line[..colon].trim_ascii();
                    if !name.is_empty() {
                        bytes.extend_from_slice(name);
                        bytes.extend_from_slice(&line[colon..]);
                    }
                }
            }
            bytes.extend_from_slice(b"\r\n");
            filtered = bytes;
            &filtered
        };
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut fields);
        if req.parse(raw).map_err(|_| BadRequest)?.is_partial() {
            return Err(BadRequest);
        }
        let fields = &*req.headers;
        let mode = if header(fields, "Upgrade").eq_ignore_ascii_case("websocket")
            && contains(header(fields, "Connection"), "upgrade")
        {
            "ws".to_owned()
        } else {
            header(fields, "X-Sudoku-Tunnel").to_ascii_lowercase()
        };
        if self.mode != "auto" && self.mode != mode {
            return Err(NotFound);
        }
        let codec = match mode.as_str() {
            "ws" => {
                return websocket::prepare(server, req, &self.root, deadline)
                    .await
                    .map(|ws| Prepared(Action::Upgrade(ws)));
            }
            "stream" => Codec::Stream,
            "poll" => Codec::Poll,
            _ => return Err(NotFound),
        };
        let uri = req
            .path
            .ok_or(BadRequest)?
            .parse::<axum::http::Uri>()
            .map_err(|_| BadRequest)?;
        let path = uri
            .path()
            .strip_prefix(&self.root)
            .filter(|p| http_mask::PATHS.contains(p))
            .ok_or(NotFound)?;
        let query = |key: &str| {
            url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let token = query("token");
        let action = match req.method {
            Some("GET") if path == SESSION && token.is_empty() => {
                let payload = crate::go_base64::RAW_URL
                    .decode(query("ed").trim())
                    .map_err(|_| BadRequest)?;
                let early = if payload.is_empty() {
                    None
                } else {
                    Some(
                        server
                            .handshake(Cursor::new(Vec::new()), Vec::new(), payload, deadline)
                            .await
                            .map_err(|_| NotFound)?,
                    )
                };
                Action::Session(early)
            }
            Some("GET") if path == PULL && (codec == Codec::Poll || !token.is_empty()) => {
                if self.fallback && self.find(&token).is_none() {
                    return Err(NotFound);
                }
                Action::Pull(token, codec)
            }
            Some("POST") if path == UPLOAD && !token.is_empty() => {
                let close = query("close") == "1";
                if close || query("fin") == "1" {
                    Action::Finish(token, close)
                } else {
                    if self.fallback && self.find(&token).is_none() {
                        return Err(NotFound);
                    }
                    let sequence = query("seq")
                        .trim()
                        .parse::<u64>()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or(BadRequest)?;
                    Action::Upload(token, codec, sequence, Body::parse(fields)?)
                }
            }
            Some("POST") if codec == Codec::Stream => Action::Single(Body::parse(fields)?),
            Some("POST") if path == UPLOAD && !self.fallback => Action::MissingToken,
            _ => return Err(BadRequest),
        };
        Ok(Prepared(action))
    }

    pub async fn accept(
        &self,
        server: &Server,
        prepared: Prepared,
        mut socket: TcpStream,
        buffered: Vec<u8>,
        deadline: Instant,
    ) -> io::Result<Option<Stream<BoxedProxyStream>>> {
        let (pipe, early) = match prepared.0 {
            Action::Upgrade(ws) => {
                socket.write_all(&ws.response).await?;
                return ws
                    .accept(server, Box::new(socket), buffered, deadline)
                    .await
                    .map(Some);
            }
            Action::Session(early) => {
                let (pipe, remote) = duplex(PIPE);
                let token = self.register(remote);
                let mut body = format!("token={token}");
                if let Some(ref stream) = early {
                    body.push_str("\ned=");
                    URL_SAFE_NO_PAD.encode_string(stream.io.get_ref(), &mut body);
                }
                body.push_str("\ncap=upload-seq");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nPragma: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                if let Err(error) = socket.write_all(response.as_bytes()).await {
                    self.remove(&token);
                    return Err(error);
                }
                drop(socket);
                (pipe, early)
            }
            Action::Single(body) => {
                start_response(&mut socket, false).await?;
                (single(socket, buffered, body), None)
            }
            Action::Pull(token, codec) => {
                if let Some(session) = self.find(&token) {
                    if session.pull(&mut socket, codec).await? {
                        self.remove(&token);
                    }
                } else {
                    reply(&mut socket, 403, "").await?;
                }
                return Ok(None);
            }
            Action::Finish(token, close) => {
                if close {
                    self.remove(&token);
                } else if let Some(session) = self.find(&token) {
                    if session.half_close(true) {
                        self.remove(&token);
                    }
                    let _ = session.upload.lock().await.writer.shutdown().await;
                }
                reply(&mut socket, 200, "").await?;
                return Ok(None);
            }
            Action::Upload(token, codec, sequence, body) => {
                let status = if let Some(session) = self.find(&token) {
                    let code = upload(&session, &mut socket, buffered, body, sequence, codec).await;
                    if code == 410 {
                        self.remove(&token);
                    }
                    code
                } else {
                    403
                };
                reply(&mut socket, status, "").await?;
                return Ok(None);
            }
            Action::MissingToken => {
                reply(&mut socket, 400, "missing token").await?;
                return Ok(None);
            }
        };
        let pipe: BoxedProxyStream = Box::new(pipe);
        match early {
            Some(stream) => Ok(Some(stream.attach(pipe))),
            None => server
                .handshake(pipe, Vec::new(), Vec::new(), deadline)
                .await
                .map(Some)
                .map_err(|_| invalid_data("invalid HTTP tunnel handshake")),
        }
    }
}

async fn upload(
    session: &Session,
    socket: &mut TcpStream,
    buffered: Vec<u8>,
    body: Body,
    sequence: u64,
    codec: Codec,
) -> u16 {
    let mut data = Vec::new();
    let limit = MAX_UPLOAD + usize::from(codec == Codec::Stream);
    let read = body.copy(socket, buffered, &mut data, limit as u64);
    if !matches!(timeout(Duration::from_secs(30), read).await, Ok(Ok(_))) {
        return 400;
    }
    if data.len() > MAX_UPLOAD {
        return 413;
    }
    if codec == Codec::Poll {
        let Ok(decoded) = decode_lines(&data) else {
            return 400;
        };
        data = decoded;
    }
    session.push(sequence, &data).await
}

// Legacy tokenless POST uses both directions of a single HTTP connection.
fn single(socket: TcpStream, buffered: Vec<u8>, body: Body) -> DuplexStream {
    let (pipe, remote) = duplex(PIPE);
    let (mut source, mut dest) = split(remote);
    let (reader, mut writer) = socket.into_split();
    tokio::spawn(async move {
        let up = async {
            body.copy(reader, buffered, &mut dest, u64::MAX).await?;
            dest.shutdown().await
        };
        let down = async {
            let mut buf = vec![0; 32 * 1024];
            loop {
                let n = source.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                writer.write_all(&chunk(&buf[..n], Codec::Stream)).await?;
            }
            writer.write_all(b"0\r\n\r\n").await
        };
        // A failed or timed-out handshake drops the pipe. Release a blocked
        // request reader as soon as the response has ended.
        tokio::pin!(down);
        tokio::select! {
            _ = &mut down => {}
            result = up => if result.is_ok() {
                let _ = down.await;
            }
        }
    });
    pipe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upload_advances_only_once_and_half_closes_independently() {
        let (mut app, pipe) = duplex(128);
        let session = Session::new(pipe);
        assert_eq!(session.push(2, b"gap").await, 409);
        assert_eq!(session.push(1, b"abc").await, 200);
        assert_eq!(session.push(1, b"repeat").await, 200);
        assert_eq!(session.push(2, b"def").await, 200);
        assert!(!session.half_close(true));
        session.upload.lock().await.writer.shutdown().await.unwrap();
        let mut data = Vec::new();
        app.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"abcdef");
        app.write_all(b"reply").await.unwrap();
        let mut buf = [0; 5];
        session
            .pull
            .lock()
            .await
            .reader
            .read_exact(&mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"reply");
        assert!(session.half_close(false));
    }

    #[tokio::test]
    async fn chunks_can_cross_the_header_read_and_stop_at_the_limit() {
        let mut data = Vec::new();
        Body::Chunked
            .copy(
                &b"c\r\n3\r\ndef\r\n0\r\n\r\n"[..],
                b"3\r\nab".to_vec(),
                &mut data,
                5,
            )
            .await
            .unwrap();
        assert_eq!(data, b"abcde");
        assert!(
            Body::Chunked
                .copy(&b"3\r\nab"[..], Vec::new(), Vec::new(), 8)
                .await
                .is_err()
        );
    }

    #[test]
    fn poll_lines_have_independent_padding_and_chunk_boundaries() {
        assert_eq!(chunk(b"a", Codec::Poll), b"4\r\nYQ==\r\n1\r\n\n\r\n");
        assert_eq!(decode_lines(b" YQ==\r\n\nYg==\n").unwrap(), b"ab");
        assert!(decode_lines(b"YQ==\n?\n").is_err());
    }
}
