use std::{
    io::{self, Cursor},
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::http::{Request, StatusCode};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::{Bytes, Incoming},
    client::conn::http1,
};
use hyper_util::rt::TokioIo;
use rand::seq::IndexedRandom;
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex, split,
    },
    time::{sleep, timeout},
};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{Codec, EOF, PIPE, PULL, SESSION, UPLOAD, decode_lines};
use crate::tunnel::{
    BoxedProxyStream,
    sudoku::{Client, Stream, http_mask, invalid_data},
};

type Dial =
    Arc<dyn Fn() -> BoxFuture<'static, io::Result<(BoxedProxyStream, IpAddr)>> + Send + Sync>;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const MIN_DELAY: Duration = Duration::from_millis(10);
const MAX_DELAY: Duration = Duration::from_millis(250);

struct Transport {
    dial: Dial,
    host: String,
    root: String,
    codec: Codec,
}

impl Transport {
    async fn request(
        &self,
        path: &str,
        payload: Option<Bytes>,
    ) -> io::Result<(hyper::Response<Incoming>, IpAddr)> {
        let (socket, ip) = (self.dial)().await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(socket))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut req = Request::builder()
            .uri(format!("{}{path}", self.root))
            .header("Host", &self.host)
            .header(
                "X-Sudoku-Tunnel",
                if self.codec == Codec::Poll {
                    "poll"
                } else {
                    "stream"
                },
            )
            .header("Connection", "keep-alive")
            .header("Cache-Control", "no-cache")
            .header("Pragma", "no-cache")
            .header(
                "User-Agent",
                http_mask::USER_AGENTS
                    .choose(&mut rand::rng())
                    .unwrap()
                    .to_owned(),
            )
            .header(
                "Accept",
                http_mask::ACCEPTS
                    .choose(&mut rand::rng())
                    .unwrap()
                    .to_owned(),
            )
            .header(
                "Accept-Language",
                http_mask::LANGUAGES
                    .choose(&mut rand::rng())
                    .unwrap()
                    .to_owned(),
            );
        if let Some(body) = &payload {
            req = req.method("POST").header("Content-Length", body.len());
            if !body.is_empty() {
                req = req.header(
                    "Content-Type",
                    if self.codec == Codec::Poll {
                        "text/plain"
                    } else {
                        "application/octet-stream"
                    },
                );
            }
        }
        let req = req
            .body(Full::new(payload.unwrap_or_default()))
            .map_err(invalid_data)?;
        let response = sender.send_request(req).await.map_err(io::Error::other)?;
        Ok((response, ip))
    }

    async fn authorize(&self, path: &str) -> io::Result<(String, Vec<u8>, IpAddr)> {
        let mut attempt = 0;
        let (response, ip) = loop {
            match self.request(path, None).await {
                Ok(result) => break result,
                Err(e) if attempt == 2 || e.kind() == io::ErrorKind::InvalidData => return Err(e),
                Err(_) => {
                    sleep(Duration::from_millis(50 << attempt)).await;
                    attempt += 1;
                }
            }
        };
        if response.status() != StatusCode::OK {
            return Err(invalid_data(format!(
                "Sudoku session failed: {}",
                response.status()
            )));
        }
        let body = Limited::new(response.into_body(), 4096)
            .collect()
            .await
            .map_err(invalid_data)?
            .to_bytes();
        let lines = std::str::from_utf8(&body).map_err(invalid_data)?;
        let field = |prefix: &str| {
            lines
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap_or("")
                .trim()
        };
        let token = field("token=");
        if token.is_empty()
            || !token
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || field("cap=") != "upload-seq"
        {
            return Err(invalid_data("invalid Sudoku session response"));
        }
        Ok((
            token.to_owned(),
            crate::go_base64::RAW_URL
                .decode(field("ed="))
                .map_err(invalid_data)?,
            ip,
        ))
    }

    async fn exchange(&self, path: &str, body: Option<Bytes>) -> io::Result<Incoming> {
        let mut delay = MIN_DELAY;
        loop {
            match timeout(REQUEST_TIMEOUT, self.request(path, body.clone())).await {
                Ok(Ok((response, _))) if response.status() == StatusCode::OK => {
                    return Ok(response.into_body());
                }
                Ok(Ok((response, _))) => {
                    let code = response.status();
                    if !code.is_server_error() && !matches!(code.as_u16(), 408 | 429) {
                        return Err(invalid_data(format!("Sudoku request failed: {code}")));
                    }
                }
                Ok(Err(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::NotConnected
                    ) =>
                {
                    return Err(e);
                }
                _ => {}
            }
            sleep(delay).await;
            delay = (delay * 2).min(MAX_DELAY);
        }
    }

    async fn post(&self, path: &str, body: Bytes) -> io::Result<()> {
        let response = self.exchange(path, Some(body)).await?;
        let _ = timeout(REQUEST_TIMEOUT, Limited::new(response, 4096).collect()).await;
        Ok(())
    }

    async fn uploads(&self, token: &str, mut reader: impl AsyncRead + Unpin) -> io::Result<()> {
        let mut sequence = 1u64;
        let mut buf = vec![
            0;
            if self.codec == Codec::Poll {
                64 * 1024
            } else {
                256 * 1024
            }
        ];
        loop {
            let mut n = reader.read(&mut buf).await?;
            if n == 0 {
                let path = format!("{UPLOAD}?token={token}&fin=1");
                self.post(&path, Bytes::new()).await?;
                return Ok(());
            }
            let flush = sleep(Duration::from_millis(5));
            tokio::pin!(flush);
            while n < buf.len() {
                tokio::select! {
                    _=&mut flush=>break,
                    read=reader.read(&mut buf[n..])=>{
                        let read=read?;
                        if read==0 {break;}
                        n+=read;
                    }
                }
            }
            let body = if self.codec == Codec::Poll {
                let mut lines = String::new();
                for part in buf[..n].chunks(16 * 1024) {
                    STANDARD.encode_string(part, &mut lines);
                    lines.push('\n');
                }
                Bytes::from(lines)
            } else {
                Bytes::copy_from_slice(&buf[..n])
            };
            let path = format!("{UPLOAD}?seq={sequence}&token={token}");
            self.post(&path, body).await?;
            sequence += 1;
        }
    }

    async fn pulls(&self, token: &str, mut dest: impl AsyncWrite + Unpin) -> io::Result<()> {
        let path = format!("{PULL}?token={token}");
        loop {
            let mut response = self.exchange(&path, None).await?;
            let mut partial = Vec::new();
            let mut idle = true;
            while let Some(frame) = response.frame().await {
                let Ok(frame) = frame else {
                    sleep(MIN_DELAY).await;
                    break;
                };
                if let Some(data) = frame.data_ref() {
                    idle = false;
                    if self.codec == Codec::Stream {
                        dest.write_all(data).await?;
                    } else {
                        // HTTP frame boundaries need not coincide with base64 lines.
                        partial.extend_from_slice(data);
                        if let Some(end) = partial.iter().rposition(|&b| b == b'\n') {
                            dest.write_all(&decode_lines(&partial[..end])?).await?;
                            partial.drain(..=end);
                        }
                        if partial.len() > 1 << 20 {
                            return Err(invalid_data("oversized poll line"));
                        }
                    }
                }
                if frame
                    .trailers_ref()
                    .and_then(|h| h.get(EOF))
                    .is_some_and(|v| v == "1")
                {
                    return dest.shutdown().await;
                }
            }
            if idle && self.codec == Codec::Stream {
                sleep(Duration::from_millis(25)).await;
            }
        }
    }

    fn start(self, token: String) -> BoxedProxyStream {
        let (pipe, socket) = duplex(PIPE);
        let (source, dest) = split(socket);
        let cancel = CancellationToken::new();
        let guard = cancel.clone().drop_guard();
        tokio::spawn(async move {
            tokio::select! {
                _=cancel.cancelled()=>{},
                _=async {tokio::try_join!(self.uploads(&token,source),self.pulls(&token,dest))}=>{}
            }
            let path = format!("{UPLOAD}?token={token}&close=1");
            let _ = timeout(
                Duration::from_secs(2),
                self.request(&path, Some(Bytes::new())),
            )
            .await;
        });
        Box::new(Pipe {
            pipe,
            _guard: guard,
        })
    }
}

// Dropping the logical socket also interrupts an idle pull. A write half-close
// must still leave the download alive until the peer's EOF trailer arrives.
struct Pipe {
    pipe: DuplexStream,
    _guard: DropGuard,
}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}
impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

pub(crate) async fn connect(
    client: &Client,
    dial: Dial,
    host: String,
    root: &str,
    mode: &str,
    early: bool,
) -> io::Result<(Stream<BoxedProxyStream>, IpAddr)> {
    let mut path = SESSION.to_owned();
    let pending = if early {
        let (stream, hello) = client.begin(Cursor::new(Vec::new())).await?;
        path.push_str("?ed=");
        URL_SAFE_NO_PAD.encode_string(stream.io.get_ref(), &mut path);
        Some((stream, hello))
    } else {
        None
    };
    let mut transport = Transport {
        dial,
        host,
        root: http_mask::path_root(root),
        codec: if mode == "poll" {
            Codec::Poll
        } else {
            Codec::Stream
        },
    };
    let first = timeout(REQUEST_TIMEOUT, transport.authorize(&path))
        .await
        .map_err(io::Error::from)
        .and_then(|v| v);
    let (token, reply, ip) = match first {
        Err(_) if mode == "auto" => {
            transport.codec = Codec::Poll;
            timeout(REQUEST_TIMEOUT, transport.authorize(&path)).await??
        }
        result => result?,
    };
    if let Some((mut stream, hello)) = pending
        && !reply.is_empty()
    {
        stream.feed(&reply)?;
        client.finish(&mut stream, hello).await?;
        return Ok((stream.attach(transport.start(token)), ip));
    }
    let stream = client.handshake(transport.start(token)).await?;
    Ok((stream, ip))
}
