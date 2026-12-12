//! HTTPMask WebSocket transport. The encrypted hello is carried by `ed`
//! and X-Sudoku-Early. Only the negotiated session runs over WebSocket.
use std::io::{self, Cursor};

use aws_lc_rs::{
    digest::{SHA256, digest},
    hmac,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    time::Instant,
};
use tokio_tungstenite::tungstenite::{
    handshake::{client::generate_key, derive_accept_key},
    protocol::Role,
};

use super::{Client, Server, Stream, http_mask, invalid_data, unix_now};
use crate::tunnel::{BoxedProxyStream, http::read_header, websocket::Websocket};

type Early = Stream<Cursor<Vec<u8>>>;

impl Early {
    fn attach(self, socket: BoxedProxyStream) -> Stream<BoxedProxyStream> {
        Stream::new(
            socket,
            self.encoder,
            self.decoder,
            self.sealer.keys.aead,
            self.sealer.keys.base,
            self.opener.keys.base,
            None,
        )
    }
}

fn token(seed: &str, when: u64) -> [u8; 24] {
    let key = digest(
        &SHA256,
        format!("sudoku-httpmask-auth-v1:{}", seed.trim()).as_bytes(),
    );
    let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.as_ref()));
    let mut data = [0; 24];
    data[..8].copy_from_slice(&when.to_be_bytes());
    mac.update(b"ws\0GET\0/ws\0");
    mac.update(&data[..8]);
    data[8..].copy_from_slice(&mac.sign().as_ref()[..16]);
    data
}

fn authenticated(seed: &str, value: &str) -> bool {
    let value = value.trim();
    let value = if value
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Bearer "))
    {
        value[7..].trim()
    } else {
        value
    };
    let Ok(data) = URL_SAFE_NO_PAD.decode(value) else {
        return false;
    };
    if data.len() != 24 {
        return false;
    }
    let when = u64::from_be_bytes(data[..8].try_into().expect("timestamp"));
    unix_now().abs_diff(when) <= 60 && bool::from(token(seed, when).ct_eq(&data))
}

fn header<'a>(fields: &[httparse::Header<'a>], name: &str) -> &'a str {
    fields
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .and_then(|f| std::str::from_utf8(f.value).ok())
        .unwrap_or_default()
        .trim()
}

fn contains(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

pub(crate) async fn connect(
    client: &Client,
    mut socket: BoxedProxyStream,
    host: &str,
    root: &str,
) -> io::Result<Stream<BoxedProxyStream>> {
    if !host.is_ascii() || host.bytes().any(|b| b <= 32 || b == 127) {
        return Err(invalid_data("invalid WebSocket host"));
    }
    let (mut early, hello) = client.begin(Cursor::new(Vec::new())).await?;
    let payload = URL_SAFE_NO_PAD.encode(early.io.get_ref());
    let path = http_mask::path_root(root);
    let auth = URL_SAFE_NO_PAD.encode(token(&client.seed, unix_now()));
    let key = generate_key();
    let common = http_mask::tunnel_headers();
    let request = format!(
        "GET {path}/ws?ed={payload} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{common}X-Sudoku-Tunnel: ws\r\n\
         X-Sudoku-Version: 1\r\nAuthorization: Bearer {auth}\r\n\r\n"
    );
    socket.write_all(request.as_bytes()).await?;
    socket.flush().await?;
    let mut reader = BufReader::new(socket);
    let data = read_header(&mut reader, 64 * 1024).await?;
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut fields);
    if response.parse(&data).map_err(invalid_data)?.is_partial()
        || response.code != Some(101)
        || !contains(header(response.headers, "Connection"), "upgrade")
        || !header(response.headers, "Upgrade").eq_ignore_ascii_case("websocket")
        || header(response.headers, "Sec-WebSocket-Accept") != derive_accept_key(key.as_bytes())
    {
        return Err(invalid_data("Sudoku WebSocket upgrade failed"));
    }
    let reply = header(response.headers, "X-Sudoku-Early");
    let ws: BoxedProxyStream = Box::new(Websocket::new(reader, Role::Client).await);
    if reply.is_empty() {
        return client.handshake(ws).await;
    }
    early.feed(&URL_SAFE_NO_PAD.decode(reply).map_err(invalid_data)?)?;
    client.finish(&mut early, hello).await?;
    Ok(early.attach(ws))
}

pub(crate) struct Upgrade {
    pub response: Vec<u8>,
    early: Option<Early>,
}

impl Upgrade {
    pub async fn accept(
        self,
        server: &Server,
        socket: BoxedProxyStream,
        buffered: Vec<u8>,
        deadline: Instant,
    ) -> io::Result<Stream<BoxedProxyStream>> {
        let ws: BoxedProxyStream =
            Box::new(Websocket::with_prefix(socket, Role::Server, buffered).await);
        if let Some(stream) = self.early {
            return Ok(stream.attach(ws));
        }
        server
            .handshake(ws, Vec::new(), Vec::new(), deadline)
            .await
            .map_err(|_| invalid_data("invalid WebSocket handshake payload"))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Rejection {
    BadRequest,
    NotFound,
}

impl Rejection {
    pub fn response(self) -> String {
        let (status, body) = match self {
            Self::BadRequest => ("400 Bad Request", "bad request"),
            Self::NotFound => ("404 Not Found", "not found"),
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
}

pub(crate) async fn prepare(
    server: &Server,
    raw: &[u8],
    root: &str,
    deadline: Instant,
) -> Result<Upgrade, Rejection> {
    use Rejection::{BadRequest, NotFound};
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut fields);
    if request.parse(raw).map_err(|_| BadRequest)?.is_partial() {
        return Err(BadRequest);
    }
    let uri = request
        .path
        .ok_or(BadRequest)?
        .parse::<axum::http::Uri>()
        .map_err(|_| BadRequest)?;
    if uri.path() != format!("{}/ws", http_mask::path_root(root)) {
        return Err(NotFound);
    }
    let fields = request.headers;
    if request.method != Some("GET")
        || !contains(header(fields, "Connection"), "upgrade")
        || !header(fields, "Upgrade").eq_ignore_ascii_case("websocket")
    {
        return Err(BadRequest);
    }
    let query = |key: &str| {
        url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .unwrap_or_default()
    };
    let auth = header(fields, "Authorization");
    let token = if auth.is_empty() {
        query("auth")
    } else {
        auth.into()
    };
    if !authenticated(&server.seed, &token) {
        return Err(NotFound);
    }
    let key = header(fields, "Sec-WebSocket-Key");
    if key.len() != 24 || header(fields, "Sec-WebSocket-Version") != "13" {
        return Err(BadRequest);
    }
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        derive_accept_key(key.as_bytes())
    );
    let payload = URL_SAFE_NO_PAD
        .decode(query("ed").trim())
        .map_err(|_| BadRequest)?;
    let early = if payload.is_empty() {
        None
    } else {
        let stream = server
            .handshake(Cursor::new(Vec::new()), Vec::new(), payload, deadline)
            .await
            .map_err(|_| NotFound)?;
        let reply = URL_SAFE_NO_PAD.encode(stream.io.get_ref());
        response.push_str(&format!("X-Sudoku-Early: {reply}\r\n"));
        Some(stream)
    };
    response.push_str("\r\n");
    Ok(Upgrade {
        response: response.into_bytes(),
        early,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_binds_timestamp_and_seed() {
        let now = unix_now();
        let secret = "sudoku-loopback";
        let valid = URL_SAFE_NO_PAD.encode(token(secret, now));
        assert!(authenticated(secret, &valid));
        assert!(authenticated(secret, &format!("BeArEr {valid}")));
        assert!(!authenticated("other", &valid));
        for stamp in [now - 90, now + 90, u64::MAX] {
            assert!(!authenticated(
                secret,
                &URL_SAFE_NO_PAD.encode(token(secret, stamp))
            ));
        }
    }

    #[tokio::test]
    async fn upgrade_preserves_read_ahead() {
        use tokio::io::AsyncReadExt;
        let (socket, _other) = tokio::io::duplex(32);
        // Complete binary frame already consumed by an HTTP header read.
        let prefix = vec![0x82, 0x82, 0x01, 0x02, 0x03, 0x04, b'o' ^ 1, b'k' ^ 2];
        let mut ws = Websocket::with_prefix(socket, Role::Server, prefix).await;
        let mut data = [0; 2];
        tokio::time::timeout(std::time::Duration::from_secs(2), ws.read_exact(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&data, b"ok");
    }
}
