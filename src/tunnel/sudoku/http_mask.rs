//! The legacy HTTP mask: a plausible HTTP/1.1 request header written before the
//! obfuscated stream and skipped by the server.

use super::Stream;
use crate::tunnel::BoxedProxyStream;
use std::io::{self, Cursor};

use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{Rng, seq::IndexedRandom};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36",
];
pub(super) const ACCEPTS: &[&str] = &[
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "application/json, text/plain, */*",
    "application/octet-stream",
    "*/*",
];
pub(super) const LANGUAGES: &[&str] = &[
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
    "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
];
const ENCODINGS: &[&str] = &["gzip, deflate, br", "gzip, deflate", "br, gzip, deflate"];
pub(super) const PATHS: &[&str] = &[
    "/api/v1/upload",
    "/data/sync",
    "/uploads/raw",
    "/api/report",
    "/feed/update",
    "/v2/events",
    "/v1/telemetry",
    "/session",
    "/stream",
    "/ws",
];
const CONTENT_TYPES: &[&str] = &[
    "application/octet-stream",
    "application/x-protobuf",
    "application/json",
];
const METHODS: &[&[u8]] = &[
    b"GET ", b"POST", b"HEAD", b"PUT ", b"OPTI", b"PATC", b"DELE",
];
const REQUEST_LINES: &[&[u8]] = &[
    b"POST ",
    b"GET ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];

/// `normalizePathRoot`: one `[A-Za-z0-9_-]` segment, or nothing.
pub(super) fn path_root(root: &str) -> String {
    let root = root.trim().trim_matches('/');
    if root.is_empty()
        || !root
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return String::new();
    }
    format!("/{root}")
}

/// `http-mask-path-root` validation.
pub(crate) fn validate_path_root(root: &str) -> io::Result<()> {
    let value = root.trim();
    if value.is_empty() {
        return Ok(());
    }
    let value = value.trim_matches('/');
    if value.is_empty() || value.contains('/') {
        return Err(invalid(
            "invalid http-mask-path-root: must be a single path segment",
        ));
    }
    if let Some(byte) = value
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '-'))
    {
        return Err(invalid(format!(
            "invalid http-mask-path-root: contains invalid character {byte:?}"
        )));
    }
    Ok(())
}

fn without_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some((inner, port)) = rest.split_once("]:")
        && !port.is_empty()
    {
        return inner;
    }
    match host.rsplit_once(':') {
        Some((name, port)) if !name.is_empty() && !name.contains(':') && !port.is_empty() => name,
        _ => host,
    }
}

pub(super) fn tunnel_headers() -> String {
    let mut rng = rand::rng();
    format!(
        "User-Agent: {}\r\nAccept: {}\r\nAccept-Language: {}\r\nAccept-Encoding: {}\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
        USER_AGENTS.choose(&mut rng).unwrap(),
        ACCEPTS.choose(&mut rng).unwrap(),
        LANGUAGES.choose(&mut rng).unwrap(),
        ENCODINGS.choose(&mut rng).unwrap(),
    )
}

/// `WriteRandomRequestHeaderWithPathRoot`.
pub(crate) fn request_header(host: &str, root: &str) -> Vec<u8> {
    let mut rng = rand::rng();
    let pick = |rng: &mut rand::rngs::ThreadRng, values: &[&'static str]| {
        *values.choose(rng).expect("non-empty choices")
    };
    let path = format!("{}{}", path_root(root), pick(&mut rng, PATHS));
    let content_type = pick(&mut rng, CONTENT_TYPES);
    let common = |rng: &mut rand::rngs::ThreadRng| {
        format!(
            "Host: {host}\r\nUser-Agent: {}\r\nAccept: {}\r\nAccept-Language: {}\r\nAccept-Encoding: {}\r\nConnection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\n",
            pick(rng, USER_AGENTS),
            pick(rng, ACCEPTS),
            pick(rng, LANGUAGES),
            pick(rng, ENCODINGS),
        )
    };
    if rng.random_range(0..10) < 2 {
        let key: [u8; 16] = rng.random();
        let headers = common(&mut rng);
        format!(
            "GET {path} HTTP/1.1\r\n{headers}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {}\r\nOrigin: https://{}\r\n\r\n",
            STANDARD.encode(key),
            without_port(host),
        )
        .into_bytes()
    } else {
        let length = rng.random_range(4 * 1024..=10 * 1024 * 1024u64);
        let headers = common(&mut rng);
        let mut header = format!(
            "POST {path} HTTP/1.1\r\n{headers}Content-Type: {content_type}\r\nContent-Length: {length}"
        );
        if rng.random_bool(0.5) {
            header.push_str("\r\nX-Requested-With: XMLHttpRequest");
        }
        if rng.random_range(0..3) == 0 {
            header.push_str(&format!("\r\nReferer: https://{}/", without_port(host)));
        }
        header.push_str("\r\n\r\n");
        header.into_bytes()
    }
}

/// `LooksLikeHTTPRequestStart`.
pub(crate) fn looks_like_request(first: &[u8]) -> bool {
    first.len() >= 4 && METHODS.contains(&&first[..4])
}

/// `ConsumeHeader`: reads the request line and headers up to the blank line. Returns the
/// header bytes and anything read past them, or every byte read on failure.
pub(crate) async fn consume<Io: AsyncRead + Unpin>(
    io: &mut Io,
    mut buffered: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), (Vec<u8>, io::Error)> {
    let mut start = 0;
    let mut first = true;
    loop {
        if let Some(end) = buffered[start..].iter().position(|&b| b == b'\n') {
            let line = &buffered[start..start + end + 1];
            if first {
                if !REQUEST_LINES.iter().any(|method| line.starts_with(method)) {
                    let error = invalid(format!(
                        "invalid method or garbage: {}",
                        String::from_utf8_lossy(line).trim()
                    ));
                    return Err((buffered, error));
                }
                first = false;
            } else if line == b"\r\n" || line == b"\n" {
                let rest = buffered.split_off(start + end + 1);
                return Ok((buffered, rest));
            }
            start += end + 1;
            continue;
        }
        // bufio.Reader's default size bounds a single header line.
        if buffered.len() - start >= 4096 {
            return Err((buffered, invalid("bufio: buffer full")));
        }
        let mut chunk = [0; 4096];
        match io.read(&mut chunk).await {
            Ok(0) => return Err((buffered, io::ErrorKind::UnexpectedEof.into())),
            Ok(read) => buffered.extend_from_slice(&chunk[..read]),
            Err(error) => return Err((buffered, error)),
        }
    }
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

pub(super) type Early = Stream<Cursor<Vec<u8>>>;

impl Early {
    pub(super) fn attach(self, socket: BoxedProxyStream) -> Stream<BoxedProxyStream> {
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

pub(super) fn header<'a>(fields: &[httparse::Header<'a>], name: &str) -> &'a str {
    fields
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .and_then(|f| std::str::from_utf8(f.value).ok())
        .unwrap_or_default()
        .trim()
}

pub(super) fn contains(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|item| item.trim().eq_ignore_ascii_case(token))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn generated_headers_are_consumed() {
        for _ in 0..50 {
            let mut header = request_header("[::1]:8443", "/edge/");
            assert!(looks_like_request(&header));
            let text = String::from_utf8(header.clone()).unwrap();
            assert!(text.contains(" /edge/"));
            header.extend_from_slice(b"rest");
            let (consumed, rest) = consume(&mut &b""[..], header.clone()).await.unwrap();
            assert_eq!(rest, b"rest");
            assert_eq!(consumed.len() + 4, header.len());
        }
    }
}
