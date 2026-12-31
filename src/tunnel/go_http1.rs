//! HTTP/1.1 服务端对请求的校验、路由与应答，取值与 mihomo 使用的 Go `net/http` 相同。
//!
//! WebSocket、gRPC 与 XHTTP 入站在线路上就是一个 HTTP 服务。状态行、头部的大小写与顺序、正文和
//! 连接是否保持都能被主动探测者看到，因此都从这里取值。

use std::{
    io,
    time::{Duration, SystemTime},
};

use axum::{
    body,
    http::{Response, StatusCode, header},
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

/// Go 默认 1 MiB 的头部上限，另加 4 KiB 余量。
const MAX_HEADER: usize = (1 << 20) + 4096;
/// 应答之后最多为保持连接而读完的请求正文。
const MAX_DISCARD: u64 = 256 << 10;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Body {
    Length(u64),
    Chunked,
}

pub(crate) struct Request {
    /// 请求头原文，供交给其他解析器。
    pub raw: Vec<u8>,
    pub method: String,
    target: String,
    /// 转义形式的路径，不含查询串。
    path: String,
    query: Option<String>,
    /// HTTP/1.0 以外的 1.x。
    modern: bool,
    headers: Vec<(String, Vec<u8>)>,
    pub body: Body,
    /// 应答后关闭连接。
    pub close: bool,
    keep_alive: bool,
    awaits_continue: bool,
}

/// 请求不合规时的应答，写出后关闭连接。
struct Refusal(&'static str);

const BAD_REQUEST: Refusal = Refusal("400 Bad Request");

/// 一次应答。`headers` 按名称排序，`Date` 与 `Content-Length` 由写出方添加。
#[derive(Clone)]
pub(crate) struct Answer {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
    /// `HEAD` 请求不发正文，但保留其长度。
    pub length: Option<usize>,
}

impl Answer {
    /// Go 对 `OPTIONS *` 的统一应答。
    pub(crate) fn options() -> Self {
        Self::empty(200, Vec::new())
    }

    /// 处理函数只写了状态码。Go 不为 `HEAD` 补长度。
    pub(crate) fn status(status: u16, method: &str) -> Self {
        Self {
            length: (method != "HEAD").then_some(0),
            ..Self::empty(status, Vec::new())
        }
    }

    pub(crate) fn text(status: u16, message: &str) -> Self {
        Self {
            status,
            headers: vec![
                ("Content-Type", "text/plain; charset=utf-8".to_owned()),
                ("X-Content-Type-Options", "nosniff".to_owned()),
            ],
            body: format!("{message}\n"),
            length: Some(message.len() + 1),
        }
    }

    pub(crate) fn not_found() -> Self {
        Self::text(404, "404 page not found")
    }

    fn empty(status: u16, headers: Vec<(&'static str, String)>) -> Self {
        Self {
            status,
            headers,
            body: String::new(),
            length: Some(0),
        }
    }

    fn redirect(location: String, method: &str) -> Self {
        let mut headers = Vec::new();
        if matches!(method, "GET" | "HEAD") {
            headers.push(("Content-Type", "text/html; charset=utf-8".to_owned()));
        }
        let body = if method == "GET" {
            let escaped = location
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&#34;")
                .replace('\'', "&#39;");
            format!("<a href=\"{escaped}\">Temporary Redirect</a>.\n\n")
        } else {
            String::new()
        };
        headers.push(("Location", location));
        Self {
            status: 307,
            headers,
            length: (method != "HEAD").then_some(body.len()),
            body,
        }
    }

    pub(crate) fn into_response(self) -> Response<body::Body> {
        let mut response = Response::new(self.body.into());
        *response.status_mut() = StatusCode::from_u16(self.status).unwrap_or_default();
        let headers = response.headers_mut();
        for (name, value) in self.headers {
            if let (Ok(name), Ok(value)) = (
                header::HeaderName::from_bytes(name.as_bytes()),
                header::HeaderValue::from_str(&value),
            ) {
                headers.insert(name, value);
            }
        }
        if let Some(length) = self.length {
            headers.insert(header::CONTENT_LENGTH, length.into());
        }
        response
    }

    pub(crate) fn without_body(mut self, method: &str) -> Self {
        if method == "HEAD" {
            self.body.clear();
        }
        self
    }
}

/// Go `ServeMux` 对单一模式的匹配结果。
pub(crate) enum Route {
    Matched,
    Answered(Answer),
}

fn decoded(path: &str) -> String {
    percent_encoding::percent_decode_str(path)
        .decode_utf8_lossy()
        .into_owned()
}

/// 按 Go `ServeMux` 的规则匹配路径。`pattern` 为空串表示没有注册任何模式，为 `None` 表示没有使用
/// `ServeMux`，一律应答 404。
pub(crate) fn route(pattern: Option<&str>, method: &str, path: &str, query: Option<&str>) -> Route {
    let Some(pattern) = pattern else {
        return Route::Answered(Answer::not_found().without_body(method));
    };
    if path == "*" {
        let close = vec![("Connection", "close".to_owned())];
        return Route::Answered(Answer::empty(400, close));
    }
    let exact = |path: &str| !pattern.is_empty() && decoded(path) == pattern;
    let matches = |path: &str| {
        exact(path)
            || !pattern.is_empty() && pattern.ends_with('/') && decoded(path).starts_with(pattern)
    };
    let clean = if method == "CONNECT" {
        path.to_owned()
    } else {
        clean_path(path)
    };
    let mut location = None;
    if !exact(&clean) && !clean.is_empty() && !clean.ends_with('/') && exact(&format!("{clean}/")) {
        location = Some(format!("{clean}/"));
    } else if clean != path {
        location = Some(clean);
    }
    if let Some(mut location) = location {
        if let Some(query) = query {
            location.push('?');
            location.push_str(query);
        }
        return Route::Answered(Answer::redirect(location, method));
    }
    if matches(path) {
        Route::Matched
    } else {
        Route::Answered(Answer::not_found().without_body(method))
    }
}

/// Go `path.Clean`，保留末尾的斜杠。
fn clean_path(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let mut clean = format!("/{}", parts.join("/"));
    if path.ends_with('/') && clean != "/" {
        clean.push('/');
    }
    clean
}

/// 当前时间的 `Date` 值。
pub(crate) fn date() -> String {
    httpdate::fmt_http_date(SystemTime::now())
}

impl Request {
    pub(crate) fn target(&self) -> &str {
        &self.target
    }

    pub(crate) fn header_values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        self.headers
            .iter()
            .filter(move |(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn header(&self, name: &str) -> &[u8] {
        self.header_values(name).next().unwrap_or_default()
    }

    /// 相当于 Go 的 `Request.Host`。
    pub(crate) fn host(&self) -> String {
        let absolute = self.target.split_once("://").map(|(_, rest)| rest);
        match absolute {
            Some(rest) if !self.target.starts_with('/') => {
                rest[..rest.find(['/', '?']).unwrap_or(rest.len())].to_owned()
            }
            None if self.method == "CONNECT" && !self.target.starts_with('/') => {
                self.target.clone()
            }
            _ => String::from_utf8_lossy(self.header("host")).into_owned(),
        }
    }

    /// 写出长度未知的应答的头部，返回正文是否分块。
    pub(crate) async fn stream_head(
        &self,
        stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
        status: u16,
    ) -> io::Result<bool> {
        if self.body != Body::Length(0) {
            discard(stream, self.body).await?;
        }
        let framing = match (self.modern, self.close) {
            (true, true) => "Connection: close\r\nTransfer-Encoding: chunked\r\n",
            (true, false) => "Transfer-Encoding: chunked\r\n",
            (false, _) => "",
        };
        let head = format!(
            "{} {status} {}\r\nDate: {}\r\n{framing}\r\n",
            self.protocol(),
            reason(status),
            date(),
        );
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        Ok(self.modern)
    }

    pub(crate) fn decoded_path(&self) -> String {
        decoded(&self.path)
    }

    /// Go 对 `OPTIONS *` 的统一应答。
    pub(crate) fn server_wide(&self) -> Option<Answer> {
        let length = vec![("Content-Length", "0".to_owned())];
        (self.target == "*" && self.method == "OPTIONS").then(|| Answer {
            length: None,
            ..Answer::empty(200, length)
        })
    }

    pub(crate) fn route(&self, pattern: Option<&str>) -> Route {
        if let Some(answer) = self.server_wide() {
            return Route::Answered(answer);
        }
        if self.target == "*" && pattern.is_some() {
            let answer = if self.modern {
                Answer::empty(400, vec![("Connection", "close".to_owned())])
            } else {
                Answer::empty(400, Vec::new())
            };
            return Route::Answered(answer);
        }
        route(pattern, &self.method, &self.path, self.query.as_deref())
    }

    pub(crate) fn protocol(&self) -> &'static str {
        if self.modern { "HTTP/1.1" } else { "HTTP/1.0" }
    }

    /// 写出应答并读完请求正文，返回连接能否继续使用。
    pub(crate) async fn answer(
        &self,
        stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
        answer: &Answer,
    ) -> io::Result<bool> {
        let mut close = self.close
            || self.awaits_continue
            || answer
                .headers
                .iter()
                .any(|(name, value)| *name == "Connection" && value == "close");
        let mut connection = None;
        if self.keep_alive {
            connection = Some("keep-alive");
        }
        if !close && self.body != Body::Length(0) {
            match self.body {
                Body::Length(length) if length >= MAX_DISCARD => {
                    close = true;
                    connection = Some("close");
                }
                body => discard(stream, body).await?,
            }
        } else if close
            && self.modern
            && answer.headers.iter().all(|(name, _)| *name != "Connection")
        {
            connection = Some("close");
        }
        let mut output = format!(
            "{} {} {}\r\n",
            self.protocol(),
            answer.status,
            reason(answer.status)
        );
        for (name, value) in &answer.headers {
            output.push_str(&format!("{name}: {value}\r\n"));
        }
        output.push_str(&format!("Date: {}\r\n", date()));
        if let Some(length) = answer.length {
            output.push_str(&format!("Content-Length: {length}\r\n"));
        }
        if let Some(connection) = connection {
            output.push_str(&format!("Connection: {connection}\r\n"));
        }
        output.push_str("\r\n");
        output.push_str(&answer.body);
        stream.write_all(output.as_bytes()).await?;
        stream.flush().await?;
        if close {
            if self.awaits_continue {
                discard(stream, self.body).await?;
            }
            stream.shutdown().await?;
        }
        Ok(!close)
    }
}

fn reason(status: u16) -> &'static str {
    axum::http::StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or_default()
}

async fn discard(stream: &mut (impl AsyncBufRead + Unpin), body: Body) -> io::Result<()> {
    if let Body::Length(length) = body {
        return skip(stream, length).await;
    }
    let mut total = 0;
    loop {
        let mut line = Vec::new();
        (&mut *stream)
            .take(4096)
            .read_until(b'\n', &mut line)
            .await?;
        let size = std::str::from_utf8(&line)
            .ok()
            .and_then(|line| line.split(';').next())
            .and_then(|size| u64::from_str_radix(size.trim(), 16).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        total += size;
        if total > MAX_DISCARD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        if size == 0 {
            break;
        }
        skip(stream, size + 2).await?;
    }
    loop {
        let mut line = Vec::new();
        (&mut *stream)
            .take(4096)
            .read_until(b'\n', &mut line)
            .await?;
        if matches!(line.as_slice(), b"" | b"\r\n" | b"\n") {
            return Ok(());
        }
    }
}

async fn skip(stream: &mut (impl AsyncBufRead + Unpin), length: u64) -> io::Result<()> {
    let mut left = length;
    while left > 0 {
        let available = stream.fill_buf().await?.len();
        if available == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let count = available.min(usize::try_from(left).unwrap_or(usize::MAX));
        stream.consume(count);
        left -= count as u64;
    }
    Ok(())
}

/// 读取一个请求。不合规的请求按 Go 的文本应答并关闭连接，此时返回 `None`；对端没有发送任何数据
/// 就结束时同样返回 `None`。`idle` 限制等待请求开头的时间，开头到达后不再限时。
pub(crate) async fn receive(
    stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    idle: Option<Duration>,
) -> io::Result<Option<Request>> {
    receive_limited(stream, idle, MAX_HEADER).await
}

pub(crate) async fn receive_limited(
    stream: &mut (impl AsyncBufRead + AsyncWrite + Unpin),
    idle: Option<Duration>,
    limit: usize,
) -> io::Result<Option<Request>> {
    let mut raw = Vec::new();
    if let Some(idle) = idle {
        // Go 要看到四个字节才认为下一个请求已经开始。
        const START: u64 = 4;
        let start = timeout(idle, (&mut *stream).take(START).read_to_end(&mut raw)).await??;
        if start < START as usize {
            return Ok(None);
        }
    }
    let refusal = match read(stream, raw, limit).await? {
        Ok(request) if request.expectation_unknown() => {
            let answer = Answer::empty(417, vec![("Connection", "close".to_owned())]);
            request.answer(stream, &answer).await?;
            return Ok(None);
        }
        Ok(request) => return Ok(Some(request)),
        Err(None) => return Ok(None),
        Err(Some(refusal)) => refusal,
    };
    let body = if refusal.0.starts_with("501") {
        "Unsupported transfer encoding"
    } else {
        refusal.0
    };
    let output = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n{body}",
        refusal.0,
    );
    stream.write_all(output.as_bytes()).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    Ok(None)
}

impl Request {
    fn expectation_unknown(&self) -> bool {
        !self.awaits_continue
            && !has_token(self.header("expect"), "100-continue")
            && !self.header("expect").is_empty()
    }
}

/// `raw` 是已经读到的开头。
async fn read(
    stream: &mut (impl AsyncBufRead + Unpin),
    mut raw: Vec<u8>,
    limit: usize,
) -> io::Result<Result<Request, Option<Refusal>>> {
    const TOO_LARGE: Refusal = Refusal("431 Request Header Fields Too Large");
    let mut lines = Vec::new();
    let mut start = 0;
    loop {
        let room = (limit - raw.len()) as u64;
        let count = (&mut *stream)
            .take(room)
            .read_until(b'\n', &mut raw)
            .await?;
        // 在行间断开时 `raw` 仍以换行结尾，只能靠 `count` 判断。
        if count == 0 || raw.last() != Some(&b'\n') {
            if raw.len() >= limit {
                return Ok(Err(Some(TOO_LARGE)));
            }
            return Ok(Err((!raw.is_empty()).then_some(BAD_REQUEST)));
        }
        let mut end = raw.len() - 1;
        if end > start && raw[end - 1] == b'\r' {
            end -= 1;
        }
        // 首行有误时不等后续内容就应答。
        if lines.is_empty() {
            if let Err(refusal) = parse_line(&raw[start..end]) {
                return Ok(Err(Some(refusal)));
            }
        } else if start == end {
            break;
        }
        lines.push(start..end);
        start = raw.len();
    }
    let parsed = parse(&raw, &lines);
    Ok(parsed
        .map(|request| Request { raw, ..request })
        .map_err(Some))
}

struct Line {
    method: String,
    target: String,
    path: String,
    query: Option<String>,
    version: (u8, u8),
}

fn parse_line(line: &[u8]) -> Result<Line, Refusal> {
    let line = std::str::from_utf8(line).map_err(|_| BAD_REQUEST)?;
    let (method, rest) = line.split_once(' ').ok_or(BAD_REQUEST)?;
    let (target, version) = rest.split_once(' ').ok_or(BAD_REQUEST)?;
    if method.is_empty() || !method.bytes().all(is_token) {
        return Err(BAD_REQUEST);
    }
    let version = match version.as_bytes() {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            (major - b'0', minor - b'0')
        }
        _ => return Err(BAD_REQUEST),
    };
    let authority = method == "CONNECT" && !target.starts_with('/');
    let resource = if authority || target == "*" {
        if target.is_empty() {
            return Err(BAD_REQUEST);
        }
        ""
    } else if target.starts_with('/') {
        target
    } else {
        // 绝对形式：去掉协议与主机。
        let (scheme, rest) = target.split_once("://").ok_or(BAD_REQUEST)?;
        if !scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            || !scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        {
            return Err(BAD_REQUEST);
        }
        &rest[rest.find(['/', '?']).unwrap_or(rest.len())..]
    };
    if resource.bytes().any(|byte| byte < b' ' || byte == 0x7f) {
        return Err(BAD_REQUEST);
    }
    let (path, query) = match resource.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (resource, None),
    };
    let mut rest = path.as_bytes();
    while let Some(index) = rest.iter().position(|byte| *byte == b'%') {
        match rest.get(index + 1..index + 3) {
            Some(digits) if digits.iter().all(u8::is_ascii_hexdigit) => rest = &rest[index + 3..],
            _ => return Err(BAD_REQUEST),
        }
    }
    Ok(Line {
        method: method.to_owned(),
        target: target.to_owned(),
        path: path.to_owned(),
        query,
        version,
    })
}

fn parse(raw: &[u8], lines: &[std::ops::Range<usize>]) -> Result<Request, Refusal> {
    let line = parse_line(&raw[lines[0].clone()])?;
    let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
    for range in &lines[1..] {
        let field = &raw[range.clone()];
        if field.starts_with(b" ") || field.starts_with(b"\t") {
            let (_, value) = headers.last_mut().ok_or(BAD_REQUEST)?;
            value.push(b' ');
            value.extend_from_slice(field.trim_ascii());
            continue;
        }
        let colon = field
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(BAD_REQUEST)?;
        let (name, value) = (&field[..colon], field[colon + 1..].trim_ascii());
        if name.is_empty()
            || !name.iter().all(|byte| is_token(*byte) || *byte == b' ')
            || value
                .iter()
                .any(|byte| *byte < b' ' && *byte != b'\t' || *byte == 0x7f)
        {
            return Err(BAD_REQUEST);
        }
        headers.push((String::from_utf8_lossy(name).into_owned(), value.to_vec()));
    }
    let values = |name: &str| {
        headers
            .iter()
            .filter(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
            .collect::<Vec<_>>()
    };
    let hosts = values("host");
    if hosts.len() > 1 {
        return Err(BAD_REQUEST);
    }
    let (major, minor) = line.version;
    let modern = major > 1 || major == 1 && minor > 0;
    let encodings = values("transfer-encoding");
    let chunked = modern && !encodings.is_empty();
    if chunked && !matches!(encodings[..], [value] if value.eq_ignore_ascii_case(b"chunked")) {
        return Err(Refusal("501 Not Implemented"));
    }
    let mut lengths = values("content-length");
    lengths.dedup();
    let length = match lengths[..] {
        [] => 0,
        [value] if !value.is_empty() && value.iter().all(u8::is_ascii_digit) => {
            std::str::from_utf8(value)
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .ok_or(BAD_REQUEST)? as u64
        }
        _ => return Err(BAD_REQUEST),
    };
    let preface = line.version == (2, 0) && line.method == "PRI" && line.target == "*";
    if major != 1 && !preface {
        return Err(Refusal(
            "505 HTTP Version Not Supported: unsupported protocol version",
        ));
    }
    if modern && hosts.is_empty() && !preface && line.method != "CONNECT" {
        return Err(Refusal("400 Bad Request: missing required Host header"));
    }
    if hosts
        .iter()
        .any(|host| !host.iter().all(|byte| is_host(*byte)))
    {
        return Err(Refusal("400 Bad Request: malformed Host header"));
    }
    if headers.iter().any(|(name, _)| name.contains(' ')) {
        return Err(Refusal("400 Bad Request: invalid header name"));
    }
    let connection = |token: &str| {
        values("connection")
            .iter()
            .any(|value| has_token(value, token))
    };
    let keep_alive = !modern && !connection("close") && connection("keep-alive");
    let body = if chunked {
        Body::Chunked
    } else {
        Body::Length(length)
    };
    let expects = values("expect")
        .iter()
        .any(|value| has_token(value, "100-continue"));
    Ok(Request {
        raw: Vec::new(),
        close: preface || connection("close") || !modern && !keep_alive,
        keep_alive,
        awaits_continue: expects && modern && body != Body::Length(0),
        method: line.method,
        target: line.target,
        path: line.path,
        query: line.query,
        modern,
        body,
        headers,
    })
}

fn has_token(value: &[u8], token: &str) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn is_host(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_paths_like_go() {
        for (path, clean) in [
            ("", "/"),
            ("/", "/"),
            ("//ws", "/ws"),
            ("/a/../ws", "/ws"),
            ("/ws/", "/ws/"),
            ("/ws/./", "/ws/"),
            ("/..", "/"),
        ] {
            assert_eq!(clean_path(path), clean, "{path}");
        }
    }

    #[test]
    fn routes_like_serve_mux() {
        let status =
            |pattern: &str, path: &str| match route(Some(pattern), "GET", path, Some("a=b")) {
                Route::Matched => "matched".to_owned(),
                Route::Answered(answer) => {
                    match answer.headers.iter().find(|(name, _)| *name == "Location") {
                        Some((_, location)) => location.clone(),
                        None => answer.status.to_string(),
                    }
                }
            };
        assert_eq!(status("/ws", "/ws"), "matched");
        assert_eq!(status("/ws", "/ws/more"), "404");
        assert_eq!(status("/ws", "//ws"), "/ws?a=b");
        assert_eq!(status("/ws/", "/ws"), "/ws/?a=b");
        assert_eq!(status("/ws/", "/ws/more"), "matched");
        assert_eq!(status("", "/"), "404");
        assert_eq!(status("", "//x"), "/x?a=b");
    }

    #[test]
    fn refuses_like_go() {
        let refusal = |request: &[u8]| {
            let mut stream = io::Cursor::new(request.to_vec());
            let read =
                futures_util::FutureExt::now_or_never(read(&mut stream, Vec::new(), MAX_HEADER));
            match read.unwrap().unwrap() {
                Ok(_) => "accepted",
                Err(None) => "ended",
                Err(Some(Refusal(text))) => text,
            }
        };
        assert_eq!(refusal(b""), "ended");
        assert_eq!(refusal(b"GET /"), "400 Bad Request");
        assert_eq!(refusal(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "accepted");
        assert_eq!(
            refusal(b"GET /%4 HTTP/1.1\r\nHost: a\r\n\r\n"),
            "400 Bad Request"
        );
        assert_eq!(
            refusal(b"GET / HTTP/1.1\r\n\r\n"),
            "400 Bad Request: missing required Host header"
        );
        assert_eq!(
            refusal(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n"),
            "501 Not Implemented"
        );
    }
}
