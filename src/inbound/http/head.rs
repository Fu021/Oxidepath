//! Request heads read like mihomo's HTTP proxy listener, which uses Go's request reader for every
//! request on a connection.
//!
//! A complete line that Go rejects closes the connection without a response, before hyper could
//! answer `400`. Heads that Go accepts are rewritten into an equivalent form hyper parses, and a
//! [`Gate`] keeps track of request bodies so each later head on a kept-alive connection is checked
//! the same way.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Added to a rewritten head when the request has a header name with a space, which Go accepts
/// when reading but refuses to send, so mihomo answers such requests with `502`.
pub(super) const UNSENDABLE: &str = "x-oxidepath-unsendable-header";

/// Added when Go would ask the origin to close the connection after the response.
pub(super) const CLOSING: &str = "x-oxidepath-closing-request";

pub(super) enum Head {
    Incomplete,
    Invalid,
    /// Longer than hyper accepts, left for hyper to reject.
    Oversized,
    Ready {
        head: Vec<u8>,
        consumed: usize,
        framing: Framing,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Framing {
    Length(u64),
    Chunked,
    /// The rest of the connection belongs to a tunnel or an upgrade.
    Through,
}

struct Field {
    name: Vec<u8>,
    value: Vec<u8>,
}

/// Parses the head at the start of `input` once it is complete.
pub(super) fn parse(input: &[u8], limit: usize) -> Head {
    let mut lines = Lines { input, offset: 0 };
    let Some(request_line) = lines.next() else {
        return incomplete(input, limit);
    };
    let Some((method, target, version)) = request_line_parts(request_line) else {
        return Head::Invalid;
    };
    let connect = method == b"CONNECT";
    let Some(version) = http_version(version) else {
        return Head::Invalid;
    };
    let Some(target_kind) = request_target(target, connect) else {
        return Head::Invalid;
    };
    let mut fields = Vec::new();
    loop {
        let Some(line) = lines.next() else {
            return incomplete(input, limit);
        };
        if line.is_empty() {
            break;
        }
        if fields.is_empty() && matches!(line[0], b' ' | b'\t') {
            return Head::Invalid;
        }
        if !line.contains(&b':') {
            return Head::Invalid;
        }
        // Go reads continuation lines before judging the field, so it needs the next byte.
        let mut value_lines = vec![trim(line)];
        loop {
            match input.get(lines.offset) {
                None => return incomplete(input, limit),
                Some(b' ' | b'\t') => {
                    let Some(next) = lines.next() else {
                        return incomplete(input, limit);
                    };
                    value_lines.push(trim(next));
                }
                Some(_) => break,
            }
        }
        let joined = value_lines.join(&b' ');
        let colon = joined.iter().position(|&byte| byte == b':').unwrap();
        let (name, value) = (&joined[..colon], &joined[colon + 1..]);
        if name.is_empty()
            || !name.iter().all(|&byte| token_byte(byte) || byte == b' ')
            || !value.iter().all(|&byte| value_byte(byte))
        {
            return Head::Invalid;
        }
        let value = value
            .iter()
            .position(|&byte| !matches!(byte, b' ' | b'\t'))
            .map_or(&[][..], |start| &value[start..])
            .to_vec();
        fields.push(Field {
            name: name.to_vec(),
            value,
        });
    }
    let consumed = lines.offset;
    let named = |wanted: &'static str| {
        fields
            .iter()
            .filter(move |field| field.name.eq_ignore_ascii_case(wanted.as_bytes()))
    };
    if named("host").count() > 1 {
        return Head::Invalid;
    }
    let at_least_11 = version >= (1, 1);
    let encodings = named("transfer-encoding").collect::<Vec<_>>();
    let chunked = at_least_11 && !encodings.is_empty();
    if chunked && (encodings.len() != 1 || !encodings[0].value.eq_ignore_ascii_case(b"chunked")) {
        return Head::Invalid;
    }
    let lengths = named("content-length")
        .map(|field| trim(&field.value))
        .collect::<Vec<_>>();
    let length = match lengths.first() {
        Some(first) if lengths.iter().any(|length| length != first) => return Head::Invalid,
        Some(first) => match content_length(first) {
            Some(length) => Some(length),
            None => return Head::Invalid,
        },
        None => None,
    };
    let upgrade = named("upgrade").next().is_some();
    let framing = if connect || upgrade {
        Framing::Through
    } else if chunked {
        Framing::Chunked
    } else {
        Framing::Length(length.unwrap_or(0))
    };

    let mut head = Vec::with_capacity(consumed + 64);
    head.extend_from_slice(method);
    head.push(b' ');
    if connect {
        head.extend_from_slice(target);
    } else {
        write_target(target, &mut head);
    }
    // 普通转发按源站版本写回应答。不能让 hyper 因为下游用了 HTTP/1.0
    // 擅自降级分块应答并断开保活。请求体边界与上游 close 仍按原始版本判断。
    let forwarding = !connect && !upgrade;
    let as_http11 = at_least_11 || forwarding && version == (1, 0);
    head.extend_from_slice(if as_http11 {
        b" HTTP/1.1\r\n"
    } else {
        b" HTTP/1.0\r\n"
    });
    let mut unsendable = target_kind == Target::Unsendable && !connect;
    let mut length_written = false;
    // mihomo decides persistence from the first `Proxy-Connection` alone, so a `close` token in
    // `Connection` is dropped before hyper could act on it.
    let keep_alive = named("proxy-connection")
        .next()
        .is_some_and(|field| trim(&field.value).eq_ignore_ascii_case(b"keep-alive"));
    let connection_has = |token: &[u8]| {
        named("connection").any(|field| {
            field
                .value
                .split(|&byte| byte == b',')
                .any(|value| trim(value).eq_ignore_ascii_case(token))
        })
    };
    let closing = connection_has(b"close") || version == (1, 0) && !connection_has(b"keep-alive");
    for field in &fields {
        let name = field.name.as_slice();
        if keep_alive && name.eq_ignore_ascii_case(b"connection") {
            let tokens = field
                .value
                .split(|&byte| byte == b',')
                .map(trim)
                .filter(|token| !token.is_empty() && !token.eq_ignore_ascii_case(b"close"))
                .collect::<Vec<_>>();
            if !tokens.is_empty() {
                head.extend_from_slice(name);
                head.extend_from_slice(b": ");
                head.extend_from_slice(&tokens.join(&b", "[..]));
                head.extend_from_slice(b"\r\n");
            }
            continue;
        }
        if name.contains(&b' ') {
            unsendable = true;
            continue;
        }
        if [UNSENDABLE, CLOSING]
            .iter()
            .any(|own| name.eq_ignore_ascii_case(own.as_bytes()))
            || name.eq_ignore_ascii_case(b"transfer-encoding") && !at_least_11
        {
            continue;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if chunked || length_written {
                continue;
            }
            length_written = true;
        }
        head.extend_from_slice(name);
        head.extend_from_slice(b": ");
        // 普通转发时暂时给每个 Expect 值加前缀，避免 hyper 在读取正文时自行
        // 回复 100。转发前只移除这一字节，保留重复值和客户端自定义字段。
        if forwarding && name.eq_ignore_ascii_case(b"expect") {
            head.push(b'!');
        }
        head.extend_from_slice(&field.value);
        head.extend_from_slice(b"\r\n");
    }
    // hyper reads HTTP/1.0 persistence only from `Connection`.
    if keep_alive && !as_http11 {
        head.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    if forwarding {
        if closing {
            head.extend_from_slice(CLOSING.as_bytes());
            head.extend_from_slice(b": 1\r\n");
        }
        // hyper relays trailers only to clients that announce them, unlike Go.
        head.extend_from_slice(b"TE: trailers\r\n");
    }
    if unsendable {
        head.extend_from_slice(UNSENDABLE.as_bytes());
        head.extend_from_slice(b": 1\r\n");
    }
    head.extend_from_slice(b"\r\n");
    Head::Ready {
        head,
        consumed,
        framing,
    }
}

fn incomplete(input: &[u8], limit: usize) -> Head {
    if input.len() > limit {
        Head::Oversized
    } else {
        Head::Incomplete
    }
}

struct Lines<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    /// Yields complete lines without the line ending, like Go's `bufio.Reader.ReadLine`.
    fn next(&mut self) -> Option<&'a [u8]> {
        let rest = &self.input[self.offset..];
        let end = rest.iter().position(|&byte| byte == b'\n')?;
        self.offset += end + 1;
        let line = &rest[..end];
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }
}

fn request_line_parts(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let first = line.iter().position(|&byte| byte == b' ')?;
    let (method, rest) = (&line[..first], &line[first + 1..]);
    let second = rest.iter().position(|&byte| byte == b' ')?;
    let (target, version) = (&rest[..second], &rest[second + 1..]);
    (!method.is_empty() && method.iter().all(|&byte| token_byte(byte)))
        .then_some((method, target, version))
}

fn http_version(version: &[u8]) -> Option<(u8, u8)> {
    match version {
        b"HTTP/1.1" => Some((1, 1)),
        b"HTTP/1.0" => Some((1, 0)),
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            Some((major - b'0', minor - b'0'))
        }
        _ => None,
    }
}

#[derive(PartialEq, Eq)]
enum Target {
    Sendable,
    /// Go parses the target but its client cannot send it, such as an opaque URI.
    Unsendable,
}

/// Checks the request target like Go's `url.ParseRequestURI`, after prefixing `http://` to the
/// authority of a CONNECT request.
fn request_target(target: &[u8], connect: bool) -> Option<Target> {
    if connect && !target.starts_with(b"/") {
        let mut prefixed = b"http://".to_vec();
        prefixed.extend_from_slice(target);
        return request_target(&prefixed, false).map(|_| Target::Sendable);
    }
    if target.is_empty() || target.iter().any(|&byte| byte < 0x20 || byte == 0x7f) {
        return None;
    }
    if target == b"*" {
        return Some(Target::Sendable);
    }
    let (scheme, rest) = split_scheme(target)?;
    let rest = rest
        .iter()
        .position(|&byte| byte == b'?')
        .map_or(rest, |query| &rest[..query]);
    if !rest.starts_with(b"/") {
        return (!scheme.is_empty()).then_some(Target::Unsendable);
    }
    let path = if !scheme.is_empty() && rest.starts_with(b"//") {
        let authority_end = rest[2..]
            .iter()
            .position(|&byte| byte == b'/')
            .map_or(rest.len(), |end| end + 2);
        if !authority(&rest[2..authority_end]) {
            return None;
        }
        &rest[authority_end..]
    } else {
        rest
    };
    percent_valid(path).then_some(Target::Sendable)
}

/// Writes a valid target the way Go sends it. Go leaves the query alone, but hyper takes no
/// `"`, `<`, `>` or broken UTF-8 there, so these are escaped.
fn write_target(target: &[u8], output: &mut Vec<u8>) {
    let query = target
        .iter()
        .position(|&byte| byte == b'?')
        .unwrap_or(target.len());
    let (location, query) = target.split_at(query);
    let path = match split_scheme(location) {
        Some((scheme, rest)) if !scheme.is_empty() && rest.starts_with(b"//") => {
            let start = location.len() - rest.len() + 2;
            location[start..]
                .iter()
                .position(|&byte| byte == b'/')
                .map_or(location.len(), |end| start + end)
        }
        _ => 0,
    };
    output.extend_from_slice(&location[..path]);
    write_path(&location[path..], output);
    let broken = std::str::from_utf8(query).is_err();
    for &byte in query {
        if matches!(byte, b'"' | b'<' | b'>') || broken && byte >= 0x80 {
            write_escaped(byte, output);
        } else {
            output.push(byte);
        }
    }
}

/// Go's `URL.EscapedPath`: a path with only acceptable bytes stays as written, any other is
/// decoded and escaped again.
fn write_path(path: &[u8], output: &mut Vec<u8>) {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte);
    if path
        .iter()
        .all(|&byte| plain(byte) || b"!'()*[]%".contains(&byte))
    {
        output.extend_from_slice(path);
        return;
    }
    for byte in percent_encoding::percent_decode(path) {
        if plain(byte) {
            output.push(byte);
        } else {
            write_escaped(byte, output);
        }
    }
}

fn write_escaped(byte: u8, output: &mut Vec<u8>) {
    output.extend_from_slice(percent_encoding::percent_encode_byte(byte).as_bytes());
}

/// Splits a URI scheme like Go's `getScheme`; a target without one has an empty scheme.
fn split_scheme(target: &[u8]) -> Option<(&[u8], &[u8])> {
    for (index, &byte) in target.iter().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index == 0 => return None,
            b':' => return Some((&target[..index], &target[index + 1..])),
            _ => return Some((&[], target)),
        }
    }
    Some((&[], target))
}

/// Checks an authority like Go's `parseAuthority` and `parseHost`.
fn authority(authority: &[u8]) -> bool {
    let (userinfo, host) = match authority.iter().rposition(|&byte| byte == b'@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };
    if userinfo.is_some_and(|userinfo| {
        !userinfo.iter().all(|&byte| userinfo_byte(byte)) || !percent_valid(userinfo)
    }) {
        return false;
    }
    if !host_valid(host) {
        return false;
    }
    let port = if host.starts_with(b"[") {
        let Some(close) = host.iter().rposition(|&byte| byte == b']') else {
            return false;
        };
        &host[close + 1..]
    } else {
        host.iter()
            .rposition(|&byte| byte == b':')
            .map_or(&[][..], |colon| &host[colon..])
    };
    port.is_empty() || port[0] == b':' && port[1..].iter().all(u8::is_ascii_digit)
}

/// Go's host unescaping allows `%` only before a non-ASCII byte or as `%25`, and rejects other
/// ASCII bytes that a host would need escaped.
fn host_valid(host: &[u8]) -> bool {
    let mut index = 0;
    while index < host.len() {
        match host[index] {
            b'%' => {
                let escape = host.get(index..index + 3);
                if !escape.is_some_and(|escape| {
                    escape[1].is_ascii_hexdigit()
                        && escape[2].is_ascii_hexdigit()
                        && (escape[1] >= b'8' || escape == b"%25")
                }) {
                    return false;
                }
                index += 3;
                continue;
            }
            byte if byte >= 0x80
                || byte.is_ascii_alphanumeric()
                || b"-._~!$&'()*+,;=:[]<>\"".contains(&byte) => {}
            _ => return false,
        }
        index += 1;
    }
    true
}

fn userinfo_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte)
}

fn percent_valid(text: &[u8]) -> bool {
    let mut index = 0;
    while index < text.len() {
        if text[index] == b'%' {
            if !(text.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                && text.get(index + 2).is_some_and(u8::is_ascii_hexdigit))
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn content_length(text: &[u8]) -> Option<u64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(text)
        .ok()?
        .parse::<u64>()
        .ok()
        .filter(|&length| length <= i64::MAX as u64)
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn value_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | b' '..=b'~' | 0x80..=0xff)
}

fn trim(line: &[u8]) -> &[u8] {
    let start = line
        .iter()
        .position(|&byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(line.len());
    let end = line
        .iter()
        .rposition(|&byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |end| end + 1);
    &line[start..end]
}

enum State {
    Head,
    Body(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailer,
    Through,
    Closed,
}

impl State {
    /// 此时可直接交给 HTTP 解析器的正文长度。不能越过下一条请求头或分块边界。
    fn body_limit(&self, available: usize) -> usize {
        match self {
            Self::Body(left) | Self::ChunkData(left) => (*left).min(available as u64) as usize,
            _ => 0,
        }
    }

    fn consume_body(&mut self, size: usize) {
        let (left, next) = match self {
            Self::Body(n) => (n, Self::Head),
            Self::ChunkData(n) => (n, Self::ChunkEnd),
            _ => unreachable!(),
        };
        *left -= size as u64;
        if *left == 0 {
            *self = next;
        }
    }
}

/// Passes the client stream to hyper one checked request head at a time.
pub(super) struct Gate<Stream> {
    pub stream: Stream,
    input: Vec<u8>,
    output: Vec<u8>,
    state: State,
    limit: usize,
}

impl<Stream> Gate<Stream> {
    pub fn new(stream: Stream, prefix: Vec<u8>, limit: usize) -> Self {
        Self {
            stream,
            input: prefix,
            output: Vec::new(),
            state: State::Head,
            limit,
        }
    }

    /// Bytes read from the client that hyper has not seen yet.
    pub fn into_parts(mut self) -> (Stream, Vec<u8>) {
        self.output.append(&mut self.input);
        (self.stream, self.output)
    }

    /// 首条请求可能连着正文一起读入，保活时无需为下一条短首部留住整块空间。
    fn release_buffers(&mut self) {
        if matches!(self.state, State::Head) {
            for storage in [&mut self.input, &mut self.output] {
                if storage.is_empty() && storage.capacity() >= 4096 {
                    *storage = Vec::new();
                }
            }
        }
    }

    fn advance(&mut self) {
        loop {
            let moved = match self.state {
                State::Closed => return,
                State::Head => match parse(&self.input, self.limit) {
                    Head::Incomplete => return,
                    Head::Invalid => {
                        self.state = State::Closed;
                        self.input.clear();
                        return;
                    }
                    Head::Oversized => {
                        self.state = State::Through;
                        continue;
                    }
                    Head::Ready {
                        head,
                        consumed,
                        framing,
                    } => {
                        self.output.extend_from_slice(&head);
                        self.input.drain(..consumed);
                        self.state = match framing {
                            Framing::Length(0) => State::Head,
                            Framing::Length(length) => State::Body(length),
                            Framing::Chunked => State::ChunkSize,
                            Framing::Through => State::Through,
                        };
                        continue;
                    }
                },
                State::Body(_) | State::ChunkData(_) => {
                    let count = self.state.body_limit(self.input.len());
                    self.state.consume_body(count);
                    count
                }
                State::ChunkSize | State::ChunkEnd | State::Trailer => {
                    let Some(end) = self.input.iter().position(|&byte| byte == b'\n') else {
                        return;
                    };
                    let line = &self.input[..end];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    self.state = match self.state {
                        State::ChunkSize => match chunk_size(line) {
                            Some(0) => State::Trailer,
                            Some(size) => State::ChunkData(size),
                            None => State::Through,
                        },
                        State::ChunkEnd if line.is_empty() => State::ChunkSize,
                        State::Trailer if line.is_empty() => State::Head,
                        State::Trailer => State::Trailer,
                        _ => State::Through,
                    };
                    end + 1
                }
                State::Through => self.input.len(),
            };
            if moved == 0 {
                return;
            }
            self.output.extend(self.input.drain(..moved));
        }
    }
}

fn chunk_size(line: &[u8]) -> Option<u64> {
    let size = line
        .iter()
        .position(|&byte| byte == b';')
        .map_or(line, |end| &line[..end]);
    let size = trim(size);
    if size.is_empty() || size.len() > 16 {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Gate<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            if !this.output.is_empty() {
                let count = output.remaining().min(this.output.len());
                output.put_slice(&this.output[..count]);
                this.output.drain(..count);
                this.release_buffers();
                return Poll::Ready(Ok(()));
            }
            if matches!(this.state, State::Closed) {
                return Poll::Ready(Ok(()));
            }
            this.advance();
            if !this.output.is_empty() || matches!(this.state, State::Closed) {
                continue;
            }
            // 首部连带读来的正文已经由 advance 转交。后续正文直接读进调用方缓冲。
            let limit = this.state.body_limit(output.remaining().min(8 * 1024));
            if limit > 0 {
                debug_assert!(this.input.is_empty());
                let mut read = ReadBuf::new(output.initialize_unfilled_to(limit));
                ready!(Pin::new(&mut this.stream).poll_read(context, &mut read))?;
                let received = read.filled().len();
                if received == 0 {
                    this.state = State::Closed;
                } else {
                    this.state.consume_body(received);
                    output.advance(received);
                    this.release_buffers();
                }
                return Poll::Ready(Ok(()));
            }
            let mut buffer = [0; 8 * 1024];
            let mut read = ReadBuf::new(&mut buffer);
            ready!(Pin::new(&mut this.stream).poll_read(context, &mut read))?;
            if read.filled().is_empty() {
                // A request cut short ends the connection silently, like mihomo.
                this.state = State::Closed;
                this.input.clear();
                return Poll::Ready(Ok(()));
            }
            this.input.extend_from_slice(read.filled());
        }
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Gate<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, slices)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready(input: &[u8]) -> (Vec<u8>, Framing) {
        match parse(input, 1 << 16) {
            Head::Ready { head, framing, .. } => (head, framing),
            Head::Incomplete => panic!("incomplete"),
            Head::Invalid => panic!("invalid"),
            Head::Oversized => panic!("oversized"),
        }
    }

    fn invalid(input: &[u8]) -> bool {
        matches!(parse(input, 1 << 16), Head::Invalid)
    }

    #[test]
    fn heads_follow_go_request_reader() {
        assert!(matches!(
            parse(b"GET http://a/ HTTP/1.1\r\nX: a", 1 << 16),
            Head::Incomplete
        ));
        assert!(matches!(
            parse(b"GET http://a/ HTTP/1.1\r\nX: a\r\n", 1 << 16),
            Head::Incomplete
        ));
        assert!(invalid(b"GET http://a/ HTTP/1.x\r\n"));
        assert!(invalid(b"GET http://a/ HTTP/1.1\r\nbad header\r\n"));
        assert!(invalid(b"GET x HTTP/1.1\r\n\r\n"));
        assert!(invalid(
            b"GET http://a/ HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n"
        ));
        assert!(invalid(
            b"POST http://a/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
        ));
        assert!(invalid(
            b"POST http://a/ HTTP/1.1\r\nContent-Length: +1\r\n\r\n"
        ));
        assert!(invalid(
            b"POST http://a/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        ));
        assert!(invalid(b"GET http://a/%zz HTTP/1.1\r\n\r\n"));
        assert!(invalid(b"CONNECT a:b HTTP/1.1\r\n\r\n"));
        let (head, framing) = ready(b"GET http://a/ HTTP/1.2\r\nX : a\r\nY: b\r\n c\r\n\r\n");
        assert_eq!(framing, Framing::Length(0));
        assert_eq!(
            head,
            format!("GET http://a/ HTTP/1.1\r\nY: b c\r\nTE: trailers\r\n{UNSENDABLE}: 1\r\n\r\n")
                .as_bytes()
        );
        let (head, framing) = ready(
            b"POST http://a/ HTTP/1.0\r\nTransfer-Encoding: gzip\r\nContent-Length: 3\r\n\r\n",
        );
        assert_eq!(framing, Framing::Length(3));
        assert_eq!(
            head,
            format!("POST http://a/ HTTP/1.1\r\nContent-Length: 3\r\n{CLOSING}: 1\r\nTE: trailers\r\n\r\n")
                .as_bytes()
        );
        let (head, framing) = ready(
            b"POST http://a/ HTTP/1.1\r\nTransfer-Encoding: CHUNKED\r\nContent-Length: 3\r\n\r\n",
        );
        assert_eq!(framing, Framing::Chunked);
        assert_eq!(
            head,
            b"POST http://a/ HTTP/1.1\r\nTransfer-Encoding: CHUNKED\r\nTE: trailers\r\n\r\n"
        );
        assert_eq!(ready(b"CONNECT a:1 HTTP/1.1\r\n\r\n").1, Framing::Through);
    }

    #[test]
    fn forward_expect_keeps_user_headers_and_framing() {
        let (head, framing) = ready(
            b"POST http://a/ HTTP/1.0\r\nContent-Length: 3\r\nExpect: 100-Continue\r\nX-Oxidepath-Forward-Expect: other\r\nExpect: another\r\n\r\n"
        );
        assert_eq!(framing, Framing::Length(3));
        assert_eq!(
            head,
            format!("POST http://a/ HTTP/1.1\r\nContent-Length: 3\r\nExpect: !100-Continue\r\nX-Oxidepath-Forward-Expect: other\r\nExpect: !another\r\n{CLOSING}: 1\r\nTE: trailers\r\n\r\n").as_bytes()
        );
        let input = b"CONNECT a:443 HTTP/1.0\r\n\r\n";
        let (head, framing) = ready(input);
        assert_eq!(framing, Framing::Through);
        assert_eq!(head, input);
    }

    #[test]
    fn targets_follow_go_escaping() {
        for (target, sent) in [
            ("http://a/b%2fc(d)[e]", "http://a/b%2fc(d)[e]"),
            ("http://a/b%2fc(d)|e", "http://a/b/c%28d%29%7Ce"),
            ("http://a/\u{e9}#f", "http://a/%C3%A9%23f"),
            ("http://a?q=<\"|{}^`>#", "http://a?q=%3C%22|{}^`%3E#"),
            ("/plain?\u{e9}", "/plain?\u{e9}"),
            ("http://[::1]:80/x y", "http://[::1]:80/x%20y"),
        ] {
            let mut output = Vec::new();
            write_target(target.as_bytes(), &mut output);
            assert_eq!(String::from_utf8(output).unwrap(), sent);
        }
    }

    #[tokio::test]
    async fn large_body_uses_bounded_reads_and_returns_buffers_between_requests() {
        use tokio::io::AsyncReadExt;

        let header = b"POST /upload HTTP/1.1\r\nHost: example.org\r\nContent-Length: 16387\r\n\r\n";
        let mut prefix = header.to_vec();
        prefix.extend_from_slice(&[1; 6000]);
        let first = ready(&prefix).0;
        let next = b"GET /next HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let mut tail = vec![2; 10387];
        tail.extend_from_slice(next);
        let mut gate = Gate::new(&tail[..], prefix, 32 * 1024);
        let mut expected = first;
        expected.extend_from_slice(&[1; 6000]);
        expected.extend_from_slice(&[2; 10387]);
        let mut received = vec![0; expected.len()];
        gate.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
        assert_eq!(gate.stream, next);
        assert_eq!(gate.input.capacity(), 0);
        assert_eq!(gate.output.capacity(), 0);
        received.clear();
        gate.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, ready(next).0);
    }

    #[tokio::test]
    async fn chunk_data_stops_before_delimiters_and_checks_following_request() {
        use tokio::io::AsyncReadExt;

        let prefix =
            b"POST /x HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n5;ok\r\na";
        let end = b"bcde\r\n2\r\nxy\r\n0\r\nKey: v\r\n\r\n";
        let mut data = end.to_vec();
        data.extend_from_slice(b"bad line\r\n\r\n");
        for size in [1, 3, 13, 8192] {
            let mut gate = Gate::new(&data[..], prefix.to_vec(), 32 * 1024);
            let mut expected = ready(prefix).0;
            expected.extend_from_slice(b"5;ok\r\na");
            expected.extend_from_slice(end);
            let mut part = vec![0; size];
            let mut output = Vec::new();
            loop {
                let n = gate.read(&mut part).await.unwrap();
                if n == 0 {
                    break;
                }
                output.extend_from_slice(&part[..n]);
            }
            assert_eq!(output, expected);
            assert!(matches!(gate.state, State::Closed));
        }
    }
}
