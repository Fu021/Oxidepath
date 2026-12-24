use std::{
    io,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{TryStreamExt, stream};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Bytes, Frame},
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
};
use tokio_util::io::ReaderStream;

pub(crate) type Body = UnsyncBoxBody<Bytes, io::Error>;

pub(crate) async fn serve_file(root: &Path, request: &Request<()>) -> io::Result<Response<Body>> {
    let head = request.method() == Method::HEAD;
    let url = request.uri();
    let path = percent_decode_str(url.path())
        .decode_utf8()
        .map_err(io::Error::other)?;
    if path.ends_with("/index.html") {
        return redirect("./", url);
    }
    let root = fs::canonicalize(root).await?;
    let mut file_path = root.clone();
    for component in Path::new(path.trim_start_matches('/')).components() {
        match component {
            Component::Normal(name) => file_path.push(name),
            Component::CurDir => {}
            _ => return Ok(not_found(head)),
        }
    }
    let mut file_path = rooted(&root, &file_path).await?;
    if fs::metadata(&file_path).await?.is_dir() {
        if !path.ends_with('/') {
            let name = url.path().rsplit('/').next().unwrap_or_default();
            return redirect(&format!("{name}/"), url);
        }
        file_path = match rooted(&root, &file_path.join("index.html")).await {
            Ok(index) if fs::metadata(&index).await?.is_file() => index,
            Ok(_) => return directory(&file_path, request).await,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return directory(&file_path, request).await;
            }
            Err(error) => return Err(error),
        };
    } else if path.ends_with('/') {
        let name = url
            .path()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        return redirect(&format!("../{name}"), url);
    }
    let mut file = fs::File::open(&file_path).await?;
    let metadata = file.metadata().await?;
    if !metadata.is_file() {
        return Ok(not_found(head));
    }
    let modified = modified_time(metadata.modified().ok());
    if let Some(status) = precondition(request, modified) {
        return with_modified(empty(status), modified);
    }
    let len = metadata.len();
    let range = request_header(request.headers(), header::RANGE);
    let if_range = request_header(request.headers(), header::IF_RANGE);
    let range = if matches!(*request.method(), Method::GET | Method::HEAD)
        && if_range.is_some_and(|value| {
            httpdate::parse_http_date(value).ok() != modified || modified.is_none()
        }) {
        None
    } else {
        range
    };
    let ranges = match parse_ranges(range, len) {
        Ok(ranges) => ranges,
        Err(RangeError::Invalid) => {
            return Ok(text(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "invalid range\n",
                head,
            ));
        }
        Err(RangeError::Outside) => {
            let mut response = text(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "invalid range: failed to overlap\n",
                head,
            );
            response.headers_mut().insert(
                header::CONTENT_RANGE,
                header_value(format!("bytes */{len}"))?,
            );
            return Ok(response);
        }
    };
    let content_type = file_type(&file_path, &mut file).await?;
    let (mut response, content_type, content_length) = match ranges.as_slice() {
        [] => (
            file_range(file, ByteRange { start: 0, len }, head, StatusCode::OK).await?,
            HeaderValue::from_static(content_type),
            len,
        ),
        [range] => {
            let mut response = file_range(file, *range, head, StatusCode::PARTIAL_CONTENT).await?;
            response.headers_mut().insert(
                header::CONTENT_RANGE,
                header_value(range.content_range(len))?,
            );
            (response, HeaderValue::from_static(content_type), range.len)
        }
        _ => multipart(file, ranges, len, content_type, head)?,
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(
        header::CONTENT_LENGTH,
        header_value(content_length.to_string())?,
    );
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    with_modified(response, modified)
}

async fn file_range(
    mut file: fs::File,
    range: ByteRange,
    head: bool,
    status: StatusCode,
) -> io::Result<Response<Body>> {
    let mut response = empty(status);
    if !head {
        file.seek(SeekFrom::Start(range.start)).await?;
        let data = ReaderStream::new(file.take(range.len)).map_ok(Frame::data);
        *response.body_mut() = StreamBody::new(data).boxed_unsync();
    }
    Ok(response)
}

fn modified_time(time: Option<SystemTime>) -> Option<SystemTime> {
    let seconds = time?.duration_since(UNIX_EPOCH).ok()?.as_secs();
    // HTTP-date only permits four-digit years and the epoch is unspecified.
    (seconds > 0 && seconds < 253_402_300_800).then(|| UNIX_EPOCH + Duration::from_secs(seconds))
}

fn with_modified(
    mut response: Response<Body>,
    time: Option<SystemTime>,
) -> io::Result<Response<Body>> {
    if let Some(time) = time {
        response.headers_mut().insert(
            header::LAST_MODIFIED,
            header_value(httpdate::fmt_http_date(time))?,
        );
    }
    Ok(response)
}

fn request_header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
}

fn precondition(request: &Request<()>, modified: Option<SystemTime>) -> Option<StatusCode> {
    let headers = request.headers();
    let compare_date = |name| {
        let date = httpdate::parse_http_date(request_header(headers, name)?).ok()?;
        modified.map(|modified| modified > date)
    };
    let precondition_failed = match request_header(headers, header::IF_MATCH) {
        Some(tags) => !wildcard(tags),
        None => compare_date(header::IF_UNMODIFIED_SINCE) == Some(true),
    };
    if precondition_failed {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    let safe_method = matches!(*request.method(), Method::GET | Method::HEAD);
    if let Some(tags) = request_header(headers, header::IF_NONE_MATCH) {
        return wildcard(tags).then_some(if safe_method {
            StatusCode::NOT_MODIFIED
        } else {
            StatusCode::PRECONDITION_FAILED
        });
    }
    (safe_method && compare_date(header::IF_MODIFIED_SINCE) == Some(false))
        .then_some(StatusCode::NOT_MODIFIED)
}

fn wildcard(mut tags: &str) -> bool {
    loop {
        tags = tags.trim_start_matches(|ch: char| ch.is_ascii_whitespace() || ch == ',');
        if tags.starts_with('*') {
            return true;
        }
        let Some((_, remaining)) = tags
            .strip_prefix("W/")
            .unwrap_or(tags)
            .strip_prefix('"')
            .and_then(|tag| tag.split_once('"'))
        else {
            return false;
        };
        tags = remaining;
    }
}

const LINK_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'&')
    .remove(b'+')
    .remove(b':')
    .remove(b'@')
    .remove(b'=')
    .remove(b'$');

async fn directory(path: &Path, request: &Request<()>) -> io::Result<Response<Body>> {
    let modified = modified_time(fs::metadata(path).await?.modified().ok());
    if let Some(status) = precondition(request, modified) {
        return with_modified(empty(status), modified);
    }
    let head = request.method() == Method::HEAD;
    let mut response = with_modified(empty(StatusCode::OK), modified)?;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if head {
        return Ok(response);
    }
    let mut entries = fs::read_dir(path).await?;
    let mut names = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().await?.is_dir() {
            name.push('/');
        }
        names.push(name);
    }
    names.sort_unstable();
    let mut body = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for name in names {
        let link = percent_encode(name.trim_end_matches('/').as_bytes(), LINK_ESCAPE).to_string();
        let slash = if name.ends_with('/') { "/" } else { "" };
        body.push_str(&format!(
            "<a href=\"{link}{slash}\">{}</a>\n",
            html_escape(&name)
        ));
    }
    body.push_str("</pre>\n");
    *response.body_mut() = Full::new(Bytes::from(body))
        .map_err(|error| match error {})
        .boxed_unsync();
    Ok(response)
}

fn html_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&#34;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

async fn rooted(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let path = fs::canonicalize(path).await?;
    if !path.starts_with(root) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

fn redirect(location: &str, uri: &Uri) -> io::Result<Response<Body>> {
    let location = uri.query().map_or_else(
        || location.to_owned(),
        |query| format!("{location}?{query}"),
    );
    let mut response = empty(StatusCode::MOVED_PERMANENTLY);
    response
        .headers_mut()
        .insert(header::LOCATION, header_value(location)?);
    Ok(response)
}

#[derive(Clone, Copy)]
struct ByteRange {
    start: u64,
    len: u64,
}

impl ByteRange {
    fn content_range(self, file_len: u64) -> String {
        let end = i128::from(self.start) + i128::from(self.len) - 1;
        format!("bytes {}-{end}/{file_len}", self.start)
    }
}

enum RangeError {
    Invalid,
    Outside,
}

fn parse_ranges(value: Option<&str>, len: u64) -> Result<Vec<ByteRange>, RangeError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let value = value.strip_prefix("bytes=").ok_or(RangeError::Invalid)?;
    if value.split(',').count() > 200 {
        return Ok(Vec::new());
    }
    let number = |input: &str| {
        input
            .trim()
            .parse::<i64>()
            .ok()
            .and_then(|number| u64::try_from(number).ok())
            .ok_or(RangeError::Invalid)
    };
    let mut ranges = Vec::new();
    let mut outside = false;
    for field in value
        .split(',')
        .map(str::trim)
        .filter(|field| !field.is_empty())
    {
        let (start, end) = field.split_once('-').ok_or(RangeError::Invalid)?;
        if start.trim().is_empty() {
            if end.trim().starts_with('-') {
                return Err(RangeError::Invalid);
            }
            let count = number(end)?.min(len);
            ranges.push(ByteRange {
                start: len - count,
                len: count,
            });
            continue;
        }
        let start = number(start)?;
        if start >= len {
            outside = true;
            continue;
        }
        let end = if end.trim().is_empty() {
            len - 1
        } else {
            number(end)?.min(len - 1)
        };
        if start > end {
            return Err(RangeError::Invalid);
        }
        ranges.push(ByteRange {
            start,
            len: end - start + 1,
        });
    }
    if ranges.is_empty() && outside && len != 0 {
        return Err(RangeError::Outside);
    }
    if ranges
        .iter()
        .fold(0_u64, |sum, range| sum.saturating_add(range.len))
        > len
    {
        ranges.clear();
    }
    Ok(ranges)
}

fn multipart(
    file: fs::File,
    ranges: Vec<ByteRange>,
    file_len: u64,
    content_type: &str,
    head: bool,
) -> io::Result<(Response<Body>, HeaderValue, u64)> {
    use rand::distr::{Alphanumeric, SampleString};
    let boundary = Alphanumeric.sample_string(&mut rand::rng(), 60);
    let mut parts = Vec::with_capacity(ranges.len());
    for range in ranges {
        let prefix = if parts.is_empty() { "" } else { "\r\n" };
        let range_header = range.content_range(file_len);
        let header = format!(
            "{prefix}--{boundary}\r\nContent-Range: {range_header}\r\nContent-Type: {content_type}\r\n\r\n"
        );
        parts.push((range, Bytes::from(header)));
    }
    let trailer = Bytes::from(format!("\r\n--{boundary}--\r\n"));
    let content_length = parts
        .iter()
        .fold(trailer.len() as u64, |total, (range, header)| {
            total
                .saturating_add(range.len)
                .saturating_add(header.len() as u64)
        });
    let mut response = empty(StatusCode::PARTIAL_CONTENT);
    if !head {
        let state = Multipart {
            file,
            parts: parts.into_iter(),
            remaining: 0,
            trailer: Some(trailer),
        };
        let body = stream::try_unfold(state, Multipart::next).map_ok(Frame::data);
        *response.body_mut() = StreamBody::new(body).boxed_unsync();
    }
    let content_type = header_value(format!("multipart/byteranges; boundary={boundary}"))?;
    Ok((response, content_type, content_length))
}

struct Multipart {
    file: fs::File,
    parts: std::vec::IntoIter<(ByteRange, Bytes)>,
    remaining: u64,
    trailer: Option<Bytes>,
}

impl Multipart {
    async fn next(mut self) -> io::Result<Option<(Bytes, Self)>> {
        if self.remaining != 0 {
            let mut bytes = vec![0; self.remaining.min(32 * 1024) as usize];
            let count = self.file.read(&mut bytes).await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            bytes.truncate(count);
            self.remaining -= count as u64;
            return Ok(Some((Bytes::from(bytes), self)));
        }
        if let Some((range, header)) = self.parts.next() {
            self.file.seek(SeekFrom::Start(range.start)).await?;
            self.remaining = range.len;
            return Ok(Some((header, self)));
        }
        Ok(self.trailer.take().map(|trailer| (trailer, self)))
    }
}

async fn file_type(path: &Path, file: &mut fs::File) -> io::Result<&'static str> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    Ok(match extension.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "txt" | "log" => "text/plain; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/vnd.microsoft.icon",
        "pdf" => "application/pdf",
        _ => {
            let mut prefix = [0; 512];
            let len = file.read(&mut prefix).await?;
            if prefix[..len]
                .iter()
                .any(|byte| matches!(*byte, 0..=8 | 11 | 14..=26 | 28..=31))
            {
                "application/octet-stream"
            } else {
                "text/plain; charset=utf-8"
            }
        }
    })
}

pub(crate) fn empty(status: StatusCode) -> Response<Body> {
    let body = Empty::new().map_err(|error| match error {}).boxed_unsync();
    Response::builder()
        .status(status)
        .body(body)
        .expect("valid HTTP status")
}

fn text(status: StatusCode, value: &'static str, head: bool) -> Response<Body> {
    let mut response = empty(status);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if head {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(value.len()));
    } else {
        *response.body_mut() = Full::new(Bytes::from_static(value.as_bytes()))
            .map_err(|error| match error {})
            .boxed_unsync();
    }
    response
}

pub(crate) fn not_found(head: bool) -> Response<Body> {
    text(StatusCode::NOT_FOUND, "404 page not found\n", head)
}

fn header_value(value: String) -> io::Result<HeaderValue> {
    HeaderValue::from_str(&value).map_err(io::Error::other)
}
