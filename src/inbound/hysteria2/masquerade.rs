use std::{
    io,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use futures_util::{TryStreamExt, stream};
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::{Buf, Bytes, Frame, Incoming},
    client::conn::{http1, http2},
    header::{self, HeaderMap, HeaderValue},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
    time::timeout,
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
use tokio_util::{either::Either, io::ReaderStream, task::AbortOnDropHandle};
use url::Url;

use crate::{
    outbound::https_dns_config,
    runtime::Snapshot,
    tunnel::{Target, inner},
};

pub(super) type RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Body = UnsyncBoxBody<Bytes, io::Error>;

pub(super) enum Masquerade {
    NotFound,
    Files(PathBuf),
    Reverse(Reverse),
}

impl Masquerade {
    pub(super) fn parse(option: &str) -> io::Result<Self> {
        if option.is_empty() {
            return Ok(Self::NotFound);
        }
        let url = Url::parse(option)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        match url.scheme() {
            "file" => {
                let path = percent_decode_str(url.path())
                    .decode_utf8()
                    .map_err(io::Error::other)?;
                Ok(Self::Files(PathBuf::from(path.as_ref())))
            }
            "http" | "https" => Ok(Self::Reverse(Reverse::new(url)?)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown Hysteria2 masquerade URL scheme",
            )),
        }
    }

    pub(super) async fn respond(
        &self,
        stream: RequestStream,
        request: Request<()>,
        snapshot: &Snapshot,
    ) -> io::Result<()> {
        let (mut send, receive) = stream.split();
        let head = request.method() == Method::HEAD;
        let (response, _upstream) = match self {
            Self::NotFound => (not_found(head), None),
            Self::Files(root) => (
                serve_file(root, &request)
                    .await
                    .unwrap_or_else(|_| not_found(head)),
                None,
            ),
            Self::Reverse(reverse) => {
                let body = StreamBody::new(stream::try_unfold(receive, |mut receive| async move {
                    let data = receive.recv_data().await.map_err(io::Error::other)?;
                    Ok(data.map(|mut data| {
                        (Frame::data(data.copy_to_bytes(data.remaining())), receive)
                    }))
                }))
                .boxed_unsync();
                match reverse.forward(request.map(|()| body), snapshot).await {
                    Ok((response, driver)) => (
                        response.map(|body| body.map_err(io::Error::other).boxed_unsync()),
                        Some(driver),
                    ),
                    Err(_) => (empty(StatusCode::BAD_GATEWAY), None),
                }
            }
        };
        let (parts, mut body) = response.into_parts();
        send.send_response(Response::from_parts(parts, ()))
            .await
            .map_err(io::Error::other)?;
        if !head {
            while let Some(frame) = body.frame().await {
                let frame = frame?;
                match frame.into_data() {
                    Ok(data) => send.send_data(data).await.map_err(io::Error::other)?,
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            send.send_trailers(trailers)
                                .await
                                .map_err(io::Error::other)?;
                        }
                    }
                }
            }
        }
        send.finish().await.map_err(io::Error::other)
    }
}

fn empty(status: StatusCode) -> Response<Body> {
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
    if !head {
        *response.body_mut() = Full::new(Bytes::from_static(value.as_bytes()))
            .map_err(|error| match error {})
            .boxed_unsync();
    }
    response
}

fn not_found(head: bool) -> Response<Body> {
    text(StatusCode::NOT_FOUND, "404 page not found\n", head)
}

async fn serve_file(root: &Path, request: &Request<()>) -> io::Result<Response<Body>> {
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
            Ok(_) => return directory(&file_path, head).await,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return directory(&file_path, head).await;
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
    let len = metadata.len();
    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(|range| range.to_str().ok());
    let (mut response, offset, count) = match range {
        Some(range) => {
            let Some((start, end)) = byte_range(range, len) else {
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
            };
            let mut response = empty(StatusCode::PARTIAL_CONTENT);
            response.headers_mut().insert(
                header::CONTENT_RANGE,
                header_value(format!("bytes {start}-{end}/{len}"))?,
            );
            (response, start, end - start + 1)
        }
        None => (empty(StatusCode::OK), 0, len),
    };
    let content_type = file_type(&file_path, &mut file).await?;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, header_value(count.to_string())?);
    response
        .headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if !head {
        file.seek(SeekFrom::Start(offset)).await?;
        let data = ReaderStream::new(file.take(count)).map_ok(Frame::data);
        *response.body_mut() = StreamBody::new(data).boxed_unsync();
    }
    Ok(response)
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

async fn directory(path: &Path, head: bool) -> io::Result<Response<Body>> {
    let mut response = empty(StatusCode::OK);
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

fn header_value(value: String) -> io::Result<HeaderValue> {
    HeaderValue::from_str(&value).map_err(io::Error::other)
}

fn byte_range(range: &str, len: u64) -> Option<(u64, u64)> {
    let (start, end) = range.strip_prefix("bytes=")?.trim().split_once('-')?;
    let max = len.checked_sub(1)?;
    if start.is_empty() {
        let count = end.parse::<u64>().ok()?.min(len);
        return (count != 0).then_some((len - count, max));
    }
    let start = start.parse::<u64>().ok()?;
    let end = if end.is_empty() {
        max
    } else {
        end.parse::<u64>().ok()?.min(max)
    };
    (start <= end).then_some((start, end))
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

pub(super) struct Reverse {
    target: Target,
    url: Url,
    tls: Option<TlsConnector>,
}

impl Reverse {
    fn new(url: Url) -> io::Result<Self> {
        let host = match url.host().ok_or(io::ErrorKind::InvalidInput)? {
            url::Host::Ipv6(address) => address.to_string(),
            host => host.to_string(),
        };
        let port = url
            .port_or_known_default()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let tls = if url.scheme() == "https" {
            Some(TlsConnector::from(std::sync::Arc::new(https_dns_config(
                true, "",
            )?)))
        } else {
            None
        };
        Ok(Self {
            target: Target { host, port },
            url,
            tls,
        })
    }

    async fn forward(
        &self,
        mut request: Request<Body>,
        snapshot: &Snapshot,
    ) -> io::Result<(Response<Incoming>, AbortOnDropHandle<()>)> {
        let authority = request
            .uri()
            .authority()
            .cloned()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let path = self.path(request.uri());
        let headers = request.headers_mut();
        remove_hop_headers(headers);
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            headers.remove(name);
        }
        headers.insert(
            header::HOST,
            HeaderValue::from_str(authority.as_str()).map_err(io::Error::other)?,
        );
        let upstream = timeout(Duration::from_secs(10), self.connect(snapshot)).await??;
        let h2 = matches!(&upstream, Either::Right(stream) if stream.get_ref().1.alpn_protocol() == Some(b"h2"));
        let socket = TokioIo::new(upstream);
        let (mut response, driver) = if h2 {
            *request.uri_mut() = Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(path)
                .build()
                .map_err(io::Error::other)?;
            *request.version_mut() = Version::HTTP_2;
            let (mut sender, connection) = http2::handshake(TokioExecutor::new(), socket)
                .await
                .map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(async move {
                let _ = connection.await;
            }));
            (
                sender
                    .send_request(request)
                    .await
                    .map_err(io::Error::other)?,
                driver,
            )
        } else {
            *request.uri_mut() = path.parse().map_err(io::Error::other)?;
            *request.version_mut() = Version::HTTP_11;
            let (mut sender, connection) =
                http1::handshake(socket).await.map_err(io::Error::other)?;
            let driver = AbortOnDropHandle::new(tokio::spawn(async move {
                let _ = connection.await;
            }));
            (
                sender
                    .send_request(request)
                    .await
                    .map_err(io::Error::other)?,
                driver,
            )
        };
        remove_hop_headers(response.headers_mut());
        Ok((response, driver))
    }

    async fn connect(
        &self,
        snapshot: &Snapshot,
    ) -> io::Result<
        Either<crate::tunnel::TcpTunnel, tokio_rustls::client::TlsStream<crate::tunnel::TcpTunnel>>,
    > {
        let stream = inner::connect(snapshot, "", self.target.clone()).await?;
        if let Some(tls) = &self.tls {
            let name = ServerName::try_from(self.target.host.clone()).map_err(io::Error::other)?;
            Ok(Either::Right(tls.connect(name, stream).await?))
        } else {
            Ok(Either::Left(stream))
        }
    }

    fn path(&self, uri: &Uri) -> String {
        let mut value = self.url.path().trim_end_matches('/').to_owned();
        value.push('/');
        value.push_str(uri.path().trim_start_matches('/'));
        match (self.url.query(), uri.query()) {
            (None, None) => {}
            (Some(query), None) | (None, Some(query)) => {
                value.push('?');
                value.push_str(query);
            }
            (Some(base), Some(query)) => {
                value.push('?');
                value.push_str(base);
                value.push('&');
                value.push_str(query);
            }
        }
        value
    }
}

fn remove_hop_headers(headers: &mut HeaderMap) {
    let connection = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| header::HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in connection {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}
