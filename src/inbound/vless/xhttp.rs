mod fallback;
mod upload;

use std::{
    collections::HashMap,
    convert::Infallible,
    error::Error,
    future::poll_fn,
    io,
    ops::RangeInclusive,
    sync::Arc,
    task::{Poll, ready},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header},
};
use futures_util::{TryStreamExt, stream};
use http_body_util::{BodyExt, LengthLimitError};
use hyper::{
    body::{Body as HttpBody, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use rand::Rng;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, duplex, join},
    time::sleep,
};
use tokio_util::{io::StreamReader, sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    outbound::xhttp::{
        RangeOption,
        layout::{LayoutOptions, receive::Layout},
        normalize_path,
    },
    runtime::Snapshot,
    tunnel::{buffer, go_http2, statistics::Manager, vless_encryption},
};

use super::{HANDSHAKE_TIMEOUT, Peer, User, serve_request};
use upload::{Input, Session, Sessions};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(in crate::inbound) struct Options {
    mode: String,
    path: String,
    host: String,
    no_sse_header: bool,
    sc_stream_up_server_secs: RangeOption,
    sc_max_buffered_posts: RangeOption,
    sc_max_each_post_bytes: RangeOption,
    #[serde(flatten)]
    layout: LayoutOptions,
}

pub(super) struct Server {
    mode: String,
    path: String,
    host: String,
    layout: Layout,
    sessions: Arc<Sessions>,
    stream_up_secs: RangeInclusive<usize>,
    max_post_bytes: usize,
    no_sse_header: bool,
    websocket_path: String,
    grpc_path: Option<Arc<str>>,
    decryption: Option<Arc<vless_encryption::ServerInstance>>,
}

impl Server {
    pub(super) fn new(
        options: Options,
        websocket_path: &str,
        grpc_path: Option<&Arc<str>>,
        decryption: Option<Arc<vless_encryption::ServerInstance>>,
    ) -> io::Result<Option<Self>> {
        if options.path.is_empty() && options.mode.is_empty() && options.host.is_empty() {
            return Ok(None);
        }
        if !matches!(
            options.mode.as_str(),
            "" | "auto" | "stream-one" | "stream-up" | "packet-up"
        ) {
            return Err(super::invalid("unsupported XHTTP mode"));
        }
        let stream_up_secs = options
            .sc_stream_up_server_secs
            .parse(20..=80)
            .ok_or_else(|| super::invalid("invalid XHTTP stream-up keepalive"))?;
        let max_packets = options
            .sc_max_buffered_posts
            .parse(30..=30)
            .map(|range| *range.end())
            .filter(|&limit| limit > 0)
            .ok_or_else(|| super::invalid("invalid XHTTP packet queue limit"))?;
        let max_post_bytes = options
            .sc_max_each_post_bytes
            .parse(1_000_000..=1_000_000)
            .map(|range| *range.end())
            .filter(|&limit| limit > 0)
            .ok_or_else(|| super::invalid("invalid XHTTP POST limit"))?;
        let layout = Layout::new(options.layout)?;
        Ok(Some(Self {
            path: normalize_path(options.path, layout.uses_path()),
            host: without_port(&options.host).to_lowercase(),
            mode: options.mode,
            layout,
            sessions: Arc::new(Sessions::new(max_packets)),
            stream_up_secs,
            max_post_bytes,
            no_sse_header: options.no_sse_header,
            websocket_path: websocket_path.to_owned(),
            grpc_path: grpc_path.cloned(),
            decryption,
        }))
    }

    pub(super) async fn serve(
        self: &Arc<Self>,
        io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        http2: bool,
        users: &Arc<HashMap<[u8; 16], User>>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let application = Application {
            server: Arc::clone(self),
            users: Arc::clone(users),
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
        };
        let service = service_fn(move |request| {
            let application = application.clone();
            async move { Ok::<_, Infallible>(application.respond(request).await) }
        });
        let io = TokioIo::new(io);
        if http2 {
            go_http2::server().serve_connection(io, service).await
        } else {
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HANDSHAKE_TIMEOUT)
                .half_close(true)
                .serve_connection(io, service)
                .with_upgrades()
                .await
        }
        .map_err(io::Error::other)
    }
}

#[derive(Clone)]
struct Application {
    server: Arc<Server>,
    users: Arc<HashMap<[u8; 16], User>>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
}

impl Application {
    async fn respond(self, request: Request<Incoming>) -> Response<Body> {
        let path = percent_decode_str(request.uri().path()).decode_utf8_lossy();
        let Some(suffix) = path.strip_prefix(&self.server.path) else {
            let path = path.into_owned();
            return self.fallback(request, &path);
        };
        let host = request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|value| value.to_str().ok())
            })
            .unwrap_or_default();
        if !self.server.host.is_empty() && self.server.host != without_port(host).to_lowercase() {
            return not_found(Response::new(Body::empty()));
        }
        let mut response = Response::new(Body::empty());
        let headers = response.headers_mut();
        mirror_header(
            headers,
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            &request,
            header::ORIGIN,
        );
        if self.server.layout.needs_credentials() {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if self.server.layout.write_padding(headers).is_err() {
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            return response;
        }
        if request.method() == Method::OPTIONS {
            mirror_header(
                headers,
                header::ACCESS_CONTROL_ALLOW_METHODS,
                &request,
                header::ACCESS_CONTROL_REQUEST_METHOD,
            );
            mirror_header(
                headers,
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                &request,
                header::ACCESS_CONTROL_REQUEST_HEADERS,
            );
            return response;
        }
        if !self.server.layout.valid_padding(&request) {
            return plain_error(response, StatusCode::BAD_REQUEST, "invalid xpadding\n");
        }
        let (session, sequence) = self.server.layout.metadata(&request, suffix);
        if session.is_empty() {
            if request.method() == Method::GET
                || !sequence.is_empty()
                || self.server.mode == "packet-up"
            {
                return not_found(response);
            }
            stream_headers(&mut response, false);
            *response.body_mut() = self.stream(request_body(request.into_body()), None);
            return response;
        }

        let entry = self.server.sessions.get(&session);
        if request.method() == Method::GET {
            if !sequence.is_empty() || self.server.mode == "stream-one" {
                return not_found(response);
            }
            let input = self.server.sessions.download(session, entry);
            stream_headers(&mut response, !self.server.no_sse_header);
            *response.body_mut() = self.stream(input, None);
            return response;
        }
        if sequence.is_empty() && matches!(self.server.mode.as_str(), "" | "auto" | "stream-up") {
            return self.stream_upload(response, request, entry);
        }
        if !sequence.is_empty() && matches!(self.server.mode.as_str(), "" | "auto" | "packet-up") {
            return self
                .packet_upload(response, request, entry, &sequence)
                .await;
        }
        not_found(response)
    }

    fn stream_upload(
        &self,
        mut response: Response<Body>,
        request: Request<Incoming>,
        session: Arc<Session>,
    ) -> Response<Body> {
        let closed = CancellationToken::new();
        let keepalive = *self.server.stream_up_secs.end() > 0
            && (self.server.layout.obfuscated_padding()
                || nonempty_header(request.headers(), header::REFERER));
        if let Err(error) = session.set_upload(request_body(request.into_body()), closed.clone()) {
            return plain_error(response, StatusCode::CONFLICT, error.message());
        }
        stream_headers(&mut response, !self.server.no_sse_header);
        let close_upload = closed.clone().drop_guard();
        let interval = self.server.stream_up_secs.clone();
        let server = Arc::clone(&self.server);
        let state = (closed, close_upload, interval, server, true);
        *response.body_mut() = Body::from_stream(stream::unfold(state, move |state| async move {
            let (closed, close_upload, interval, server, first) = state;
            if !keepalive {
                closed.cancelled().await;
                return None;
            }
            if !first {
                let delay = Duration::from_secs(rand::rng().random_range(interval.clone()) as u64);
                tokio::select! {
                    _ = closed.cancelled() => return None,
                    _ = sleep(delay) => {}
                }
            }
            let padding = server.layout.repeat_padding();
            if closed.is_cancelled() || padding.is_empty() {
                closed.cancelled().await;
                return None;
            }
            Some((
                Ok::<_, Infallible>(Bytes::from(padding)),
                (closed, close_upload, interval, server, false),
            ))
        }));
        response
    }

    async fn packet_upload(
        &self,
        mut response: Response<Body>,
        request: Request<Incoming>,
        session: Arc<Session>,
        sequence: &str,
    ) -> Response<Body> {
        let (parts, body) = request.into_parts();
        let mut data = match self.server.layout.packet_fields(&parts.headers) {
            Ok(data) => data,
            Err(error) => return plain_error(response, StatusCode::BAD_REQUEST, error),
        };
        let maximum = self.server.max_post_bytes;
        let body_data = if self.server.layout.packet_uses_body() {
            if body
                .size_hint()
                .exact()
                .is_some_and(|length| length > maximum as u64)
            {
                return plain_error(response, StatusCode::PAYLOAD_TOO_LARGE, "body too large\n");
            }
            match to_bytes(Body::new(body), maximum).await {
                Ok(data) => data,
                Err(error)
                    if error
                        .source()
                        .is_some_and(|cause| cause.is::<LengthLimitError>()) =>
                {
                    return plain_error(
                        response,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "body too large\n",
                    );
                }
                Err(_) => {
                    return plain_error(response, StatusCode::BAD_REQUEST, "failed to read body\n");
                }
            }
        } else {
            Bytes::new()
        };
        let length = data.len() + body_data.len();
        if length > maximum {
            return plain_error(response, StatusCode::PAYLOAD_TOO_LARGE, "body too large\n");
        }
        if sequence.starts_with('+') {
            return plain_error(response, StatusCode::BAD_REQUEST, "invalid xhttp seq\n");
        }
        let Ok(sequence) = sequence.parse::<u64>() else {
            return plain_error(response, StatusCode::BAD_REQUEST, "invalid xhttp seq\n");
        };
        let payload = if data.is_empty() {
            body_data
        } else {
            data.extend_from_slice(&body_data);
            Bytes::from(data)
        };
        if let Err(error) = session.push(sequence, payload).await {
            return plain_error(response, StatusCode::INTERNAL_SERVER_ERROR, error.message());
        }
        if length == 0 {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        response
    }

    fn stream(self, input: Input, encode: Option<fn(&[u8]) -> Bytes>) -> Body {
        let (output, source) = duplex(64 * 1024);
        let transport = join(input, output);
        let task = AbortOnDropHandle::new(tokio::spawn(self.relay(transport, Bytes::new())));
        let size = if encode.is_some() {
            crate::tunnel::grpc::MAX_WRITE
        } else {
            buffer::LARGE
        };
        // 有数据时才借用缓冲区，按实际长度复制后归还，空闲的下载流不占用缓冲。
        Body::from_stream(stream::unfold(
            (source, task),
            move |(mut source, task)| async move {
                let chunk = poll_fn(|context| {
                    let mut data = Vec::new();
                    let count = ready!(buffer::poll_fill(context, &mut source, &mut data, size))?;
                    let chunk = match encode {
                        Some(encode) if count > 0 => encode(&data),
                        _ => Bytes::copy_from_slice(&data),
                    };
                    buffer::put(&mut data);
                    Poll::Ready(io::Result::Ok(chunk))
                })
                .await;
                match chunk {
                    Ok(chunk) if chunk.is_empty() => None,
                    chunk => Some((chunk, (source, task))),
                }
            },
        ))
    }

    async fn relay(
        self,
        transport: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        early_data: Bytes,
    ) {
        if let Err(error) = serve_request(
            transport,
            early_data,
            self.server.decryption.as_ref(),
            &self.users,
            &self.peer,
            &self.snapshot,
            &self.manager,
        )
        .await
            && self.snapshot.config.log_level() == crate::config::LogLevel::Debug
        {
            eprintln!("oxidepath: VLESS HTTP stream {error}");
        }
    }
}

fn stream_headers(response: &mut Response<Body>, sse: bool) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    if sse {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
    }
}

fn request_body(body: Incoming) -> Input {
    Box::pin(StreamReader::new(
        body.into_data_stream().map_err(io::Error::other),
    ))
}

fn nonempty_header(headers: &HeaderMap, name: header::HeaderName) -> bool {
    headers.get(name).is_some_and(|value| !value.is_empty())
}

fn without_port(host: &str) -> &str {
    if let Some((address, _)) = host
        .strip_prefix('[')
        .and_then(|host| host.split_once("]:"))
    {
        return address;
    }
    match host.split_once(':') {
        Some((address, port)) if !port.contains(':') => address,
        _ => host,
    }
}

fn mirror_header(
    response: &mut HeaderMap,
    output: header::HeaderName,
    request: &Request<Incoming>,
    input: header::HeaderName,
) {
    response.insert(
        output,
        request
            .headers()
            .get(input)
            .filter(|value| !value.is_empty())
            .cloned()
            .unwrap_or(HeaderValue::from_static("*")),
    );
}

fn not_found(response: Response<Body>) -> Response<Body> {
    plain_error(response, StatusCode::NOT_FOUND, "404 page not found\n")
}

fn plain_error(
    mut response: Response<Body>,
    status: StatusCode,
    message: &'static str,
) -> Response<Body> {
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    *response.body_mut() = Body::from(message);
    response
}
