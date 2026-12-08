use std::{collections::HashMap, convert::Infallible, io, sync::Arc};

use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header},
};
use futures_util::{StreamExt, TryStreamExt, stream};
use http_body_util::BodyExt;
use hyper::{
    body::Incoming,
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, duplex, join};
use tokio_util::{
    io::{ReaderStream, StreamReader},
    task::AbortOnDropHandle,
};

use crate::{
    outbound::xhttp::{
        RangeOption,
        layout::{LayoutOptions, receive::Layout},
        normalize_path,
    },
    runtime::Snapshot,
    tunnel::statistics::Manager,
};

use super::{HANDSHAKE_TIMEOUT, Peer, User, serve_request};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(in crate::inbound) struct Options {
    mode: String,
    path: String,
    host: String,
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
}

impl Server {
    pub(super) fn new(options: Options) -> io::Result<Option<Self>> {
        if options.path.is_empty() && options.mode.is_empty() && options.host.is_empty() {
            return Ok(None);
        }
        if !matches!(
            options.mode.as_str(),
            "" | "auto" | "stream-one" | "stream-up" | "packet-up"
        ) {
            return Err(super::invalid("unsupported XHTTP mode"));
        }
        if options.sc_stream_up_server_secs.parse(20..=80).is_none()
            || options
                .sc_max_buffered_posts
                .parse(30..=30)
                .is_none_or(|range| *range.end() == 0)
            || options
                .sc_max_each_post_bytes
                .parse(1_000_000..=1_000_000)
                .is_none_or(|range| *range.end() == 0)
        {
            return Err(super::invalid("invalid XHTTP upload limits"));
        }
        let layout = Layout::new(options.layout)?;
        Ok(Some(Self {
            path: normalize_path(options.path, layout.uses_path()),
            host: without_port(&options.host).to_lowercase(),
            mode: options.mode,
            layout,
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
            async move { Ok::<_, Infallible>(application.respond(request)) }
        });
        let io = TokioIo::new(io);
        if http2 {
            http2::Builder::new(TokioExecutor::new())
                .serve_connection(io, service)
                .await
        } else {
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HANDSHAKE_TIMEOUT)
                .half_close(true)
                .serve_connection(io, service)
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
    fn respond(self, request: Request<Incoming>) -> Response<Body> {
        let path = percent_decode_str(request.uri().path()).decode_utf8_lossy();
        let Some(suffix) = path.strip_prefix(&self.server.path) else {
            return not_found(Response::new(Body::empty()));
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
        if request.method() == Method::GET
            || !session.is_empty()
            || !sequence.is_empty()
            || self.server.mode == "packet-up"
        {
            return not_found(response);
        }
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        *response.body_mut() = self.stream(request.into_body());
        response
    }

    fn stream(self, body: Incoming) -> Body {
        let (output, source) = duplex(64 * 1024);
        let input = StreamReader::new(body.into_data_stream().map_err(io::Error::other));
        let transport = join(input, output);
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            if let Err(error) = serve_request(
                transport,
                Bytes::new(),
                &self.users,
                &self.peer,
                &self.snapshot,
                &self.manager,
            )
            .await
                && self.snapshot.config.log_level() == crate::config::LogLevel::Debug
            {
                eprintln!("oxidepath: VLESS XHTTP stream {error}");
            }
        }));
        Body::from_stream(stream::unfold(
            (ReaderStream::new(source), task),
            |(mut source, task)| async move { source.next().await.map(|item| (item, (source, task))) },
        ))
    }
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
