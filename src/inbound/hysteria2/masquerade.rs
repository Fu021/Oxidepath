use std::{io, path::PathBuf, time::Duration};

use futures_util::TryStreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::{Body as _, Frame, Incoming},
    client::conn::http1,
    header::{self, HeaderMap, HeaderValue},
    http::uri::Authority,
};
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use tokio::time::timeout;
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
use tokio_util::{either::Either, io::ReaderStream, task::AbortOnDropHandle};
use url::Url;

use crate::{
    http_files::{Body, empty, not_found, serve_file},
    outbound::https_dns_config,
    runtime::Snapshot,
    tunnel::{
        Target, go_http2,
        http3::{self, Exchange, Head},
        inner,
    },
};

/// 未声明长度的正文短于此值时补上 `Content-Length`。
const SMALL: u64 = 4096;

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

    pub(super) async fn respond(&self, exchange: Exchange, snapshot: &Snapshot) -> io::Result<()> {
        let Exchange {
            head,
            body,
            mut reply,
        } = exchange;
        let is_head = head.request.method() == Method::HEAD;
        // 本地页面不读请求正文，由收尾时通知对端不必再发。
        let (response, request_body, _upstream) = match self {
            Self::NotFound => (not_found(is_head), Some(body), None),
            Self::Files(root) => (
                serve_file(root, &head.request)
                    .await
                    .unwrap_or_else(|_| not_found(is_head)),
                Some(body),
                None,
            ),
            Self::Reverse(reverse) => match Box::pin(reverse.forward(head, body, snapshot)).await {
                Ok((response, driver)) => (
                    response.map(|body| body.map_err(io::Error::other).boxed_unsync()),
                    None,
                    Some(driver),
                ),
                Err(_) => (empty(StatusCode::BAD_GATEWAY), None, None),
            },
        };
        let (mut parts, mut content) = response.into_parts();
        // 与 quic-go 相同，未声明长度的短正文先攒齐再补上长度。
        if let Some(size) = content.size_hint().exact().filter(|&size| size < SMALL) {
            parts
                .headers
                .entry(header::CONTENT_LENGTH)
                .or_insert(HeaderValue::from(size));
        }
        reply.head(Response::from_parts(parts, ())).await?;
        while !is_head && let Some(frame) = content.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    reply.abort();
                    return Err(error);
                }
            };
            match frame.into_data() {
                Ok(data) => reply.data(data).await?,
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        reply.trailers(&trailers).await?;
                    }
                }
            }
        }
        if let Some(mut body) = request_body {
            body.stop(http3::NO_ERROR);
        }
        reply.finish();
        Ok(())
    }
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
        head: Head,
        body: http3::Body,
        snapshot: &Snapshot,
    ) -> io::Result<(Response<Incoming>, AbortOnDropHandle<()>)> {
        let authority = Authority::try_from(head.host).map_err(io::Error::other)?;
        let body = StreamBody::new(ReaderStream::new(body).map_ok(Frame::data)).boxed_unsync();
        let mut request: Request<Body> = head.request.map(|()| body);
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
            let (mut sender, connection) = go_http2::handshake(socket)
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
