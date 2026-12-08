use std::io;

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::Empty;
use hyper::{
    Request, Response, Uri, Version,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header::{AUTHORIZATION, HOST, HeaderMap, HeaderValue},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::percent_decode_str;
use tokio_util::{either::Either, task::AbortOnDropHandle};
use url::{Position, Url};

use crate::{
    egress,
    outbound::{Policy, connect_http_origin},
    runtime::Snapshot,
    tunnel::{Network, RouteSource, Target, dial, route_target},
};

async fn connect(
    snapshot: &Snapshot,
    proxy: &str,
    target: Target,
) -> io::Result<crate::tunnel::TcpTunnel> {
    let resolver = snapshot.resolver.as_ref();
    let source = RouteSource {
        address: ([0, 0, 0, 0], 0).into(),
        inbound_port: 0,
        inbound_type: "Inner",
        dscp: 0,
        name: "",
        proxy,
        rule: "",
        user: "",
        sniff_host: "",
    };
    let route = route_target(
        target,
        source,
        &snapshot.config,
        resolver.map(|resolver| resolver.as_ref()),
        Network::Tcp,
    )
    .await?
    .filter(|route| !matches!(route.selection.policy, Policy::Reject | Policy::RejectDrop))
    .ok_or(io::ErrorKind::PermissionDenied)?;
    let (stream, _) = Box::pin(dial(&route, &snapshot.config, resolver)).await?;
    Ok(stream)
}

pub(super) async fn get(
    snapshot: Option<&Snapshot>,
    proxy: &str,
    url: &Url,
    mut headers: HeaderMap,
) -> io::Result<(Response<Incoming>, AbortOnDropHandle<()>)> {
    let host = match url.host().expect("validated provider URL") {
        url::Host::Ipv6(address) => address.to_string(),
        address => address.to_string(),
    };
    let authority = &url[Position::BeforeHost..Position::AfterPort];
    let path = &url[Position::BeforePath..Position::AfterQuery];
    headers
        .entry(HOST)
        .or_insert(HeaderValue::from_str(authority).map_err(io::Error::other)?);
    if !url.username().is_empty() || url.password().is_some() {
        let username = percent_decode_str(url.username()).decode_utf8_lossy();
        let password = percent_decode_str(url.password().unwrap_or_default()).decode_utf8_lossy();
        let mut value = HeaderValue::from_str(&format!(
            "Basic {}",
            STANDARD.encode(format!("{username}:{password}")),
        ))
        .map_err(io::Error::other)?;
        value.set_sensitive(true);
        headers.insert(AUTHORIZATION, value);
    }
    let target = Target {
        host: host.clone(),
        port: url.port_or_known_default().expect("validated provider URL"),
    };
    let stream = match snapshot {
        Some(snapshot) => Either::Left(Box::new(connect(snapshot, proxy, target).await?)),
        None => {
            let addresses = egress::lookup(&host, target.port, true).await?;
            Either::Right(egress::connect(&addresses, None).await?)
        }
    };
    let (stream, http2) = if url.scheme() == "https" {
        let stream = connect_http_origin(stream, &host).await?;
        let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        (Either::Right(stream), http2)
    } else {
        (Either::Left(stream), false)
    };
    let mut request = Request::new(Empty::<Bytes>::new());
    *request.headers_mut() = headers;
    let stream = TokioIo::new(stream);
    if http2 {
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(io::Error::other)?;
        let (mut sender, driver) = http2::handshake(TokioExecutor::new(), stream)
            .await
            .map_err(io::Error::other)?;
        let connection = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = driver.await;
        }));
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        Ok((response, connection))
    } else {
        *request.uri_mut() = path.parse().map_err(io::Error::other)?;
        let (mut sender, driver) = http1::handshake(stream).await.map_err(io::Error::other)?;
        let connection = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = driver.await;
        }));
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        Ok((response, connection))
    }
}
