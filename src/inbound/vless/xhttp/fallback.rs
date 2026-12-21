use std::io;

use axum::{
    body::Body,
    http::{HeaderValue, Request, Response, StatusCode, Version, header},
};
use futures_util::TryStreamExt;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio_tungstenite::tungstenite::protocol::Role;

use crate::{
    inbound::websocket,
    tunnel::{grpc, websocket::Websocket},
};

use super::{Application, not_found, plain_error};

impl Application {
    pub(super) fn fallback(self, mut request: Request<Incoming>, path: &str) -> Response<Body> {
        if self
            .server
            .grpc_path
            .as_deref()
            .is_some_and(|configured| configured == path)
            && grpc::matches_request(&request)
        {
            let input = grpc::BodyReader::new(
                request
                    .into_body()
                    .into_data_stream()
                    .map_err(io::Error::other),
            );
            let mut response =
                Response::new(self.stream(Box::pin(input), Some(grpc::encode_frame)));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(grpc::CONTENT_TYPE),
            );
            response
                .headers_mut()
                .insert(header::TE, HeaderValue::from_static("trailers"));
            return response;
        }
        let websocket_path = &self.server.websocket_path;
        let matches_websocket = path == websocket_path
            || websocket_path.ends_with('/') && path.starts_with(websocket_path);
        if websocket_path.is_empty() || !matches_websocket {
            return not_found(Response::new(Body::empty()));
        }
        // mihomo v1.19.35 rejects requests without a WebSocket upgrade before checking for HTTP/2.
        let upgrade = request
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
        if !upgrade {
            return plain_error(
                Response::new(Body::empty()),
                StatusCode::BAD_REQUEST,
                "Bad Request\n",
            );
        }
        if request.version() != Version::HTTP_11 {
            return plain_error(
                Response::new(Body::empty()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid connection, maybe HTTP/2\n",
            );
        }
        let headers = request.headers();
        let raw = headers
            .get(header::SEC_WEBSOCKET_KEY)
            .is_none_or(HeaderValue::is_empty);
        let key = headers
            .get(header::SEC_WEBSOCKET_KEY)
            .map_or(&[][..], HeaderValue::as_bytes);
        let early_data = headers
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .map_or(&[][..], HeaderValue::as_bytes);
        let (accept, early_data) = websocket::handshake(raw, key, early_data);
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let headers = response.headers_mut();
        if let Some(accept) = accept {
            headers.insert(
                header::SEC_WEBSOCKET_ACCEPT,
                HeaderValue::from_str(&accept).unwrap(),
            );
        }
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        let upgraded = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            if let Ok(upgraded) = upgraded.await {
                let transport = TokioIo::new(upgraded);
                if raw {
                    self.relay(transport, early_data).await;
                } else {
                    let transport = Websocket::new(transport, Role::Server).await;
                    self.relay(transport, early_data).await;
                }
            }
        });
        response
    }
}
