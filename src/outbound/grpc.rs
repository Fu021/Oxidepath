use std::{io, net::Ipv6Addr};

use axum::http::{HeaderValue, Uri};
use serde::Deserialize;
use tokio_util::either::Either;

use crate::tunnel::grpc;

use super::Stream;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    grpc_service_name: String,
    grpc_user_agent: String,
}

pub(super) struct Client {
    uri: Uri,
    user_agent: HeaderValue,
}

impl Client {
    pub fn new(server: &str, port: u16, servername: &str, options: Options) -> io::Result<Self> {
        let service = if options.grpc_service_name.is_empty() {
            "GunService"
        } else {
            &options.grpc_service_name
        };
        let authority = if !servername.is_empty() {
            servername.to_owned()
        } else if server.parse::<Ipv6Addr>().is_ok() {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(grpc::service_path(service))
            .build()
            .map_err(io::Error::other)?;
        let user_agent = if options.grpc_user_agent.is_empty() {
            HeaderValue::from_static("grpc-go/1.36.0")
        } else {
            HeaderValue::from_str(&options.grpc_user_agent).map_err(io::Error::other)?
        };
        Ok(Self { uri, user_agent })
    }

    pub async fn connect(&self, stream: Stream) -> io::Result<grpc::Stream> {
        if let Either::Right(tls) = &stream
            && let Either::Left(tls) = tls.as_ref()
            && tls.get_ref().1.alpn_protocol() != Some(b"h2")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gRPC upstream did not negotiate HTTP/2",
            ));
        }
        grpc::connect(stream, self.uri.clone(), self.user_agent.clone()).await
    }
}
