use std::{io, sync::OnceLock};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    client::conn::{http1, http2},
    header::{ACCEPT, HOST},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::either::Either;
use url::{Position, Url};

use super::{Dialer, UpstreamOptions, check_size, check_status, https_dns_config};
use crate::{outbound::TlsClient, tunnel::Target};

#[derive(Default)]
pub(super) struct Client {
    tls: OnceLock<Result<TlsClient, String>>,
}

impl Client {
    pub(super) async fn exchange(
        &self,
        options: &UpstreamOptions,
        dialer: &Dialer<'_>,
        target: Target,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        let stream = dialer.tcp(&target).await?;
        self.exchange_on(options, stream, &target.host, url).await
    }

    pub(super) async fn exchange_on(
        &self,
        options: &UpstreamOptions,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        server: &str,
        url: Url,
    ) -> io::Result<Vec<u8>> {
        let (stream, http2) = if url.scheme() == "https" {
            let client = self
                .tls
                .get_or_init(|| {
                    https_dns_config(options.skip_cert_verify, &options.name_cert_verify)
                        .and_then(|config| TlsClient::with_config(server, config))
                        .map_err(|error| error.to_string())
                })
                .as_ref()
                .map_err(|error| io::Error::other(error.clone()))?;
            let stream = client.connect_stream(stream).await?;
            let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            (Either::Right(Box::new(stream)), http2)
        } else {
            (Either::Left(stream), false)
        };
        let stream = TokioIo::new(stream);
        let request = Request::get(if http2 {
            url.as_str()
        } else {
            &url[Position::BeforePath..]
        })
        .header(HOST, &url[Position::BeforeHost..Position::AfterPort])
        .header(ACCEPT, "application/dns-message")
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
        if http2 {
            let (mut sender, driver) = http2::handshake(TokioExecutor::new(), stream)
                .await
                .map_err(io::Error::other)?;
            exchange(sender.send_request(request), driver).await
        } else {
            let (mut sender, driver) = http1::handshake(stream).await.map_err(io::Error::other)?;
            exchange(sender.send_request(request), driver).await
        }
    }
}

async fn exchange(
    response: impl Future<Output = hyper::Result<Response<Incoming>>>,
    driver: impl Future<Output = hyper::Result<()>>,
) -> io::Result<Vec<u8>> {
    let receive = async {
        let response = response.await.map_err(io::Error::other)?;
        check_status(response.status())?;
        let mut body = response.into_body();
        let mut packet = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                check_size(&packet, data.len())?;
                packet.extend_from_slice(&data);
            }
        }
        Ok(packet)
    };
    tokio::pin!(receive);
    tokio::select! {
        biased;
        result = &mut receive => result,
        result = driver => {
            result.map_err(io::Error::other)?;
            receive.await
        }
    }
}
