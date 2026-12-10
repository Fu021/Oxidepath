//! Records TrustTunnel CONNECT requests for the compatibility suite.
//!
//! Serves HTTP/2 over TLS (without ALPN, like mihomo's listener) and HTTP/3 on
//! the same port. Every request is printed as one JSON line; ordinary targets
//! get `200` and an echo of the request body, `_check` gets `200` and an
//! immediate end of stream, and `_udp2` gets `200` with the stream held open.

use std::{error::Error, net::SocketAddr, sync::Arc, time::Duration};

use hyper::{HeaderMap, Method, Response};
use quinn::{Endpoint, crypto::rustls::QuicServerConfig};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tokio_util::bytes::{Buf, Bytes};

type Failure = Box<dyn Error + Send + Sync>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [certificate, key] = args.as_slice() else {
        return Err("usage: trusttunnel_fixture CERTIFICATE KEY".into());
    };
    let tls = |alpn: Vec<Vec<u8>>| -> Result<ServerConfig, Failure> {
        let certificates =
            CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(certificates, PrivateKeyDer::from_pem_file(key)?)?;
        config.alpn_protocols = alpn;
        Ok(config)
    };
    let acceptor = TlsAcceptor::from(Arc::new(tls(Vec::new())?));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let quic = QuicServerConfig::try_from(tls(vec![b"h3".to_vec()])?)?;
    let endpoint = Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(quic)), address)?;
    println!("{}", address.port());
    tokio::spawn(serve_quic(endpoint));
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_h2(stream, peer, acceptor).await {
                eprintln!("TrustTunnel fixture: {error}");
            }
        });
    }
}

fn record(carrier: &str, peer: SocketAddr, method: &Method, authority: &str, headers: &HeaderMap) {
    let fields: serde_json::Map<_, _> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                json!(String::from_utf8_lossy(value.as_bytes())),
            )
        })
        .collect();
    println!(
        "{}",
        json!({
            "carrier": carrier, "peer": peer.to_string(), "method": method.as_str(),
            "authority": authority, "headers": fields,
        })
    );
}

async fn serve_h2(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
) -> Result<(), Failure> {
    let stream = acceptor.accept(stream).await?;
    let mut connection = h2::server::handshake(stream).await?;
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        let authority = request
            .uri()
            .authority()
            .map(|authority| authority.as_str().to_owned())
            .unwrap_or_default();
        record("h2", peer, request.method(), &authority, request.headers());
        let mut body = request.into_body();
        tokio::spawn(async move {
            let result: Result<(), Failure> = async {
                let ok = Response::builder().status(200).body(())?;
                if authority == "_check" {
                    respond.send_response(ok, true)?;
                    return Ok(());
                }
                let mut send = respond.send_response(ok, false)?;
                while let Some(data) = body.data().await {
                    let data = data?;
                    body.flow_control().release_capacity(data.len())?;
                    if authority != "_udp2" {
                        send.send_data(data, false)?;
                    }
                }
                send.send_data(Bytes::new(), true)?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                eprintln!("TrustTunnel fixture request: {error}");
            }
        });
    }
    Ok(())
}

async fn serve_quic(endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            let peer = connection.remote_address();
            let Ok(mut http3) =
                h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection))
                    .await
            else {
                return;
            };
            while let Ok(Some(resolver)) = http3.accept().await {
                tokio::spawn(async move {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    let authority = request
                        .uri()
                        .authority()
                        .map(|authority| authority.as_str().to_owned())
                        .unwrap_or_default();
                    record("h3", peer, request.method(), &authority, request.headers());
                    let ok = Response::builder().status(200).body(()).unwrap();
                    if stream.send_response(ok).await.is_err() {
                        return;
                    }
                    if authority == "_check" {
                        let _ = stream.finish().await;
                        return;
                    }
                    while let Ok(Some(mut data)) = stream.recv_data().await {
                        let data = data.copy_to_bytes(data.remaining());
                        if authority != "_udp2" && stream.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    let _ = stream.finish().await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                });
            }
        });
    }
}
