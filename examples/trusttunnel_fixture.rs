//! Records TrustTunnel CONNECT requests for the compatibility suite.
//!
//! Serves HTTP/2 over TLS (without ALPN, like mihomo's listener) and HTTP/3 on
//! the same port. Every request is printed as one JSON line; ordinary targets
//! get `200` and an echo of the request body, `_check` gets `200` and an
//! immediate end of stream, and `_udp2` gets `200` with the stream held open.
//! Over HTTP/3, `192.0.2.53:53` answers DNS over TCP: `lookup.masque.invalid`
//! resolves to `127.0.0.8` and every question is printed as a JSON line.

use std::{error::Error, net::SocketAddr, sync::Arc, time::Duration};

use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A},
};
use hyper::{HeaderMap, Method, Response};
use quinn::{Endpoint, crypto::rustls::QuicServerConfig};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig, SignatureScheme,
        client::danger::HandshakeSignatureValid,
        crypto::{
            WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
        },
        pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
        server::{
            ParsedCertificate,
            danger::{ClientCertVerified, ClientCertVerifier},
        },
    },
};
use tokio_util::bytes::{Buf, Bytes};

type Failure = Box<dyn Error + Send + Sync>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [certificate, key, extra @ ..] = args.as_slice() else {
        return Err("usage: trusttunnel_fixture CERTIFICATE KEY [CLIENT_PUBLIC_KEY_DER]".into());
    };
    let client_key = match extra {
        [] => None,
        [path] => Some(std::fs::read(path)?),
        _ => return Err("only one client public key may be specified".into()),
    };
    let tls = |alpn: Vec<Vec<u8>>| -> Result<ServerConfig, Failure> {
        let certificates =
            CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
        let provider = Arc::new(aws_lc_rs::default_provider());
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?;
        let builder = if let Some(key) = &client_key {
            builder.with_client_cert_verifier(Arc::new(ClientKey {
                key: key.clone(),
                signatures: provider.signature_verification_algorithms,
            }))
        } else {
            builder.with_no_client_auth()
        };
        let mut config =
            builder.with_single_cert(certificates, PrivateKeyDer::from_pem_file(key)?)?;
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

#[derive(Debug)]
struct ClientKey {
    key: Vec<u8>,
    signatures: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for ClientKey {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let parsed = ParsedCertificate::try_from(end_entity)?;
        if parsed.subject_public_key_info().as_ref() != self.key {
            return Err(TlsError::General(
                "fixture client public key differs".into(),
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, signature, &self.signatures)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, signature, &self.signatures)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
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
                    if authority == DNS_AUTHORITY {
                        let mut pending = Vec::new();
                        while let Ok(Some(mut data)) = stream.recv_data().await {
                            pending.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                            while let Some(&[high, low]) = pending.get(..2) {
                                let size = usize::from(u16::from_be_bytes([high, low]));
                                if pending.len() < 2 + size {
                                    break;
                                }
                                let query: Vec<u8> = pending.drain(..2 + size).skip(2).collect();
                                let Some(reply) = dns_reply(&query) else {
                                    return;
                                };
                                let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
                                frame.extend_from_slice(&reply);
                                if stream.send_data(Bytes::from(frame)).await.is_err() {
                                    return;
                                }
                            }
                        }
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

const DNS_AUTHORITY: &str = "192.0.2.53:53";

fn dns_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let mut message = Message::from_vec(packet).ok()?;
    message.metadata.message_type = MessageType::Response;
    message.metadata.recursion_available = true;
    message.answers.clear();
    message.additionals.clear();
    message.edns = None;
    for question in &message.queries {
        let name = question.name.to_ascii();
        println!(
            "{}",
            json!({"dns": name, "type": question.query_type.to_string()})
        );
        if name != "lookup.masque.invalid." {
            message.metadata.response_code = ResponseCode::NXDomain;
        } else if question.query_type == RecordType::A {
            let data = RData::A(A::new(127, 0, 0, 8));
            message
                .answers
                .push(Record::from_rdata(question.name.clone(), 60, data));
        }
    }
    message.to_vec().ok()
}
