use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, SOA},
    },
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Bytes, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{
    AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller,
    crypto::rustls::QuicServerConfig,
    udp::{RecvMeta, Transmit},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tokio_smoltcp::Net;

pub(super) struct TlsMaterial {
    pub(super) cert: String,
    pub(super) key: String,
}

pub(super) async fn serve(
    net: &Net,
    local: IpAddr,
    tls: Option<&TlsMaterial>,
    services: &mut JoinSet<io::Result<()>>,
) -> io::Result<()> {
    let addr = SocketAddr::new(local, 15353);
    let socket = net.udp_bind(addr).await?;
    let mut listener = net.tcp_bind(addr).await?;
    services.spawn(async move {
        let mut buffer = vec![0; 65_535];
        loop {
            let (length, source) = socket.recv_from(&mut buffer).await?;
            if let Ok(reply) = answer(&buffer[..length], local, "udp") {
                socket.send_to(&reply, source).await?;
            }
        }
    });
    services.spawn(async move {
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = streams.join_next() => {}
                result = listener.accept() => {
                    let (mut stream, _) = result?;
                    streams.spawn(async move {
                        while let Ok(length) = stream.read_u16().await {
                            let mut packet = vec![0; usize::from(length)];
                            stream.read_exact(&mut packet).await?;
                            let reply = answer(&packet, local, "tcp")?;
                            let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
                            frame.extend_from_slice(&reply);
                            stream.write_all(&frame).await?;
                            stream.flush().await?;
                        }
                        Ok::<(), io::Error>(())
                    });
                }
            }
        }
    });
    if let Some(tls) = tls {
        serve_encrypted(net, local, tls, services).await?;
    }
    Ok(())
}

fn tls_config(tls: &TlsMaterial, alpn: &[&[u8]]) -> io::Result<ServerConfig> {
    let chain = CertificateDer::pem_file_iter(&tls.cert)
        .map_err(io::Error::other)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let key = PrivateKeyDer::from_pem_file(&tls.key).map_err(io::Error::other)?;
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(io::Error::other)?;
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

async fn serve_encrypted(
    net: &Net,
    local: IpAddr,
    tls: &TlsMaterial,
    services: &mut JoinSet<io::Result<()>>,
) -> io::Result<()> {
    // 1. DoT (TCP 18853) — bind multiple sockets because tokio-smoltcp TcpListener has backlog 1.
    let dot_acceptor = TlsAcceptor::from(Arc::new(tls_config(tls, &[b"dot"])?));
    for _ in 0..4 {
        let mut dot_listener = net.tcp_bind(SocketAddr::new(local, 18853)).await?;
        let dot_acceptor = dot_acceptor.clone();
        services.spawn(async move {
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = streams.join_next() => {}
                    result = dot_listener.accept() => {
                        let (stream, _) = result?;
                        let acceptor = dot_acceptor.clone();
                        streams.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(stream).await else {
                                return Ok(());
                            };
                            while let Ok(length) = stream.read_u16().await {
                                let mut packet = vec![0; usize::from(length)];
                                if stream.read_exact(&mut packet).await.is_err() {
                                    break;
                                }
                                if let Ok(reply) = answer(&packet, local, "dot") {
                                    let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
                                    frame.extend_from_slice(&reply);
                                    if stream.write_all(&frame).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            Ok::<(), io::Error>(())
                        });
                    }
                }
            }
        });
    }

    // 2. DoH H1/H2 (TCP 18443) — bind multiple sockets for concurrent A/AAAA connections.
    let doh_acceptor = TlsAcceptor::from(Arc::new(tls_config(tls, &[b"h2", b"http/1.1"])?));
    for _ in 0..4 {
        let mut doh_listener = net.tcp_bind(SocketAddr::new(local, 18443)).await?;
        let doh_acceptor = doh_acceptor.clone();
        services.spawn(async move {
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = streams.join_next() => {}
                    result = doh_listener.accept() => {
                        let (stream, _) = result?;
                        let acceptor = doh_acceptor.clone();
                        streams.spawn(async move {
                            let Ok(stream) = acceptor.accept(stream).await else {
                                return Ok(());
                            };
                            let is_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                            let transport = if is_h2 { "doh-h2" } else { "doh-h1" };
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                                let (parts, body) = req.into_parts();
                                let query = match extract_doh_query(&parts.method, parts.uri.query(), body).await {
                                    Ok(q) => q,
                                    Err(_) => {
                                        return Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(StatusCode::BAD_REQUEST)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        );
                                    }
                                };
                                match answer(&query, local, transport) {
                                    Ok(reply) => Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/dns-message")
                                        .body(Full::new(Bytes::from(reply)))
                                        .unwrap()),
                                    Err(_) => Ok(Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap()),
                                }
                            });
                            let io = TokioIo::new(stream);
                            if is_h2 {
                                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                    .serve_connection(io, svc)
                                    .await;
                            } else {
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(io, svc)
                                    .await;
                            }
                            Ok::<(), io::Error>(())
                        });
                    }
                }
            }
        });
    }

    // 3. DoQ (UDP 18853)
    let mut doq_quic = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_config(tls, &[b"doq"])?).map_err(io::Error::other)?,
    ));
    doq_quic.transport_config(inner_transport());
    let doq_addr = SocketAddr::new(local, 18853);
    let doq_sock = StackUdpSocket::new(net.udp_bind(doq_addr).await?, doq_addr);
    let doq_ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(doq_quic),
        Arc::new(doq_sock),
        Arc::new(TokioRuntime),
    )?;
    services.spawn(async move {
        while let Some(incoming) = doq_ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut len = [0u8; 2];
                        if recv.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        if recv.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        if let Ok(reply) = answer(&query, local, "doq") {
                            let mut frame = (reply.len() as u16).to_be_bytes().to_vec();
                            frame.extend_from_slice(&reply);
                            let _ = send.write_all(&frame).await;
                            let _ = send.finish();
                        }
                    });
                }
            });
        }
        Ok(())
    });

    // 4. DoH3 (UDP 18443)
    let mut doh3_quic = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_config(tls, &[b"h3"])?).map_err(io::Error::other)?,
    ));
    doh3_quic.transport_config(inner_transport());
    let doh3_addr = SocketAddr::new(local, 18443);
    let doh3_sock = StackUdpSocket::new(net.udp_bind(doh3_addr).await?, doh3_addr);
    let doh3_ep = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(doh3_quic),
        Arc::new(doh3_sock),
        Arc::new(TokioRuntime),
    )?;
    services.spawn(async move {
        while let Some(incoming) = doh3_ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let query = if req.method() == Method::GET {
                            match parse_dns_param(req.uri().query()) {
                                Ok(q) => q,
                                Err(_) => return,
                            }
                        } else {
                            let mut buf = Vec::new();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                use hyper::body::Buf;
                                while chunk.has_remaining() {
                                    let s = chunk.chunk();
                                    buf.extend_from_slice(s);
                                    let n = s.len();
                                    chunk.advance(n);
                                }
                            }
                            buf
                        };
                        if let Ok(reply) = answer(&query, local, "doh3") {
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/dns-message")
                                .body(())
                                .unwrap();
                            if stream.send_response(resp).await.is_ok() {
                                let _ = stream.send_data(Bytes::from(reply)).await;
                                let _ = stream.finish().await;
                            }
                        }
                    });
                }
            });
        }
        Ok(())
    });

    Ok(())
}

fn parse_dns_param(query: Option<&str>) -> io::Result<Vec<u8>> {
    let query = query.ok_or(io::ErrorKind::InvalidData)?;
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("dns=") {
            return URL_SAFE_NO_PAD
                .decode(value.as_bytes())
                .map_err(io::Error::other);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

async fn extract_doh_query(
    method: &Method,
    query: Option<&str>,
    body: hyper::body::Incoming,
) -> io::Result<Vec<u8>> {
    if *method == Method::GET {
        parse_dns_param(query)
    } else if *method == Method::POST {
        let collected = body.collect().await.map_err(io::Error::other)?;
        Ok(collected.to_bytes().to_vec())
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

#[derive(Debug)]
struct StackUdpSocket {
    local: SocketAddr,
    tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    worker: JoinHandle<()>,
}

impl StackUdpSocket {
    fn new(socket: tokio_smoltcp::UdpSocket, local: SocketAddr) -> Self {
        let (tx, mut outgoing) = mpsc::unbounded_channel::<(SocketAddr, Vec<u8>)>();
        let (incoming_tx, rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
        let worker = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    Some((dst, data)) = outgoing.recv() => {
                        let _ = socket.send_to(&data, dst).await;
                    }
                    res = socket.recv_from(&mut buf) => {
                        match res {
                            Ok((n, src)) => {
                                if incoming_tx.try_send((src, buf[..n].to_vec())).is_err() {
                                    // drop on full
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Self {
            local,
            tx,
            rx: Mutex::new(rx),
            worker,
        }
    }
}

impl Drop for StackUdpSocket {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

/// Packets of the default size do not fit the tunnel once their IP and UDP headers are added.
fn inner_transport() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1200);
    Arc::new(transport)
}

#[derive(Debug)]
struct ReadyPoller;

impl UdpPoller for ReadyPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for StackUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.tx
            .send((transmit.destination, transmit.contents.to_vec()))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap();
        match rx.poll_recv(cx) {
            Poll::Ready(Some((addr, data))) => {
                let len = data.len().min(bufs[0].len());
                bufs[0][..len].copy_from_slice(&data[..len]);
                meta[0] = RecvMeta {
                    addr,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: Some(self.local.ip()),
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

fn answer(packet: &[u8], local: IpAddr, transport: &str) -> io::Result<Vec<u8>> {
    let mut message = Message::from_vec(packet).map_err(io::Error::other)?;
    message.metadata.message_type = MessageType::Response;
    message.metadata.recursion_available = true;
    message.answers.clear();
    message.additionals.clear();
    message.edns = None;
    for question in &message.queries {
        let name = question.name.to_ascii();
        println!(
            "{}",
            serde_json::json!({
                "dns": name, "transport": transport, "type": question.query_type.to_string(),
            })
        );
        // Cache tests vary the answer TTL by name.
        let ttl = match name.as_str() {
            "resolve.masque.invalid." | "truncated.masque.invalid." | "dual.masque.invalid." => {
                Some(60)
            }
            "ttl3.masque.invalid." => Some(3),
            "ttl0.masque.invalid." => Some(0),
            _ => None,
        };
        match ttl {
            Some(ttl) => {
                message.metadata.truncation = transport == "udp" && name.starts_with("truncated.");
                if !message.metadata.truncation {
                    let answer = match (question.query_type, local) {
                        (RecordType::A, IpAddr::V4(addr)) => Some(RData::A(A(addr))),
                        (RecordType::AAAA, IpAddr::V6(addr)) => Some(RData::AAAA(AAAA(addr))),
                        _ => None,
                    };
                    if let Some(data) = answer {
                        message
                            .answers
                            .push(Record::from_rdata(question.name.clone(), ttl, data));
                    }
                }
            }
            None => {
                message.metadata.response_code = ResponseCode::NXDomain;
                if name == "negative.masque.invalid." {
                    let zone = Name::from_ascii("masque.invalid.").map_err(io::Error::other)?;
                    let soa = SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 60);
                    message
                        .authorities
                        .push(Record::from_rdata(zone, 60, RData::SOA(soa)));
                }
            }
        }
    }
    message.to_vec().map_err(io::Error::other)
}
