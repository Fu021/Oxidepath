//! Loopback MASQUE CONNECT-IP fixture with an isolated userspace IP stack.

use std::{error::Error, io, net::SocketAddr, sync::Arc};

#[path = "masque_ip_fixture/dns.rs"]
mod dns;
#[path = "masque_ip_fixture/qpack.rs"]
mod qpack;

use futures_util::{TryStreamExt, stream};
use hyper::{Request, Response};
use ipnet::IpNet;
use quinn::{Connection, Endpoint, crypto::rustls::QuicServerConfig};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinSet,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tokio_util::{bytes::Bytes, io::StreamReader};

#[path = "../src/tunnel/ip_device/smoltcp.rs"]
mod device;

type Failure = Box<dyn Error + Send + Sync>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failure> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, port, address] = args.as_slice()
        && flag == "--ip-peer"
    {
        return serve_ip_peer(port.parse()?, address.parse()?).await;
    }
    let (certificate, key, address, dns_tls) = match args.as_slice() {
        [certificate, key, address] => (certificate, key, address, None),
        [certificate, key, address, dns_cert, dns_key] => (
            certificate,
            key,
            address,
            Some(Arc::new(dns::TlsMaterial {
                cert: dns_cert.clone(),
                key: dns_key.clone(),
            })),
        ),
        _ => {
            return Err("usage: masque_ip_fixture CERTIFICATE KEY CIDR [DNS_CERT DNS_KEY]".into());
        }
    };
    let local: IpNet = address.parse()?;
    let chain = CertificateDer::pem_file_iter(certificate)?.collect::<Result<Vec<_>, _>>()?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let mut quic_tls = config.clone();
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(quic_tls)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let mut server_transport = quinn::TransportConfig::default();
    server_transport
        .initial_mtu(1452)
        .datagram_receive_buffer_size(Some(1024 * 1024));
    let mut quic_server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    quic_server.transport_config(Arc::new(server_transport));
    let endpoint = Endpoint::server(quic_server, address)?;
    println!("{}", address.port());
    tokio::spawn(serve_quic(endpoint, local, dns_tls.clone()));
    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let dns_tls = dns_tls.clone();
        tokio::spawn(async move {
            let outcome: Result<(), Failure> = async {
                let stream = acceptor.accept(stream).await?;
                let mut h2 = h2::server::handshake(stream).await?;
                while let Some(request) = h2.accept().await {
                    let (request, response) = request?;
                    let dns_tls = dns_tls.clone();
                    tokio::spawn(async move {
                        if let Err(error) =
                            serve_capsules(request, response, local, dns_tls.as_deref()).await
                        {
                            eprintln!("MASQUE CONNECT-IP fixture stream: {error}");
                        }
                    });
                }
                Ok(())
            }
            .await;
            if let Err(error) = outcome {
                eprintln!("MASQUE CONNECT-IP fixture connection: {error}");
            }
        });
    }
}

// Reuse the same isolated TCP, UDP and DNS endpoints behind the OpenVPN fixture.
async fn serve_ip_peer(port: u16, local: IpNet) -> Result<(), Failure> {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await?;
    socket.connect(("127.0.0.1", port)).await?;
    let (incoming, mut outgoing, _services, _close) = stack(local, None).await?;
    println!("{}", socket.local_addr()?.port());
    let mut packet = vec![0; 65535];
    loop {
        tokio::select! {
            size = socket.recv(&mut packet) => incoming.send(packet[..size?].to_vec()).await?,
            packet = outgoing.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                socket.send(&packet).await?;
            }
        }
    }
}

async fn serve_capsules(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    local: IpNet,
    dns_tls: Option<&dns::TlsMaterial>,
) -> Result<(), Failure> {
    let headers: serde_json::Map<_, _> = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                serde_json::json!(value.to_str().unwrap_or_default()),
            )
        })
        .collect();
    println!(
        "{}",
        serde_json::json!({
            "method": request.method().as_str(),
            "authority": request.uri().authority().map(|authority| authority.as_str()),
            "headers": headers,
        })
    );
    let (incoming, mut outgoing, mut services, close_tunnel) = stack(local, dns_tls).await?;
    let mut send = respond.send_response(Response::builder().status(200).body(())?, false)?;
    send.send_data(Bytes::from_static(&[0x3f, 2, 0x00, 0x01]), false)?;
    let body = request.into_body();
    let data = stream::try_unfold(body, |mut body| async move {
        match body.data().await {
            Some(chunk) => {
                let chunk = chunk?;
                body.flow_control().release_capacity(chunk.len())?;
                Ok::<_, h2::Error>(Some((chunk, body)))
            }
            None => Ok(None),
        }
    })
    .map_err(io::Error::other);
    let mut read = StreamReader::new(Box::pin(data));
    let receive = async move {
        while let Ok(kind) = varint(&mut read).await {
            let length = varint(&mut read).await?;
            if length > 65_535 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut packet = vec![0; length];
            read.read_exact(&mut packet).await?;
            if kind == 0 && incoming.send(packet).await.is_err() {
                return Ok::<(), io::Error>(());
            }
        }
        Ok(())
    };
    let transmit = async move {
        while let Some(packet) = outgoing.recv().await {
            let mut capsule = vec![0];
            let size = packet.len() as u16;
            if size < 64 {
                capsule.push(size as u8);
            } else {
                capsule.extend_from_slice(&(size | 0x4000).to_be_bytes());
            }
            capsule.extend_from_slice(&packet);
            send.send_data(Bytes::from(capsule), false)?;
        }
        send.send_data(Bytes::new(), true)
    };
    tokio::select! {
        result = receive => result?,
        result = transmit => result?,
        result = services.join_next() => if let Some(result) = result { result??; },
        () = close_tunnel.notified() => {}
    }
    Ok(())
}

async fn stack(
    local: IpNet,
    dns_tls: Option<&dns::TlsMaterial>,
) -> io::Result<(
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
    JoinSet<io::Result<()>>,
    Arc<tokio::sync::Notify>,
)> {
    let (incoming, receive) = tokio::sync::mpsc::channel(128);
    let (send, outgoing) = tokio::sync::mpsc::channel(128);
    let net = device::start(local, 1280, Default::default(), receive, send).await?;
    let mut tcp = net.tcp_bind(SocketAddr::new(local.addr(), 8766)).await?;
    let udp = net.udp_bind(SocketAddr::new(local.addr(), 8767)).await?;
    let close_tunnel = Arc::new(tokio::sync::Notify::new());
    let mut services = JoinSet::new();
    dns::serve(&net, local.addr(), dns_tls, &mut services).await?;
    let close_trigger = Arc::clone(&close_tunnel);
    services.spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (size, source) = udp.recv_from(&mut buffer).await?;
            if &buffer[..size] == b"__close_tunnel__" {
                close_trigger.notify_one();
                continue;
            }
            println!(
                "{}",
                serde_json::json!({"udp-source": source.ip(), "payload-size": size})
            );
            let mut reply = b"echo".to_vec();
            reply.extend_from_slice(&buffer[..size]);
            udp.send_to(&reply, source).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    });
    services.spawn(async move {
        // Dropping Net stops the reactor even while the sockets are alive.
        // Keep it with the listener until this peer's services are stopped.
        let _net = net;
        let mut streams = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = streams.join_next() => {}
                result = tcp.accept() => {
                    let (mut socket, peer) = result?;
                    println!("{}", serde_json::json!({"tcp-source": peer.ip()}));
                    streams.spawn(async move {
                        socket.write_all(b"connect-ip").await?;
                        let (mut read, mut write) = tokio::io::split(socket);
                        tokio::io::copy(&mut read, &mut write).await?;
                        write.shutdown().await
                    });
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    });
    Ok((incoming, outgoing, services, close_tunnel))
}

async fn serve_quic(endpoint: Endpoint, local: IpNet, dns_tls: Option<Arc<dns::TlsMaterial>>) {
    while let Some(incoming) = endpoint.accept().await {
        let dns_tls = dns_tls.clone();
        tokio::spawn(async move {
            let result: Result<(), Failure> =
                async { serve_datagrams(incoming.await?, local, dns_tls.as_deref()).await }.await;
            if let Err(error) = result {
                eprintln!("MASQUE CONNECT-IP QUIC fixture: {error}");
            }
        });
    }
}

async fn serve_datagrams(
    connection: Connection,
    local: IpNet,
    dns_tls: Option<&dns::TlsMaterial>,
) -> Result<(), Failure> {
    let (incoming, mut outgoing, mut services, close_tunnel) = stack(local, dns_tls).await?;
    let mut control = connection.open_uni().await?;
    // HTTP/3 control stream, SETTINGS_ENABLE_CONNECT_PROTOCOL, H3_DATAGRAM.
    control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await?;
    let settings = loop {
        let mut stream = connection.accept_uni().await?;
        if varint(&mut stream).await? != 0 {
            continue;
        }
        assert_eq!(varint(&mut stream).await?, 4);
        let length = varint(&mut stream).await?;
        assert!(length <= 4096);
        let mut data = vec![0; length];
        stream.read_exact(&mut data).await?;
        break data;
    };
    let mut settings = std::io::Cursor::new(settings);
    let mut datagrams = false;
    let mut legacy_datagrams = false;
    while let Ok(kind) = varint(&mut settings).await {
        let value = varint(&mut settings).await?;
        match kind {
            0x33 => datagrams = value == 1,
            0x276 => legacy_datagrams = value == 1,
            _ => {}
        }
    }
    let (mut send, mut read) = connection.accept_bi().await?;
    let typ = varint(&mut read).await?;
    let len = varint(&mut read).await?;
    if typ != 1 || !(2..=65_535).contains(&len) {
        return Err("invalid HTTP/3 HEADERS frame".into());
    }
    let mut headers = vec![0; len];
    read.read_exact(&mut headers).await?;
    let headers = qpack::headers(&headers).ok_or("invalid CONNECT-IP QPACK field section")?;
    println!(
        "{}",
        serde_json::json!({
            "frame": "HEADERS", "headers": headers,
            "datagrams": datagrams, "legacy-datagrams": legacy_datagrams,
        })
    );
    // HTTP/3 HEADERS with a static-table 200 status.
    send.write_all(&[1, 3, 0, 0, 0xd9]).await?;
    let capsule_type = varint(&mut read).await?;
    let capsule_size = varint(&mut read).await?;
    assert!(capsule_size <= 4096);
    let mut route = vec![0; capsule_size];
    read.read_exact(&mut route).await?;
    println!(
        "{}",
        serde_json::json!({
            "frame": "route-capsule", "type": capsule_type, "bytes": route,
        })
    );
    let quarter = send.id().index();
    // The fixture uses the client's first request stream.
    assert!(quarter < 64);
    let header = [quarter as u8, 0];
    let receive = async {
        while let Ok(packet) = connection.read_datagram().await {
            if let Some(packet) = packet.strip_prefix(&header)
                && incoming.send(packet.to_vec()).await.is_err()
            {
                break;
            }
        }
    };
    let transmit = async {
        while let Some(packet) = outgoing.recv().await {
            let mut datagram = header.to_vec();
            datagram.extend_from_slice(&packet);
            match connection.send_datagram_wait(Bytes::from(datagram)).await {
                Ok(()) | Err(quinn::SendDatagramError::TooLarge) => {}
                Err(error) => return Err(error),
            }
        }
        Ok::<(), quinn::SendDatagramError>(())
    };
    let receive_capsules = async {
        // The wire stream also carries route advertisements.
        let _ = read.read_to_end(4096).await;
    };
    tokio::select! {
        () = receive => {}
        outcome = transmit => outcome?,
        () = receive_capsules => {}
        result = services.join_next() => if let Some(result) = result { result??; },
        () = close_tunnel.notified() => {
            connection.close(0u32.into(), b"peer closed");
        }
    }
    Ok(())
}

async fn varint(read: &mut (impl AsyncRead + Unpin)) -> io::Result<usize> {
    let first = read.read_u8().await?;
    let mut value = usize::from(first & 0x3f);
    for _ in 1..(1 << (first >> 6)) {
        value = (value << 8) | usize::from(read.read_u8().await?);
    }
    Ok(value)
}
