use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, copy, sink},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    config::LogLevel,
    runtime::{Runtime, Snapshot},
    tunnel::{Target, statistics::Manager},
};

use super::{
    Binding, HANDSHAKE_TIMEOUT, Listener, Peer, Protocol, RelayStream, access::Credentials, http,
    named::Server, transparent,
};

pub(super) type Socket = tokio_util::either::Either<TcpStream, crate::tunnel::BoxedProxyStream>;

async fn serve_wrapped(
    server: &Server,
    stream: crate::tunnel::BoxedProxyStream,
    user: String,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let stream = Socket::Right(stream);
    // SS and Snell can use the outer identity. The other protocols
    // authenticate the inner request and expose that user's name.
    match server {
        Server::Shadowsocks(server) => server.serve(stream, user, peer, snapshot, manager).await,
        Server::Snell(server) => server.serve(stream, user, peer, snapshot, manager).await,
        Server::Trojan(server) => {
            server
                .serve_transport(stream, peer, snapshot, manager)
                .await
        }
        Server::Vless(server) => {
            server
                .serve_transport(stream, peer, snapshot, manager)
                .await
        }
        Server::Vmess(server) => {
            server
                .serve_transport(stream, peer, snapshot, manager)
                .await
        }
        Server::AnyTls(server) => {
            server
                .serve_transport(stream, peer, snapshot, manager)
                .await
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

const MAX_SOCKS4_FIELD: u64 = 256;

enum Request {
    Connect(Target),
    UdpAssociate,
}

fn invalid_request(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn socks5_authenticate(
    client: &mut BufReader<impl RelayStream>,
    credentials: Option<&Credentials>,
) -> io::Result<String> {
    client.write_all(&[5, 2]).await?;
    let mut header = [0; 2];
    client.read_exact(&mut header).await?;
    let mut username = vec![0; usize::from(header[1])];
    if username.is_empty() {
        client.write_all(&[1, 1]).await?;
        return Err(invalid_request("empty SOCKS5 username"));
    }
    client.read_exact(&mut username).await?;
    let mut password = vec![0; usize::from(client.read_u8().await?)];
    client.read_exact(&mut password).await?;
    if password.is_empty()
        || credentials.is_some_and(|users| {
            !std::str::from_utf8(&username).is_ok_and(|user| users.verify(user, &password))
        })
    {
        client.write_all(&[1, 1]).await?;
        return Err(invalid_request("SOCKS5 authentication failed"));
    }
    client.write_all(&[1, 0]).await?;
    Ok(String::from_utf8_lossy(&username).into_owned())
}

async fn socks4_field(client: &mut BufReader<impl RelayStream>) -> io::Result<Vec<u8>> {
    let mut field = Vec::new();
    client
        .take(MAX_SOCKS4_FIELD + 1)
        .read_until(0, &mut field)
        .await?;
    if field.pop() != Some(0) {
        return Err(invalid_request("incomplete or oversized SOCKS4 field"));
    }
    Ok(field)
}

async fn socks4_connect(
    client: &mut BufReader<impl RelayStream>,
    credentials: Option<&Credentials>,
) -> io::Result<(Request, String)> {
    let mut header = [0; 8];
    client.read_exact(&mut header).await?;
    let [
        version,
        command,
        port_high,
        port_low,
        first,
        second,
        third,
        fourth,
    ] = header;
    if version != 4 || command != 1 {
        return Err(invalid_request("unsupported SOCKS4 request"));
    }
    let username = socks4_field(client).await?;
    let address = Ipv4Addr::new(first, second, third, fourth);
    let hostname = if [first, second, third] == [0, 0, 0] && fourth != 0 {
        socks4_field(client).await?
    } else {
        Vec::new()
    };
    let accepted = credentials.is_none_or(|users| {
        std::str::from_utf8(&username).is_ok_and(|user| users.verify(user, b""))
    });
    header[0] = 0;
    header[1] = if accepted { 90 } else { 93 };
    client.write_all(&header).await?;
    if !accepted {
        return Err(invalid_request("SOCKS4 authentication failed"));
    }
    let host = if hostname.is_empty() {
        address.to_string()
    } else {
        String::from_utf8(hostname).map_err(|_| invalid_request("invalid SOCKS4 host"))?
    };
    Ok((
        Request::Connect(Target {
            host,
            port: u16::from_be_bytes([port_high, port_low]),
        }),
        String::from_utf8_lossy(&username).into_owned(),
    ))
}

async fn socks5_connect(
    client: &mut BufReader<impl RelayStream>,
    credentials: Option<&Credentials>,
    local: SocketAddr,
) -> io::Result<(Request, String)> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(invalid_request("expected SOCKS5"));
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;
    let user = if credentials.is_some() || methods == [2] {
        socks5_authenticate(client, credentials).await?
    } else {
        client.write_all(&[5, 0]).await?;
        String::new()
    };

    let mut request = [0; 4];
    client.read_exact(&mut request).await?;
    let [version, command, reserved, address_type] = request;
    if version != 5 || reserved != 0 {
        return Err(invalid_request("invalid SOCKS5 request"));
    }
    if !matches!(command, 1 | 3) {
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(invalid_request("unsupported SOCKS5 command"));
    }
    let target = read_socks_target(client, address_type).await?;
    let mut reply = vec![5, 0, 0];
    match local.ip().to_canonical() {
        IpAddr::V4(address) => {
            reply.push(1);
            reply.extend(address.octets());
        }
        IpAddr::V6(address) => {
            reply.push(4);
            reply.extend(address.octets());
        }
    }
    reply.extend(local.port().to_be_bytes());
    client.write_all(&reply).await?;
    let request = if command == 3 {
        Request::UdpAssociate
    } else {
        Request::Connect(target)
    };
    Ok((request, user))
}

pub(super) async fn read_socks_target(
    client: &mut (impl AsyncRead + Unpin),
    address_type: u8,
) -> io::Result<Target> {
    let host = match address_type {
        1 => {
            let mut address = [0; 4];
            client.read_exact(&mut address).await?;
            Ipv4Addr::from(address).to_string()
        }
        3 => {
            let length = usize::from(client.read_u8().await?);
            let mut address = vec![0; length];
            client.read_exact(&mut address).await?;
            String::from_utf8(address).map_err(|_| invalid_request("invalid SOCKS5 host"))?
        }
        4 => {
            let mut address = [0; 16];
            client.read_exact(&mut address).await?;
            Ipv6Addr::from(address).to_string()
        }
        _ => return Err(invalid_request("invalid SOCKS5 address type")),
    };
    let port = client.read_u16().await?;
    if host.is_empty() {
        return Err(invalid_request("empty SOCKS5 host"));
    }

    Ok(Target { host, port })
}

async fn handle(
    stream: TcpStream,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    protocol: Protocol,
    listener: Listener,
    local: SocketAddr,
) -> io::Result<()> {
    if protocol == Protocol::Redir {
        return serve_redirected(stream, listener, &snapshot, &manager).await;
    }
    stream.set_nodelay(true)?;
    let peer = Peer {
        source: stream.peer_addr()?,
        dscp: 0,
        inbound: if protocol == Protocol::Tproxy {
            local
        } else {
            stream.local_addr()?
        },
        listener,
    };
    if protocol == Protocol::Tproxy {
        let target = transparent::target(stream.local_addr()?);
        return peer
            .relay(
                BufReader::new(stream),
                target,
                &snapshot,
                &manager,
                ("TProxy", ""),
                Vec::new(),
            )
            .await;
    }
    if let Listener::Named(listener) = &peer.listener {
        if let Some(server) = &listener.server {
            if let Some(jls) = &listener.jls {
                let Some((stream, user)) = Box::pin(jls.accept(stream, &snapshot)).await? else {
                    return Ok(());
                };
                return Box::pin(serve_wrapped(
                    server, stream, user, &peer, &snapshot, &manager,
                ))
                .await;
            }
            if let Some(restls) = &listener.restls {
                let Some(stream) = Box::pin(restls.accept(stream, &snapshot)).await? else {
                    return Ok(());
                };
                return Box::pin(serve_wrapped(
                    server,
                    stream,
                    String::new(),
                    &peer,
                    &snapshot,
                    &manager,
                ))
                .await;
            }
            if let Some(shadow) = &listener.shadow_tls {
                let Some((stream, user)) = Box::pin(shadow.accept(stream, &snapshot)).await? else {
                    return Ok(());
                };
                return Box::pin(serve_wrapped(
                    server, stream, user, &peer, &snapshot, &manager,
                ))
                .await;
            }
            return match server {
                Server::Shadowsocks(server) => {
                    server
                        .serve(
                            Socket::Left(stream),
                            String::new(),
                            &peer,
                            &snapshot,
                            &manager,
                        )
                        .await
                }
                Server::Snell(server) => {
                    server
                        .serve(
                            Socket::Left(stream),
                            String::new(),
                            &peer,
                            &snapshot,
                            &manager,
                        )
                        .await
                }
                Server::Trojan(server) => server.serve(stream, &peer, &snapshot, &manager).await,
                Server::Vless(server) => server.serve(stream, &peer, &snapshot, &manager).await,
                Server::Vmess(server) => server.serve(stream, &peer, &snapshot, &manager).await,
                Server::AnyTls(server) => server.serve(stream, &peer, &snapshot, &manager).await,
                Server::TrustTunnel(server) => {
                    server.serve(stream, &peer, &snapshot, &manager).await
                }
                Server::Sudoku(server) => server.serve(stream, &peer, &snapshot, &manager).await,
                Server::Mieru(server) => server.serve(stream, &peer, &snapshot, &manager).await,
                Server::Hysteria2Realm(server) => server.serve(stream, peer.source.ip()).await,
                Server::Hysteria2(_) | Server::Tuic(_) | Server::ShadowQuic(_) => {
                    Err(io::ErrorKind::Unsupported.into())
                }
            };
        }
        if let Some(tls) = &listener.tls {
            let stream = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await??;
            return serve(BufReader::new(stream), peer, snapshot, manager, protocol).await;
        }
    }
    serve(BufReader::new(stream), peer, snapshot, manager, protocol).await
}

pub(super) async fn serve_redirected(
    stream: TcpStream,
    listener: Listener,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let target = transparent::redirected_target(&stream)?;
    let peer = Peer {
        source: stream.peer_addr()?,
        dscp: 0,
        inbound: stream.local_addr()?,
        listener,
    };
    peer.relay(
        BufReader::new(stream),
        target,
        snapshot,
        manager,
        ("Redir", ""),
        Vec::new(),
    )
    .await
}

async fn serve(
    mut client: BufReader<impl RelayStream>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    protocol: Protocol,
) -> io::Result<()> {
    if protocol == Protocol::HttpConnect {
        return http::serve(client, peer, snapshot, manager).await;
    }
    let first = *timeout(HANDSHAKE_TIMEOUT, client.fill_buf())
        .await??
        .first()
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    let credentials = peer
        .listener
        .credentials(&snapshot.config.inbound, peer.source.ip());
    let (request, user, inbound_type) = match first {
        4 => {
            let (request, user) =
                timeout(HANDSHAKE_TIMEOUT, socks4_connect(&mut client, credentials)).await??;
            (request, user, "Socks4")
        }
        5 => {
            let (request, user) = timeout(
                HANDSHAKE_TIMEOUT,
                socks5_connect(&mut client, credentials, peer.inbound),
            )
            .await??;
            (request, user, "Socks5")
        }
        _ if protocol == Protocol::Mixed => {
            return http::serve(client, peer, snapshot, manager).await;
        }
        _ => return Err(invalid_request("unsupported SOCKS version")),
    };
    let Request::Connect(target) = request else {
        copy(&mut client, &mut sink()).await?;
        return Ok(());
    };
    peer.relay(
        client,
        target,
        &snapshot,
        &manager,
        (inbound_type, &user),
        Vec::new(),
    )
    .await
}

pub async fn listen(
    listener: TcpListener,
    binding: Binding,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    let local = listener.local_addr()?;
    loop {
        let (stream, peer) = listener.accept().await?;
        crate::egress::keep_alive(socket2::SockRef::from(&stream));
        let snapshot = runtime.snapshot();
        let Some(inbound) = binding.listener(&snapshot) else {
            continue;
        };
        if !inbound.allows(&snapshot.config.inbound, peer.ip()) {
            continue;
        }
        let manager = Arc::clone(&manager);
        let protocol = binding.protocol;
        tokio::spawn(async move {
            let debug = snapshot.config.log_level() == LogLevel::Debug;
            if let Err(error) = handle(stream, snapshot, manager, protocol, inbound, local).await
                && debug
            {
                eprintln!("oxidepath: {peer}: {error}");
            }
        });
    }
}
