use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy, copy_bidirectional, sink},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    config::{Config, LogLevel},
    dns::Resolver,
    runtime::Runtime,
    tunnel::{
        Network, Target, dial,
        http::read_header,
        route_target,
        statistics::{Manager, Metadata, Metered},
    },
};

use super::{Protocol, access::Credentials};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER: u64 = 32 * 1024;
const MAX_SOCKS4_FIELD: u64 = 256;

enum Request {
    Connect(Target),
    UdpAssociate,
}

fn invalid_request(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Target {
    fn from_authority(authority: &str) -> io::Result<Self> {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| invalid_request("CONNECT authority needs a port"))?;
        let host = if let Some(ipv6) = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
        {
            ipv6.parse::<Ipv6Addr>()
                .map_err(|_| invalid_request("invalid IPv6 address"))?;
            ipv6
        } else if host.is_empty() || host.contains([':', '/', '[', ']', '@', '?', '#']) {
            return Err(invalid_request("invalid CONNECT authority"));
        } else {
            host
        };
        let port = port
            .parse()
            .map_err(|_| invalid_request("invalid CONNECT port"))?;
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

fn http_credentials(encoded: &[u8]) -> Option<(String, Vec<u8>)> {
    let decoded = STANDARD.decode(encoded).ok()?;
    let separator = decoded.iter().position(|byte| *byte == b':')?;
    let username = std::str::from_utf8(&decoded[..separator]).ok()?.to_owned();
    Some((username, decoded[separator + 1..].to_vec()))
}

async fn http_connect(
    client: &mut BufReader<TcpStream>,
    credentials: Option<&Credentials>,
) -> io::Result<(Request, String)> {
    loop {
        let header = read_header(client, MAX_HTTP_HEADER).await?;
        let mut fields = [httparse::EMPTY_HEADER; 128];
        let mut request = httparse::Request::new(&mut fields);
        let status = request
            .parse(&header)
            .map_err(|_| invalid_request("invalid HTTP request"))?;
        if status.is_partial() {
            return Err(invalid_request("incomplete HTTP request"));
        }
        let version = request
            .version
            .ok_or_else(|| invalid_request("missing HTTP version"))?;
        let field = |name: &str| {
            request
                .headers
                .iter()
                .find(|field| field.name.eq_ignore_ascii_case(name))
                .map(|field| field.value)
        };
        let encoded = field("proxy-authorization")
            .and_then(|value| value.split_at_checked(6))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(b"Basic "))
            .map_or(&[][..], |(_, encoded)| encoded);
        let offered = http_credentials(encoded);
        if let Some(credentials) = credentials
            && !offered
                .as_ref()
                .is_some_and(|(user, password)| credentials.verify(user, password))
        {
            let status = if encoded.is_empty() {
                "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic"
            } else {
                "403 Forbidden"
            };
            let retry = field("proxy-connection")
                .is_some_and(|value| value.eq_ignore_ascii_case(b"keep-alive"));
            let reply = if retry {
                format!(
                    "HTTP/1.{version} {status}\r\nContent-Length: 0\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout=4\r\n\r\n"
                )
            } else {
                format!(
                    "HTTP/1.{version} {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            };
            client.write_all(reply.as_bytes()).await?;
            if retry {
                continue;
            }
            return Err(invalid_request("HTTP proxy authentication failed"));
        }
        if request.method != Some("CONNECT") {
            let reply = format!(
                "HTTP/1.{version} 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            client.write_all(reply.as_bytes()).await?;
            return Err(invalid_request("only HTTP CONNECT is supported"));
        }
        let authority = request
            .path
            .ok_or_else(|| invalid_request("missing CONNECT authority"))?;
        let target = Target::from_authority(authority)?;
        let reply = format!("HTTP/1.{version} 200 Connection established\r\n\r\n");
        client.write_all(reply.as_bytes()).await?;
        return Ok((
            Request::Connect(target),
            offered.map_or_else(String::new, |(user, _)| user),
        ));
    }
}

async fn socks5_authenticate(
    client: &mut BufReader<TcpStream>,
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

async fn socks4_field(client: &mut BufReader<TcpStream>) -> io::Result<Vec<u8>> {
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
    client: &mut BufReader<TcpStream>,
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
    client: &mut BufReader<TcpStream>,
    credentials: Option<&Credentials>,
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

    let local = client.get_ref().local_addr()?;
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
        Request::Connect(Target { host, port })
    };
    Ok((request, user))
}

async fn handshake(
    client: &mut BufReader<TcpStream>,
    protocol: Protocol,
    credentials: Option<&Credentials>,
) -> io::Result<(Request, &'static str, String)> {
    let first = if protocol == Protocol::HttpConnect {
        None
    } else {
        Some(
            *client
                .fill_buf()
                .await?
                .first()
                .ok_or(io::ErrorKind::UnexpectedEof)?,
        )
    };
    let (result, inbound_type) = match first {
        Some(4) => (socks4_connect(client, credentials).await, "Socks4"),
        Some(5) => (socks5_connect(client, credentials).await, "Socks5"),
        _ if protocol == Protocol::Socks5 => {
            return Err(invalid_request("unsupported SOCKS version"));
        }
        _ => (http_connect(client, credentials).await, "HTTPS"),
    };
    let (request, user) = result?;
    Ok((request, inbound_type, user))
}

async fn handle(
    stream: TcpStream,
    config: &Config,
    resolver: Option<&Resolver>,
    manager: &Arc<Manager>,
    protocol: Protocol,
) -> io::Result<()> {
    let source = stream.peer_addr()?;
    let inbound = stream.local_addr()?;
    let inbound_name = protocol.inbound_name();
    let mut client = BufReader::new(stream);
    let credentials = config.inbound.credentials(source.ip());
    let (request, inbound_type, user) = timeout(
        HANDSHAKE_TIMEOUT,
        handshake(&mut client, protocol, credentials),
    )
    .await??;
    let Request::Connect(target) = request else {
        copy(&mut client, &mut sink()).await?;
        return Ok(());
    };
    let Some(route) = route_target(target, source, config, resolver, Network::Tcp).await? else {
        return client.shutdown().await;
    };
    let destination_port = route.target.port;
    let (origin, remote) = timeout(DIAL_TIMEOUT, dial(&route, config, resolver)).await??;
    let metadata = Metadata {
        source,
        inbound,
        destination: route.destination,
        destination_port,
        remote: remote.to_string(),
        proxy: route.selection.policy.name(),
        groups: &route.selection.groups,
        provider: &route.selection.provider,
        network: "tcp",
        inbound_type,
        inbound_name,
        inbound_user: &user,
        host: route.host,
        dns_mode: route.dns_mode,
        rule: route.rule,
    };
    let guard = manager.register(metadata);
    let mut cancelled = guard.cancelled.clone();
    let mut origin = Metered {
        stream: origin,
        guard: &guard,
    };
    tokio::select! {
        result = copy_bidirectional(&mut client, &mut origin) => { result?; }
        _ = cancelled.changed() => {}
    }
    Ok(())
}

pub async fn listen(
    listener: TcpListener,
    protocol: Protocol,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let snapshot = runtime.snapshot();
        if !snapshot.config.inbound.lan.allows(peer.ip()) {
            continue;
        }
        let manager = Arc::clone(&manager);
        tokio::spawn(async move {
            if let Err(error) = handle(
                stream,
                &snapshot.config,
                snapshot.resolver.as_deref(),
                &manager,
                protocol,
            )
            .await
                && snapshot.config.log_level() == LogLevel::Debug
            {
                eprintln!("oxidepath: {peer}: {error}");
            }
        });
    }
}
