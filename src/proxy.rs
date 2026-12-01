use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, copy, copy_bidirectional, sink},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

use crate::{
    config::{Config, LogLevel, Policy, Protocol},
    controller,
    dns::{MappedHost, Resolver},
    runtime::Runtime,
    statistics::{Manager, Metadata, Metered},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER: u64 = 32 * 1024;

pub(crate) struct Target {
    pub host: String,
    pub port: u16,
}

pub(crate) struct Route {
    pub target: Target,
    pub rule: Option<(&'static str, String)>,
    pub host: String,
    pub destination: Option<IpAddr>,
    pub dns_mode: &'static str,
}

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

async fn http_connect(client: &mut BufReader<TcpStream>) -> io::Result<Target> {
    let mut header = Vec::new();
    let mut limited = (&mut *client).take(MAX_HTTP_HEADER);
    loop {
        let previous = header.len();
        if limited.read_until(b'\n', &mut header).await? == 0 {
            return Err(invalid_request("incomplete or oversized HTTP header"));
        }
        if matches!(&header[previous..], b"\r\n" | b"\n") {
            break;
        }
    }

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
    Ok(target)
}

async fn socks5_connect(client: &mut BufReader<TcpStream>) -> io::Result<Request> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(invalid_request("expected SOCKS5"));
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;
    if !methods.contains(&0) {
        client.write_all(&[5, 255]).await?;
        return Err(invalid_request("no supported SOCKS5 authentication method"));
    }
    client.write_all(&[5, 0]).await?;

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
    Ok(if command == 3 {
        Request::UdpAssociate
    } else {
        Request::Connect(Target { host, port })
    })
}

async fn handshake(
    client: &mut BufReader<TcpStream>,
    protocol: Protocol,
) -> io::Result<(Request, Protocol)> {
    let protocol = if protocol == Protocol::Mixed {
        match client.fill_buf().await?.first() {
            Some(5) => Protocol::Socks5,
            Some(_) => Protocol::HttpConnect,
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
    } else {
        protocol
    };
    let request = match protocol {
        Protocol::Socks5 => socks5_connect(client).await,
        _ => http_connect(client).await.map(Request::Connect),
    }?;
    Ok((request, protocol))
}

async fn dial(
    target: Target,
    config: &Config,
    resolver: Option<&Resolver>,
) -> io::Result<TcpStream> {
    let mut addresses = config.lookup(&target.host, target.port, resolver).await?;
    addresses.retain(|address| {
        !config.listeners.iter().any(|(local, _)| local == address)
            && config.dns.as_ref().and_then(|dns| dns.listen) != Some(*address)
    });
    TcpStream::connect(addresses.as_slice()).await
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
    let (request, protocol) =
        timeout(HANDSHAKE_TIMEOUT, handshake(&mut client, protocol)).await??;
    let Request::Connect(target) = request else {
        copy(&mut client, &mut sink()).await?;
        return Ok(());
    };
    let Some(route) = route_target(target, source, config, resolver).await? else {
        return client.shutdown().await;
    };
    let destination_port = route.target.port;
    let origin = timeout(DIAL_TIMEOUT, dial(route.target, config, resolver)).await??;
    let remote = origin.peer_addr()?.ip().to_canonical();
    let metadata = Metadata {
        source,
        inbound,
        destination: route.destination,
        destination_port,
        remote: Some(remote),
        network: "tcp",
        inbound_type: if protocol == Protocol::Socks5 {
            "Socks5"
        } else {
            "HTTPS"
        },
        inbound_name,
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

pub(crate) async fn route_target(
    mut target: Target,
    source: SocketAddr,
    config: &Config,
    resolver: Option<&Resolver>,
) -> io::Result<Option<Route>> {
    target.host = target.host.trim_end_matches('.').to_owned();
    let literal = target
        .host
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.to_canonical());
    let mapping = match literal.zip(resolver) {
        Some((address, resolver)) => resolver.recover_host(address)?,
        None => None,
    };
    let (host, destination, dial_ip) = match &mapping {
        Some(MappedHost::Fake(name)) => {
            let (_, address) = config.hosts.resolve(name);
            (name.as_str(), address, address)
        }
        Some(MappedHost::Real(name)) => {
            let (alias, address) = config.hosts.resolve(name);
            let host = if address.is_some() { name } else { alias };
            (host, address.or(literal), address)
        }
        None if literal.is_some() => ("", literal, literal),
        None => {
            let (host, address) = config.hosts.resolve(&target.host);
            (host, address, address)
        }
    };
    let decision = config
        .policy(host, target.port, source, destination, resolver)
        .await;
    if decision.policy == Policy::Reject {
        return Ok(None);
    }
    let dns_mode = if dial_ip.is_some() && !host.is_empty() {
        "hosts"
    } else {
        match &mapping {
            Some(MappedHost::Fake(_)) => "fake-ip",
            Some(MappedHost::Real(_)) => "redir-host",
            None => "normal",
        }
    };
    let host = host.to_owned();
    if let Some(address) = dial_ip {
        target.host = address.to_string();
    } else if !host.is_empty() {
        target.host.clone_from(&host);
    }
    Ok(Some(Route {
        target,
        rule: decision.rule,
        host,
        destination: decision.destination,
        dns_mode,
    }))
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

pub async fn run(config: Config, directory: PathBuf, config_path: PathBuf) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    let manager = Arc::new(Manager::default());
    let controller_address = config.controller;
    let (runtime, mut failures) =
        Runtime::start(config, Arc::clone(&manager), directory, config_path).await?;
    let ticker = Arc::clone(&manager);
    tasks.spawn(async move {
        ticker.tick().await;
        Ok(())
    });
    if let Some(address) = controller_address {
        let listener = TcpListener::bind(address).await.map_err(|error| {
            io::Error::new(error.kind(), format!("bind controller {address}: {error}"))
        })?;
        tasks.spawn(controller::serve(
            listener,
            Arc::clone(&runtime),
            Arc::clone(&manager),
        ));
    }
    tokio::select! {
        result = tasks.join_next() => match result {
            Some(result) => result?,
            None => Err(io::Error::other("runtime stopped")),
        },
        result = failures.recv() => Err(result.unwrap_or_else(|| io::Error::other("listener supervision stopped"))),
    }
}
