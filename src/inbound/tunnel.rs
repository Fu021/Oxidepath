use std::{io, net::IpAddr, sync::Arc, time::Duration};

use serde::Deserialize;
use tokio::{
    io::BufReader,
    net::{TcpListener, UdpSocket, lookup_host},
    time::sleep,
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::LogLevel,
    runtime::{Runtime, bind_tcp_listener},
    tunnel::{Target, statistics::Manager},
};

use super::{Listener, Peer, run, socks5_udp, tcp_options::TcpOptions};

/// A fixed-target port forward from the top-level `tunnels` list or a
/// `type: tunnel` listener. Each value covers one network on one address.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Tunnel {
    pub udp: bool,
    pub address: String,
    pub target: Target,
    pub proxy: String,
    pub rule: String,
    pub name: Arc<str>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum RawTunnel {
    Text(String),
    Fields {
        #[serde(default)]
        network: Vec<String>,
        #[serde(default)]
        address: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        proxy: String,
    },
}

impl RawTunnel {
    /// Returns the proxy name to validate and the forwards that can be started.
    pub(crate) fn parse(self) -> Result<(String, Vec<Tunnel>), String> {
        let (networks, address, target, proxy) = match self {
            Self::Text(text) => {
                let parts = text.split(',').map(str::trim).collect::<Vec<_>>();
                if !matches!(parts.len(), 3 | 4) {
                    return Err(format!("invalid tunnel config {text}"));
                }
                let networks = parts[0].split('/').map(str::to_owned).collect::<Vec<_>>();
                if let Some(network) = networks
                    .iter()
                    .find(|network| !matches!(network.as_str(), "tcp" | "udp"))
                {
                    return Err(format!("invalid tunnel network {network}"));
                }
                for value in &parts[1..3] {
                    if split_host_port(value).is_none() {
                        return Err(format!("invalid tunnel target or address {value}"));
                    }
                }
                let proxy = parts.get(3).copied().unwrap_or_default();
                (
                    networks,
                    parts[1].to_owned(),
                    parts[2].to_owned(),
                    proxy.to_owned(),
                )
            }
            Self::Fields {
                network,
                address,
                target,
                proxy,
            } => {
                let tunnels = forwards(&network, &[address], &target, &proxy, "", "".into());
                return Ok((proxy, tunnels));
            }
        };
        let tunnels = forwards(&networks, &[address], &target, &proxy, "", "".into());
        Ok((proxy, tunnels))
    }
}

/// Expands the networks of one forward. mihomo starts a UDP listener for every
/// network other than `tcp`, and logs invalid targets when it starts listening.
pub(super) fn forwards(
    networks: &[String],
    addresses: &[String],
    target: &str,
    proxy: &str,
    rule: &str,
    name: Arc<str>,
) -> Vec<Tunnel> {
    // Callers reject invalid targets: top-level tunnels while parsing,
    // tunnel listeners when they start.
    let Some(target) = parse_target(target) else {
        return Vec::new();
    };
    let mut tunnels = Vec::new();
    for address in addresses {
        for network in networks {
            let tunnel = Tunnel {
                udp: network != "tcp",
                address: address.clone(),
                target: target.clone(),
                proxy: proxy.to_owned(),
                rule: rule.to_owned(),
                name: Arc::clone(&name),
            };
            if !tunnels.contains(&tunnel) {
                tunnels.push(tunnel);
            }
        }
    }
    tunnels
}

fn split_host_port(value: &str) -> Option<(&str, &str)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return (!port.contains([':', '[', ']'])).then_some((host, port));
    }
    let (host, port) = value.rsplit_once(':')?;
    (!host.contains([':', '[', ']'])).then_some((host, port))
}

pub(crate) fn parse_target(value: &str) -> Option<Target> {
    let (host, port) = split_host_port(value)?;
    let port = port.parse::<u16>().ok()?;
    if host.parse::<IpAddr>().is_err() && host.len() > 255 {
        return None;
    }
    Some(Target {
        host: host.to_owned(),
        port,
    })
}

pub(crate) async fn serve_tcp(
    listener: TcpListener,
    tunnel: Arc<Tunnel>,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
) {
    loop {
        let (stream, source) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        crate::egress::keep_alive(socket2::SockRef::from(&stream));
        let Ok(inbound) = stream.local_addr() else {
            continue;
        };
        let snapshot = runtime.snapshot();
        let manager = Arc::clone(&manager);
        let tunnel = Arc::clone(&tunnel);
        tokio::spawn(async move {
            let peer = Peer {
                accepted_tcp: true,
                source,
                inbound,
                dscp: 0,
                listener: Listener::Tunnel(Arc::clone(&tunnel)),
            };
            let debug = snapshot.config.log_level() == LogLevel::Debug;
            let result = run(Box::pin(async move {
                peer.relay(
                    BufReader::new(stream),
                    tunnel.target.clone(),
                    &snapshot,
                    &manager,
                    ("Tunnel", ""),
                    Vec::new(),
                )
                .await
            }))
            .await;
            if let Err(error) = result
                && debug
            {
                eprintln!("oxidepath: tunnel {source}: {error}");
            }
        });
    }
}

pub(crate) async fn serve_udp(
    socket: UdpSocket,
    tunnel: Arc<Tunnel>,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    socks5_udp::listen_source(
        socket,
        socks5_udp::Source::Tunnel(tunnel),
        runtime,
        manager,
        stop,
    )
    .await
}

/// Like mihomo's `preResolve`: `localhost` listens on 127.0.0.1, an empty host on
/// every address, and other host names are rejected instead of resolved.
fn pre_resolve(address: &str) -> io::Result<String> {
    let Some((host, port)) = address.rsplit_once(':') else {
        return Ok(address.to_owned());
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    match bare {
        "localhost" => Ok(format!("127.0.0.1:{port}")),
        "" => Ok(format!("[::]:{port}")),
        _ if bare.parse::<std::net::IpAddr>().is_ok() => Ok(address.to_owned()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid network address: {address}"),
        )),
    }
}

pub(crate) async fn bind(tunnel: &Tunnel, tcp_options: TcpOptions) -> io::Result<Bound> {
    let address = pre_resolve(&tunnel.address)?;
    if tunnel.udp {
        let socket = UdpSocket::bind(address.as_str()).await?;
        crate::egress::ignore_unreachable_peers(&socket2::SockRef::from(&socket));
        Ok(Bound::Udp(socket))
    } else {
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in lookup_host(address.as_str()).await? {
            match bind_tcp_listener(address, 0, tcp_options) {
                Ok(listener) => return Ok(Bound::Tcp(listener)),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

pub(crate) enum Bound {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

#[cfg(test)]
mod tests {
    use super::pre_resolve;

    #[test]
    fn resolves_listen_hosts_like_reference() {
        assert_eq!(pre_resolve("localhost:1").unwrap(), "127.0.0.1:1");
        assert_eq!(pre_resolve(":2").unwrap(), "[::]:2");
        assert_eq!(pre_resolve("[::1]:3").unwrap(), "[::1]:3");
        assert_eq!(pre_resolve("127.0.0.2:4").unwrap(), "127.0.0.2:4");
        assert!(pre_resolve("ip6-localhost:5").is_err());
    }
}
