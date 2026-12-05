use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use percent_encoding::percent_decode_str;
use tokio::net::{TcpSocket, TcpStream};
use tokio_util::either::Either;

use super::{Bootstrap, Resolver};
use crate::{
    dns::is_unicast,
    outbound::{Entry, Policy, Selection, SelectionContext},
    rules::RuleTable,
    tunnel::{Network, RouteSource, Target, TcpTunnel, dial_policy, hysteria2},
};

pub(super) mod datagram;
mod quic;

#[derive(PartialEq, Eq)]
pub(super) enum Selector {
    Direct,
    Rules,
    Named(String),
}

impl Selector {
    pub(super) fn parse(fragment: &str, respect_rules: bool) -> io::Result<Self> {
        let fragment = percent_decode_str(fragment)
            .decode_utf8()
            .map_err(io::Error::other)?;
        let name = fragment.rsplit('&').find(|part| !part.contains('='));
        Ok(match name.unwrap_or_default() {
            "DIRECT" => Self::Direct,
            "RULES" => Self::Rules,
            "" if respect_rules => Self::Rules,
            "" => Self::Direct,
            name => Self::Named(name.to_owned()),
        })
    }

    pub(super) fn is_direct(&self) -> bool {
        matches!(self, Self::Direct)
    }
}

pub(super) type Tcp = Either<TcpStream, Box<TcpTunnel>>;

pub(super) enum Udp<'a> {
    Direct(Option<&'a str>),
    Proxy(Arc<Entry>),
}

pub(super) struct Dialer<'a> {
    pub(super) selector: &'a Selector,
    pub(super) bootstrap: &'a Arc<Bootstrap>,
    pub(super) resolver: &'a Arc<Resolver>,
}

impl Dialer<'_> {
    async fn addresses(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, target.port)]);
        }
        let addresses = self.bootstrap.addresses(&target.host, target.port).await;
        if addresses.is_empty() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(addresses)
    }

    async fn select(
        &self,
        target: &Target,
        destination: Option<IpAddr>,
        network: Network,
    ) -> (Selection, Option<&str>) {
        let config = &self.resolver.config;
        let host = if target.host.parse::<IpAddr>().is_ok() {
            ""
        } else {
            target.host.trim_end_matches('.')
        };
        match self.selector {
            Selector::Direct => (Selection::direct(), None),
            Selector::Rules => {
                let source = RouteSource {
                    address: SocketAddr::from(([0, 0, 0, 0], 0)),
                    inbound_port: 0,
                    name: "",
                    proxy: "",
                    rule: "",
                    user: "",
                };
                let decision = RuleTable::policy(
                    config,
                    host,
                    target.port,
                    source,
                    destination,
                    None,
                    network,
                )
                .await;
                (decision.selection, None)
            }
            Selector::Named(name) if config.outbounds.contains(name) => (
                config.outbounds.resolve(
                    name,
                    SelectionContext {
                        host,
                        destination,
                        network: Some(network),
                        ..Default::default()
                    },
                ),
                None,
            ),
            Selector::Named(interface) => (Selection::direct(), Some(interface)),
        }
    }

    pub(super) async fn tcp(&self, target: &Target) -> io::Result<Tcp> {
        let addresses = if matches!(self.selector, Selector::Rules) {
            self.addresses(target).await?
        } else {
            Vec::new()
        };
        let destination = addresses
            .first()
            .map(SocketAddr::ip)
            .or_else(|| target.host.parse().ok());
        let (selection, interface) = self.select(target, destination, Network::Tcp).await;
        match selection.policy {
            Policy::Direct | Policy::Compatible => {
                let addresses = if addresses.is_empty() {
                    self.addresses(target).await?
                } else {
                    addresses
                };
                connect_direct(&addresses, interface)
                    .await
                    .map(Either::Left)
            }
            policy => {
                let attempt =
                    || dial_policy(&policy, target, &self.resolver.config, Some(self.resolver));
                let (tunnel, _) = if matches!(&policy, Policy::Proxy(entry) if matches!(entry.as_ref(), Entry::Hysteria2(_)))
                {
                    hysteria2::retry_handshake(attempt).await?
                } else {
                    attempt().await?
                };
                Ok(Either::Right(Box::new(tunnel)))
            }
        }
    }

    pub(super) async fn udp(&self, target: &Target, address: SocketAddr) -> io::Result<Udp<'_>> {
        if self.selector.is_direct() {
            return Ok(Udp::Direct(None));
        }
        let (selection, interface) = self.select(target, Some(address.ip()), Network::Udp).await;
        match selection.policy {
            Policy::Direct | Policy::Compatible => Ok(Udp::Direct(interface)),
            Policy::Proxy(entry) if selection.udp => Ok(Udp::Proxy(entry)),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    }
}

async fn connect_direct(
    addresses: &[SocketAddr],
    interface: Option<&str>,
) -> io::Result<TcpStream> {
    let Some(interface) = interface else {
        return TcpStream::connect(addresses).await;
    };
    let mut error = io::ErrorKind::AddrNotAvailable.into();
    for address in addresses {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if is_unicast(address.ip().to_canonical()) {
            #[cfg(target_os = "linux")]
            socket.bind_device(Some(interface.as_bytes()))?;
            #[cfg(not(target_os = "linux"))]
            if !interface.is_empty() {
                return Err(io::ErrorKind::Unsupported.into());
            }
        }
        match socket.connect(*address).await {
            Ok(stream) => return Ok(stream),
            Err(failure) => error = failure,
        }
    }
    Err(error)
}
