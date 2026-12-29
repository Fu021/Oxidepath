use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use percent_encoding::percent_decode_str;
use tokio::net::TcpStream;
use tokio_util::either::Either;

use super::{Bootstrap, Resolver};
use crate::{
    egress,
    outbound::{Entry, Policy, Selection, SelectionContext},
    rules::RuleTable,
    tunnel::{
        Network, RouteSource, Target, TcpTunnel, dial_error, dial_policy, hysteria2,
        notify_groups_failed, resolve_error,
    },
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

/// Connects directly, naming the address in failures like Go's dialer.
pub(super) async fn connect(
    addresses: &[SocketAddr],
    interface: Option<&str>,
) -> io::Result<TcpStream> {
    egress::connect(addresses, interface)
        .await
        .map_err(|error| dial_error(addresses, error))
}

impl Dialer<'_> {
    async fn addresses(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, target.port)]);
        }
        self.bootstrap.addresses(&target.host, target.port).await
    }

    /// Addresses for a direct TCP dial, whose lookup failures carry the dialer's prefix.
    async fn dial_addresses(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        self.addresses(target).await.map_err(resolve_error)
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
                    tcp_listener: None,
                    inbound_type: "Inner",
                    dscp: 0,
                    name: "",
                    proxy: "",
                    rule: "",
                    user: "",
                    sniff_host: "",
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
        self.tcp_to(target, None).await
    }

    /// 数字上游的 IPv6 网卡编号只用于本机拨号。规则和代理仍然使用不带编号的目标。
    pub(super) async fn tcp_to(
        &self,
        target: &Target,
        known: Option<SocketAddr>,
    ) -> io::Result<Tcp> {
        let addresses = if let Some(address) = known {
            vec![address]
        } else if matches!(self.selector, Selector::Rules) {
            self.addresses(target).await?
        } else {
            Vec::new()
        };
        let destination = addresses
            .first()
            .map(SocketAddr::ip)
            .or_else(|| target.host.parse().ok());
        let (selection, interface) = self.select(target, destination, Network::Tcp).await;
        if let Some(node) = selection.policy.direct_node() {
            let mut addresses = if addresses.is_empty() {
                self.dial_addresses(target).await?
            } else {
                addresses
            };
            node.dialing.order_addresses(&mut addresses);
            let (stream, _) = egress::connect_with(&addresses, node.dialing.socket_options())
                .await
                .map_err(|error| dial_error(&addresses, error))?;
            return Ok(Either::Left(stream));
        }
        match &selection.policy {
            Policy::Direct | Policy::Compatible => {
                let addresses = if addresses.is_empty() {
                    self.dial_addresses(target).await?
                } else {
                    addresses
                };
                connect(&addresses, interface).await.map(Either::Left)
            }
            policy => {
                let attempt =
                    || dial_policy(policy, target, &self.resolver.config, Some(self.resolver));
                let result = if matches!(policy, Policy::Proxy(entry) if matches!(entry.as_ref(), Entry::Hysteria2(_)))
                {
                    hysteria2::retry_handshake(attempt).await
                } else {
                    attempt().await
                };
                let (tunnel, _) =
                    result.inspect_err(|error| self.dial_failed(&selection, error))?;
                Ok(Either::Right(Box::new(tunnel)))
            }
        }
    }

    // 只通知代理拨号失败。DNS 应答、上游 TLS 和 HTTP 错误都不代表节点失效。
    fn dial_failed(&self, selection: &Selection, error: &io::Error) {
        if selection.groups.is_empty()
            // 健康检查本身也可能解析节点地址，不能再借这次解析触发检查。
            || crate::dns::PROXY_LOOKUPS.try_with(|chain| !chain.is_empty()).unwrap_or(false)
        {
            return;
        }
        let Some(runtime) = self.resolver.config.dns_runtime.upgrade() else {
            return;
        };
        let snapshot = runtime.snapshot();
        // 重载后的同名组可能使用完全不同的节点。
        if !snapshot.loading() && Arc::ptr_eq(&snapshot.config, &self.resolver.config) {
            notify_groups_failed(&snapshot, selection, error);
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
