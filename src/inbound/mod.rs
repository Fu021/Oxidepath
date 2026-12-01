use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Network, Target, TcpTunnel, dial, route_target,
        statistics::{Manager, Metadata, Metered},
        tcp_relay,
    },
};

pub(crate) mod access;
mod http;
pub(crate) mod socks5_udp;
pub(crate) mod tcp;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    HttpConnect,
    Socks5,
    Mixed,
}

impl Protocol {
    pub fn inbound_name(self) -> &'static str {
        match self {
            Self::HttpConnect => "DEFAULT-HTTP",
            Self::Socks5 => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
        }
    }
}

#[derive(Clone, Copy)]
struct Peer {
    source: SocketAddr,
    inbound: SocketAddr,
    inbound_name: &'static str,
}

impl Peer {
    async fn open(
        self,
        target: Target,
        snapshot: &Snapshot,
        manager: &Arc<Manager>,
        inbound_type: &'static str,
        user: &str,
    ) -> io::Result<Metered<TcpTunnel>> {
        let config = &snapshot.config;
        let resolver = snapshot.resolver.as_deref();
        let route = route_target(target, self.source, config, resolver, Network::Tcp)
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "route rejected"))?;
        let destination_port = route.target.port;
        let (stream, remote) = timeout(DIAL_TIMEOUT, dial(&route, config, resolver)).await??;
        let guard = manager.register(Metadata {
            source: self.source,
            inbound: self.inbound,
            destination: route.destination,
            destination_port,
            remote: remote.to_string(),
            proxy: route.selection.policy.name().to_owned(),
            groups: route.selection.groups,
            provider: route.selection.provider,
            network: "tcp",
            inbound_type,
            inbound_name: self.inbound_name,
            inbound_user: user.to_owned(),
            host: route.host,
            dns_mode: route.dns_mode,
            rule: route.rule,
        });
        Ok(Metered { stream, guard })
    }
}

async fn relay(
    client: BufReader<TcpStream>,
    mut origin: Metered<TcpTunnel>,
    prefix: &[u8],
) -> io::Result<()> {
    let mut cancelled = origin.guard.cancelled.clone();
    tokio::select! {
        result = async {
            origin.write_all(prefix).await?;
            let Metered { stream, guard } = origin;
            tcp_relay::relay(client, stream, &guard).await
        } => result?,
        _ = cancelled.changed() => {}
    }
    Ok(())
}
