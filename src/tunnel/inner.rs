use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    config::Config,
    outbound::{Policy, Selection},
    runtime::Snapshot,
};

use super::{
    BoxedProxyStream, Network, RouteSource, Target, TcpTunnel, dial, route_target,
    statistics::{Guard, Metadata, Metered},
};

pub(crate) async fn connect(
    snapshot: &Snapshot,
    proxy: &str,
    target: Target,
) -> io::Result<TcpTunnel> {
    let resolver = snapshot.resolver.as_ref();
    let source = RouteSource {
        address: ([0, 0, 0, 0], 0).into(),
        inbound_port: 0,
        tcp_listener: None,
        inbound_type: "Inner",
        dscp: 0,
        name: "",
        proxy,
        rule: "",
        user: "",
        sniff_host: "",
    };
    // Boxed like in `Peer::open_with_host`, so that callers stay small while they relay.
    let mut route = Box::pin(route_target(
        target,
        source,
        &snapshot.config,
        resolver.map(|resolver| resolver.as_ref()),
        Network::Tcp,
    ))
    .await?
    .filter(|route| !matches!(route.selection.policy, Policy::Reject | Policy::RejectDrop))
    .ok_or(io::ErrorKind::PermissionDenied)?;
    let (stream, _) = Box::pin(dial(&mut route, snapshot, None, None)).await?;
    Ok(stream)
}

pub(crate) fn register(
    config: &Config,
    selection: Selection,
    target: &Target,
    remote: String,
    network: &'static str,
) -> Option<Guard> {
    let manager = config.connection_manager.as_ref()?;
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    let destination = target.host.parse().ok();
    Some(manager.register_inner(Metadata {
        source: unspecified,
        inbound: unspecified,
        network,
        inbound_type: "Inner",
        dscp: 0,
        inbound_name: "".into(),
        inbound_user: String::new(),
        rematch_name: String::new(),
        special_proxy: String::new(),
        special_rules: String::new(),
        host: if destination.is_some() {
            String::new()
        } else {
            target.host.clone()
        },
        destination,
        sniff_host: String::new(),
        source_asn: String::new(),
        destination_asn: String::new(),
        destination_port: target.port,
        remote,
        proxy: selection.policy.name().into(),
        groups: selection.groups,
        provider: selection.provider,
        dns_mode: "normal",
        rule: None,
        process: None,
    }))
}

pub(crate) fn track_tcp(
    config: &Config,
    selection: Selection,
    target: &Target,
    remote: IpAddr,
    stream: BoxedProxyStream,
) -> BoxedProxyStream {
    let Some(guard) = register(config, selection, target, remote.to_string(), "tcp") else {
        return stream;
    };
    let mut cancelled = guard.cancelled.clone();
    let cancelled = Box::pin(async move {
        let _ = cancelled.wait_for(|cancelled| *cancelled).await;
    });
    Box::new(InnerTcp {
        stream: Metered { stream, guard },
        cancelled,
    })
}

struct InnerTcp {
    stream: Metered<BoxedProxyStream>,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl InnerTcp {
    fn check_open(&mut self, context: &mut Context<'_>) -> io::Result<()> {
        if *self.stream.guard.cancelled.borrow() || self.cancelled.as_mut().poll(context).is_ready()
        {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
}

impl AsyncRead for InnerTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_open(context)?;
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for InnerTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_open(context)?;
        Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check_open(context)?;
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
