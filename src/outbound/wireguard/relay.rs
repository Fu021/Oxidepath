//! A control EOF replaces the outer SOCKS5 association, not the device.
//! One monitor owns the control stream even when many peers share it.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use tokio::{
    sync::{Notify, watch},
    task::JoinHandle,
    time::sleep,
};

use crate::{
    config::Config,
    dns::Resolver,
    outbound::{
        Entry, Policy, Selection,
        socks5::{Socks5Association, Socks5Controls, Socks5Datagrams, chained_datagrams},
    },
    tunnel::{Network, Target, inner, select_dialer, statistics::Guard},
};

struct Link {
    datagrams: Socks5Datagrams,
    // Connected transports already account for their complete header chain.
    guard: Option<Guard>,
}

struct Association {
    link: Arc<Link>,
    control: Socks5Controls,
}

impl Association {
    async fn shared(
        selection: Selection,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Self> {
        let Policy::Proxy(entry) = &selection.policy else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let Entry::Socks5(proxy) = entry.as_ref() else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        if !selection.udp || !proxy.udp {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let Socks5Association { datagrams, control } = proxy.associate(config, resolver).await?;
        let remote = proxy.server.host.clone();
        let guard = inner::register(config, selection, &unspecified(), remote, "udp");
        Ok(Self {
            link: Arc::new(Link { datagrams, guard }),
            control,
        })
    }

    async fn connected(
        dialer: &str,
        endpoint: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Self> {
        let Socks5Association { datagrams, control } =
            chained_datagrams(config, resolver, endpoint, dialer, None).await?;
        Ok(Self {
            link: Arc::new(Link {
                datagrams,
                guard: None,
            }),
            control,
        })
    }

    async fn closed(&mut self) {
        if let Some(guard) = &self.link.guard {
            let mut cancelled = guard.cancelled.clone();
            tokio::select! {
                () = self.control.closed() => (),
                _ = cancelled.wait_for(|v| *v) => (),
            }
        } else {
            self.control.closed().await;
        }
    }
}

pub(super) fn unspecified() -> Target {
    Target {
        host: "0.0.0.0".into(),
        port: 0,
    }
}

pub(super) enum Destination {
    Connected(SocketAddr),
    Shared(Selection),
}

// Neither the config (which owns the device) nor its resolver may be
// retained while waiting on the control stream or between attempts.
struct Redial {
    config: Weak<Config>,
    resolver: Option<Weak<Resolver>>,
    dialer: String,
    address: Option<SocketAddr>,
}

impl Redial {
    async fn connect(&self, config: &Arc<Config>) -> io::Result<Association> {
        let resolver = self.resolver.as_ref().and_then(Weak::upgrade);
        match self.address {
            Some(address) => {
                Association::connected(&self.dialer, address, config, resolver.as_ref()).await
            }
            None => {
                let selection = select_dialer(config, &self.dialer, &unspecified(), Network::Udp)?;
                Association::shared(selection, config, resolver.as_ref()).await
            }
        }
    }

    async fn retry(&self, publish: &watch::Sender<Option<Arc<Link>>>) -> Option<Association> {
        let mut delay = Duration::from_millis(100);
        loop {
            if publish.is_closed() {
                return None;
            }
            if let Ok(next) = self.connect(&self.config.upgrade()?).await {
                return Some(next);
            }
            tokio::select! {
                () = sleep(delay) => {}
                () = publish.closed() => return None,
            }
            delay = (delay * 2).min(Duration::from_secs(1));
        }
    }

    async fn monitor(
        self,
        mut association: Association,
        publish: watch::Sender<Option<Arc<Link>>>,
        reconnect: Arc<Notify>,
    ) {
        loop {
            tokio::select! {
                () = association.closed() => {}
                () = reconnect.notified() => {}
                () = publish.closed() => return,
            }
            publish.send_replace(None);
            drop(association);
            let Some(next) = self.retry(&publish).await else {
                return;
            };
            association = next;
            publish.send_replace(Some(Arc::clone(&association.link)));
        }
    }
}

pub(super) struct Relay {
    current: watch::Receiver<Option<Arc<Link>>>,
    reconnect: Arc<Notify>,
    monitor: JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}

impl Relay {
    pub(super) async fn open(
        dialer: &str,
        endpoint: Destination,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Self> {
        let (address, association) = match endpoint {
            Destination::Connected(address) => (
                Some(address),
                Association::connected(dialer, address, config, resolver).await?,
            ),
            Destination::Shared(selection) => (
                None,
                Association::shared(selection, config, resolver).await?,
            ),
        };
        let (publish, current) = watch::channel(Some(Arc::clone(&association.link)));
        let reconnect = Arc::new(Notify::new());
        let redial = Redial {
            config: Arc::downgrade(config),
            resolver: resolver.map(Arc::downgrade),
            dialer: dialer.to_owned(),
            address,
        };
        let monitor = tokio::spawn(crate::tunnel::inherit_dialer_path(redial.monitor(
            association,
            publish,
            Arc::clone(&reconnect),
        )));
        Ok(Self {
            current,
            reconnect,
            monitor,
        })
    }

    async fn active(rx: &mut watch::Receiver<Option<Arc<Link>>>) -> io::Result<Arc<Link>> {
        rx.wait_for(Option::is_some)
            .await
            .map_err(|_| io::ErrorKind::ConnectionAborted.into())
            .map(|link| Arc::clone(link.as_ref().unwrap()))
    }

    pub(super) async fn send(&self, packet: &[u8], payload_len: usize) -> io::Result<()> {
        let link = Self::active(&mut self.current.clone()).await?;
        if link.datagrams.send(packet).await.is_err() {
            self.reconnect.notify_one();
            return Ok(());
        }
        if let Some(guard) = &link.guard {
            guard.uploaded(payload_len);
        }
        Ok(())
    }

    pub(super) async fn recv(&self, frame: &mut [u8]) -> io::Result<usize> {
        self.read(frame, true).await.map(|(size, _)| size)
    }

    pub(super) async fn recv_from<'a>(
        &self,
        frame: &'a mut [u8],
    ) -> io::Result<Option<(SocketAddr, &'a [u8])>> {
        let (size, link) = self.read(frame, false).await?;
        let decoded = frame[..size]
            .strip_prefix(&[0, 0, 0])
            .and_then(crate::outbound::shadowsocks::decode_datagram);
        if let (Some(guard), Some((_, packet))) = (&link.guard, decoded) {
            guard.downloaded(packet.len());
        }
        Ok(decoded)
    }

    async fn read(&self, frame: &mut [u8], any_source: bool) -> io::Result<(usize, Arc<Link>)> {
        let mut current = self.current.clone();
        loop {
            let link = Self::active(&mut current).await?;
            tokio::select! {
                biased;
                changed = current.changed() => {
                    changed.map_err(|_| io::ErrorKind::ConnectionAborted)?;
                }
                received = async {
                    if any_source {
                        link.datagrams.recv_any_source(frame).await
                    } else {
                        link.datagrams.recv(frame).await
                    }
                } => {
                    match received {
                        Ok(size) => return Ok((size, link)),
                        Err(_) => {
                            self.reconnect.notify_one();
                            current
                                .changed()
                                .await
                                .map_err(|_| io::ErrorKind::ConnectionAborted)?;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::socks5::direct_datagrams;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    async fn local_link(peer: &UdpSocket) -> Arc<Link> {
        let association = direct_datagrams(peer.local_addr().unwrap(), &Default::default())
            .await
            .unwrap();
        Arc::new(Link {
            datagrams: association.datagrams,
            guard: None,
        })
    }

    #[tokio::test]
    async fn pending_receive_and_send_follow_replacement() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = local_link(&peer).await;
        let old = Arc::downgrade(&first);
        let (publish, current) = watch::channel(Some(first));
        let relay = Relay {
            current,
            reconnect: Arc::new(Notify::new()),
            monitor: tokio::spawn(std::future::pending()),
        };
        let mut data = [0; 8];
        let mut receive = std::pin::pin!(relay.recv(&mut data));
        assert!(futures_util::poll!(receive.as_mut()).is_pending());
        publish.send_replace(None);
        assert!(futures_util::poll!(receive.as_mut()).is_pending());
        assert!(old.upgrade().is_none());
        let mut send = std::pin::pin!(relay.send(b"echo", 4));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        publish.send_replace(Some(local_link(&peer).await));
        timeout(Duration::from_secs(2), async {
            send.await.unwrap();
            let mut packet = [0; 8];
            let (size, source) = peer.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..size], b"echo");
            peer.send_to(&packet[..size], source).await.unwrap();
            assert_eq!(receive.await.unwrap(), 4);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_redial_releases_waiters() {
        let (publish, current) = watch::channel(None);
        let relay = Relay {
            current,
            reconnect: Arc::new(Notify::new()),
            monitor: tokio::spawn(std::future::pending()),
        };
        drop(publish);
        assert_eq!(
            relay.send(b"x", 1).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            relay.recv(&mut [0; 8]).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }
}
