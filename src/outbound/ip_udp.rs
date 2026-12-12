//! One UDP port space per userspace tunnel, including tunnel DNS.
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

use rand::Rng;
use tokio_smoltcp::UdpSocket;

use super::ip_dns::Stack;

// Each family has its own smoltcp Net. Its automatic port counter neither
// coordinates with the other Net nor skips ports explicitly bound by us.
#[derive(Clone)]
pub(super) struct UdpPorts {
    first: u16,
    used: Arc<Mutex<HashSet<u16>>>,
}

pub(super) struct UdpPort {
    pool: UdpPorts,
    number: u16,
}

impl UdpPorts {
    pub(super) fn new(first: u16) -> Self {
        Self {
            first,
            used: Arc::default(),
        }
    }

    pub(super) fn reserve(&self) -> io::Result<UdpPort> {
        self.reserve_from(rand::rng().random_range(self.first..=u16::MAX))
    }

    fn reserve_from(&self, start: u16) -> io::Result<UdpPort> {
        let mut used = self.used.lock().unwrap();
        let number = (start..=u16::MAX)
            .chain(self.first..start)
            .find(|port| used.insert(*port))
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        Ok(UdpPort {
            pool: self.clone(),
            number,
        })
    }
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        self.pool.used.lock().unwrap().remove(&self.number);
    }
}

impl UdpPort {
    pub(super) async fn bind(&self, stack: &Stack) -> io::Result<UdpSocket> {
        stack
            .net
            .udp_bind(SocketAddr::new(stack.address, self.number))
            .await
    }
}

pub(super) struct UdpSockets {
    ipv4: Option<UdpSocket>,
    ipv6: Option<UdpSocket>,
    // Release the port only after both socket handles have been dropped.
    _port: UdpPort,
}

impl UdpSockets {
    pub(super) async fn bind(ipv4: Option<&Stack>, ipv6: Option<&Stack>) -> io::Result<Self> {
        let stack = ipv4.or(ipv6).ok_or(io::ErrorKind::AddrNotAvailable)?;
        let port = stack.udp_ports.reserve()?;
        let ipv4 = match ipv4 {
            Some(stack) => Some(port.bind(stack).await?),
            None => None,
        };
        let ipv6 = match ipv6 {
            Some(stack) => Some(port.bind(stack).await?),
            None => None,
        };
        Ok(Self {
            ipv4,
            ipv6,
            _port: port,
        })
    }

    pub(super) fn socket(&self, ip: IpAddr) -> Option<&UdpSocket> {
        if ip.is_ipv4() {
            self.ipv4.as_ref()
        } else {
            self.ipv6.as_ref()
        }
    }

    pub(super) async fn receive(&self) -> io::Result<(SocketAddr, Vec<u8>)> {
        async fn receive(socket: Option<&UdpSocket>) -> io::Result<(SocketAddr, Vec<u8>)> {
            let Some(socket) = socket else {
                return std::future::pending().await;
            };
            let mut packet = vec![0; usize::from(u16::MAX)];
            let (length, address) = socket.recv_from(&mut packet).await?;
            packet.truncate(length);
            Ok((address, packet))
        }
        tokio::select! {
            packet = receive(self.ipv4.as_ref()) => packet,
            packet = receive(self.ipv6.as_ref()) => packet,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_reservations_wrap_skip_live_ports_and_release_on_drop() {
        const FIRST_DYNAMIC: u16 = 49152;
        let pool = UdpPorts::new(FIRST_DYNAMIC);
        let other_family = pool.clone();
        let first = pool.reserve_from(u16::MAX).unwrap();
        let second = other_family.reserve_from(u16::MAX).unwrap();
        assert_eq!(first.number, u16::MAX);
        assert_eq!(second.number, FIRST_DYNAMIC);
        drop(first);
        assert_eq!(pool.reserve_from(u16::MAX).unwrap().number, u16::MAX);
        assert_eq!(
            pool.reserve_from(FIRST_DYNAMIC).unwrap().number,
            FIRST_DYNAMIC + 1
        );
    }

    #[test]
    fn exhaustion_does_not_allocate_outside_the_configured_range() {
        let pool = UdpPorts::new(u16::MAX);
        let only = pool.reserve().unwrap();
        assert!(matches!(pool.reserve(), Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable));
        drop(only);
        assert_eq!(pool.reserve().unwrap().number, u16::MAX);
    }
}
