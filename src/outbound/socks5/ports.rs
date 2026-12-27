//! 同一个远端 IP 的多个目标端口共用一条报文路径。
//! 前置代理地址和外层 SOCKS5 头不随目标端口改变。

use std::{io, net::SocketAddr};

use super::{RelayHeaders, Socks5Relay};

impl Socks5Relay {
    pub(in crate::outbound) fn set_target_port(&mut self, port: u16) {
        let (headers, target) = match self {
            Self::Socket(path) => (&mut path.headers, path.relay.as_mut()),
            Self::Proxy(path) => (&mut path.headers, Some(&mut path.relay)),
        };
        if let Some(last) = headers.prefix.last_chunk_mut::<2>() {
            *last = port.to_be_bytes();
        } else if let Some(address) = target {
            address.set_port(port);
        }
    }

    pub(in crate::outbound) async fn receive_on_ports(
        &mut self,
        buffer: &mut Vec<u8>,
        allowed: impl Fn(u16) -> bool,
    ) -> io::Result<Vec<u8>> {
        loop {
            match self {
                Self::Socket(path) => {
                    if buffer.is_empty() {
                        buffer.resize(usize::from(u16::MAX), 0);
                    }
                    let size = if let Some(target) = path.relay {
                        let (size, source) = path.socket.recv_from(buffer).await?;
                        if !matches_target(source, target, &allowed) {
                            continue;
                        }
                        size
                    } else {
                        // 套接字已连接最外层中继，内核会检查其地址和端口。
                        path.socket.recv(buffer).await?
                    };
                    if let Some(data) = path.headers.strip_on_ports(&buffer[..size], &allowed) {
                        return Ok(data.to_vec());
                    }
                }
                Self::Proxy(path) => {
                    let (source, mut frame) = Box::pin(path.proxy.receive()).await?;
                    let accepted = if path.headers.prefix.is_empty() {
                        matches_target(source, path.relay, &allowed)
                    } else {
                        source == path.relay
                    };
                    if !accepted {
                        continue;
                    }
                    if let Some(data) = path.headers.strip_on_ports(&frame, &allowed) {
                        let offset = frame.len() - data.len();
                        if offset > 0 {
                            frame.drain(..offset);
                        }
                        return Ok(frame);
                    }
                }
            }
        }
    }
}

fn matches_target(source: SocketAddr, target: SocketAddr, allowed: impl Fn(u16) -> bool) -> bool {
    source.ip() == target.ip() && allowed(source.port())
}

impl RelayHeaders {
    fn strip_on_ports<'a>(
        &self,
        packet: &'a [u8],
        allowed: impl Fn(u16) -> bool,
    ) -> Option<&'a [u8]> {
        if self.prefix.is_empty() {
            return self.strip_connected(packet);
        }
        let (prefix, _) = self.prefix.split_last_chunk::<2>()?;
        let (port, body) = packet.strip_prefix(prefix)?.split_first_chunk::<2>()?;
        if !allowed(u16::from_be_bytes(*port)) {
            return None;
        }
        self.downloaded(packet.len());
        Some(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::socks5::Socks5Datagrams;
    use tokio::net::UdpSocket;

    fn allowed(port: u16) -> bool {
        matches!(port, 443 | 8443)
    }

    #[test]
    fn only_the_last_port_can_change() {
        let mut headers = RelayHeaders::default();
        headers
            .prefix
            .extend_from_slice(&[0, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38]);
        headers.outer_header_len = headers.prefix.len();
        headers.prefix.extend_from_slice(&[0, 0, 0, 4]);
        headers
            .prefix
            .extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        headers.prefix.extend_from_slice(&443_u16.to_be_bytes());
        let mut frame = headers.frame(b"reply").into_owned();
        let offset = headers.prefix.len() - 2;
        frame[offset..offset + 2].copy_from_slice(&8443_u16.to_be_bytes());
        assert_eq!(headers.strip_on_ports(&frame, allowed), Some(&b"reply"[..]));
        for end in 0..headers.prefix.len() {
            assert!(headers.strip_on_ports(&frame[..end], allowed).is_none());
        }
        for index in 0..offset {
            frame[index] ^= 1;
            assert!(headers.strip_on_ports(&frame, allowed).is_none());
            frame[index] ^= 1;
        }
        frame[offset..offset + 2].copy_from_slice(&53_u16.to_be_bytes());
        assert!(headers.strip_on_ports(&frame, allowed).is_none());
    }

    #[tokio::test]
    async fn changing_a_nested_target_preserves_the_relay_and_outer_header() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(relay.local_addr().unwrap()).await.unwrap();
        let outer = [0, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38];
        let inner = [0, 0, 0, 1, 127, 0, 0, 2];
        let frame = |port: u16| [outer.as_slice(), &inner, &port.to_be_bytes()].concat();
        let mut path = Socks5Relay::Socket(Socks5Datagrams {
            socket,
            relay: None,
            headers: RelayHeaders {
                prefix: frame(443),
                outer_header_len: outer.len(),
                ..RelayHeaders::default()
            },
        });
        let exchange = async {
            let mut buffer = [0; 64];
            for port in [8443, 443] {
                path.set_target_port(port);
                path.send(b"").await.unwrap();
                let (size, source) = relay.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..size], frame(port));
                // 切换后的首个回包来自上一个端口，目标地址及外层中继仍须匹配。
                let previous = if port == 443 { 8443 } else { 443 };
                relay.send_to(&frame(previous), source).await.unwrap();
                assert!(
                    path.receive_on_ports(&mut Vec::new(), allowed)
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), exchange)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn keeps_source_and_accepts_delayed_reply_from_previous_target() {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = first.local_addr().unwrap();
        let b = second.local_addr().unwrap();
        let mut path = Socks5Relay::Socket(Socks5Datagrams {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            relay: Some(a),
            headers: RelayHeaders::default(),
        });
        let ports = |p| p == a.port() || p == b.port();
        assert!(!matches_target(
            SocketAddr::from(([127, 0, 0, 2], a.port())),
            a,
            ports
        ));
        let exchange = async {
            let mut buf = [0; 32];
            path.send(b"one").await.unwrap();
            let (_, source) = first.recv_from(&mut buf).await.unwrap();
            path.set_target_port(b.port());
            path.send(b"two").await.unwrap();
            assert_eq!(second.recv_from(&mut buf).await.unwrap().1, source);
            other.send_to(b"ignore", source).await.unwrap();
            first.send_to(b"late", source).await.unwrap();
            let mut scratch = Vec::new();
            assert_eq!(
                path.receive_on_ports(&mut scratch, ports).await.unwrap(),
                b"late"
            );
            second.send_to(b"new", source).await.unwrap();
            assert_eq!(
                path.receive_on_ports(&mut scratch, ports).await.unwrap(),
                b"new"
            );
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), exchange)
            .await
            .unwrap();
    }
}
