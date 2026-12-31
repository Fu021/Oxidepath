use std::{io, net::SocketAddr};

use ipnet::IpNet;
use tokio::sync::mpsc;
use tokio_smoltcp::{BufferSize, UdpSocket, device::Packet};

use super::ip_tcp::{self, Algorithm, TcpStream};

mod smoltcp;

const QUEUE_SIZE: usize = 128;

/// Room for what the tunnel delivers while the TCP engine waits for its turn.
#[derive(Clone, Copy)]
pub(crate) enum InputQueue {
    Standard,
    /// One UDP read can release many datagrams at once.
    Gro,
}

/// TCP and UDP on one address of a tunnel.
pub(crate) struct Net {
    tcp: ip_tcp::Net,
    udp: tokio_smoltcp::Net,
}

impl Net {
    pub(crate) async fn tcp_connect(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.tcp.connect(address).await
    }

    pub(crate) async fn udp_bind(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        self.udp.udp_bind(address).await
    }
}

pub(crate) async fn stack(
    local: IpNet,
    mtu: usize,
    congestion: Algorithm,
    buffers: BufferSize,
    queue: InputQueue,
) -> io::Result<(Net, mpsc::Sender<Packet>, mpsc::Receiver<Packet>)> {
    // Tokio allocates channel blocks on demand.
    let (input, incoming) = mpsc::channel(match queue {
        InputQueue::Standard => 1024,
        InputQueue::Gro => 4096,
    });
    let (others, receive) = mpsc::channel(QUEUE_SIZE);
    let (send, outgoing) = mpsc::channel(QUEUE_SIZE);
    let output = send.clone();
    let udp = smoltcp::start(local, mtu, buffers, receive, send).await?;
    let tcp = ip_tcp::Net::start(local.addr(), mtu, congestion, incoming, others, output);
    Ok((Net { tcp, udp }, input, outgoing))
}

#[cfg(test)]
mod tests {
    use super::{InputQueue, stack};
    use futures_util::FutureExt;
    use std::{pin::pin, time::Duration};
    use tokio::time::timeout;
    use tokio_smoltcp::smoltcp::wire::{Ipv4Packet, TcpPacket};

    #[tokio::test]
    async fn gro_bursts_only_use_the_larger_queue_on_opted_in_stacks() {
        for (queue, capacity) in [(InputQueue::Standard, 1024), (InputQueue::Gro, 4096)] {
            let (_net, input, _output) = stack(
                "10.88.0.2/32".parse().unwrap(),
                1280,
                Default::default(),
                Default::default(),
                queue,
            )
            .await
            .unwrap();
            // On this single-threaded reactor the stack only drains the queue after yielding.
            for _ in 0..capacity {
                input.try_send(Vec::new()).unwrap();
            }
            assert!(matches!(
                input.try_send(Vec::new()),
                Err(tokio::sync::mpsc::error::TrySendError::Full(_))
            ));
        }
    }

    #[tokio::test]
    async fn full_device_batch_preserves_the_next_udp_packet() {
        use tokio_smoltcp::{BufferSize, smoltcp::wire::IpProtocol};

        let buffers = BufferSize {
            udp_rx_meta_size: super::QUEUE_SIZE,
            ..Default::default()
        };
        let (net, input, _output) = stack(
            "10.88.0.2/32".parse().unwrap(),
            1380,
            Default::default(),
            buffers,
            InputQueue::Standard,
        )
        .await
        .unwrap();
        let socket = net
            .udp_bind("10.88.0.2:2345".parse().unwrap())
            .await
            .unwrap();
        // Queue the entire burst before yielding to the single-threaded reactor.
        let mut bytes = vec![0; 29];
        let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
        ip.set_version(4);
        ip.set_header_len(20);
        ip.set_total_len(29);
        ip.set_hop_limit(64);
        ip.set_next_header(IpProtocol::Udp);
        ip.set_src_addr("10.88.0.1".parse().unwrap());
        ip.set_dst_addr("10.88.0.2".parse().unwrap());
        ip.fill_checksum();
        bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&2345u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&9u16.to_be_bytes());
        for index in 0..super::QUEUE_SIZE {
            bytes[28] = index as u8;
            input.try_send(bytes.clone()).unwrap();
        }
        for index in 0..super::QUEUE_SIZE {
            let mut data = [0];
            let (n, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!((n, data[0]), (1, index as u8));
        }
    }

    #[tokio::test]
    async fn first_connect_waits_for_reactor_and_emits_syn_without_input() {
        let mut startup = pin!(stack(
            "10.88.0.2/32".parse().unwrap(),
            1380,
            Default::default(),
            Default::default(),
            InputQueue::Standard,
        ));
        // On a single-thread runtime the spawned reactor has not run yet.
        assert!(startup.as_mut().now_or_never().is_none());
        let (net, _input, mut output) = timeout(Duration::from_secs(1), startup)
            .await
            .unwrap()
            .unwrap();
        let mut connect = pin!(net.tcp_connect("10.88.0.1:8080".parse().unwrap()));
        assert!(connect.as_mut().now_or_never().is_none());
        let packet = timeout(Duration::from_secs(1), output.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = Ipv4Packet::new_checked(packet.as_slice()).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn());
        assert_eq!(tcp.dst_port(), 8080);
    }
}
