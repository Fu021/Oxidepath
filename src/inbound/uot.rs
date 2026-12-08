use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    sync::mpsc,
    time::timeout,
};

use crate::{
    runtime::Snapshot,
    tunnel::{Target, statistics::Manager},
};

use super::{
    HANDSHAKE_TIMEOUT, Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tcp::read_socks_target,
};

const SESSION_QUEUE: usize = 128;

pub(super) async fn dispatch<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    client: S,
    target: Target,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    identity: (&'static str, &str),
) -> io::Result<()> {
    if target.host.eq_ignore_ascii_case("sp.udp-over-tcp.arpa") {
        return relay(client, false, peer, snapshot, manager, identity).await;
    }
    if target.host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa") {
        return relay(client, true, peer, snapshot, manager, identity).await;
    }
    peer.relay_framed(client, target, snapshot, manager, identity)
        .await
}

struct UotReply<W> {
    writer: W,
    is_connect: bool,
}

impl<W: AsyncWrite + Unpin + Send> DatagramReply for UotReply<W> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let Ok(length) = u16::try_from(payload.len()) else {
            return;
        };
        buffer.clear();
        if !self.is_connect {
            match source.ip().to_canonical() {
                IpAddr::V4(ip) => {
                    buffer.push(0);
                    buffer.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    buffer.push(1);
                    buffer.extend_from_slice(&ip.octets());
                }
            }
            buffer.extend_from_slice(&source.port().to_be_bytes());
        }
        buffer.extend_from_slice(&length.to_be_bytes());
        buffer.extend_from_slice(payload);
        if self.writer.write_all(buffer).await.is_ok() {
            let _ = self.writer.flush().await;
        }
    }
}

async fn read_uot_target<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Target>> {
    let mut kind = [0u8; 1];
    if reader.read(&mut kind).await? == 0 {
        return Ok(None);
    }
    let host = match kind[0] {
        0 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        1 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            IpAddr::from(octets).to_canonical().to_string()
        }
        2 => {
            let length = usize::from(reader.read_u8().await?);
            let mut domain = vec![0u8; length];
            reader.read_exact(&mut domain).await?;
            String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UoT domain address")
            })?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UoT address type",
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Some(Target { host, port }))
}

async fn relay<S: AsyncRead + AsyncWrite + Unpin + Send>(
    client: S,
    is_v2: bool,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    identity: (&'static str, &str),
) -> io::Result<()> {
    let (mut reader, writer) = split(client);
    let (is_connect, connect_target) = if is_v2 {
        timeout(HANDSHAKE_TIMEOUT, async {
            let is_connect = reader.read_u8().await? != 0;
            let address_type = reader.read_u8().await?;
            let target = read_socks_target(&mut reader, address_type).await?;
            Ok::<_, io::Error>((is_connect, Some(target)))
        })
        .await??
    } else {
        (false, None)
    };
    let (sender, receiver) = mpsc::channel(SESSION_QUEUE);
    let read_packets = async move {
        loop {
            let target = if is_connect {
                let mut len_buf = [0u8; 2];
                let first = reader.read(&mut len_buf[..1]).await?;
                if first == 0 {
                    break;
                }
                reader.read_exact(&mut len_buf[1..]).await?;
                let length = usize::from(u16::from_be_bytes(len_buf));
                let mut payload = vec![0u8; length];
                reader.read_exact(&mut payload).await?;
                let target = connect_target.clone().unwrap();
                if sender.send(Packet { target, payload }).await.is_err() {
                    break;
                }
                continue;
            } else {
                let Some(target) = read_uot_target(&mut reader).await? else {
                    break;
                };
                target
            };
            let length = usize::from(reader.read_u16().await?);
            let mut payload = vec![0u8; length];
            reader.read_exact(&mut payload).await?;
            if sender.send(Packet { target, payload }).await.is_err() {
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    let reply = UotReply { writer, is_connect };
    tokio::select! {
        result = read_packets => result,
        _ = run_session(receiver, reply, snapshot, peer, manager, identity) => Ok(()),
    }
}
