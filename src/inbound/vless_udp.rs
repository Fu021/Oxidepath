use std::{io, net::SocketAddr, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    sync::mpsc,
};

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target,
        statistics::Manager,
        vless::{decode_packet_address, encode_packet_address},
    },
};

use super::{
    Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
};

pub(super) enum Request {
    Fixed(Target),
    PacketAddr,
}

pub(super) async fn relay(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    request: Request,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    (inbound_type, user): (&'static str, &str),
) -> io::Result<()> {
    let (mut reader, writer) = split(stream);
    let (sender, receiver) = mpsc::channel(16);
    let reply = Reply {
        writer,
        packet_address: matches!(&request, Request::PacketAddr),
    };
    let receive = async {
        let fixed = match request {
            Request::Fixed(target) => Some(target),
            Request::PacketAddr => None,
        };
        loop {
            let mut payload = read_packet(&mut reader).await?;
            let target = match &fixed {
                Some(target) => target.clone(),
                None => {
                    let (address, offset) = decode_packet_address(&payload)?;
                    payload.drain(..offset);
                    Target {
                        host: address.ip().to_string(),
                        port: address.port(),
                    }
                }
            };
            if sender.send(Packet { target, payload }).await.is_err() {
                return Ok(());
            }
        }
    };
    tokio::select! {
        result = receive => result,
        _ = run_session(receiver, reply, snapshot, peer, manager, (inbound_type, user)) => Ok(()),
    }
}

async fn read_packet(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = usize::from(reader.read_u16().await?);
    let mut packet = vec![0; length];
    reader.read_exact(&mut packet).await?;
    Ok(packet)
}

struct Reply<Writer> {
    writer: Writer,
    packet_address: bool,
}

impl<Writer: AsyncWrite + Unpin + Send> DatagramReply for Reply<Writer> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        buffer.clear();
        buffer.extend_from_slice(&[0, 0]);
        if self.packet_address {
            encode_packet_address(source, buffer);
        }
        let Ok(length) = u16::try_from(buffer.len() - 2 + payload.len()) else {
            return;
        };
        buffer[..2].copy_from_slice(&length.to_be_bytes());
        buffer.extend_from_slice(payload);
        if self.writer.write_all(buffer).await.is_ok() {
            let _ = self.writer.flush().await;
        }
    }
}
