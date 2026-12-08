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
        vless::{decode_packet_address, encode_ip, encode_packet_address, read_target},
    },
};

use super::{
    Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
};

pub(super) enum Request {
    Fixed(Target),
    PacketAddr,
    Xudp,
}

#[derive(Clone, Copy)]
enum Encoding {
    Fixed,
    PacketAddr,
    Xudp,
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
    let encoding = match request {
        Request::Fixed(_) => Encoding::Fixed,
        Request::PacketAddr => Encoding::PacketAddr,
        Request::Xudp => Encoding::Xudp,
    };
    let reply = Reply { writer, encoding };
    let receive = async {
        let fixed = match request {
            Request::Fixed(target) => Some(target),
            Request::PacketAddr => None,
            Request::Xudp => return receive_xudp(&mut reader, sender).await,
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

async fn receive_xudp(
    reader: &mut (impl AsyncRead + Unpin),
    sender: mpsc::Sender<Packet>,
) -> io::Result<()> {
    let mut destination = None;
    loop {
        let header = read_packet(reader).await?;
        let [0, 0, status, flags, fields @ ..] = header.as_slice() else {
            return Err(invalid("unsupported VLESS mux session"));
        };
        if *status == 3 || flags & 2 != 0 {
            return Ok(());
        }
        let target = match (*status, fields) {
            (1 | 2, [2, address @ ..]) => {
                let mut address = address;
                let target = read_target(&mut address).await?;
                if *status == 1 {
                    destination = Some(target.clone());
                }
                Some(target)
            }
            (2, []) => destination.clone(),
            (4, _) => None,
            _ => return Err(invalid("unsupported VLESS mux command")),
        };
        if flags & 1 != 0 {
            let payload = read_packet(reader).await?;
            if let Some(target) = target
                && !payload.is_empty()
                && sender.send(Packet { target, payload }).await.is_err()
            {
                return Ok(());
            }
        }
    }
}

struct Reply<Writer> {
    writer: Writer,
    encoding: Encoding,
}

impl<Writer: AsyncWrite + Unpin + Send> DatagramReply for Reply<Writer> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        buffer.clear();
        buffer.extend_from_slice(&[0, 0]);
        let (offset, length) = match self.encoding {
            Encoding::Fixed => (0, payload.len()),
            Encoding::PacketAddr => {
                encode_packet_address(source, buffer);
                (0, buffer.len() - 2 + payload.len())
            }
            Encoding::Xudp => {
                buffer.extend_from_slice(&[0, 0, 2, 1, 2]);
                buffer.extend_from_slice(&source.port().to_be_bytes());
                encode_ip(source.ip(), buffer);
                let header_length = (buffer.len() - 2) as u16;
                buffer[..2].copy_from_slice(&header_length.to_be_bytes());
                let offset = buffer.len();
                buffer.extend_from_slice(&[0, 0]);
                (offset, payload.len())
            }
        };
        let Ok(length) = u16::try_from(length) else {
            return;
        };
        buffer[offset..offset + 2].copy_from_slice(&length.to_be_bytes());
        buffer.extend_from_slice(payload);
        if self.writer.write_all(buffer).await.is_ok() {
            let _ = self.writer.flush().await;
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
