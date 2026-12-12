//! Reliable OpenVPN control messages over UDP or a length-prefixed TCP stream.
use std::{collections::BTreeMap, io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, interval_at, sleep_until},
};
use tokio_util::bytes::{Buf, BytesMut};

use super::{
    BoxedProxyStream, DatagramTransport, Settings,
    crypto::ControlKeys,
    data::{Data, PING},
    invalid,
};
use crate::outbound::ip_session::{IpPacketReceiver, IpPacketSender, deliver};

pub(super) enum Link {
    Tcp(BoxedProxyStream, BytesMut),
    Udp(DatagramTransport, Vec<u8>),
}

impl Link {
    pub(super) fn tcp(stream: BoxedProxyStream) -> Self {
        Self::Tcp(stream, BytesMut::new())
    }
    pub(super) fn udp(socket: DatagramTransport) -> Self {
        Self::Udp(socket, vec![0; 65535])
    }

    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(stream, _) => {
                let len = u16::try_from(bytes.len()).map_err(invalid)?;
                let message = [&len.to_be_bytes()[..], bytes].concat();
                stream.write_all(&message).await?;
                stream.flush().await
            }
            Self::Udp(socket, _) => socket.send(bytes).await,
        }
    }

    // Keep partial TCP reads across cancellation by the packet/timer select loop.
    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Tcp(stream, buf) => loop {
                if buf.len() >= 2 {
                    let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    if buf.len() >= n + 2 {
                        buf.advance(2);
                        return Ok(buf.split_to(n).to_vec());
                    }
                }
                if stream.read_buf(buf).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            },
            Self::Udp(socket, buf) => {
                let n = socket.recv(buf).await?;
                Ok(buf[..n].to_vec())
            }
        }
    }
}

pub(super) struct Control {
    link: Link,
    keys: ControlKeys,
    pub local: [u8; 8],
    pub remote: [u8; 8],
    reset: u8,
    sent: u32,
    received: u32,
    pending: BTreeMap<u32, (u8, Vec<u8>)>,
    buffered: BTreeMap<u32, (u8, Vec<u8>)>,
    retry: Instant,
    ping: Duration,
    restart: Duration,
}

impl Control {
    pub(super) fn new(link: Link, settings: &Settings) -> Self {
        Self {
            link,
            keys: ControlKeys::new(settings.protection.clone()),
            reset: if settings
                .protection
                .as_ref()
                .is_some_and(|p| !p.wrapped.is_empty())
            {
                10
            } else {
                7
            },
            local: rand::random(),
            remote: [0; 8],
            sent: 0,
            received: 0,
            pending: BTreeMap::new(),
            buffered: BTreeMap::new(),
            retry: Instant::now() + Duration::from_secs(1),
            ping: settings.ping,
            restart: settings.restart,
        }
    }

    async fn write(&mut self, opcode: u8, body: &[u8]) -> io::Result<()> {
        let mut header = [0; 9];
        header[0] = opcode << 3;
        header[1..].copy_from_slice(&self.local);
        let packet = self.keys.encode(&header, body)?;
        self.link.send(&packet).await
    }

    async fn reliable(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let id = self.sent;
        self.sent = id
            .checked_add(1)
            .ok_or_else(|| invalid("OpenVPN message limit"))?;
        let body = [&[0u8][..], &id.to_be_bytes(), data].concat();
        self.write(opcode, &body).await?;
        if self.pending.len() >= 1024 {
            return Err(invalid("too many unacknowledged OpenVPN messages"));
        }
        self.pending.insert(id, (opcode, body));
        Ok(())
    }

    async fn receive_control(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() < 10 || packet[0] & 7 != 0 {
            return Ok(());
        }
        let opcode = packet[0] >> 3;
        if !matches!(opcode, 2 | 4 | 5 | 8) {
            return Ok(());
        }
        let Some(body) = self.keys.decode(packet) else {
            return Ok(());
        };
        let Some(&count) = body.first() else {
            return Ok(());
        };
        let end = 1 + 4 * usize::from(count);
        let offset = end + if count == 0 { 0 } else { 8 };
        if body.len() < offset || (count != 0 && body[end..offset] != self.local) {
            return Ok(());
        }
        if self.received == 0 && !matches!(opcode, 2 | 8) {
            return Ok(());
        }
        if self.received != 0 && packet[1..9] != self.remote {
            return Ok(());
        }
        for ack in body[1..end].chunks_exact(4) {
            self.pending
                .remove(&u32::from_be_bytes(ack.try_into().unwrap()));
        }
        if opcode == 5 || body.len() < offset + 4 {
            return Ok(());
        }
        let id = u32::from_be_bytes(body[offset..offset + 4].try_into().unwrap());
        if id >= self.received.saturating_add(12) {
            return Ok(());
        }
        if self.received == 0 {
            if id != 0 {
                return Ok(());
            }
            self.remote.copy_from_slice(&packet[1..9]);
        }
        let ack = [&[1u8][..], &id.to_be_bytes(), &self.remote].concat();
        self.write(5, &ack).await?;
        if id >= self.received {
            self.buffered
                .entry(id)
                .or_insert_with(|| (opcode, body[offset + 4..].to_vec()));
        }
        Ok(())
    }

    async fn next(&mut self) -> io::Result<(u8, Vec<u8>)> {
        loop {
            if let Some(message) = self.buffered.remove(&self.received) {
                self.received += 1;
                return Ok(message);
            }
            let udp = matches!(self.link, Link::Udp(..));
            tokio::select! {
                frame=self.link.recv()=>self.receive_control(&frame?).await?,
                ()=sleep_until(self.retry), if udp =>{
                    self.retry=Instant::now()+Duration::from_secs(1);
                    for (op,body) in self.pending.values().cloned().collect::<Vec<_>>() {
                        self.write(op,&body).await?;
                    }
                }
            }
        }
    }

    pub(super) async fn reset(&mut self) -> io::Result<()> {
        self.reliable(self.reset, &[]).await?;
        if self.next().await?.0 != 8 {
            return Err(invalid("unsupported OpenVPN reset"));
        }
        Ok(())
    }

    pub(super) async fn write_tls(&mut self, bytes: &[u8]) -> io::Result<()> {
        for piece in bytes.chunks(1100) {
            self.reliable(4, piece).await?
        }
        Ok(())
    }

    pub(super) async fn read_tls(&mut self) -> io::Result<Vec<u8>> {
        let (opcode, bytes) = self.next().await?;
        if opcode != 4 {
            return Err(invalid("unexpected OpenVPN reset"));
        }
        Ok(bytes)
    }

    pub(super) async fn transfer(
        mut self,
        mut data: Data,
        inputs: Vec<IpPacketSender>,
        mut packets: IpPacketReceiver,
    ) -> io::Result<()> {
        let mut last_send = Instant::now();
        let mut last_recv = last_send;
        let timer = |period: Duration| {
            let period = if period.is_zero() {
                Duration::from_secs(1)
            } else {
                period
            };
            interval_at(Instant::now() + period, period)
        };
        let mut ping = timer(self.ping);
        let mut restart = timer(self.restart);
        loop {
            tokio::select! {
                outgoing=packets.recv()=>{
                    let Some(packet)=outgoing else {return Ok(())};
                    self.link.send(&data.seal(&packet)?).await?;
                    last_send=Instant::now();
                }
                frame=self.link.recv()=>{
                    let frame=frame?;
                    if matches!(frame.first().map(|b|b>>3),Some(6|9)) {
                        if let Some(ip)=data.open(&frame) {
                            last_recv=Instant::now();
                            if ip!=PING {deliver(&inputs,ip)}
                        }
                    } else {
                        self.receive_control(&frame).await?;
                        while self.buffered.remove(&self.received).is_some() {self.received+=1;}
                    }
                }
                _=ping.tick(), if !self.ping.is_zero()=>{
                    if last_send.elapsed()>=self.ping {
                        self.link.send(&data.seal(PING)?).await?;
                        last_send=Instant::now();
                    }
                }
                _=restart.tick(), if !self.restart.is_zero()=>{
                    if last_recv.elapsed()>=self.restart {return Err(io::ErrorKind::TimedOut.into())}
                }
            }
        }
    }
}
