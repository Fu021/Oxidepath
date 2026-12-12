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
    exchange::Exchange,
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
    pub key_id: u8,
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
            key_id: 0,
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
        header[0] = opcode << 3 | self.key_id;
        header[1..].copy_from_slice(&self.local);
        let packet = self.keys.encode(&header, body)?;
        self.link.send(&packet).await
    }

    async fn reliable(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let id = self.sent;
        self.sent = id
            .checked_add(1)
            .ok_or_else(|| invalid("OpenVPN message limit"))?;
        let body = if opcode == 3 {
            [
                &[1u8][..],
                &0u32.to_be_bytes(),
                &self.remote,
                &id.to_be_bytes(),
                data,
            ]
            .concat()
        } else {
            [&[0u8][..], &id.to_be_bytes(), data].concat()
        };
        self.write(opcode, &body).await?;
        if self.pending.len() >= 1024 {
            return Err(invalid("too many unacknowledged OpenVPN messages"));
        }
        self.pending.insert(id, (opcode, body));
        Ok(())
    }

    async fn receive_control(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() < 10 || packet[0] & 7 != self.key_id {
            return Ok(());
        }
        let opcode = packet[0] >> 3;
        if !matches!(opcode, 2 | 3 | 4 | 5 | 8) {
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
        if (opcode == 3 && id != 0) || id >= self.received.saturating_add(12) {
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

    async fn retransmit(&mut self) -> io::Result<()> {
        self.retry = Instant::now() + Duration::from_secs(1);
        for (op, body) in self.pending.values().cloned().collect::<Vec<_>>() {
            self.write(op, &body).await?;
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
                frame = self.link.recv() => self.receive_control(&frame?).await?,
                () = sleep_until(self.retry), if udp => self.retransmit().await?,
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

    // A soft reset goes in slot zero of the next reliable message stream.
    // Validate the new epoch before clearing any current-epoch state.
    async fn soft_reset(&mut self, frame: &[u8]) -> io::Result<bool> {
        let next = self.key_id % 7 + 1;
        if frame.len() < 14 || frame[0] != (3 << 3) | next || frame[1..9] != self.remote {
            return Ok(false);
        }
        let Some(body) = self.keys.decode(frame) else {
            return Ok(false);
        };
        let Some(&count) = body.first() else {
            return Ok(false);
        };
        let end = 1 + 4 * usize::from(count);
        let offset = end + if count == 0 { 0 } else { 8 };
        if body.len() < offset + 4
            || (count != 0 && body[end..offset] != self.local)
            || body[offset..offset + 4] != [0; 4]
        {
            return Ok(false);
        }
        self.key_id = next;
        self.sent = 0;
        self.received = 1;
        self.buffered.clear();
        self.pending.clear();
        self.retry = Instant::now() + Duration::from_secs(1);
        self.reliable(3, &[]).await?;
        Ok(true)
    }

    pub(super) async fn transfer(
        mut self,
        data: Data,
        mut exchange: Exchange,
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
        let udp = matches!(self.link, Link::Udp(..));
        let mut keys = Epochs::new(data);
        let mut deadline = Instant::now();
        let mut deferred: Option<Vec<u8>> = None;
        loop {
            let negotiating = !exchange.established();
            let writable = !negotiating || Instant::now() < keys.expiry;
            if !negotiating && let Some(packet) = deferred.take() {
                self.link.send(&keys.sender().seal(&packet)?).await?;
                last_send = Instant::now();
            }
            tokio::select! {
                outgoing = packets.recv(), if writable => {
                    let Some(packet) = outgoing else { return Ok(()) };
                    // The deadline can pass while recv is pending. Keep the first
                    // blocked packet in order and let the stack apply backpressure.
                    if negotiating && Instant::now() >= keys.expiry {
                        deferred = Some(packet);
                        continue;
                    }
                    self.link.send(&keys.sender().seal(&packet)?).await?;
                    last_send = Instant::now();
                }
                frame = self.link.recv() => {
                    let frame = frame?;
                    if matches!(frame.first().map(|b| b >> 3), Some(6 | 9)) {
                        if (!negotiating || Instant::now() < keys.expiry) && let Some(ip) = keys.open(&frame) {
                            last_recv = Instant::now();
                            if ip != PING { deliver(&inputs, ip) }
                        }
                    } else if !negotiating && self.soft_reset(&frame).await? {
                        keys.begin(exchange.transition());
                        deadline = Instant::now() + Duration::from_secs(30);
                        exchange.restart(&mut self).await?;
                    } else {
                        self.receive_control(&frame).await?;
                        while let Some((opcode, packet)) = self.buffered.remove(&self.received) {
                            self.received += 1;
                            if opcode == 4 && let Some(channel) = exchange.advance(&mut self, &packet).await? {
                                keys.install(channel);
                                last_recv = Instant::now();
                                last_send = last_recv;
                            }
                        }
                    }
                }
                () = sleep_until(self.retry), if udp && negotiating => self.retransmit().await?,
                () = sleep_until(deadline), if negotiating => return Err(io::ErrorKind::TimedOut.into()),
                _ = ping.tick(), if !self.ping.is_zero() && writable => {
                    if (!negotiating || Instant::now() < keys.expiry) && last_send.elapsed() >= self.ping {
                        self.link.send(&keys.sender().seal(PING)?).await?;
                        last_send = Instant::now();
                    }
                }
                _ = restart.tick(), if !self.restart.is_zero() => {
                    if last_recv.elapsed() >= self.restart { return Err(io::ErrorKind::TimedOut.into()) }
                }
            }
        }
    }
}

// Keep the previous data channel during a key transition. A successfully
// authenticated packet on the new key is evidence that the server switched.
struct Epochs {
    current: Data,
    old: Option<Data>,
    expiry: Instant,
    promote: Instant,
    active: bool,
}

impl Epochs {
    fn new(current: Data) -> Self {
        let now = Instant::now();
        Self {
            current,
            old: None,
            expiry: now,
            promote: now,
            active: true,
        }
    }

    fn begin(&mut self, window: Duration) {
        self.old = None;
        let now = Instant::now();
        self.expiry = now + window;
        self.promote = self.expiry.min(now + Duration::from_secs(60));
    }

    fn install(&mut self, channel: Data) {
        self.old = Some(std::mem::replace(&mut self.current, channel));
        self.active = false;
    }

    fn sender(&mut self) -> &mut Data {
        if !self.active
            && Instant::now() < self.promote
            && let Some(old) = &mut self.old
        {
            return old;
        }
        &mut self.current
    }

    fn open(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.first()? & 7 == self.current.key_id() {
            let ip = self.current.open(frame)?;
            self.active = true;
            Some(ip)
        } else if Instant::now() < self.expiry {
            self.old.as_mut()?.open(frame)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::openvpn::crypto::Digest;

    fn channel(id: u8, reversed: bool) -> Data {
        let mut material = std::array::from_fn(|n| (n as u8) ^ id);
        if reversed {
            material.rotate_left(128)
        }
        let mut data = Data::new(&material, "AES-128-CBC", Digest::Sha256, 1, false).unwrap();
        data.set_key_id(id);
        data
    }

    #[test]
    fn transition_requires_authenticated_evidence_and_never_reverts() {
        let mut keys = Epochs::new(channel(0, false));
        let mut old = channel(0, true);
        let mut new = channel(1, true);
        keys.begin(Duration::from_secs(5));
        keys.install(channel(1, false));
        let mut fake = old.seal(b"wrong slot").unwrap();
        fake[0] |= 1;
        assert!(keys.open(&fake).is_none());
        assert_eq!(keys.sender().key_id(), 0);
        assert_eq!(keys.open(&new.seal(b"active").unwrap()).unwrap(), b"active");
        assert_eq!(keys.sender().key_id(), 1);
        assert!(keys.open(&old.seal(b"late").unwrap()).is_some());
        assert_eq!(keys.sender().key_id(), 1);
        keys.expiry = Instant::now();
        assert!(keys.open(&old.seal(b"too late").unwrap()).is_none());
    }

    #[test]
    fn zero_window_immediately_retires_the_previous_key() {
        let mut keys = Epochs::new(channel(7, false));
        keys.begin(Duration::ZERO);
        keys.install(channel(1, false));
        assert_eq!(keys.sender().key_id(), 1);
        assert!(keys.open(&channel(7, true).seal(PING).unwrap()).is_none());
    }
}
