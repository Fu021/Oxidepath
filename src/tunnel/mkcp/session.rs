use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::UdpSocket,
    sync::mpsc,
    time::{self, Instant},
};

use super::{
    Config,
    wire::{self, ACK, Codec, DATA, PING, Sequence, TERMINATE},
};

struct Pending {
    number: u32,
    payload: Vec<u8>,
    due: u64,
    sent: bool,
}

struct Ack {
    number: u32,
    stamp: u32,
    due: u64,
}

struct Window {
    id: u16,
    next_tx: u32,
    next_rx: u32,
    delivery: u32,
    buffered_bytes: usize,
    remote_end: u32,
    pending: VecDeque<Pending>,
    buffered: HashMap<u32, Vec<u8>>,
    acks: VecDeque<Ack>,
    last_ping: u64,
    updated: u64,
    rto: u32,
    srtt: u32,
    variation: u32,
    control: u32,
    total: u64,
    closing: Option<u64>,
}

impl Window {
    fn new(id: u16, cfg: &Config) -> Self {
        Self {
            id,
            next_tx: 0,
            next_rx: 0,
            delivery: 0,
            buffered_bytes: 0,
            remote_end: 32,
            pending: VecDeque::new(),
            buffered: HashMap::new(),
            acks: VecDeque::new(),
            last_ping: 0,
            updated: 0,
            rto: 100,
            srtt: 0,
            variation: 0,
            control: cfg.in_flight(true),
            total: 0,
            closing: None,
        }
    }

    fn first(&self) -> u32 {
        self.pending.front().map_or(self.next_tx, |seg| seg.number)
    }

    fn observe_rtt(&mut self, sample: u32, now: u64, tti: u32) {
        if sample >= 10000 {
            return;
        }
        if self.srtt == 0 {
            self.srtt = sample;
            self.variation = sample / 2;
        } else {
            self.variation = (3 * self.variation + self.srtt.abs_diff(sample)) / 4;
            self.srtt = ((7 * self.srtt + sample) / 8).max(tti);
        }
        let spread = if 4 * self.variation > tti {
            4 * self.variation
        } else {
            self.variation
        };
        self.rto = (self.srtt + spread).min(10000) * 5 / 4;
        self.updated = now;
    }

    fn advance_tx(&mut self, next: u32) {
        while self.pending.front().is_some_and(|p| before(p.number, next)) {
            self.pending.pop_front();
        }
    }

    fn advance_acks(&mut self, next: u32) {
        self.acks.retain(|ack| !before(ack.number, next));
    }

    fn input(&mut self, mut bytes: &[u8], now: u64, cfg: &Config) -> bool {
        while let Some((part, rest)) = wire::read(bytes) {
            if part.id != self.id {
                break;
            }
            let [a, b, c] = part.fields;
            match part.command {
                DATA => {
                    self.advance_acks(c);
                    // Acknowledge contiguous segments before the application drains
                    // them. Leave space for a missing segment in a full reorder buffer.
                    let duplicate = before(b, self.next_rx);
                    let fits = b.wrapping_sub(self.next_rx) < cfg.in_flight(false)
                        && (self.buffered_bytes < cfg.receive_limit()
                            || (b == self.next_rx && self.delivery == self.next_rx));
                    if fits && !duplicate {
                        self.buffered.entry(b).or_insert_with(|| {
                            self.buffered_bytes += part.payload.len();
                            part.payload.to_vec()
                        });
                        while self.buffered.contains_key(&self.next_rx) {
                            self.next_rx = self.next_rx.wrapping_add(1);
                        }
                    }
                    if (fits || duplicate) && self.acks.len() < 4096 {
                        self.acks.push_back(Ack {
                            number: b,
                            stamp: a,
                            due: 0,
                        });
                    }
                }
                ACK => {
                    if before(self.remote_end, a) {
                        self.remote_end = a;
                    }
                    self.advance_tx(b);
                    let mut highest = None;
                    for raw in part.payload.chunks_exact(4) {
                        let number = u32::from_be_bytes(raw.try_into().unwrap());
                        if let Some(idx) = self.pending.iter().position(|p| p.number == number) {
                            self.pending.remove(idx);
                            if highest.is_none_or(|old| before(old, number)) {
                                highest = Some(number);
                            }
                        }
                    }
                    if let Some(high) = highest {
                        for seg in self
                            .pending
                            .iter_mut()
                            .take_while(|p| before(p.number, high))
                        {
                            seg.due = seg.due.saturating_sub(u64::from(self.rto / 3));
                        }
                        self.observe_rtt((now as u32).wrapping_sub(c), now, cfg.tti());
                    }
                }
                TERMINATE => return false,
                _ => {
                    self.advance_tx(b);
                    self.advance_acks(a);
                    if c != 0 && now - self.updated >= 3000 {
                        self.rto = c.min(12500);
                        self.updated = now;
                    }
                }
            }
            if part.closing {
                self.closing.get_or_insert(now);
            }
            bytes = rest;
        }
        true
    }

    fn command(&self, kind: u8) -> Vec<u8> {
        wire::write(
            self.id,
            kind,
            self.closing.is_some() && kind == PING,
            [self.first(), self.next_rx, self.rto],
            &[],
        )
    }

    fn flush(&mut self, cfg: &Config, now: u64, advanced: bool) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let closing = self.closing.is_some();
        let end = self.next_rx.wrapping_add(cfg.in_flight(false));
        let mut timestamp = 0;
        let mut list = Vec::new();
        for ack in &mut self.acks {
            if ack.due > now {
                continue;
            }
            list.extend_from_slice(&ack.number.to_be_bytes());
            timestamp = timestamp.max(ack.stamp);
            ack.due = now + u64::from((self.rto / 2).max(20));
            if list.len() == 128 * 4 {
                packets.push(wire::write(
                    self.id,
                    ACK,
                    closing,
                    [end, self.next_rx, timestamp],
                    &list,
                ));
                list.clear();
                timestamp = 0;
            }
        }
        if !list.is_empty() {
            packets.push(wire::write(
                self.id,
                ACK,
                closing,
                [end, self.next_rx, timestamp],
                &list,
            ));
        }

        let first = self.first();
        let mut limit = cfg.in_flight(true).min(self.remote_end.wrapping_sub(first));
        if cfg.congestion {
            limit = limit.min(self.control);
        }
        let mut losses = 0;
        let mut sent = 0;
        for p in self
            .pending
            .iter_mut()
            .filter(|p| p.due <= now)
            .take((limit * 20).max(1) as usize)
        {
            if p.sent {
                losses += 1u64;
            } else {
                self.total += 1;
            }
            p.sent = true;
            p.due = now + u64::from(self.rto.max(cfg.tti()));
            sent += 1;
            packets.push(wire::write(
                self.id,
                DATA,
                closing,
                [now as u32, p.number, first],
                &p.payload,
            ));
        }
        if cfg.congestion && sent != 0 && self.total != 0 && self.rto != 0 {
            match losses * 100 / self.total {
                15.. => self.control = self.control * 3 / 4,
                0..=5 => self.control += self.control / 4,
                _ => {}
            }
            self.control = self.control.clamp(16, 2 * cfg.in_flight(true));
        }
        if now - self.last_ping >= 3000 || (advanced && self.pending.is_empty()) {
            packets.push(self.command(PING));
            self.last_ping = now;
        }
        packets
    }
}

fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub(super) enum Endpoint {
    Listener(Arc<UdpSocket>, SocketAddr),
    Client(Arc<crate::outbound::Socks5Datagrams>),
    Packets(mpsc::Sender<Vec<u8>>),
}

pub(super) struct Session {
    pub endpoint: Endpoint,
    pub codec: Arc<Codec>,
    pub cfg: Arc<Config>,
    pub id: u16,
}

impl Session {
    async fn send(&self, seq: &mut Sequence, segment: &[u8]) -> io::Result<()> {
        let packet = self.codec.seal(seq, segment)?;
        match &self.endpoint {
            Endpoint::Listener(socket, remote) => socket.send_to(&packet, *remote).await?,
            Endpoint::Client(datagrams) => datagrams.send(&packet).await?,
            Endpoint::Packets(sender) => {
                return sender
                    .send(packet)
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe.into());
            }
        };
        Ok(())
    }

    pub async fn run(
        self,
        app: DuplexStream,
        mut packets: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let cfg = &self.cfg;
        let mut window = Window::new(self.id, cfg);
        let mut seq = Sequence::new();
        let mut buf = vec![0; cfg.mss(&self.codec)];
        let mut tick = time::interval(Duration::from_millis(u64::from(cfg.tti())));
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let start = Instant::now();
        let elapsed = || start.elapsed().as_millis() as u64;
        let mut last_input = 0;
        let (mut rd, mut wr) = tokio::io::split(app);
        let mut offset = 0;
        loop {
            let first = window.first();
            let queued = window.buffered.get(&window.delivery);
            let bytes = queued.map_or(&[][..], |data| &data[offset..]);
            tokio::select! {
                _ = tick.tick() => {}
                incoming = packets.recv() => {
                    let Some(bytes) = incoming else { return Ok(()) };
                    last_input = elapsed();
                    if !window.input(&bytes, last_input, cfg) {
                        self.send(&mut seq, &window.command(TERMINATE)).await?;
                        return Ok(());
                    }
                }
                result = rd.read(&mut buf), if window.closing.is_none() && window.pending.len() < cfg.send_limit() => {
                    let n = result?;
                    if n == 0 {
                        window.closing = Some(elapsed());
                    } else {
                        window.pending.push_back(Pending {
                            number: window.next_tx, payload: buf[..n].to_vec(), due: 0, sent: false,
                        });
                        window.next_tx = window.next_tx.wrapping_add(1);
                    }
                }
                result = wr.write(bytes), if queued.is_some() => {
                    let n = result?;
                    offset += n;
                    if n == bytes.len() {
                        window.buffered.remove(&window.delivery);
                        window.buffered_bytes -= offset;
                        window.delivery = window.delivery.wrapping_add(1);
                        offset = 0;
                    } else if n == 0 {
                        break;
                    }
                }
            }
            let now = elapsed();
            if now - last_input >= 30000 {
                window.closing.get_or_insert(now);
            }
            if let Some(since) = window.closing
                && ((window.pending.is_empty() && window.delivery == window.next_rx)
                    || now - since >= 15000)
            {
                break;
            }
            let advanced = first != window.first();
            for segment in window.flush(cfg, now, advanced) {
                self.send(&mut seq, &segment).await?;
            }
        }
        self.send(&mut seq, &window.command(TERMINATE)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cumulative_ack_waits_for_the_gap_across_wraparound() {
        let cfg = Config::default();
        let mut window = Window::new(10, &cfg);
        window.next_rx = u32::MAX;
        window.delivery = u32::MAX;
        let next = wire::write(10, DATA, false, [1, 0, 0], b"second");
        assert!(window.input(&next, 1, &cfg));
        assert_eq!(window.next_rx, u32::MAX);
        let first = wire::write(10, DATA, false, [2, u32::MAX, 0], b"first");
        assert!(window.input(&first, 2, &cfg));
        assert!(window.input(&next, 3, &cfg));
        assert_eq!(window.next_rx, 1);
        assert_eq!(window.buffered_bytes, 11);
        let packets = window.flush(&cfg, 3, false);
        let (ack, _) = wire::read(&packets[0]).unwrap();
        assert_eq!(ack.command, ACK);
        assert_eq!(ack.fields[1], 1);
    }

    #[test]
    fn malformed_and_foreign_segments_cannot_advance_the_window() {
        let cfg = Config::default();
        let mut window = Window::new(1, &cfg);
        let mut bytes = wire::write(2, DATA, false, [0; 3], b"foreign");
        assert!(window.input(&bytes, 1, &cfg));
        bytes[1] = 1;
        bytes.pop();
        assert!(window.input(&bytes, 2, &cfg));
        assert_eq!(window.next_rx, 0);
        assert!(window.buffered.is_empty());
        assert!(window.acks.is_empty());
    }
}
