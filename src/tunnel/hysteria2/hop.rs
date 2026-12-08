use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    ops::RangeInclusive,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use rand::{Rng, seq::IndexedRandom};

use crate::ranges::U16Ranges;

#[derive(Clone, Debug)]
pub(crate) struct PortHopping {
    ports: Arc<[u16]>,
    interval: RangeInclusive<Duration>,
}

impl PortHopping {
    pub fn parse(ports: &str, interval: &str) -> io::Result<Option<Self>> {
        let ranges = U16Ranges::parse(ports)?;
        if ranges.is_empty() {
            return Ok(None);
        }
        let interval = interval.trim();
        let (start, end) = match interval.split_once('-') {
            Some((start, end)) => (seconds(start)?, seconds(end)?),
            None if interval.is_empty() => (0, 0),
            None => {
                let interval = seconds(interval)?;
                (interval, interval)
            }
        };
        let earliest = start.min(end);
        let earliest = if earliest == 0 { 30 } else { earliest.max(5) };
        let latest = start.max(end).max(earliest);
        let mut ports: Vec<_> = ranges.values().collect();
        ports.sort_unstable();
        Ok(Some(Self {
            ports: ports.into(),
            interval: Duration::from_secs(earliest)..=Duration::from_secs(latest),
        }))
    }

    pub fn allowed(&self, accepts: impl Fn(u16) -> bool) -> Option<Self> {
        let ports: Arc<[_]> = self
            .ports
            .iter()
            .copied()
            .filter(|&port| accepts(port))
            .collect();
        (!ports.is_empty()).then(|| Self {
            ports,
            interval: self.interval.clone(),
        })
    }

    pub fn choose_port(&self) -> u16 {
        *self.ports.choose(&mut rand::rng()).unwrap()
    }

    fn next_interval(&self) -> Duration {
        rand::rng().random_range(self.interval.clone())
    }
}

#[derive(Debug)]
pub(in crate::tunnel) struct Socket {
    socket: Arc<dyn AsyncUdpSocket>,
    logical: SocketAddr,
    current_port: AtomicU16,
    hopping: PortHopping,
}

impl Socket {
    pub fn new(socket: Arc<dyn AsyncUdpSocket>, logical: SocketAddr, hopping: PortHopping) -> Self {
        Self {
            socket,
            logical,
            current_port: AtomicU16::new(logical.port()),
            hopping,
        }
    }

    pub async fn hop(&self) {
        loop {
            tokio::time::sleep(self.hopping.next_interval()).await;
            self.current_port
                .store(self.hopping.choose_port(), Ordering::Relaxed);
        }
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.socket).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut transmit = transmit.clone();
        if transmit.destination == self.logical {
            transmit
                .destination
                .set_port(self.current_port.load(Ordering::Relaxed));
        }
        self.socket.try_send(&transmit)
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        for _ in 0..8 {
            let received = ready!(self.socket.poll_recv(
                context,
                &mut buffers[..1],
                &mut metadata[..1]
            ))?;
            if received == 0 {
                return Poll::Ready(Ok(0));
            }
            let source = metadata[0].addr;
            if source.ip() == self.logical.ip()
                && self.hopping.ports.binary_search(&source.port()).is_ok()
            {
                metadata[0].addr = self.logical;
                return Poll::Ready(Ok(1));
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

fn seconds(input: &str) -> io::Result<u64> {
    let input = input.trim_matches(['[', ']', ' ']);
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Hysteria2 hop interval",
        )
    };
    if input.starts_with('+') {
        return Err(invalid());
    }
    input
        .parse::<u64>()
        .ok()
        .filter(|seconds| *seconds <= i64::MAX as u64 / 1_000_000_000)
        .ok_or_else(invalid)
}
