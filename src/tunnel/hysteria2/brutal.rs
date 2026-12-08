use std::{
    any::Any,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    num::NonZeroU64,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    congestion::{BbrConfig, BbrProfile, Controller, ControllerFactory},
    udp::{RecvMeta, Transmit},
};
use quinn_proto::RttEstimator;
use tokio::time::{Instant as TokioInstant, Sleep, sleep_until};

const SAMPLE_SECONDS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATIO: f64 = 0.8;
const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
const INITIAL_WINDOW: u64 = 10240;
const DEFAULT_BBR_WINDOW_PACKETS: i64 = 32;
const MIN_BBR_WINDOW_PACKETS: i64 = 4;
const INITIAL_PACKET_SIZE: u64 = 1280;
const MAX_BBR_WINDOW: u64 = u64::MAX / 1_000_000_000;

#[derive(Debug)]
pub(in crate::tunnel) struct Bandwidth {
    bbr: Arc<BbrConfig>,
    bbr_window: u64,
    authenticated: AtomicBool,
    target: AtomicU64,
    rate: AtomicU64,
    mtu: AtomicU16,
}

impl Bandwidth {
    pub fn new(packets: i64, profile: BbrProfile) -> Self {
        let packets = if packets == 0 {
            DEFAULT_BBR_WINDOW_PACKETS
        } else {
            packets.max(MIN_BBR_WINDOW_PACKETS)
        };
        let bbr_window = (packets as u64)
            .saturating_mul(INITIAL_PACKET_SIZE)
            .min(MAX_BBR_WINDOW);
        let mut bbr = BbrConfig::default();
        bbr.initial_window(bbr_window).profile(profile);
        Self {
            bbr: Arc::new(bbr),
            bbr_window,
            authenticated: AtomicBool::new(false),
            target: AtomicU64::new(0),
            rate: AtomicU64::new(0),
            mtu: AtomicU16::new(1252),
        }
    }

    pub fn finish_authentication(&self, rate: u64) {
        self.rate.store(rate, Ordering::Relaxed);
        self.target.store(rate, Ordering::Release);
        self.authenticated.store(true, Ordering::Release);
    }

    fn target(&self) -> u64 {
        self.target.load(Ordering::Acquire)
    }

    fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub(super) struct ServerFactory(pub i64, pub BbrProfile);

impl ControllerFactory for ServerFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Arc::new(Bandwidth::new(self.0, self.1)).build(now, mtu)
    }
}

pub(super) fn authorize(connection: &quinn::Connection, rate: u64) {
    if let Ok(state) = connection
        .congestion_state()
        .into_any()
        .downcast::<Brutal>()
    {
        state.bandwidth.finish_authentication(rate);
    }
}

impl ControllerFactory for Bandwidth {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        self.mtu.store(mtu, Ordering::Relaxed);
        Box::new(Brutal {
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
            authenticated: false,
            bandwidth: self,
            epoch: now,
            rtt: Duration::ZERO,
            mtu: u64::from(mtu),
            samples: [Sample::default(); SAMPLE_SECONDS],
            pending_acks: 0,
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Sample {
    second: u64,
    acknowledged: u64,
    lost: u64,
}

struct Brutal {
    bbr: Box<dyn Controller>,
    authenticated: bool,
    bandwidth: Arc<Bandwidth>,
    epoch: Instant,
    rtt: Duration,
    mtu: u64,
    samples: [Sample; SAMPLE_SECONDS],
    pending_acks: u64,
}

impl Brutal {
    fn bbr(&mut self, now: Instant) -> &mut dyn Controller {
        if !self.authenticated && self.bandwidth.authenticated.load(Ordering::Acquire) {
            self.bbr = self.bandwidth.bbr.clone().build(now, self.mtu as u16);
            self.authenticated = true;
        }
        self.bbr.as_mut()
    }

    fn bbr_window(&self, window: impl FnOnce(&dyn Controller) -> u64) -> u64 {
        if !self.authenticated && self.bandwidth.authenticated.load(Ordering::Acquire) {
            self.bandwidth.bbr_window
        } else {
            window(self.bbr.as_ref())
        }
    }

    fn sample(&mut self, now: Instant, acknowledged: u64, lost: u64) {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let slot = &mut self.samples[(second % SAMPLE_SECONDS as u64) as usize];
        if slot.second != second {
            *slot = Sample {
                second,
                ..Sample::default()
            };
        }
        slot.acknowledged += acknowledged;
        slot.lost += lost;
        let (acks, losses) = self
            .samples
            .iter()
            .filter(|sample| second.saturating_sub(sample.second) < SAMPLE_SECONDS as u64)
            .fold((0, 0), |(acks, losses), sample| {
                (acks + sample.acknowledged, losses + sample.lost)
            });
        let total = acks + losses;
        let target = self.bandwidth.target();
        let rate = if total >= MIN_SAMPLES && losses != 0 {
            let ratio = (acks as f64 / total as f64).max(MIN_ACK_RATIO);
            (target as f64 / ratio) as u64
        } else {
            target
        };
        self.bandwidth.rate.store(rate, Ordering::Relaxed);
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet: u64) {
        if self.bandwidth.target() == 0 {
            self.bbr(now).on_sent(now, bytes, last_packet);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        if self.bandwidth.target() == 0 {
            self.bbr(now).on_ack(now, sent, bytes, app_limited, rtt);
        } else {
            self.pending_acks += 1;
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        last_acked: Option<u64>,
    ) {
        if self.bandwidth.target() == 0 {
            self.bbr(now)
                .on_end_acks(now, in_flight, app_limited, last_acked);
        } else if self.pending_acks != 0 {
            let acknowledged = std::mem::take(&mut self.pending_acks);
            self.sample(now, acknowledged, 0);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        persistent: bool,
        lost_bytes: u64,
    ) {
        if self.bandwidth.target() == 0 {
            self.bbr(now)
                .on_congestion_event(now, sent, persistent, lost_bytes);
        } else if lost_bytes != 0 {
            self.sample(now, 0, lost_bytes.div_ceil(self.mtu));
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = u64::from(mtu);
        self.bandwidth.mtu.store(mtu, Ordering::Relaxed);
        if self.bandwidth.target() == 0 {
            self.bbr.on_mtu_update(mtu);
        }
    }

    fn window(&self) -> u64 {
        if self.bandwidth.target() == 0 {
            return self.bbr_window(|bbr| bbr.window());
        }
        if self.rtt.is_zero() {
            return INITIAL_WINDOW;
        }
        let bytes = 2.0 * self.rtt.as_secs_f64() * self.bandwidth.rate() as f64;
        (bytes as u64).max(self.mtu).saturating_add(self.mtu + 1)
    }

    fn initial_window(&self) -> u64 {
        if self.bandwidth.target() == 0 {
            self.bbr_window(|bbr| bbr.initial_window())
        } else {
            INITIAL_WINDOW
        }
    }

    fn pacing_rate(&self) -> Option<NonZeroU64> {
        if self.authenticated && self.bandwidth.target() == 0 {
            self.bbr.pacing_rate()
        } else {
            None
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            bbr: self.bbr.clone_box(),
            authenticated: self.authenticated,
            bandwidth: Arc::clone(&self.bandwidth),
            epoch: self.epoch,
            rtt: self.rtt,
            mtu: self.mtu,
            samples: self.samples,
            pending_acks: self.pending_acks,
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug)]
pub(in crate::tunnel) struct Socket {
    socket: Arc<dyn AsyncUdpSocket>,
    bandwidth: Arc<Bandwidth>,
    pacing: Mutex<Pacing>,
}

#[derive(Debug, Default)]
struct Pacing {
    updated: Option<TokioInstant>,
    tokens: f64,
    blocked_until: Option<TokioInstant>,
}

impl Socket {
    pub fn wrap(socket: Arc<dyn AsyncUdpSocket>, bandwidth: Arc<Bandwidth>) -> Arc<Self> {
        Arc::new(Self {
            socket,
            bandwidth,
            pacing: Mutex::default(),
        })
    }
}

#[derive(Debug)]
struct Writable {
    socket: Arc<Socket>,
    writable: Pin<Box<dyn UdpPoller>>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let deadline = self.socket.pacing.lock().unwrap().blocked_until;
        if let Some(deadline) = deadline.filter(|&deadline| deadline > TokioInstant::now()) {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
            if timer.deadline() != deadline {
                timer.as_mut().reset(deadline);
            }
            ready!(timer.as_mut().poll(context));
        }
        self.writable.as_mut().poll_writable(context)
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable {
            writable: Arc::clone(&self.socket).create_io_poller(),
            socket: self,
            timer: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let rate = self.bandwidth.rate();
        if rate == 0 {
            return self.socket.try_send(transmit);
        }
        let bytes = transmit.contents.len() as f64;
        let mtu = f64::from(self.bandwidth.mtu.load(Ordering::Relaxed));
        let capacity = (10.0 * mtu).max(rate as f64 * 0.004).max(bytes);
        let mut pacing = self.pacing.lock().unwrap();
        let now = TokioInstant::now();
        pacing.tokens = match pacing.updated.replace(now) {
            Some(updated) => {
                (pacing.tokens + (now - updated).as_secs_f64() * rate as f64).min(capacity)
            }
            None => capacity,
        };
        if pacing.tokens < bytes {
            let wait = Duration::from_secs_f64((bytes - pacing.tokens) / rate as f64);
            pacing.blocked_until = Some(now + wait.max(MIN_PACING_DELAY));
            return Err(io::ErrorKind::WouldBlock.into());
        }
        pacing.blocked_until = None;
        self.socket.try_send(transmit)?;
        pacing.tokens -= bytes;
        Ok(())
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.socket.poll_recv(context, buffers, metadata)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.bandwidth.rate() == 0 {
            self.socket.max_transmit_segments()
        } else {
            1
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}
