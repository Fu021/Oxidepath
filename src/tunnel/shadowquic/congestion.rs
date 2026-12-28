//! A connection starts with its configured controller. A successful bandwidth
//! exchange can switch that connection to BBR or a paced Brutal sender.
use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn_jls::{
    Connection, TransportConfig,
    congestion::{
        Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig, RttEstimator,
    },
};

use crate::tunnel::{bbr, brutal::DeliveryRate};

const UNCHANGED: u64 = u64::MAX;
const BRUTAL_INITIAL_WINDOW: u64 = 10_240;
// 固定版在 CUBIC 和 NewReno 下均以 32 个初始 MTU 启动，cwnd 只传给 BBR。
const LOSS_BASED_INITIAL_WINDOW: u64 = 32 * 1280;

struct Factory {
    initial: Arc<dyn ControllerFactory + Send + Sync>,
    bbr: bbr::Config,
}

pub(crate) fn configure(
    transport: &mut TransportConfig,
    algorithm: &str,
    cwnd: i64,
    profile: &str,
) {
    let bbr = bbr::Config::new(cwnd, bbr::Profile::named(profile));
    let initial = initial_controller(algorithm, cwnd, bbr);
    transport.congestion_controller_factory(Arc::new(Factory { initial, bbr }));
}

fn initial_controller(
    algorithm: &str,
    cwnd: i64,
    bbr: bbr::Config,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    match algorithm {
        "bbr" | "bbr_meta_v2" => Arc::new(bbr),
        "bbr_meta_v1" => Arc::new(bbr::MetaV1::new(cwnd)),
        "new_reno" => {
            let mut config = NewRenoConfig::default();
            config.initial_window(LOSS_BASED_INITIAL_WINDOW);
            Arc::new(config)
        }
        _ => {
            let mut config = CubicConfig::default();
            config.initial_window(LOSS_BASED_INITIAL_WINDOW);
            Arc::new(config)
        }
    }
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Negotiated {
            initial: self.initial.clone().build(now, mtu),
            bbr: self.bbr,
            target: Arc::new(AtomicU64::new(UNCHANGED)),
            active: UNCHANGED,
            mtu,
            rtt: Duration::ZERO,
            min_rtt: Duration::ZERO,
            sender: Sender::new(now, 0),
        })
    }
}

pub(super) fn select(connection: &Connection, bytes_per_second: u64) {
    // Quinn exposes a clone. Only the negotiated target is shared with the
    // transport driver; timing, ACK history and tokens stay on its path.
    if let Ok(state) = connection
        .congestion_state()
        .into_any()
        .downcast::<Negotiated>()
    {
        state
            .target
            .store(bytes_per_second.min(UNCHANGED - 1), Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct Sender {
    delivery: DeliveryRate,
    rate: u64,
    last: Option<Instant>,
    remaining: f64,
    acks: u64,
}

impl Sender {
    fn new(now: Instant, rate: u64) -> Self {
        Self {
            delivery: DeliveryRate::new(now),
            rate,
            last: None,
            remaining: 0.0,
            acks: 0,
        }
    }

    fn budget(&self, now: Instant, mtu: u16) -> f64 {
        let capacity = (f64::from(mtu) * 10.0).max(self.rate as f64 * 0.004);
        let Some(last) = self.last else {
            return capacity;
        };
        (self.remaining + now.saturating_duration_since(last).as_secs_f64() * self.rate as f64)
            .min(capacity)
    }

    fn sent(&mut self, now: Instant, bytes: u64, mtu: u16) {
        self.remaining = (self.budget(now, mtu) - bytes as f64).max(0.0);
        self.last = Some(now);
    }

    fn deadline(&self, now: Instant, bytes: u64, mtu: u16) -> Instant {
        let deficit = bytes as f64 - self.budget(now, mtu);
        if deficit <= 0.0 {
            return now;
        }
        now + Duration::from_secs_f64(deficit / self.rate as f64).max(Duration::from_millis(1))
    }
}

struct Negotiated {
    initial: Box<dyn Controller>,
    bbr: bbr::Config,
    target: Arc<AtomicU64>,
    active: u64,
    mtu: u16,
    rtt: Duration,
    min_rtt: Duration,
    sender: Sender,
}

impl Negotiated {
    fn refresh(&mut self, now: Instant) {
        let target = self.target.load(Ordering::Relaxed);
        if target == self.active {
            return;
        }
        self.active = target;
        if target == 0 {
            self.initial = Box::new(self.bbr.build(now, self.mtu, self.min_rtt));
        }
        self.sender = Sender::new(now, target);
    }
}

impl Controller for Negotiated {
    fn on_packet_sent(
        &mut self,
        now: Instant,
        packet: u64,
        bytes: u64,
        in_flight: u64,
        ack_eliciting: bool,
    ) {
        self.refresh(now);
        if self.sender.rate == 0 {
            self.initial
                .on_packet_sent(now, packet, bytes, in_flight, ack_eliciting);
        } else {
            self.sender.sent(now, bytes, self.mtu);
        }
    }

    fn tracks_packets(&self) -> bool {
        self.sender.rate == 0 && self.initial.tracks_packets()
    }

    fn on_packets(
        &mut self,
        now: Instant,
        prior_in_flight: u64,
        acked: &[(u64, u64)],
        lost: &[(u64, u64)],
        rtt: &RttEstimator,
    ) {
        self.min_rtt = rtt.min();
        if self.sender.rate == 0 {
            self.initial
                .on_packets(now, prior_in_flight, acked, lost, rtt);
        }
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        self.refresh(now);
        if self.sender.rate == 0 {
            self.initial.on_sent(now, bytes, last);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.refresh(now);
        self.rtt = rtt.get();
        if self.sender.rate == 0 {
            self.initial.on_ack(now, sent, bytes, limited, rtt);
        } else {
            self.sender.acks += 1;
        }
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, limited: bool, last: Option<u64>) {
        if self.sender.rate == 0 {
            self.initial.on_end_acks(now, in_flight, limited, last);
        } else if self.sender.acks != 0 {
            let acks = std::mem::take(&mut self.sender.acks);
            self.sender.rate = self.sender.delivery.update(now, acks, 0, self.active);
        }
    }

    fn on_packets_lost(&mut self, now: Instant, packets: u64) {
        if self.sender.rate == 0 {
            self.initial.on_packets_lost(now, packets);
        } else {
            self.sender.rate = self.sender.delivery.update(now, 0, packets, self.active);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        persistent: bool,
        ecn: bool,
        lost: u64,
    ) {
        if self.sender.rate == 0 {
            self.initial
                .on_congestion_event(now, sent, persistent, ecn, lost);
        }
    }

    fn on_spurious_congestion_event(&mut self) {
        if self.sender.rate == 0 {
            self.initial.on_spurious_congestion_event();
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        if self.sender.rate == 0 {
            self.initial.on_mtu_update(mtu);
        }
    }

    fn window(&self) -> u64 {
        if self.sender.rate == 0 {
            return self.initial.window();
        }
        if self.rtt.is_zero() {
            return BRUTAL_INITIAL_WINDOW;
        }
        // Quinn checks the next full datagram against the limit. quic-go
        // instead checks bytes already in flight, allowing one more MTU.
        let window = (2.0 * self.rtt.as_secs_f64() * self.sender.rate as f64) as u64;
        window
            .max(u64::from(self.mtu))
            .saturating_add(u64::from(self.mtu))
    }

    fn initial_window(&self) -> u64 {
        if self.sender.rate == 0 {
            self.initial.initial_window()
        } else {
            BRUTAL_INITIAL_WINDOW
        }
    }

    fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant> {
        if self.sender.rate == 0 {
            self.initial.pacing_deadline(now, bytes)
        } else {
            Some(self.sender.deadline(now, bytes, self.mtu))
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        if self.sender.rate == 0 {
            return self.initial.metrics();
        }
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.sender.rate.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            initial: self.initial.clone_box(),
            bbr: self.bbr,
            target: self.target.clone(),
            active: self.active,
            mtu: self.mtu,
            rtt: self.rtt,
            min_rtt: self.min_rtt,
            sender: self.sender.clone(),
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_window_only_follows_cwnd_for_bbr() {
        let now = Instant::now();
        for packets in [0, 8, 64] {
            let config = bbr::Config::new(packets, bbr::Profile::Standard);
            for algo in ["", "cubic", "new_reno", "other", "BBR"] {
                let controller = initial_controller(algo, packets, config).build(now, 1280);
                assert_eq!(controller.initial_window(), 32 * 1280);
                assert_eq!(controller.window(), 32 * 1280);
            }
            for algo in ["bbr", "bbr_meta_v1", "bbr_meta_v2"] {
                let controller = initial_controller(algo, packets, config).build(now, 1280);
                assert_eq!(controller.initial_window(), config.initial_window());
                assert!(controller.tracks_packets());
            }
        }
    }

    #[test]
    fn pacing_accounts_for_a_full_batch_and_caps_idle_credit() {
        let now = Instant::now();
        let mut sender = Sender::new(now, 128_000);
        sender.sent(now, 12_800, 1280);
        assert_eq!(
            sender.deadline(now, 1280, 1280),
            now + Duration::from_millis(10)
        );
        assert_eq!(sender.budget(now + Duration::from_secs(2), 1280), 12_800.0);
    }
}
