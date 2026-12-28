//! BBR sender shared by the QUIC protocols, ported from mihomo's
//! `transport/tuic/congestion_v2`, which follows quiche's `bbr_sender.cc`.
//!
//! Every packet carries a snapshot of the delivery state at the time it was
//! sent. Rates measured between two such snapshots stay close to the real
//! bottleneck even when acknowledgements are reordered or compressed, and the
//! estimate drops again once the bottleneck narrows.
mod meta_v1;
mod sampler;

use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) use meta_v1::MetaV1;
use sampler::{BandwidthSampler, SentState, WindowedMax, bandwidth};

/// Packet size assumed until path MTU discovery reports a larger one.
const INITIAL_PACKET_SIZE: u64 = 1280;
const DEFAULT_WINDOW_PACKETS: u64 = 32;
const MIN_WINDOW_PACKETS: u64 = 4;
const MAX_WINDOW_PACKETS: u64 = 20_000;
const MIN_PACING_RATE: u64 = 65_536;
const MIN_PACING_DELAY: u64 = 1_000_000;
const MAX_BURST_PACKETS: u64 = 10;
const MAX_BURST_DELAY: u64 = 4 * MIN_PACING_DELAY;
const DEFAULT_RTT: u64 = 100_000_000;

const PACING_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BANDWIDTH_ROUNDS: u64 = PACING_GAIN.len() as u64 + 2;
const MIN_RTT_EXPIRY: u64 = 10_000_000_000;
const PROBE_RTT_TIME: u64 = 200_000_000;
const STARTUP_GROWTH: f64 = 1.25;
const STARTUP_LOSS_EVENTS: u64 = 8;
const STARTUP_LOSS_THRESHOLD: f64 = 0.02;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Profile {
    #[default]
    Standard,
    Conservative,
    Aggressive,
}

impl Profile {
    pub(crate) fn named(name: &str) -> Self {
        match name {
            "conservative" => Self::Conservative,
            "aggressive" => Self::Aggressive,
            _ => Self::Standard,
        }
    }

    fn tuning(self) -> Tuning {
        match self {
            Self::Standard => Tuning {
                high_gain: 2.885,
                high_cwnd_gain: 2.0,
                cwnd_gain: 2.0,
                startup_rounds: 3,
                careful: false,
                eager: false,
                lost_bytes_multiplier: 2,
            },
            Self::Conservative => Tuning {
                high_gain: 2.25,
                high_cwnd_gain: 1.75,
                cwnd_gain: 1.75,
                startup_rounds: 2,
                careful: true,
                eager: false,
                lost_bytes_multiplier: 1,
            },
            Self::Aggressive => Tuning {
                high_gain: 3.0,
                high_cwnd_gain: 2.25,
                cwnd_gain: 2.5,
                startup_rounds: 4,
                careful: false,
                eager: true,
                lost_bytes_multiplier: 2,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Tuning {
    high_gain: f64,
    high_cwnd_gain: f64,
    cwnd_gain: f64,
    startup_rounds: u64,
    /// Drain to the target, slow down when overshooting and avoid
    /// overestimating the bandwidth.
    careful: bool,
    /// Follow ack aggregation while still in startup.
    eager: bool,
    lost_bytes_multiplier: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Config {
    window_packets: u64,
    profile: Profile,
}

impl Config {
    pub(crate) fn new(window_packets: i64, profile: Profile) -> Self {
        Self {
            window_packets: match window_packets {
                0 => DEFAULT_WINDOW_PACKETS,
                packets => (packets.max(MIN_WINDOW_PACKETS as i64) as u64)
                    .min(u64::MAX / 1_000_000_000 / INITIAL_PACKET_SIZE),
            },
            profile,
        }
    }

    pub(crate) fn initial_window(self) -> u64 {
        self.window_packets * INITIAL_PACKET_SIZE
    }

    /// `min_rtt` is what the connection measured before switching to BBR.
    pub(crate) fn build(self, now: Instant, mtu: u16, min_rtt: Duration) -> Bbr {
        let mut bbr = Bbr::new(self, now, min_rtt);
        bbr.set_mtu(mtu);
        bbr
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBandwidth,
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovery {
    Idle,
    Conservation,
    Growth,
}

/// Bandwidth is kept in bits per second and time in nanoseconds since `epoch`,
/// where zero stands for a value that was never set.
#[derive(Debug, Clone)]
pub(crate) struct Bbr {
    epoch: Instant,
    tuning: Tuning,
    mode: Mode,
    sampler: BandwidthSampler,
    round: u64,
    last_sent: Option<u64>,
    round_end: Option<u64>,
    loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    max_bandwidth: WindowedMax<u64>,
    connection_min_rtt: u64,
    min_rtt: u64,
    min_rtt_at: u64,
    window: u64,
    initial_window: u64,
    max_window: u64,
    min_window: u64,
    pacing_rate: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    cycle_offset: usize,
    cycle_start: u64,
    at_full_bandwidth: bool,
    rounds_without_gain: u64,
    bandwidth_at_last_round: u64,
    exiting_quiescence: bool,
    exit_probe_rtt_at: u64,
    probe_rtt_round_passed: bool,
    last_sample_app_limited: bool,
    has_full_sample: bool,
    recovery: Recovery,
    recovery_end: Option<u64>,
    recovery_window: u64,
    detect_overshooting: bool,
    bytes_lost_overshooting: u64,
    overshooting_window: u64,
    mtu: u64,
    in_flight: u64,
    budget: u64,
    paced_at: u64,
}

impl Bbr {
    fn new(config: Config, now: Instant, min_rtt: Duration) -> Self {
        let tuning = config.profile.tuning();
        let initial_window = config.initial_window();
        let max_window = MAX_WINDOW_PACKETS * INITIAL_PACKET_SIZE;
        Self {
            epoch: now,
            tuning,
            mode: Mode::Startup,
            sampler: BandwidthSampler::new(BANDWIDTH_ROUNDS, tuning.careful),
            round: 0,
            last_sent: None,
            round_end: None,
            loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            max_bandwidth: WindowedMax::new(BANDWIDTH_ROUNDS),
            connection_min_rtt: min_rtt.as_nanos() as u64,
            min_rtt: 0,
            min_rtt_at: 0,
            window: initial_window,
            initial_window,
            max_window,
            min_window: MIN_WINDOW_PACKETS * INITIAL_PACKET_SIZE,
            pacing_rate: 0,
            pacing_gain: tuning.high_gain,
            cwnd_gain: tuning.high_cwnd_gain,
            cycle_offset: 0,
            cycle_start: 0,
            at_full_bandwidth: false,
            rounds_without_gain: 0,
            bandwidth_at_last_round: 0,
            exiting_quiescence: false,
            exit_probe_rtt_at: 0,
            probe_rtt_round_passed: false,
            last_sample_app_limited: false,
            has_full_sample: false,
            recovery: Recovery::Idle,
            recovery_end: None,
            recovery_window: max_window,
            detect_overshooting: tuning.careful,
            bytes_lost_overshooting: 0,
            overshooting_window: initial_window,
            mtu: INITIAL_PACKET_SIZE,
            in_flight: 0,
            budget: 0,
            paced_at: 0,
        }
    }

    fn time(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_nanos() as u64 + 1
    }

    /// Record a packet. `in_flight` already includes it.
    pub(crate) fn on_packet_sent(
        &mut self,
        now: Instant,
        packet: u64,
        bytes: u64,
        in_flight: u64,
        ack_eliciting: bool,
    ) {
        let now = self.time(now);
        self.budget = self.budget_at(now).saturating_sub(bytes);
        self.paced_at = now;
        self.last_sent = Some(packet);
        self.in_flight = in_flight;
        if in_flight == 0 {
            self.exiting_quiescence = true;
        }
        self.sampler
            .on_packet_sent(now, packet, bytes, in_flight, ack_eliciting);
    }

    /// Record one batch of acknowledged and lost `(packet, bytes)` pairs, both
    /// in ascending order. `prior_in_flight` predates the batch.
    pub(crate) fn on_packets(
        &mut self,
        now: Instant,
        prior_in_flight: u64,
        acked: &[(u64, u64)],
        lost: &[(u64, u64)],
        min_rtt: Duration,
    ) {
        let now = self.time(now);
        self.connection_min_rtt = min_rtt.as_nanos() as u64;
        let acked_before = self.sampler.total_acked;
        let lost_before = self.sampler.total_lost;

        if prior_in_flight < self.target_window(1.0) {
            self.sampler.on_app_limited();
        }
        self.in_flight = acked
            .iter()
            .chain(lost)
            .fold(prior_in_flight, |left, (_, bytes)| {
                left.saturating_sub(*bytes)
            });

        let mut round_start = false;
        if let Some(&(last_acked, _)) = acked.last() {
            round_start = self.round_end.is_none_or(|end| last_acked > end);
            if round_start {
                self.round += 1;
                self.round_end = self.last_sent;
            }
            self.update_recovery(last_acked, !lost.is_empty(), round_start);
        }

        let sample =
            self.sampler
                .on_packets(now, acked, lost, self.max_bandwidth.best(), self.round);
        if let Some(state) = &sample.last_state {
            self.last_sample_app_limited = state.app_limited;
            self.has_full_sample |= !state.app_limited;
        }
        if self.sampler.total_acked != acked_before
            && (!sample.app_limited || sample.max_bandwidth > self.max_bandwidth.best())
        {
            self.max_bandwidth.update(sample.max_bandwidth, self.round);
        }
        let mut min_rtt_expired = false;
        if let Some(rtt) = sample.rtt {
            min_rtt_expired = self.min_rtt != 0 && now > self.min_rtt_at + MIN_RTT_EXPIRY;
            if min_rtt_expired || rtt < self.min_rtt || self.min_rtt == 0 {
                self.min_rtt = rtt;
                self.min_rtt_at = now;
            }
        }
        let bytes_lost = self.sampler.total_lost - lost_before;
        if !lost.is_empty() {
            self.loss_events_in_round += 1;
            self.bytes_lost_in_round += bytes_lost;
        }

        if self.mode == Mode::ProbeBandwidth {
            self.update_gain_cycle(now, prior_in_flight, !lost.is_empty());
        }
        if round_start && !self.at_full_bandwidth {
            self.check_full_bandwidth(sample.last_state.as_ref());
        }
        if self.mode == Mode::Startup && self.at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / self.tuning.high_gain;
            self.cwnd_gain = self.tuning.high_cwnd_gain;
        }
        if self.mode == Mode::Drain && self.in_flight <= self.target_window(1.0) {
            self.enter_probe_bandwidth(now);
        }
        self.update_probe_rtt(now, round_start, min_rtt_expired);

        let bytes_acked = self.sampler.total_acked - acked_before;
        self.update_pacing_rate(bytes_lost);
        self.update_window(bytes_acked, sample.extra_acked);
        self.update_recovery_window(bytes_acked, bytes_lost);

        // Fast retransmission leaves at most two packets below the largest
        // acknowledged one undecided.
        let outstanding = match (acked.last(), lost.last()) {
            (Some(&(packet, _)), _) => packet.saturating_sub(2),
            (None, Some(&(packet, _))) => packet + 1,
            (None, None) => 0,
        };
        self.sampler.forget_before(outstanding);
        if round_start {
            self.loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }
    }

    pub(crate) fn set_mtu(&mut self, mtu: u16) {
        let mtu = u64::from(mtu);
        if mtu == self.mtu {
            return;
        }
        let scale = |window: u64| (window as u128 * mtu as u128 / self.mtu as u128) as u64;
        let (min, initial) = (self.min_window, self.initial_window);
        self.initial_window = scale(self.initial_window);
        self.max_window = scale(self.max_window);
        self.overshooting_window = scale(self.overshooting_window);
        self.min_window = MIN_WINDOW_PACKETS * mtu;
        self.window = if self.window == min {
            self.min_window
        } else if self.window == initial {
            self.initial_window
        } else {
            self.window.clamp(self.min_window, self.max_window)
        };
        self.recovery_window = self.recovery_window.clamp(self.min_window, self.max_window);
        self.mtu = mtu;
    }

    pub(crate) fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            self.min_window
        } else if self.recovery != Recovery::Idle {
            self.window.min(self.recovery_window)
        } else {
            self.window
        }
    }

    pub(crate) fn initial_window(&self) -> u64 {
        self.initial_window
    }

    /// Pacing rate in bytes per second.
    pub(crate) fn pacing_rate(&self) -> u64 {
        let rate = if self.pacing_rate == 0 {
            let initial = bandwidth(self.initial_window, self.rtt());
            (self.tuning.high_gain * initial as f64) as u64
        } else {
            self.pacing_rate
        };
        (rate / 8).max(MIN_PACING_RATE)
    }

    /// Earliest time at which `bytes` more may leave.
    pub(crate) fn deadline(&self, now: Instant, bytes: u64) -> Instant {
        let elapsed = self.time(now);
        if self.budget_at(elapsed) >= bytes {
            return now;
        }
        let missing = bytes.saturating_sub(self.budget);
        let rate = self.pacing_rate();
        let wait = match missing.checked_mul(1_000_000_000) {
            Some(ns) => ns.div_ceil(rate),
            None => (u128::from(missing) * 1_000_000_000).div_ceil(u128::from(rate)) as u64,
        };
        let at = self.paced_at + wait.max(MIN_PACING_DELAY);
        now + Duration::from_nanos(at.saturating_sub(elapsed).max(1_000))
    }

    fn budget_at(&self, now: u64) -> u64 {
        let rate = self.pacing_rate();
        let earned = |time: u64| match rate.checked_mul(time) {
            Some(ns) => ns / 1_000_000_000,
            None => (u128::from(rate) * u128::from(time) / 1_000_000_000) as u64,
        };
        // 4 ms 恰好整除一秒，先约掉公因子可避免每次收发都计算宽乘积。
        const { assert!(1_000_000_000_u64.is_multiple_of(MAX_BURST_DELAY)) }
        let burst = (rate / (1_000_000_000 / MAX_BURST_DELAY)).max(MAX_BURST_PACKETS * self.mtu);
        if self.paced_at == 0 {
            return burst;
        }
        burst.min(self.budget + earned(now.saturating_sub(self.paced_at)))
    }

    fn rtt(&self) -> u64 {
        match (self.min_rtt, self.connection_min_rtt) {
            (0, 0) => DEFAULT_RTT,
            (0, rtt) => rtt,
            (rtt, _) => rtt,
        }
    }

    fn target_window(&self, gain: f64) -> u64 {
        let bdp = u128::from(self.rtt()) * u128::from(self.max_bandwidth.best()) / 8_000_000_000;
        let window = match (gain * bdp as f64) as u64 {
            0 => (gain * self.initial_window as f64) as u64,
            window => window,
        };
        window.max(self.min_window)
    }

    fn enter_probe_bandwidth(&mut self, now: u64) {
        self.mode = Mode::ProbeBandwidth;
        self.cwnd_gain = self.tuning.cwnd_gain;
        // Start anywhere except in the phase that drains a probe which never
        // happened.
        self.cycle_offset = rand::random_range(0..PACING_GAIN.len() - 1);
        if self.cycle_offset >= 1 {
            self.cycle_offset += 1;
        }
        self.cycle_start = now;
        self.pacing_gain = PACING_GAIN[self.cycle_offset];
    }

    fn update_gain_cycle(&mut self, now: u64, prior_in_flight: u64, losses: bool) {
        let mut advance = now > self.cycle_start + self.rtt();
        if self.pacing_gain > 1.0
            && !losses
            && prior_in_flight < self.target_window(self.pacing_gain)
        {
            advance = false;
        }
        if self.pacing_gain < 1.0 && self.in_flight <= self.target_window(1.0) {
            advance = true;
        }
        if advance {
            self.cycle_offset = (self.cycle_offset + 1) % PACING_GAIN.len();
            self.cycle_start = now;
            let gain = PACING_GAIN[self.cycle_offset];
            if self.tuning.careful
                && self.pacing_gain < 1.0
                && gain == 1.0
                && self.in_flight > self.target_window(1.0)
            {
                return;
            }
            self.pacing_gain = gain;
        }
    }

    fn check_full_bandwidth(&mut self, last_state: Option<&SentState>) {
        if self.last_sample_app_limited {
            return;
        }
        let estimate = self.max_bandwidth.best();
        if estimate >= (self.bandwidth_at_last_round as f64 * STARTUP_GROWTH) as u64 {
            self.bandwidth_at_last_round = estimate;
            self.rounds_without_gain = 0;
            if self.tuning.eager {
                self.sampler.reset_extra_acked(self.round);
            }
            return;
        }
        self.rounds_without_gain += 1;
        let lossy = self.loss_events_in_round >= STARTUP_LOSS_EVENTS
            && last_state.is_some_and(|state| {
                state.in_flight > 0
                    && self.bytes_lost_in_round
                        > (state.in_flight as f64 * STARTUP_LOSS_THRESHOLD) as u64
            });
        if self.rounds_without_gain >= self.tuning.startup_rounds || lossy {
            self.at_full_bandwidth = true;
        }
    }

    fn update_probe_rtt(&mut self, now: u64, round_start: bool, min_rtt_expired: bool) {
        if min_rtt_expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt_at = 0;
        }
        if self.mode == Mode::ProbeRtt {
            self.sampler.on_app_limited();
            if self.exit_probe_rtt_at == 0 {
                const MAX_PACKET_SIZE: u64 = 1452;
                if self.in_flight < self.min_window + MAX_PACKET_SIZE {
                    self.exit_probe_rtt_at = now + PROBE_RTT_TIME;
                    self.probe_rtt_round_passed = false;
                }
            } else {
                self.probe_rtt_round_passed |= round_start;
                if now >= self.exit_probe_rtt_at && self.probe_rtt_round_passed {
                    self.min_rtt_at = now;
                    if self.at_full_bandwidth {
                        self.enter_probe_bandwidth(now);
                    } else {
                        self.mode = Mode::Startup;
                        self.pacing_gain = self.tuning.high_gain;
                        self.cwnd_gain = self.tuning.high_cwnd_gain;
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }

    fn update_recovery(&mut self, last_acked: u64, losses: bool, round_start: bool) {
        if !self.at_full_bandwidth {
            return;
        }
        if losses {
            self.recovery_end = self.last_sent;
        }
        if self.recovery == Recovery::Idle {
            if losses {
                self.recovery = Recovery::Conservation;
                self.recovery_window = 0;
                self.round_end = self.last_sent;
            }
            return;
        }
        if self.recovery == Recovery::Conservation && round_start {
            self.recovery = Recovery::Growth;
        }
        if !losses && self.recovery_end.is_none_or(|end| last_acked > end) {
            self.recovery = Recovery::Idle;
        }
    }

    fn update_pacing_rate(&mut self, bytes_lost: u64) {
        let estimate = self.max_bandwidth.best();
        if estimate == 0 {
            return;
        }
        let target = (self.pacing_gain * estimate as f64) as u64;
        if self.at_full_bandwidth {
            self.pacing_rate = target;
            return;
        }
        if self.pacing_rate == 0 && self.connection_min_rtt != 0 {
            self.pacing_rate = bandwidth(self.initial_window, self.connection_min_rtt);
            return;
        }
        if self.detect_overshooting {
            self.bytes_lost_overshooting += bytes_lost;
            if self.pacing_rate > target
                && self.bytes_lost_overshooting > 0
                && (self.has_full_sample
                    || self.bytes_lost_overshooting * self.tuning.lost_bytes_multiplier
                        > self.initial_window)
            {
                self.pacing_rate = target.max(bandwidth(
                    self.overshooting_window,
                    self.connection_min_rtt.max(1),
                ));
                self.bytes_lost_overshooting = 0;
                self.detect_overshooting = false;
            }
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }

    fn update_window(&mut self, bytes_acked: u64, extra_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target = self.target_window(self.cwnd_gain);
        if self.at_full_bandwidth {
            target += self.sampler.max_extra_acked();
            self.window = target.min(self.window + bytes_acked);
        } else {
            if self.tuning.eager {
                target += extra_acked;
            }
            if self.window < target || self.sampler.total_acked < self.initial_window {
                self.window += bytes_acked;
            }
        }
        self.window = self.window.clamp(self.min_window, self.max_window);
    }

    fn update_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64) {
        if self.recovery == Recovery::Idle {
            return;
        }
        let floor = self.min_window.max(self.in_flight + bytes_acked);
        if self.recovery_window == 0 {
            self.recovery_window = floor;
            return;
        }
        self.recovery_window = self
            .recovery_window
            .checked_sub(bytes_lost)
            .unwrap_or(self.mtu);
        if self.recovery == Recovery::Growth {
            self.recovery_window += bytes_acked;
        }
        self.recovery_window = self.recovery_window.max(floor);
    }
}

/// Both QUIC stacks define their own copy of the controller traits.
macro_rules! quic_controller {
    ($quic:ident, $rtt:path $(, $ecn:ident)?) => {
        const _: () = {
            use $quic::congestion;

            impl congestion::ControllerFactory for Config {
                fn build(
                    self: Arc<Self>,
                    now: Instant,
                    mtu: u16,
                ) -> Box<dyn congestion::Controller> {
                    Box::new(Config::build(*self, now, mtu, Duration::ZERO))
                }
            }

            impl congestion::Controller for Bbr {
                fn on_packet_sent(
                    &mut self,
                    now: Instant,
                    packet: u64,
                    bytes: u64,
                    in_flight: u64,
                    ack_eliciting: bool,
                ) {
                    Bbr::on_packet_sent(self, now, packet, bytes, in_flight, ack_eliciting);
                }

                fn tracks_packets(&self) -> bool {
                    true
                }

                fn on_packets(
                    &mut self,
                    now: Instant,
                    prior_in_flight: u64,
                    acked: &[(u64, u64)],
                    lost: &[(u64, u64)],
                    rtt: &$rtt,
                ) {
                    Bbr::on_packets(self, now, prior_in_flight, acked, lost, rtt.min());
                }

                fn on_congestion_event(
                    &mut self,
                    _: Instant,
                    _: Instant,
                    _: bool,
                    $($ecn: bool,)?
                    _: u64,
                ) {
                    $(let _ = $ecn;)?
                }

                fn on_mtu_update(&mut self, mtu: u16) {
                    self.set_mtu(mtu);
                }

                fn window(&self) -> u64 {
                    Bbr::window(self)
                }

                fn pacing_deadline(&self, now: Instant, bytes: u64) -> Option<Instant> {
                    Some(self.deadline(now, bytes))
                }

                fn metrics(&self) -> congestion::ControllerMetrics {
                    let mut metrics = congestion::ControllerMetrics::default();
                    metrics.congestion_window = Bbr::window(self);
                    metrics.pacing_rate = Some(self.pacing_rate().saturating_mul(8));
                    metrics
                }

                fn clone_box(&self) -> Box<dyn congestion::Controller> {
                    Box::new(self.clone())
                }

                fn initial_window(&self) -> u64 {
                    Bbr::initial_window(self)
                }

                fn into_any(self: Box<Self>) -> Box<dyn Any> {
                    self
                }
            }
        };
    };
}

quic_controller!(quinn_proto, quinn_proto::RttEstimator);
quic_controller!(
    quinn_proto_jls,
    quinn_proto_jls::congestion::RttEstimator,
    ecn
);

#[cfg(test)]
mod tests;
