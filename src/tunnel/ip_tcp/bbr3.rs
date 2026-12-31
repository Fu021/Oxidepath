//! BBR version 3 after draft-ietf-ccwg-bbr: a model of the path's bandwidth
//! and round trip, bounded by how much could be in flight without loss.
use super::congestion::{INITIAL_PACKETS, MAX_WINDOW, Settled};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

const STARTUP_GAIN: f64 = 2.77;
const DRAIN_GAIN: f64 = 0.5;
const WINDOW_GAIN: f64 = 2.0;
const PROBE_UP_WINDOW_GAIN: f64 = 2.25;
const PROBE_RTT_WINDOW_GAIN: f64 = 0.5;
/// Send slightly below the estimate to keep the queue short.
const PACING_MARGIN: f64 = 0.99;
const LOSS_THRESHOLD: f64 = 0.02;
const BETA: f64 = 0.7;
/// Left free for other flows when cruising.
const HEADROOM: f64 = 0.15;
const STARTUP_LOSS_EVENTS: u32 = 6;
const MIN_PACKETS: u64 = 4;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(5);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const AGGREGATION_ROUNDS: u64 = 10;
/// Probe at least as often as Reno would on a path of this many packets.
const MAX_PROBE_ROUNDS: u64 = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Startup,
    Drain,
    /// The four parts of one bandwidth probe.
    Down,
    Cruise,
    Refill,
    Up,
    ProbeRtt,
}

/// Which packets the acknowledgements arriving now belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Acks {
    Init,
    ProbeStarting,
    ProbeFeedback,
    ProbeStopping,
    Refilling,
}

/// Delivery state when a packet was sent.
#[derive(Debug, Clone, Copy)]
struct Packet {
    sent: Instant,
    first_sent: Instant,
    delivered: u64,
    delivered_at: Instant,
    lost: u64,
    in_flight: u64,
    app_limited: bool,
}

#[derive(Debug, Clone)]
pub(super) struct Bbr3 {
    mss: u64,
    phase: Phase,
    pacing_gain: f64,
    window_gain: f64,
    window: u64,
    prior_window: u64,
    /// Bytes per second.
    pacing_rate: f64,

    packets: VecDeque<Option<Packet>>,
    first_packet: u64,
    delivered: u64,
    delivered_at: Instant,
    first_sent: Instant,
    lost: u64,
    /// Samples up to this delivery count were limited by the application.
    app_limited: u64,

    round: u64,
    round_end: u64,
    loss_round_end: u64,
    loss_events: u32,
    lost_in_round: bool,

    /// Best bandwidth of the previous and the current probing cycle.
    bandwidth: [f64; 2],
    latest_bandwidth: f64,
    latest_delivered: u64,
    short_bandwidth: Option<f64>,
    short_in_flight: Option<u64>,
    long_in_flight: Option<u64>,

    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    probe_rtt_min: Option<Duration>,
    probe_rtt_min_at: Instant,
    probe_rtt_done: Option<Instant>,
    probe_rtt_round_end: u64,

    full_bandwidth: f64,
    full_rounds: u32,
    full_now: bool,
    filled: bool,

    aggregation: [(u64, u64); 2],
    aggregation_start: Instant,
    aggregation_delivered: u64,

    acks: Acks,
    cycle_start: Instant,
    probe_wait: Duration,
    rounds_since_probe: u64,
    probe_samples: bool,
    up_rounds: u32,
    up_step: u64,
    up_acked: u64,
}

impl Bbr3 {
    pub(super) fn new(mss: u64, now: Instant) -> Self {
        Self {
            mss,
            phase: Phase::Startup,
            pacing_gain: STARTUP_GAIN,
            window_gain: WINDOW_GAIN,
            window: INITIAL_PACKETS * mss,
            prior_window: 0,
            pacing_rate: 0.0,
            packets: VecDeque::new(),
            first_packet: 0,
            delivered: 0,
            delivered_at: now,
            first_sent: now,
            lost: 0,
            app_limited: 0,
            round: 0,
            round_end: 0,
            loss_round_end: 0,
            loss_events: 0,
            lost_in_round: false,
            bandwidth: [0.0; 2],
            latest_bandwidth: 0.0,
            latest_delivered: 0,
            short_bandwidth: None,
            short_in_flight: None,
            long_in_flight: None,
            min_rtt: None,
            min_rtt_at: now,
            probe_rtt_min: None,
            probe_rtt_min_at: now,
            probe_rtt_done: None,
            probe_rtt_round_end: 0,
            full_bandwidth: 0.0,
            full_rounds: 0,
            full_now: false,
            filled: false,
            aggregation: [(0, 0); 2],
            aggregation_start: now,
            aggregation_delivered: 0,
            acks: Acks::Init,
            cycle_start: now,
            probe_wait: Duration::ZERO,
            rounds_since_probe: 0,
            probe_samples: false,
            up_rounds: 0,
            up_step: u64::MAX,
            up_acked: 0,
        }
    }

    pub(super) fn set_mss(&mut self, mss: u64) {
        if self.delivered == 0 {
            self.window = INITIAL_PACKETS * mss;
        }
        self.mss = mss;
    }

    pub(super) fn window(&self) -> u64 {
        self.window
    }

    pub(super) fn pacing_rate(&self, smoothed_rtt: Duration) -> u64 {
        if self.pacing_rate > 0.0 {
            return self.pacing_rate as u64;
        }
        let rtt = smoothed_rtt.as_secs_f64().max(1e-3);
        (STARTUP_GAIN * self.window as f64 / rtt) as u64
    }

    pub(super) fn on_sent(&mut self, now: Instant, number: u64, bytes: u64, in_flight: u64) {
        if in_flight <= bytes {
            // Restarting from idle: rates count from here.
            self.first_sent = now;
            self.delivered_at = now;
            if self.app_limited > 0 && self.probing_bandwidth() {
                self.pacing_rate = self.pacing_rate.max(self.estimate() * PACING_MARGIN);
            }
        }
        if self.packets.is_empty() {
            self.first_packet = number;
        }
        while self.first_packet + (self.packets.len() as u64) < number {
            self.packets.push_back(None);
        }
        self.packets.push_back(Some(Packet {
            sent: now,
            first_sent: self.first_sent,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            lost: self.lost,
            in_flight,
            app_limited: self.app_limited > 0,
        }));
    }

    // Losing or replacing a packet can happen before a retransmission.
    // Removing an already settled sample is safe and must not count it
    // as another loss or delivery.
    pub(super) fn forget(&mut self, number: u64) {
        self.take(number);
    }

    #[cfg(test)]
    pub(super) fn history_len(&self) -> usize {
        self.packets.len()
    }

    fn take(&mut self, number: u64) -> Option<Packet> {
        let index = number.checked_sub(self.first_packet)?;
        let packet = self.packets.get_mut(index as usize)?.take();
        while let Some(None) = self.packets.front() {
            self.packets.pop_front();
            self.first_packet += 1;
        }
        if self.packets.is_empty() && self.packets.capacity() > 256 {
            self.packets = VecDeque::new();
        }
        packet
    }

    pub(super) fn on_settled(&mut self, settled: &Settled) {
        let now = settled.now;
        let was_probing = self.probe_samples;
        for &(number, bytes) in settled.lost {
            self.lost += bytes;
            self.lost_in_round = true;
            if let Some(packet) = self.take(number) {
                self.on_packet_lost(&packet, bytes, now);
            }
        }
        // 每个确认批次的丢包算一次事件，供启动阶段判断队列是否已满。
        self.loss_events += u32::from(!settled.lost.is_empty());
        let mut newest: Option<Packet> = None;
        let mut acked = 0;
        for &(number, bytes) in settled.acked {
            acked += bytes;
            self.delivered += bytes;
            if let Some(packet) = self.take(number)
                && newest.is_none_or(|newest| {
                    (packet.delivered, packet.sent) >= (newest.delivered, newest.sent)
                })
            {
                newest = Some(packet);
            }
        }
        if acked == 0 {
            if was_probing != self.probe_samples {
                self.set_window(0);
            }
            return;
        }
        if self.app_limited > 0 && self.delivered > self.app_limited {
            self.app_limited = 0;
        }
        let in_flight = settled.in_flight;
        if settled.starved {
            self.app_limited = (self.delivered + in_flight).max(1);
        }
        let mut rate = None;
        let mut round_start = false;
        if let Some(packet) = newest {
            let app_limited = packet.app_limited;
            let delivered = self.delivered - packet.delivered;
            let sending = packet.sent.saturating_duration_since(packet.first_sent);
            let acking = now.saturating_duration_since(packet.delivered_at);
            let interval = sending.max(acking);
            self.first_sent = packet.sent;
            self.delivered_at = now;
            if interval >= self.min_rtt.unwrap_or_default() && !interval.is_zero() {
                rate = Some(delivered as f64 / interval.as_secs_f64());
            }
            if packet.delivered >= self.round_end {
                self.round_end = self.delivered;
                self.round += 1;
                self.rounds_since_probe += 1;
                round_start = true;
            }
            self.update_signals(&packet, rate, delivered, app_limited);
            self.update_aggregation(acked, now);
            self.check_filled(rate, round_start, app_limited);
            self.update_phase(&packet, acked, in_flight, app_limited, round_start, now);
        }
        self.update_min_rtt(settled, in_flight, now);
        if let Some(packet) = newest
            && packet.delivered >= self.loss_round_end
        {
            self.loss_round_end = self.delivered;
            self.latest_bandwidth = rate.unwrap_or(0.0);
            self.latest_delivered = self.delivered - packet.delivered;
            self.lost_in_round = false;
        }
        if round_start {
            self.loss_events = 0;
        }
        self.set_pacing_rate();
        self.set_window(acked);
    }

    // ---- The model ----

    fn max_bandwidth(&self) -> f64 {
        self.bandwidth[0].max(self.bandwidth[1])
    }

    /// Bandwidth to assume now.
    fn estimate(&self) -> f64 {
        let max = self.max_bandwidth();
        self.short_bandwidth.map_or(max, |short| short.min(max))
    }

    /// Bytes in flight that fill the path `gain` times over.
    fn target(&self, bandwidth: f64, gain: f64) -> u64 {
        let Some(min_rtt) = self.min_rtt else {
            return INITIAL_PACKETS * self.mss;
        };
        let bytes = (bandwidth * min_rtt.as_secs_f64() * gain) as u64;
        // Room for what the sender and receiver batch up.
        let mut bytes = bytes.max(MIN_PACKETS * self.mss) + 2 * self.mss;
        if self.phase == Phase::Up {
            bytes += 2 * self.mss;
        }
        bytes
    }

    fn update_signals(
        &mut self,
        packet: &Packet,
        rate: Option<f64>,
        delivered: u64,
        limited: bool,
    ) {
        if let Some(rate) = rate {
            self.latest_bandwidth = self.latest_bandwidth.max(rate);
            if !limited || rate >= self.max_bandwidth() {
                self.bandwidth[1] = self.bandwidth[1].max(rate);
            }
        }
        self.latest_delivered = self.latest_delivered.max(delivered);
        if packet.delivered < self.loss_round_end {
            return;
        }
        // One round trip has passed. React to its losses unless probing.
        let probing = matches!(self.phase, Phase::Startup | Phase::Refill | Phase::Up);
        if probing || !self.lost_in_round {
            return;
        }
        let bandwidth = self.short_bandwidth.unwrap_or(self.max_bandwidth());
        self.short_bandwidth = Some(self.latest_bandwidth.max(bandwidth * BETA));
        let in_flight = self.short_in_flight.unwrap_or(self.window);
        self.short_in_flight = Some(self.latest_delivered.max((in_flight as f64 * BETA) as u64));
    }

    /// Acknowledgements that arrive in bursts need a larger window to keep
    /// the path busy between them.
    fn update_aggregation(&mut self, acked: u64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.aggregation_start);
        let mut expected = (self.estimate() * elapsed.as_secs_f64()) as u64;
        if self.aggregation_delivered <= expected {
            self.aggregation_delivered = 0;
            self.aggregation_start = now;
            expected = 0;
        }
        self.aggregation_delivered += acked;
        let extra = (self.aggregation_delivered - expected).min(self.window);
        let rounds = if self.filled { AGGREGATION_ROUNDS } else { 1 };
        if self.round >= self.aggregation[1].1 + rounds {
            self.aggregation = [self.aggregation[1], (0, self.round)];
        }
        self.aggregation[1].0 = self.aggregation[1].0.max(extra);
    }

    fn check_filled(&mut self, rate: Option<f64>, round_start: bool, app_limited: bool) {
        if self.full_now || !round_start || app_limited {
            return;
        }
        let rate = rate.unwrap_or(0.0);
        if rate >= self.full_bandwidth * 1.25 {
            self.reset_full();
            self.full_bandwidth = rate;
            return;
        }
        self.full_rounds += 1;
        self.full_now = self.full_rounds >= 3;
        self.filled |= self.full_now;
    }

    fn reset_full(&mut self) {
        self.full_bandwidth = 0.0;
        self.full_rounds = 0;
        self.full_now = false;
    }

    fn update_min_rtt(&mut self, settled: &Settled, in_flight: u64, now: Instant) {
        let expired = now.saturating_duration_since(self.probe_rtt_min_at) > PROBE_RTT_INTERVAL;
        if let Some(rtt) = settled.rtt
            && (expired || self.probe_rtt_min.is_none_or(|min| rtt <= min))
        {
            self.probe_rtt_min = Some(rtt);
            self.probe_rtt_min_at = now;
        }
        let stale = now.saturating_duration_since(self.min_rtt_at) > MIN_RTT_WINDOW;
        if let Some(rtt) = self.probe_rtt_min
            && (stale || self.min_rtt.is_none_or(|min| rtt <= min))
        {
            self.min_rtt = Some(rtt);
            self.min_rtt_at = self.probe_rtt_min_at;
        }
        // An application that pauses drains the path by itself.
        if expired && self.phase != Phase::ProbeRtt && self.app_limited == 0 {
            self.prior_window = self.window.max(self.prior_window);
            self.phase = Phase::ProbeRtt;
            self.pacing_gain = 1.0;
            self.window_gain = PROBE_RTT_WINDOW_GAIN;
            self.probe_rtt_done = None;
            self.acks = Acks::ProbeStopping;
        }
        if self.phase != Phase::ProbeRtt {
            return;
        }
        match self.probe_rtt_done {
            None if in_flight <= self.probe_rtt_window() => {
                self.probe_rtt_done = Some(now + PROBE_RTT_TIME);
                self.probe_rtt_round_end = self.delivered;
            }
            Some(done) if now >= done && self.round_end > self.probe_rtt_round_end => {
                self.probe_rtt_min_at = now;
                self.window = self.window.max(self.prior_window);
                self.reset_short();
                if self.filled {
                    self.enter_down(now);
                    self.enter_cruise();
                } else {
                    self.phase = Phase::Startup;
                    self.pacing_gain = STARTUP_GAIN;
                    self.window_gain = WINDOW_GAIN;
                }
            }
            _ => {}
        }
    }

    fn probe_rtt_window(&self) -> u64 {
        self.target(self.estimate(), PROBE_RTT_WINDOW_GAIN)
            .max(MIN_PACKETS * self.mss)
    }

    fn reset_short(&mut self) {
        self.short_bandwidth = None;
        self.short_in_flight = None;
    }

    // ---- Phases ----

    fn probing_bandwidth(&self) -> bool {
        matches!(
            self.phase,
            Phase::Down | Phase::Cruise | Phase::Refill | Phase::Up
        )
    }

    fn update_phase(
        &mut self,
        packet: &Packet,
        acked: u64,
        in_flight: u64,
        app_limited: bool,
        round_start: bool,
        now: Instant,
    ) {
        if self.phase == Phase::Startup {
            let lost = self.lost - packet.lost;
            if round_start
                && self.loss_events >= STARTUP_LOSS_EVENTS
                && lost as f64 > LOSS_THRESHOLD * packet.in_flight as f64
            {
                self.filled = true;
                self.long_in_flight = Some(
                    self.target(self.max_bandwidth(), 1.0)
                        .max(self.latest_delivered),
                );
            }
            if self.filled {
                self.phase = Phase::Drain;
                self.pacing_gain = DRAIN_GAIN;
            }
        }
        if self.phase == Phase::Drain && in_flight <= self.target(self.max_bandwidth(), 1.0) {
            self.enter_down(now);
        }
        if !self.filled {
            return;
        }
        self.adapt_long(packet, acked, app_limited, round_start);
        if !self.probing_bandwidth() {
            return;
        }
        match self.phase {
            Phase::Down => {
                if self.probe_due(now) {
                    self.enter_refill();
                } else if in_flight <= self.with_headroom()
                    && in_flight <= self.target(self.max_bandwidth(), 1.0)
                {
                    self.enter_cruise();
                }
            }
            Phase::Cruise if self.probe_due(now) => self.enter_refill(),
            Phase::Refill if round_start => {
                // The pipe is full again, so a higher rate now shows.
                self.probe_samples = true;
                self.phase = Phase::Up;
                self.acks = Acks::ProbeStarting;
                self.pacing_gain = 1.25;
                self.window_gain = PROBE_UP_WINDOW_GAIN;
                self.reset_full();
                self.full_bandwidth = self.latest_bandwidth;
                self.cycle_start = now;
                self.raise_slope();
            }
            Phase::Up => {
                let bounded = self.window >= self.long_in_flight.unwrap_or(u64::MAX);
                if bounded {
                    self.reset_full();
                    self.full_bandwidth = self.latest_bandwidth;
                } else if self.full_now {
                    self.enter_down(now);
                }
                let min_rtt = self.min_rtt.unwrap_or_default();
                if bounded
                    && now.saturating_duration_since(self.cycle_start) > min_rtt
                    && in_flight >= self.target(self.max_bandwidth(), 1.25)
                {
                    self.enter_down(now);
                }
            }
            _ => {}
        }
    }

    fn with_headroom(&self) -> u64 {
        self.long_in_flight.map_or(u64::MAX, |limit| {
            let headroom = ((limit as f64 * HEADROOM) as u64).max(self.mss);
            limit.saturating_sub(headroom).max(MIN_PACKETS * self.mss)
        })
    }

    fn probe_due(&self, now: Instant) -> bool {
        let packets = self.target(self.max_bandwidth(), 1.0) / self.mss;
        now.saturating_duration_since(self.cycle_start) > self.probe_wait
            || self.rounds_since_probe >= packets.min(MAX_PROBE_ROUNDS)
    }

    fn enter_down(&mut self, now: Instant) {
        self.probe_samples = false;
        self.reset_short_unless_losing();
        self.up_step = u64::MAX;
        self.rounds_since_probe = u64::from(rand::random::<bool>());
        self.probe_wait = Duration::from_millis(2000 + u64::from(rand::random::<u16>() % 1000));
        self.cycle_start = now;
        self.acks = Acks::ProbeStopping;
        self.phase = Phase::Down;
        self.pacing_gain = 0.9;
        self.window_gain = WINDOW_GAIN;
        self.round_end = self.delivered;
    }

    fn reset_short_unless_losing(&mut self) {
        if !self.lost_in_round {
            self.reset_short();
        }
    }

    fn enter_cruise(&mut self) {
        self.phase = Phase::Cruise;
        self.pacing_gain = 1.0;
        self.window_gain = WINDOW_GAIN;
    }

    fn enter_refill(&mut self) {
        self.reset_short();
        self.up_rounds = 0;
        self.up_acked = 0;
        self.acks = Acks::Refilling;
        self.phase = Phase::Refill;
        self.pacing_gain = 1.0;
        self.window_gain = WINDOW_GAIN;
        self.round_end = self.delivered;
    }

    /// Double the steps by which probing raises the limit every round.
    fn raise_slope(&mut self) {
        let growth = self.mss << self.up_rounds.min(30);
        self.up_rounds = (self.up_rounds + 1).min(30);
        self.up_step = (self.window / growth.max(1)).max(1) * self.mss;
    }

    fn adapt_long(&mut self, packet: &Packet, acked: u64, app_limited: bool, round_start: bool) {
        if self.acks == Acks::ProbeStarting && round_start {
            self.acks = Acks::ProbeFeedback;
        }
        if self.acks == Acks::ProbeStopping && round_start {
            if self.probing_bandwidth() && !app_limited {
                // A new cycle: forget the bandwidth of the one before last.
                self.bandwidth = [self.bandwidth[1], 0.0];
            }
            self.acks = Acks::Init;
        }
        if self.excessive(self.lost - packet.lost, packet.in_flight) {
            return;
        }
        let Some(limit) = self.long_in_flight else {
            return;
        };
        self.long_in_flight = Some(limit.max(packet.in_flight));
        if self.phase == Phase::Up && self.window >= limit {
            self.up_acked += acked;
            if self.up_acked >= self.up_step {
                let steps = self.up_acked / self.up_step;
                self.up_acked -= steps * self.up_step;
                self.long_in_flight = Some(
                    (limit + steps * self.mss)
                        .max(packet.in_flight)
                        .min(MAX_WINDOW),
                );
            }
            if round_start {
                self.raise_slope();
            }
        }
    }

    fn excessive(&self, lost: u64, in_flight: u64) -> bool {
        lost as f64 > in_flight as f64 * LOSS_THRESHOLD
    }

    fn on_packet_lost(&mut self, packet: &Packet, bytes: u64, now: Instant) {
        if !self.probe_samples {
            return;
        }
        let lost = self.lost - packet.lost;
        if !self.excessive(lost, packet.in_flight) {
            return;
        }
        self.probe_samples = false;
        if !packet.app_limited {
            // Where within this packet's flight the loss became excessive.
            let before = packet.in_flight.saturating_sub(bytes) as f64;
            let lost_before = lost.saturating_sub(bytes) as f64;
            let prefix =
                ((LOSS_THRESHOLD * before - lost_before) / (1.0 - LOSS_THRESHOLD)).max(0.0);
            let target = self.target(self.estimate(), 1.0).min(self.window) as f64;
            self.long_in_flight = Some((before + prefix).max(target * BETA) as u64);
        }
        if self.phase == Phase::Up {
            self.enter_down(now);
        }
    }

    // ---- Output ----

    fn set_pacing_rate(&mut self) {
        let rate = self.pacing_gain * self.estimate() * PACING_MARGIN;
        if rate > 0.0 && (self.filled || rate > self.pacing_rate) {
            self.pacing_rate = rate;
        }
    }

    fn set_window(&mut self, acked: u64) {
        let minimum = MIN_PACKETS * self.mss;
        let extra = self.aggregation[0].0.max(self.aggregation[1].0);
        let wanted = self.target(self.estimate(), self.window_gain) + extra;
        self.window += acked;
        if self.filled {
            self.window = self.window.min(wanted);
        } else if self.window >= wanted && self.delivered >= INITIAL_PACKETS * self.mss {
            self.window = (self.window - acked).max(wanted.min(self.window));
        }
        let mut limit = MAX_WINDOW;
        if self.probing_bandwidth() && self.phase != Phase::Cruise {
            limit = self.long_in_flight.unwrap_or(limit);
        } else if matches!(self.phase, Phase::Cruise | Phase::ProbeRtt) {
            limit = self.with_headroom();
        }
        limit = limit.min(self.short_in_flight.unwrap_or(limit));
        if self.phase == Phase::ProbeRtt {
            limit = limit.min(self.probe_rtt_window());
        }
        self.window = self.window.min(limit).clamp(minimum, MAX_WINDOW);
    }

    /// Nothing arrived for a whole timeout: start over from one packet, but
    /// keep the model.
    pub(super) fn on_timeout(&mut self) {
        self.prior_window = self.prior_window.max(self.window);
        self.window = self.mss;
    }
}
