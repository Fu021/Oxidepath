//! Per-packet delivery rate samples and the windowed filters over them.
use std::collections::VecDeque;

const SECOND: u128 = 1_000_000_000;
/// Tracking storage kept once the packets it covered are gone.
const IDLE_PACKETS: usize = 64;

/// Bits per second for `bytes` delivered within `time` nanoseconds.
pub(super) fn bandwidth(bytes: u64, time: u64) -> u64 {
    // 速率先按字节取整再转为比特。只有超出 64 位乘积的样本才需要宽除法。
    let time = time.max(1);
    if let Some(scaled) = bytes.checked_mul(SECOND as u64) {
        return (scaled / time).saturating_mul(8);
    }
    let rate = u128::from(bytes) * SECOND / u128::from(time) * 8;
    u64::try_from(rate).unwrap_or(u64::MAX)
}

fn bytes_in(bandwidth: u64, time: u64) -> u64 {
    (u128::from(bandwidth) * u128::from(time) / (8 * SECOND)) as u64
}

pub(super) trait Rank: Copy + Default {
    fn rank(self) -> u64;
}

impl Rank for u64 {
    fn rank(self) -> u64 {
        self
    }
}

/// Best three samples of the last `length` rounds, after Kathleen Nichols'
/// windowed filter.
#[derive(Debug, Clone)]
pub(super) struct WindowedMax<T> {
    length: u64,
    best: [(T, u64); 3],
}

impl<T: Rank> WindowedMax<T> {
    pub(super) fn new(length: u64) -> Self {
        Self {
            length,
            best: Default::default(),
        }
    }

    pub(super) fn best(&self) -> T {
        self.best[0].0
    }

    pub(super) fn reset(&mut self, sample: T, round: u64) {
        self.best = [(sample, round); 3];
    }

    pub(super) fn update(&mut self, sample: T, round: u64) {
        let new = (sample, round);
        let rank = sample.rank();
        let age = |entry: (T, u64)| round.wrapping_sub(entry.1);
        if self.best[0].0.rank() == 0
            || rank >= self.best[0].0.rank()
            || age(self.best[2]) > self.length
        {
            self.reset(sample, round);
            return;
        }
        if rank >= self.best[1].0.rank() {
            self.best[1] = new;
            self.best[2] = new;
        } else if rank >= self.best[2].0.rank() {
            self.best[2] = new;
        }
        if age(self.best[0]) > self.length {
            self.best = [self.best[1], self.best[2], new];
            if age(self.best[0]) > self.length {
                self.best = [self.best[1], self.best[2], self.best[2]];
            }
        } else if self.best[1].0.rank() == self.best[0].0.rank()
            && age(self.best[1]) > self.length / 4
        {
            self.best[1] = new;
            self.best[2] = new;
        } else if self.best[2].0.rank() == self.best[1].0.rank()
            && age(self.best[2]) > self.length / 2
        {
            self.best[2] = new;
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ExtraAcked {
    extra: u64,
    bytes: u64,
    time: u64,
    round: u64,
}

impl Rank for ExtraAcked {
    fn rank(self) -> u64 {
        self.extra
    }
}

/// Bytes acknowledged faster than the estimated bandwidth accounts for.
#[derive(Debug, Clone)]
struct AckAggregation {
    filter: WindowedMax<ExtraAcked>,
    epoch_start: u64,
    epoch_bytes: u64,
    /// Expect more aggregation and re-evaluate it when the bandwidth grows.
    careful: bool,
}

impl AckAggregation {
    fn update(&mut self, estimate: u64, grown: bool, round: u64, now: u64, acked: u64) -> u64 {
        if self.careful && grown {
            let samples = self.filter.best;
            self.filter.best = Default::default();
            for (mut sample, _) in samples {
                let expected = bytes_in(estimate, sample.time);
                if expected < sample.bytes {
                    sample.extra = sample.bytes - expected;
                    self.filter.update(sample, sample.round);
                }
            }
        }
        let time = now.saturating_sub(self.epoch_start);
        let expected = bytes_in(estimate, time);
        let threshold = expected * if self.careful { 2 } else { 1 };
        if self.epoch_start == 0 || self.epoch_bytes <= threshold {
            self.epoch_bytes = acked;
            self.epoch_start = now;
            return 0;
        }
        self.epoch_bytes += acked;
        let extra = self.epoch_bytes - expected;
        self.filter.update(
            ExtraAcked {
                extra,
                bytes: self.epoch_bytes,
                time,
                round: 0,
            },
            round,
        );
        extra
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AckPoint {
    at: u64,
    total_acked: u64,
}

/// State of the connection when a packet left.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SentState {
    sent_at: u64,
    total_sent: u64,
    total_acked: u64,
    total_sent_at_last_acked: u64,
    last_acked_sent_at: u64,
    last_acked_at: u64,
    pub(super) in_flight: u64,
    /// Zero for packet numbers that are not tracked.
    size: u32,
    pub(super) app_limited: bool,
}

#[derive(Debug, Clone, Default)]
struct SentPackets {
    first: u64,
    states: VecDeque<SentState>,
}

impl SentPackets {
    fn insert(&mut self, packet: u64, state: SentState) {
        if self.states.is_empty() {
            self.first = packet;
        }
        let Some(index) = packet.checked_sub(self.first) else {
            return;
        };
        let index = index as usize;
        match index.cmp(&self.states.len()) {
            std::cmp::Ordering::Less => return,
            std::cmp::Ordering::Equal => {}
            std::cmp::Ordering::Greater => self.states.resize(index, SentState::default()),
        }
        self.states.push_back(state);
    }

    fn get(&self, packet: u64) -> Option<SentState> {
        let index = usize::try_from(packet.checked_sub(self.first)?).ok()?;
        self.states
            .get(index)
            .copied()
            .filter(|state| state.size != 0)
    }

    fn forget_before(&mut self, packet: u64) {
        let skip = packet
            .saturating_sub(self.first)
            .min(self.states.len() as u64);
        self.states.drain(..skip as usize);
        self.first += skip;
        while self.states.front().is_some_and(|state| state.size == 0) {
            self.states.pop_front();
            self.first += 1;
        }
        let kept = self.states.len().max(IDLE_PACKETS);
        if self.states.capacity() / 8 > kept {
            self.states.shrink_to(kept * 2);
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Sample {
    pub(super) max_bandwidth: u64,
    pub(super) app_limited: bool,
    pub(super) rtt: Option<u64>,
    /// State of the largest packet in the batch.
    pub(super) last_state: Option<SentState>,
    pub(super) extra_acked: u64,
}

#[derive(Debug, Clone)]
pub(super) struct BandwidthSampler {
    total_sent: u64,
    pub(super) total_acked: u64,
    pub(super) total_lost: u64,
    total_sent_at_last_acked: u64,
    last_acked_sent_at: u64,
    last_acked_at: u64,
    last_sent: Option<u64>,
    app_limited: bool,
    app_limited_until: Option<u64>,
    packets: SentPackets,
    aggregation: AckAggregation,
    total_acked_after_last_event: u64,
    /// Ack points that open an aggregation epoch, used to avoid
    /// overestimating the bandwidth.
    recent: [AckPoint; 2],
    candidates: VecDeque<AckPoint>,
}

impl BandwidthSampler {
    pub(super) fn new(rounds: u64, careful: bool) -> Self {
        Self {
            total_sent: 0,
            total_acked: 0,
            total_lost: 0,
            total_sent_at_last_acked: 0,
            last_acked_sent_at: 0,
            last_acked_at: 0,
            last_sent: None,
            app_limited: false,
            app_limited_until: None,
            packets: SentPackets::default(),
            aggregation: AckAggregation {
                filter: WindowedMax::new(rounds),
                epoch_start: 0,
                epoch_bytes: 0,
                careful,
            },
            total_acked_after_last_event: 0,
            recent: Default::default(),
            candidates: VecDeque::new(),
        }
    }

    pub(super) fn max_extra_acked(&self) -> u64 {
        self.aggregation.filter.best().extra
    }

    pub(super) fn reset_extra_acked(&mut self, round: u64) {
        let empty = ExtraAcked {
            round,
            ..ExtraAcked::default()
        };
        self.aggregation.filter.reset(empty, round);
    }

    pub(super) fn on_app_limited(&mut self) {
        self.app_limited = true;
        self.app_limited_until = self.last_sent;
    }

    pub(super) fn on_packet_sent(
        &mut self,
        now: u64,
        packet: u64,
        bytes: u64,
        in_flight: u64,
        ack_eliciting: bool,
    ) {
        self.last_sent = Some(packet);
        if !ack_eliciting {
            return;
        }
        self.total_sent += bytes;
        self.packets.insert(
            packet,
            SentState {
                sent_at: now,
                total_sent: self.total_sent,
                total_acked: self.total_acked,
                total_sent_at_last_acked: self.total_sent_at_last_acked,
                last_acked_sent_at: self.last_acked_sent_at,
                last_acked_at: self.last_acked_at,
                in_flight: in_flight + bytes,
                size: bytes as u32,
                app_limited: self.app_limited,
            },
        );
    }

    pub(super) fn on_packets(
        &mut self,
        now: u64,
        acked: &[(u64, u64)],
        lost: &[(u64, u64)],
        estimate: u64,
        round: u64,
    ) -> Sample {
        let mut last_lost = None;
        for &(packet, bytes) in lost {
            self.total_lost += bytes;
            last_lost = self.packets.get(packet).or(last_lost);
        }
        let mut sample = Sample::default();
        if acked.is_empty() {
            sample.last_state = last_lost;
            return sample;
        }
        let mut last_acked = None;
        for &(packet, _) in acked {
            let Some((state, rate)) = self.on_packet_acked(now, packet) else {
                continue;
            };
            last_acked = Some(state);
            let rtt = now.saturating_sub(state.sent_at);
            if rtt != 0 {
                sample.rtt = Some(sample.rtt.map_or(rtt, |best: u64| best.min(rtt)));
            }
            if rate > sample.max_bandwidth {
                sample.max_bandwidth = rate;
                sample.app_limited = state.app_limited;
            }
        }
        let lost_is_newer = lost.last().map(|(packet, _)| packet) > acked.last().map(|(p, _)| p);
        sample.last_state = match (last_acked, last_lost) {
            (Some(_), Some(state)) if lost_is_newer => Some(state),
            (Some(state), _) | (None, Some(state)) => Some(state),
            (None, None) => None,
        };

        let newly_acked = self.total_acked - self.total_acked_after_last_event;
        if newly_acked != 0 {
            self.total_acked_after_last_event = self.total_acked;
            sample.extra_acked = self.aggregation.update(
                estimate.max(sample.max_bandwidth),
                sample.max_bandwidth > estimate,
                round,
                self.last_acked_at,
                newly_acked,
            );
            if self.aggregation.careful && sample.extra_acked == 0 {
                let previous = self.recent[usize::from(self.recent[0].total_acked == 0)];
                self.candidates.push_back(previous);
            }
        }
        sample
    }

    /// Returns the state at send and the bandwidth sample, if there is one.
    fn on_packet_acked(&mut self, now: u64, packet: u64) -> Option<(SentState, u64)> {
        let state = self.packets.get(packet)?;
        self.total_acked += u64::from(state.size);
        self.total_sent_at_last_acked = state.total_sent;
        self.last_acked_sent_at = state.sent_at;
        self.last_acked_at = now;
        if self.aggregation.careful {
            if now > self.recent[1].at {
                self.recent[0] = self.recent[1];
            }
            self.recent[1] = AckPoint {
                at: now,
                total_acked: self.total_acked,
            };
        }
        if self.app_limited && self.app_limited_until.is_none_or(|end| packet > end) {
            self.app_limited = false;
        }
        if state.last_acked_sent_at == 0 {
            return None;
        }
        let send_rate = if state.sent_at > state.last_acked_sent_at {
            bandwidth(
                state.total_sent - state.total_sent_at_last_acked,
                state.sent_at - state.last_acked_sent_at,
            )
        } else {
            u64::MAX
        };
        let start = self.ack_start(state.total_acked).unwrap_or(AckPoint {
            at: state.last_acked_at,
            total_acked: state.total_acked,
        });
        if now <= start.at {
            return None;
        }
        let ack_rate = bandwidth(self.total_acked - start.total_acked, now - start.at);
        Some((state, send_rate.min(ack_rate)))
    }

    /// Latest epoch start that was already acknowledged at `total_acked`.
    fn ack_start(&mut self, total_acked: u64) -> Option<AckPoint> {
        if !self.aggregation.careful {
            return None;
        }
        let newer = self
            .candidates
            .iter()
            .skip(1)
            .position(|point| point.total_acked > total_acked)
            .unwrap_or(self.candidates.len().checked_sub(1)?);
        self.candidates.drain(..newer);
        self.candidates.front().copied()
    }

    pub(super) fn forget_before(&mut self, packet: u64) {
        self.packets.forget_before(packet);
    }

    #[cfg(test)]
    pub(super) fn tracked_capacity(&self) -> usize {
        self.packets.states.capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_a_batch_skips_gaps_without_renumbering_later_packets() {
        let mut entries = SentPackets::default();
        for n in [10, 11, 15, 16, 21] {
            entries.insert(
                n,
                SentState {
                    size: n as u32,
                    ..SentState::default()
                },
            );
        }
        entries.insert(16, SentState::default());
        entries.forget_before(12);
        assert_eq!(entries.first, 15);
        assert!(entries.get(11).is_none());
        assert!(entries.get(14).is_none());
        assert_eq!(entries.get(15).unwrap().size, 15);
        entries.forget_before(13);
        assert_eq!(entries.get(16).unwrap().size, 16);
        entries.forget_before(20);
        assert_eq!(entries.first, 21);
        assert_eq!(entries.get(21).unwrap().size, 21);
        entries.forget_before(80);
        assert!(entries.states.is_empty());
        entries.insert(
            81,
            SentState {
                size: 1234,
                ..SentState::default()
            },
        );
        assert_eq!(entries.get(81).unwrap().size, 1234);
    }
}
