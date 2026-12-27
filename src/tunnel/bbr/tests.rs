use super::*;
use std::{cmp::Reverse, collections::BinaryHeap};

const MTU: u64 = 1252;
const MILLISECOND: u64 = 1_000_000;

/// A bulk sender behind one bottleneck, driven by virtual time.
struct Path {
    /// Bytes per second from each point in time.
    rates: &'static [(u64, u64)],
    round_trip: u64,
    /// Longest queueing delay before the bottleneck drops packets.
    queue: u64,
    jitter: u64,
    /// One packet out of this many is dropped at random.
    drop_one_in: u64,
}

#[derive(Default)]
struct Report {
    sent: u64,
    delivered: u64,
    /// Bytes delivered in each 100 ms interval.
    intervals: Vec<u64>,
}

impl Report {
    /// Longest time without any delivery, in intervals.
    fn stall(&self) -> usize {
        self.intervals
            .split(|bytes| *bytes != 0)
            .map(<[u64]>::len)
            .max()
            .unwrap_or(0)
    }

    fn rate(&self, seconds: std::ops::Range<usize>) -> u64 {
        let length = seconds.len() as u64;
        let intervals = &self.intervals[seconds.start * 10..seconds.end * 10];
        intervals.iter().sum::<u64>() / length
    }
}

impl Path {
    fn run(&self, profile: Profile, seconds: u64) -> Report {
        let epoch = Instant::now();
        let at = |time: u64| epoch + Duration::from_nanos(time);
        let mut bbr = Config::new(0, profile).build(epoch, MTU as u16, Duration::ZERO);
        let mut report = Report {
            intervals: vec![0; seconds as usize * 10],
            ..Report::default()
        };
        // A fixed linear congruential sequence keeps the runs repeatable.
        let mut seed = 42u64;
        let mut random = move |bound: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % bound.max(1)
        };
        let mut acks = BinaryHeap::new();
        let mut sent: std::collections::BTreeMap<u64, u64> = Default::default();
        let (mut now, mut next, mut in_flight, mut link_free) = (0, 0u64, 0u64, 0u64);
        while now < seconds * 1_000 * MILLISECOND {
            while in_flight + MTU < bbr.window() && bbr.deadline(at(now), MTU) <= at(now) {
                in_flight += MTU;
                sent.insert(next, now);
                bbr.on_packet_sent(at(now), next, MTU, in_flight, true);
                report.sent += MTU;
                let rate = self
                    .rates
                    .iter()
                    .rev()
                    .find(|(from, _)| *from <= now)
                    .unwrap()
                    .1;
                let queued = link_free.max(now);
                if queued - now <= self.queue
                    && (self.drop_one_in == 0 || random(self.drop_one_in) != 0)
                {
                    link_free = queued + MTU * 1_000 * MILLISECOND / rate;
                    let arrival = link_free + self.round_trip + random(self.jitter);
                    acks.push(Reverse((arrival, next)));
                }
                next += 1;
            }
            let ack = acks.peek().map(|Reverse((time, _))| *time);
            let paced = (in_flight + MTU < bbr.window())
                .then(|| bbr.deadline(at(now), MTU).duration_since(epoch).as_nanos() as u64);
            let Some(wake) = ack.into_iter().chain(paced).min() else {
                // Everything in flight was dropped: only a probe timeout helps.
                now += 3 * self.round_trip;
                let lost: Vec<_> = sent.keys().map(|packet| (*packet, MTU)).collect();
                bbr.on_packets(
                    at(now),
                    in_flight,
                    &[],
                    &lost,
                    Duration::from_nanos(self.round_trip),
                );
                sent.clear();
                in_flight = 0;
                continue;
            };
            now = now.max(wake);
            let mut acked = Vec::new();
            while let Some(Reverse((time, packet))) = acks.peek().copied() {
                if time > now {
                    break;
                }
                acks.pop();
                // Packets already declared lost no longer count.
                if sent.remove(&packet).is_some() {
                    acked.push((packet, MTU));
                }
                report.delivered += MTU;
                if let Some(slot) = report
                    .intervals
                    .get_mut((time / (100 * MILLISECOND)) as usize)
                {
                    *slot += MTU;
                }
            }
            let Some(&(largest, _)) = acked.iter().max() else {
                continue;
            };
            acked.sort_unstable();
            let lost: Vec<_> = sent
                .range(..largest.saturating_sub(2))
                .map(|(packet, _)| (*packet, MTU))
                .collect();
            for (packet, _) in &lost {
                sent.remove(packet);
            }
            let prior = in_flight;
            in_flight -= (acked.len() + lost.len()) as u64 * MTU;
            let rtt = Duration::from_nanos(self.round_trip);
            bbr.on_packets(at(now), prior, &acked, &lost, rtt);
        }
        report
    }
}

const PROFILES: [Profile; 3] = [
    Profile::Standard,
    Profile::Conservative,
    Profile::Aggressive,
];

#[test]
fn fills_a_long_path_despite_random_loss() {
    let path = Path {
        rates: &[(0, 12_500_000)],
        round_trip: 140 * MILLISECOND,
        queue: 140 * MILLISECOND,
        jitter: 0,
        drop_one_in: 200,
    };
    for profile in PROFILES {
        let report = path.run(profile, 20);
        let rate = report.rate(5..20);
        assert!(rate > 9_000_000, "{profile:?}: {rate} bytes per second");
        assert!(
            report.sent < report.delivered * 13 / 10,
            "{profile:?}: sent {} to deliver {}",
            report.sent,
            report.delivered,
        );
        assert!(report.stall() < 10, "{profile:?}: {}", report.stall());
    }
}

#[test]
fn reordering_does_not_flood_or_stall_the_path() {
    let path = Path {
        rates: &[(0, 12_500_000)],
        round_trip: 140 * MILLISECOND,
        queue: 140 * MILLISECOND,
        jitter: 4 * MILLISECOND,
        drop_one_in: 200,
    };
    for profile in PROFILES {
        let report = path.run(profile, 20);
        assert!(
            report.sent < report.delivered * 13 / 10,
            "{profile:?}: sent {} to deliver {}",
            report.sent,
            report.delivered,
        );
        assert!(report.stall() < 10, "{profile:?}: {}", report.stall());
        assert!(report.rate(5..20) > 1_000_000, "{}", report.rate(5..20));
    }
}

#[test]
fn follows_a_bottleneck_that_narrows() {
    let path = Path {
        rates: &[(0, 12_500_000), (10_000 * MILLISECOND, 2_500_000)],
        round_trip: 100 * MILLISECOND,
        queue: 200 * MILLISECOND,
        jitter: 0,
        drop_one_in: 0,
    };
    for profile in PROFILES {
        let before = path.run(profile, 15);
        let after = path.run(profile, 30);
        let sent = (after.sent - before.sent) / 15;
        // Probing overshoots by a quarter. An estimate that never drops would
        // keep sending at five times the new rate.
        assert!(sent < 3_750_000, "{profile:?}: sent {sent} per second");
        assert!(after.rate(15..30) > 2_000_000, "{profile:?}");
    }
}

#[test]
fn tracking_state_is_released_after_a_burst() {
    let now = Instant::now();
    let mut bbr = Config::new(0, Profile::Standard).build(now, MTU as u16, Duration::ZERO);
    for packet in 0..20_000 {
        bbr.on_packet_sent(now, packet, MTU, (packet + 1) * MTU, true);
    }
    let acked: Vec<_> = (0..20_000).map(|packet| (packet, MTU)).collect();
    let later = now + Duration::from_millis(50);
    bbr.on_packets(later, 20_000 * MTU, &acked, &[], Duration::from_millis(50));
    assert!(bbr.sampler.tracked_capacity() <= 512);
}

#[test]
fn delivery_rates_preserve_rounding_and_saturation() {
    let limit = u64::MAX / 1_000_000_000;
    for bytes in [0, 1, MTU, limit - 1, limit, limit + 1, u64::MAX] {
        for nanos in [0, 1, 3, 1_000_001, 1_000_000_000, u64::MAX] {
            let expected = u128::from(bytes) * 1_000_000_000 / u128::from(nanos.max(1)) * 8;
            assert_eq!(
                bandwidth(bytes, nanos),
                u64::try_from(expected).unwrap_or(u64::MAX)
            );
        }
    }
}

#[test]
fn pacing_budget_and_deadline_match_full_width_products() {
    let start = Instant::now();
    let mut bbr = Config::new(0, Profile::Standard).build(start, MTU as u16, Duration::ZERO);
    let limit = u64::MAX / 1_000_000_000;
    bbr.paced_at = bbr.time(start);
    bbr.budget = 7;
    for bits in [0, 1, 100_000_007, 20_000_000_000, u64::MAX] {
        bbr.pacing_rate = bits;
        let rate = u128::from(bbr.pacing_rate());
        let earned = |nanos: u64| (rate * u128::from(nanos) / 1_000_000_000) as u64;
        let burst = earned(MAX_BURST_DELAY).max(MAX_BURST_PACKETS * bbr.mtu);
        for nanos in [0, 1, 999_999, MAX_BURST_DELAY, 1_000_000_000] {
            let now = start + Duration::from_nanos(nanos);
            let expected = burst.min(7 + earned(nanos));
            assert_eq!(bbr.budget_at(bbr.time(now)), expected);
            for bytes in [7, MTU, 64 * MTU, limit, limit + 1] {
                let when = if bytes <= expected {
                    now
                } else {
                    let wait = (u128::from(bytes - 7) * 1_000_000_000).div_ceil(rate) as u64;
                    now + Duration::from_nanos(
                        wait.max(MIN_PACING_DELAY).saturating_sub(nanos).max(1_000),
                    )
                };
                assert_eq!(bbr.deadline(now, bytes), when);
            }
        }
    }
}
