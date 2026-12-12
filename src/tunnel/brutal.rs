//! Loss compensation shared by Hysteria2 and ShadowQUIC Brutal senders.
use std::time::Instant;

const SAMPLE_SECONDS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATIO: f64 = 0.8;

#[derive(Clone, Copy, Default)]
struct Sample {
    second: u64,
    acknowledged: u64,
    lost: u64,
}

#[derive(Clone, Copy)]
pub(super) struct DeliveryRate {
    epoch: Instant,
    samples: [Sample; SAMPLE_SECONDS],
}

impl DeliveryRate {
    pub(super) fn new(epoch: Instant) -> Self {
        Self {
            epoch,
            samples: [Sample::default(); SAMPLE_SECONDS],
        }
    }

    pub(super) fn update(
        &mut self,
        now: Instant,
        acknowledged: u64,
        lost: u64,
        target: u64,
    ) -> u64 {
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
        if total >= MIN_SAMPLES && losses != 0 {
            let ratio = (acks as f64 / total as f64).max(MIN_ACK_RATIO);
            (target as f64 / ratio) as u64
        } else {
            target
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn loss_compensation_has_a_sample_threshold_a_cap_and_expiry() {
        let now = Instant::now();
        let mut rate = DeliveryRate::new(now);
        assert_eq!(rate.update(now, 29, 20, 800), 800);
        assert_eq!(rate.update(now, 1, 0, 800), 1000);
        assert_eq!(rate.update(now + Duration::from_secs(5), 50, 0, 800), 800);
    }
}
