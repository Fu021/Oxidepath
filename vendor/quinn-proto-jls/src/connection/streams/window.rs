use crate::{Duration, Instant, VarInt};

#[derive(Debug)]
pub(super) struct AutoWindow {
    size: u64,
    maximum: u64,
    epoch_offset: u64,
    epoch_time: Option<Instant>,
}

impl AutoWindow {
    pub(super) fn new(initial: u64, maximum: u64) -> Self {
        Self {
            size: initial,
            maximum,
            epoch_offset: 0,
            epoch_time: None,
        }
    }

    pub(super) fn start(&mut self, now: Instant) {
        self.epoch_time.get_or_insert(now);
    }

    pub(super) fn update(&mut self, consumed: u64, now: Instant, rtt: Duration) -> Option<u64> {
        let read = consumed.saturating_sub(self.epoch_offset);
        if read <= self.size / 2 || rtt.is_zero() {
            return None;
        }
        let elapsed = self
            .epoch_time
            .map_or(Duration::MAX, |epoch| now.saturating_duration_since(epoch));
        let increase =
            elapsed.as_secs_f64() < 4.0 * (read as f64 / self.size as f64) * rtt.as_secs_f64();
        self.epoch_offset = consumed;
        self.epoch_time = Some(now);
        if increase {
            let previous = self.size;
            self.size = self
                .size
                .saturating_mul(2)
                .min(self.maximum)
                .min(VarInt::MAX.into_inner())
                .max(previous);
            if self.size > previous {
                return Some(self.size);
            }
        }
        None
    }

    pub(super) fn size(&self) -> u64 {
        self.size
    }

    pub(super) fn ensure_minimum(
        &mut self,
        minimum: u64,
        consumed: u64,
        now: Instant,
    ) -> Option<u64> {
        if minimum <= self.size {
            return None;
        }
        let previous = self.size;
        self.size = self.size.max(minimum.min(self.maximum));
        self.epoch_offset = consumed;
        self.epoch_time = Some(now);
        (self.size > previous).then_some(self.size)
    }
}
