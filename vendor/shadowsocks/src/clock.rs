//! Oxidepath patch: AEAD-2022 timestamps follow a process-wide clock offset,
//! so the caller can apply an NTP correction like mihomo's `ntp.Now`.

use std::{sync::atomic::Ordering, time::SystemTime};

use portable_atomic::AtomicI64;

static OFFSET_NANOS: AtomicI64 = AtomicI64::new(0);

/// Sets the offset added to the system clock, in nanoseconds.
pub fn set_offset_nanos(nanos: i64) {
    OFFSET_NANOS.store(nanos, Ordering::Relaxed);
}

pub(crate) fn unix_seconds() -> u64 {
    let now = match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(n) => n.as_nanos() as i128,
        Err(_) => panic!("SystemTime::now() is before UNIX Epoch!"),
    };
    let adjusted = now + i128::from(OFFSET_NANOS.load(Ordering::Relaxed));
    (adjusted.max(0) / 1_000_000_000) as u64
}
