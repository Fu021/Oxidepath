//! Returns freed heap memory to the system. The glibc allocator keeps the pages of a released
//! configuration or a burst of connections, so the process would stay at its peak size.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::Notify,
    time::{self, Instant},
};

use crate::tunnel::statistics::Manager;

/// Lets the tasks that still hold replaced data finish first.
const SETTLE: Duration = Duration::from_millis(500);
const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Allocations of at least this size get their own mapping and return to the system when freed.
/// Relay buffers stay below it, because they come and go with every burst of data.
pub(crate) const MAPPED_BLOCK: usize = 36 * 1024;
const _: () =
    assert!(MAPPED_BLOCK > crate::tunnel::buffer::LARGE + crate::tunnel::buffer::HEADROOM);
/// The number of closed connections that is worth a pass over the heap.
const BURST: usize = 32;
/// Traffic that leaves enough holes in the heap for a pass once it quiets down, and the traffic
/// within one check that still counts as quiet.
const BULK: u64 = 64 << 20;
const QUIET: u64 = 1 << 20;
/// How long closed connections may keep state.
const LINGER: Duration = Duration::from_secs(20);

fn requested() -> &'static Notify {
    static REQUESTED: OnceLock<Notify> = OnceLock::new();
    REQUESTED.get_or_init(Notify::new)
}

static CLIENTS: AtomicUsize = AtomicUsize::new(0);
static RECENT_PEAK: AtomicUsize = AtomicUsize::new(0);

/// 短连接可能在两个采样点之间全部结束。每增加一整组才更新一次峰值，
/// 避免每条连接都写入第二个计数器。定时采样仍会记录当前连接数的精确值。
fn record_burst(peak: &AtomicUsize, active: usize) {
    if active.is_multiple_of(BURST) {
        peak.fetch_max(active, Ordering::Relaxed);
    }
}

/// Counts an accepted connection, which costs memory before it has a target to relay to.
pub(crate) struct Client(());

impl Client {
    pub(crate) fn new() -> Self {
        let active = CLIENTS.fetch_add(1, Ordering::Relaxed) + 1;
        record_burst(&RECENT_PEAK, active);
        Self(())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        CLIENTS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Schedules a release after large structures were dropped.
pub(crate) fn release_soon() {
    requested().notify_one();
}

/// Whether enough connections closed since the last release, given the most seen since then.
fn burst_over(peak: usize, active: usize) -> bool {
    peak >= active + BURST && active <= peak / 2
}

/// Notices when a bulk transfer went quiet.
#[derive(Default)]
struct Traffic {
    released: u64,
    last: u64,
}

impl Traffic {
    fn bulk_over(&mut self, total: u64) -> bool {
        let quiet = total - std::mem::replace(&mut self.last, total) <= QUIET;
        quiet && total - self.released >= BULK
    }
}

pub(crate) async fn watch(manager: Arc<Manager>) {
    let mut peak = 0;
    let mut traffic = Traffic::default();
    // Some state lingers, such as sockets of the TUN stack that are still closing, so each
    // release is followed by a second one.
    let mut second_pass = None;
    loop {
        let asked = time::timeout(CHECK_INTERVAL, requested().notified())
            .await
            .is_ok();
        peak = peak.max(RECENT_PEAK.swap(0, Ordering::Relaxed));
        let active = manager.active().max(CLIENTS.load(Ordering::Relaxed));
        peak = peak.max(active);
        let transferred = manager.transferred();
        let bulk_over = traffic.bulk_over(transferred);
        if asked {
            time::sleep(SETTLE).await;
            second_pass = Some(Instant::now() + LINGER);
        } else if bulk_over || burst_over(peak, active) {
            second_pass = Some(Instant::now() + LINGER);
        } else if second_pass.is_some_and(|due| due <= Instant::now()) {
            second_pass = None;
        } else {
            continue;
        }
        peak = active;
        traffic.released = transferred;
        let _ = tokio::task::spawn_blocking(trim).await;
    }
}

/// Limits heap fragmentation. Call it before the first thread starts.
///
/// By default glibc gives every thread its own heap and, once large blocks are freed, stops
/// mapping them separately, so each reload leaves a larger heap with more holes behind.
pub(crate) fn configure() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `mallopt` only sets allocator parameters, and no other thread runs yet.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_MMAP_THRESHOLD, MAPPED_BLOCK as libc::c_int);
    }
    // Where transparent huge pages are always on, the kernel grows sparse heaps to whole 2 MiB pages.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: this only sets a process attribute; the arguments the kernel requires to be zero are.
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn trim() {
    // SAFETY: `malloc_trim` takes the allocator's own locks and touches only free memory.
    unsafe {
        libc::malloc_trim(0);
    }
}

#[cfg(target_os = "macos")]
fn trim() {
    unsafe extern "C" {
        fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
    }
    // SAFETY: a null zone stands for all of them, and only free memory is touched.
    unsafe {
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos")))]
fn trim() {}

#[cfg(test)]
mod tests {
    use super::{AtomicUsize, BULK, BURST, Ordering, QUIET, Traffic, burst_over, record_burst};

    #[test]
    fn captures_short_bursts_between_samples() {
        let recent = AtomicUsize::new(0);
        for n in 1..BURST {
            record_burst(&recent, n);
        }
        assert_eq!(recent.load(Ordering::Relaxed), 0);
        for n in BURST..=500 {
            record_burst(&recent, n);
        }
        record_burst(&recent, BURST);
        let peak = recent.swap(0, Ordering::Relaxed);
        assert_eq!(peak, 500 / BURST * BURST);
        assert!(!burst_over(peak, 400));
        assert!(burst_over(peak, 0));
        assert!(!burst_over(recent.load(Ordering::Relaxed), 0));
    }

    #[test]
    fn releases_once_a_bulk_transfer_goes_quiet() {
        let mut traffic = Traffic::default();
        assert!(!traffic.bulk_over(BULK / 2));
        assert!(!traffic.bulk_over(BULK / 2));
        assert!(!traffic.bulk_over(BULK * 2));
        assert!(traffic.bulk_over(BULK * 2 + QUIET));
        traffic.released = traffic.last;
        assert!(!traffic.bulk_over(BULK * 2 + QUIET));
        assert!(!traffic.bulk_over(BULK * 3 + QUIET));
        assert!(traffic.bulk_over(BULK * 3 + QUIET));
    }

    #[test]
    fn releases_only_after_a_burst_of_connections() {
        assert!(!burst_over(0, 0));
        assert!(!burst_over(31, 0));
        assert!(burst_over(32, 0));
        assert!(!burst_over(100, 60));
        assert!(burst_over(100, 50));
        assert!(!burst_over(40, 20));
    }
}
