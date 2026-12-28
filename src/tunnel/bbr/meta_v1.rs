//! `bbr_meta_v1`, the first BBR sender of mihomo (`transport/tuic/congestion`).
//!
//! That sender measures bandwidth but never acts on it. Its lower bound multiplies the initial
//! window, already in bytes, by the packet size, and its target window treats bits per second
//! times nanoseconds as bytes. The window therefore jumps to these bounds with the first
//! acknowledgement and only grows afterwards, paced at 1.25 windows per round trip like the
//! default pacer. All that remains visible of BBR is that every ten seconds without a shorter
//! round trip, the window drops to the lower bound for 200 ms.

use super::*;

const MAX_WINDOW: u64 = 10_000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MetaV1 {
    initial_window: u64,
}

impl MetaV1 {
    pub(crate) fn new(window_packets: i64) -> Self {
        let packets = match window_packets {
            0 => DEFAULT_WINDOW_PACKETS,
            packets => packets.max(1) as u64,
        };
        Self {
            initial_window: packets.saturating_mul(INITIAL_PACKET_SIZE),
        }
    }

    fn sender(self, mtu: u16) -> Sender {
        Sender {
            initial_window: self.initial_window,
            window: self.initial_window,
            mtu: mtu.into(),
            min_rtt: Duration::MAX,
            min_rtt_at: None,
            probe: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Probe {
    /// Set once the packets in flight fit the lower bound.
    until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Sender {
    initial_window: u64,
    window: u64,
    mtu: u64,
    min_rtt: Duration,
    min_rtt_at: Option<Instant>,
    probe: Option<Probe>,
}

impl Sender {
    fn min_window(&self) -> u64 {
        self.initial_window.saturating_mul(self.mtu)
    }

    fn update(&mut self, now: Instant, in_flight: u64, acked: u64, min_rtt: Duration) {
        let expired = self
            .min_rtt_at
            .is_some_and(|at| now > at + Duration::from_nanos(MIN_RTT_EXPIRY));
        if expired || min_rtt < self.min_rtt {
            self.min_rtt = min_rtt;
            self.min_rtt_at = Some(now);
        }
        if expired && self.probe.is_none() {
            self.probe = Some(Probe { until: None });
        }
        if let Some(probe) = &mut self.probe {
            match probe.until {
                None if in_flight < self.initial_window.saturating_mul(self.mtu) + self.mtu => {
                    probe.until = Some(now + Duration::from_nanos(PROBE_RTT_TIME));
                }
                Some(until) if now >= until => {
                    self.min_rtt_at = Some(now);
                    self.probe = None;
                }
                _ => {}
            }
        }
        if self.probe.is_none() {
            self.window = (self.window + acked)
                .max(self.min_window())
                .min(MAX_WINDOW * self.mtu);
        }
    }

    fn window(&self) -> u64 {
        if self.probe.is_some() {
            self.min_window()
        } else {
            self.window
        }
    }
}

macro_rules! meta_v1_controller {
    ($quic:ident, $rtt:path $(, $ecn:ident)?) => {
        const _: () = {
            use $quic::congestion;

            impl congestion::ControllerFactory for MetaV1 {
                fn build(self: Arc<Self>, _: Instant, mtu: u16) -> Box<dyn congestion::Controller> {
                    Box::new(self.sender(mtu))
                }
            }

            impl congestion::Controller for Sender {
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
                    let sum = |packets: &[(u64, u64)]| packets.iter().map(|(_, bytes)| bytes).sum();
                    let (acked, lost): (u64, u64) = (sum(acked), sum(lost));
                    let in_flight = prior_in_flight.saturating_sub(acked + lost);
                    self.update(now, in_flight, acked, rtt.min());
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
                    self.mtu = mtu.into();
                }

                fn window(&self) -> u64 {
                    Sender::window(self)
                }

                fn clone_box(&self) -> Box<dyn congestion::Controller> {
                    Box::new(self.clone())
                }

                fn initial_window(&self) -> u64 {
                    self.initial_window
                }

                fn into_any(self: Box<Self>) -> Box<dyn Any> {
                    self
                }
            }
        };
    };
}

meta_v1_controller!(quinn_proto, quinn_proto::RttEstimator);
meta_v1_controller!(
    quinn_proto_jls,
    quinn_proto_jls::congestion::RttEstimator,
    ecn
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_up_with_the_first_acknowledgement() {
        let start = Instant::now();
        let rtt = Duration::from_millis(50);
        let mut sender = MetaV1::new(0).sender(1280);
        assert_eq!(sender.window(), 32 * 1280);
        sender.update(start, 0, 1280, rtt);
        assert_eq!(sender.window(), MAX_WINDOW * 1280);

        // Losses do not shrink it. A larger packet size takes effect with the next one.
        sender.mtu = 1452;
        sender.update(start, 1 << 24, 0, rtt);
        assert_eq!(sender.window(), MAX_WINDOW * 1452);
    }

    #[test]
    fn small_windows_fall_back_to_the_lower_bound_every_ten_seconds() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let rtt = Duration::from_millis(50);
        let mut sender = MetaV1::new(1).sender(1280);
        let floor = 1280 * 1280;
        sender.update(start, 0, 1280, rtt);
        assert_eq!(sender.window(), floor);
        sender.update(at(100), 0, 5_000_000, rtt);
        assert_eq!(sender.window(), floor + 5_000_000);

        sender.update(at(10_001), 4_000_000, 1280, rtt);
        assert_eq!(sender.window(), floor);
        // The 200 ms start once the packets in flight fit.
        sender.update(at(10_300), 1_000_000, 1280, rtt);
        sender.update(at(10_400), 1_000_000, 1280, rtt);
        assert_eq!(sender.window(), floor);
        sender.update(at(10_500), 1_000_000, 1280, rtt);
        assert!(sender.window() > floor + 5_000_000);
        sender.update(at(20_400), 1_000_000, 1280, rtt);
        assert!(sender.window() > floor + 5_000_000);
    }
}
