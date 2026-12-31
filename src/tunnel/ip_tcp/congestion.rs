//! Congestion control for the tunnel TCP engine: CUBIC (RFC 9438) and Reno
//! with HyStart++ (RFC 9406), and the BBR sender shared with QUIC.
use super::bbr3::Bbr3;
use crate::tunnel::bbr::{self, Bbr, Profile};
use std::time::{Duration, Instant};

/// Packets sent before the first acknowledgement (RFC 6928).
pub(super) const INITIAL_PACKETS: u64 = 10;
pub(super) const MAX_WINDOW: u64 = 16 << 20;
const CUBIC_BETA: f64 = 0.7;
const RENO_BETA: f64 = 0.5;
const CUBIC_C: f64 = 0.4;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Algorithm {
    #[default]
    Cubic,
    Reno,
    Bbr,
    Bbr3,
}

impl Algorithm {
    /// The names `ip-stack.congestion-controller` accepts.
    pub(crate) fn named(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "reno" => Self::Reno,
            "bbr" => Self::Bbr,
            "bbr3" => Self::Bbr3,
            _ => Self::Cubic,
        }
    }
}

/// What one acknowledgement or timeout settled. Packets are `(number, bytes)`
/// in ascending order and count every transmission separately.
pub(super) struct Settled<'a> {
    pub(super) now: Instant,
    pub(super) prior_in_flight: u64,
    pub(super) in_flight: u64,
    pub(super) acked: &'a [(u64, u64)],
    pub(super) lost: &'a [(u64, u64)],
    pub(super) rtt: Option<Duration>,
    pub(super) smoothed_rtt: Duration,
    pub(super) min_rtt: Duration,
    /// The window, not the application, held back further packets.
    pub(super) window_limited: bool,
    /// The application has nothing more to send.
    pub(super) starved: bool,
    /// Everything acknowledged was sent before the last reduction.
    pub(super) recovering: bool,
    pub(super) next_packet: u64,
}

#[derive(Debug, Clone)]
pub(super) enum Control {
    Window(Window),
    Bbr(Box<Bbr>),
    Bbr3(Box<Bbr3>),
}

impl Control {
    pub(super) fn new(algorithm: Algorithm, mss: usize, now: Instant) -> Self {
        match algorithm {
            Algorithm::Cubic => Self::Window(Window::new(mss, true)),
            Algorithm::Reno => Self::Window(Window::new(mss, false)),
            Algorithm::Bbr => Self::Bbr(Box::new(
                bbr::Config::new(INITIAL_PACKETS as i64, Profile::Standard).build(
                    now,
                    mss as u16,
                    Duration::ZERO,
                ),
            )),
            Algorithm::Bbr3 => Self::Bbr3(Box::new(Bbr3::new(mss as u64, now))),
        }
    }

    pub(super) fn set_mss(&mut self, mss: usize) {
        match self {
            Self::Window(window) => window.mss = mss as u64,
            Self::Bbr(bbr) => bbr.set_mtu(mss as u16),
            Self::Bbr3(bbr) => bbr.set_mss(mss as u64),
        }
    }

    pub(super) fn on_sent(&mut self, now: Instant, packet: u64, bytes: u64, in_flight: u64) {
        match self {
            Self::Window(_) => {}
            Self::Bbr(bbr) => bbr.on_packet_sent(now, packet, bytes, in_flight, true),
            Self::Bbr3(bbr) => bbr.on_sent(now, packet, bytes, in_flight),
        }
    }

    pub(super) fn on_replaced(&mut self, packet: u64) {
        if let Self::Bbr3(bbr) = self {
            bbr.forget(packet);
        }
    }

    pub(super) fn on_settled(&mut self, settled: &Settled) {
        match self {
            Self::Window(window) => window.on_acked(settled),
            Self::Bbr(bbr) => bbr.on_packets(
                settled.now,
                settled.prior_in_flight,
                settled.acked,
                settled.lost,
                settled.min_rtt,
            ),
            Self::Bbr3(bbr) => bbr.on_settled(settled),
        }
    }

    /// Packets sent after the previous reduction were lost.
    pub(super) fn on_congestion(&mut self, now: Instant) {
        if let Self::Window(window) = self {
            window.on_congestion(now);
        }
    }

    /// Nothing was acknowledged for a whole retransmission timeout.
    pub(super) fn on_timeout(&mut self, now: Instant) {
        match self {
            Self::Window(window) => {
                window.on_congestion(now);
                window.window = window.mss;
                // RFC 9438 §4.8: after the next slow start the new epoch
                // starts at its own window, with K = 0.
                window.peak = 0.0;
            }
            Self::Bbr(_) => {}
            Self::Bbr3(bbr) => bbr.on_timeout(),
        }
    }

    /// State to return to if a reduction proves unfounded. BBR does not
    /// reduce its model on single losses, so it needs none.
    pub(super) fn snapshot(&self) -> Option<Window> {
        match self {
            Self::Window(window) => Some(window.clone()),
            Self::Bbr(_) | Self::Bbr3(_) => None,
        }
    }

    pub(super) fn restore(&mut self, previous: Window) {
        if let Self::Window(window) = self
            && previous.window > window.window
        {
            let mss = window.mss;
            *window = previous;
            window.mss = mss;
        }
    }

    pub(super) fn window(&self) -> u64 {
        match self {
            Self::Window(window) => window.window,
            Self::Bbr(bbr) => bbr.window().min(MAX_WINDOW),
            Self::Bbr3(bbr) => bbr.window(),
        }
    }

    /// Bytes per second, once the round trip is known.
    pub(super) fn pacing_rate(&self, smoothed_rtt: Option<Duration>) -> Option<u64> {
        match self {
            Self::Window(window) => {
                // As Linux: twice the window per round trip while it still
                // doubles, a fifth more than the window afterwards.
                let gain = if window.window < window.threshold / 2 {
                    2.0
                } else {
                    1.2
                };
                let rtt = smoothed_rtt?.as_secs_f64().max(1e-6);
                Some((window.window as f64 * gain / rtt) as u64)
            }
            Self::Bbr(bbr) => smoothed_rtt.map(|_| bbr.pacing_rate()),
            Self::Bbr3(bbr) => smoothed_rtt.map(|rtt| bbr.pacing_rate(rtt)),
        }
    }
}

/// CUBIC or Reno.
#[derive(Debug, Clone)]
pub(super) struct Window {
    cubic: bool,
    mss: u64,
    window: u64,
    threshold: u64,
    /// Acknowledged bytes not yet turned into a larger window.
    credit: f64,
    /// Window before reduction, distinct from W_max after fast convergence.
    prior_window: u64,
    /// W_max in bytes, fixed throughout a congestion avoidance epoch.
    peak: f64,
    /// Start of the growth curve, its inflection point and the window Reno
    /// would have reached.
    epoch: Option<Epoch>,
    /// When the application stopped filling the window.
    idle_since: Option<Instant>,
    slow_start: SlowStart,
}

#[derive(Debug, Clone, Copy)]
struct Epoch {
    start: Instant,
    inflection: f64,
    reno: f64,
}

/// HyStart++: leave slow start once the round trip grows, before the queue
/// overflows.
#[derive(Debug, Clone, Default)]
struct SlowStart {
    round_end: u64,
    samples: u32,
    round_min: Option<Duration>,
    previous_min: Option<Duration>,
    /// Round trip that started the conservative phase, and its rounds so far.
    conservative: Option<(Duration, u32)>,
}

impl SlowStart {
    const SAMPLES: u32 = 8;
    const CONSERVATIVE_ROUNDS: u32 = 5;
    const CONSERVATIVE_DIVISOR: u64 = 4;

    /// Returns how many of `acked` bytes to grow by, and whether to leave.
    fn on_acked(&mut self, settled: &Settled, acked: u64) -> (u64, bool) {
        if let Some(&(packet, _)) = settled.acked.last()
            && packet >= self.round_end
        {
            self.round_end = settled.next_packet;
            self.previous_min = self.round_min.take().or(self.previous_min);
            self.samples = 0;
            if let Some((_, rounds)) = &mut self.conservative {
                *rounds += 1;
                if *rounds >= Self::CONSERVATIVE_ROUNDS {
                    return (0, true);
                }
            }
        }
        if let Some(rtt) = settled.rtt {
            self.samples += 1;
            let round_min = self.round_min.map_or(rtt, |min| min.min(rtt));
            self.round_min = Some(round_min);
            if self.samples >= Self::SAMPLES {
                match (self.conservative, self.previous_min) {
                    (Some((baseline, _)), _) if round_min < baseline => self.conservative = None,
                    (None, Some(previous)) => {
                        let threshold = (previous / 8)
                            .clamp(Duration::from_millis(4), Duration::from_millis(16));
                        if round_min >= previous + threshold {
                            self.conservative = Some((round_min, 0));
                        }
                    }
                    _ => {}
                }
            }
        }
        let divisor = if self.conservative.is_some() {
            Self::CONSERVATIVE_DIVISOR
        } else {
            1
        };
        (acked / divisor, false)
    }
}

impl Window {
    fn new(mss: usize, cubic: bool) -> Self {
        let mss = mss as u64;
        Self {
            cubic,
            mss,
            window: INITIAL_PACKETS * mss,
            threshold: u64::MAX,
            credit: 0.0,
            prior_window: 0,
            peak: 0.0,
            epoch: None,
            idle_since: None,
            slow_start: SlowStart::default(),
        }
    }

    fn on_acked(&mut self, settled: &Settled) {
        let mut acked: u64 = settled.acked.iter().map(|(_, bytes)| bytes).sum();
        if acked == 0 || settled.recovering {
            return;
        }
        if !settled.window_limited {
            self.idle_since.get_or_insert(settled.now);
            return;
        }
        // 应用没有用满窗口的时间不计入 CUBIC 曲线。
        if let (Some(since), Some(epoch)) = (self.idle_since.take(), &mut self.epoch) {
            epoch.start = (epoch.start + (settled.now - since)).min(settled.now);
        }
        if self.window < self.threshold {
            let (grow, leave) = if self.threshold == u64::MAX {
                self.slow_start.on_acked(settled, acked)
            } else {
                (acked, false)
            };
            let grown = (self.window + grow).min(self.threshold.max(self.window));
            acked = acked.saturating_sub(grown - self.window);
            self.window = grown.min(MAX_WINDOW);
            if leave {
                self.threshold = self.window;
                self.prior_window = self.window;
            }
            if self.window < self.threshold || acked == 0 {
                return;
            }
        }
        let target = if self.cubic {
            self.cubic_target(settled, acked)
        } else {
            // One segment per window acknowledged.
            self.window as f64 + self.mss as f64
        };
        self.credit += (target - self.window as f64).max(0.0) / self.window as f64 * acked as f64;
        let whole = self.credit as u64;
        self.credit -= whole as f64;
        self.window = (self.window + whole).min(MAX_WINDOW);
    }

    /// Where the window should be one round trip from now.
    fn cubic_target(&mut self, settled: &Settled, acked: u64) -> f64 {
        let mss = self.mss as f64;
        let window = self.window as f64;
        // On the first loss-free exit from slow start or after an RTO,
        // use the current window as the origin once. Moving it at every
        // ACK adds the entire cubic increase again after crossing W_max.
        if self.epoch.is_none() {
            self.peak = self.peak.max(window);
        }
        let peak = self.peak;
        let epoch = self.epoch.get_or_insert_with(|| Epoch {
            start: settled.now,
            inflection: ((peak - window) / mss / CUBIC_C).cbrt(),
            reno: window,
        });
        let elapsed = settled.now.saturating_duration_since(epoch.start) + settled.smoothed_rtt;
        let curve = peak + CUBIC_C * (elapsed.as_secs_f64() - epoch.inflection).powi(3) * mss;
        // RFC 9438 §4.3 uses cwnd_prior here, not the reduced W_max.
        let alpha = if epoch.reno < self.prior_window as f64 {
            3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA)
        } else {
            1.0
        };
        epoch.reno += alpha * acked as f64 / window * mss;
        let target = curve.clamp(window, window * 1.5);
        if epoch.reno > target {
            // Follow Reno exactly instead of approaching it over a round trip.
            return window + (epoch.reno - window) * window / (acked as f64).max(1.0);
        }
        target
    }

    fn on_congestion(&mut self, _now: Instant) {
        let window = self.window as f64;
        let beta = if self.cubic { CUBIC_BETA } else { RENO_BETA };
        self.prior_window = self.window;
        // Fast convergence: release bandwidth when the peak keeps falling.
        self.peak = if window < self.peak {
            window * (1.0 + beta) / 2.0
        } else {
            window
        };
        self.threshold = ((window * beta) as u64).max(2 * self.mss);
        self.window = self.threshold;
        self.credit = 0.0;
        self.epoch = None;
        self.idle_since = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u64 = 1000;

    fn run(control: &mut Control, now: Instant, rtt: Duration, packet: &mut u64) {
        let count = control.window() / MSS;
        let acked: Vec<_> = (*packet..*packet + count).map(|n| (n, MSS)).collect();
        *packet += count;
        for pair in acked.chunks(2) {
            control.on_settled(&Settled {
                now,
                prior_in_flight: control.window(),
                in_flight: 0,
                starved: false,
                acked: pair,
                lost: &[],
                rtt: Some(rtt),
                smoothed_rtt: rtt,
                min_rtt: rtt,
                window_limited: true,
                recovering: false,
                next_packet: *packet,
            });
        }
    }

    #[test]
    fn slow_start_doubles_and_stops_when_the_round_trip_grows() {
        let (mut now, mut packet) = (Instant::now(), 0);
        let mut control = Control::new(Algorithm::Cubic, MSS as usize, now);
        let rtt = Duration::from_millis(50);
        for round in 1..5 {
            run(&mut control, now, rtt, &mut packet);
            now += rtt;
            assert_eq!(control.window(), (INITIAL_PACKETS << round) * MSS);
        }
        let grown = control.window();
        for _ in 0..12 {
            run(&mut control, now, rtt * 2, &mut packet);
            now += rtt * 2;
        }
        // Four times slower for five rounds, then congestion avoidance.
        assert!(control.window() > grown && control.window() < grown * 5);
    }

    #[test]
    fn cubic_returns_to_its_peak_and_reno_adds_a_segment_per_round() {
        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        for (algorithm, beta) in [(Algorithm::Cubic, 0.7), (Algorithm::Reno, 0.5)] {
            let (mut now, mut packet) = (start, 0);
            let mut control = Control::new(algorithm, MSS as usize, now);
            while control.window() < 400 * MSS {
                run(&mut control, now, rtt, &mut packet);
                now += rtt;
            }
            let peak = control.window();
            control.on_congestion(now);
            assert_eq!(control.window(), (peak as f64 * beta) as u64);
            let reduced = control.window();
            for _ in 0..10 {
                run(&mut control, now, rtt, &mut packet);
                now += rtt;
            }
            let gained = (control.window() - reduced) / MSS;
            if algorithm == Algorithm::Reno {
                assert!((9..=11).contains(&gained), "{gained}");
            } else {
                // Fast at first, flat near the old peak about 7 s later.
                assert!(gained > 40, "{gained}");
                for _ in 0..60 {
                    run(&mut control, now, rtt, &mut packet);
                    now += rtt;
                }
                let ratio = control.window() as f64 / peak as f64;
                assert!((0.95..1.1).contains(&ratio), "{ratio}");
            }
        }
    }

    #[test]
    fn cubic_keeps_the_same_origin_after_passing_the_peak() {
        let mut now = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut packet = 0;
        let mut window = Window::new(MSS as usize, true);
        // Congestion avoidance starts at 64 segments, without a loss.
        window.window = 64 * MSS;
        window.threshold = window.window;
        let mut control = Control::Window(window);
        for _ in 0..100 {
            run(&mut control, now, rtt, &mut packet);
            now += rtt;
        }
        // W_cubic(10 s) = 64 + 0.4 * 10^3. Allow for the RTT spent
        // approaching the target and for integer ACK accounting.
        let segments = control.window() / MSS;
        assert!((420..=480).contains(&segments), "{segments}");
    }

    #[test]
    fn timeout_starts_a_new_curve_at_the_slow_start_threshold() {
        let mut now = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut packet = 0;
        let mut control = Control::new(Algorithm::Cubic, MSS as usize, now);
        for _ in 0..4 {
            run(&mut control, now, rtt, &mut packet);
            now += rtt;
        }
        control.on_timeout(now);
        assert_eq!(control.window(), MSS);
        for _ in 0..8 {
            run(&mut control, now, rtt, &mut packet);
            now += rtt;
        }
        let Control::Window(window) = control else {
            unreachable!()
        };
        assert_eq!(window.epoch.unwrap().inflection, 0.0);
        assert_eq!(window.peak, window.threshold as f64);
    }

    #[test]
    fn fast_convergence_does_not_shorten_the_reno_friendly_phase() {
        let mut now = Instant::now();
        let rtt = Duration::from_millis(20);
        let mut packet = 0;
        let mut window = Window::new(MSS as usize, true);
        window.window = 200 * MSS;
        window.on_congestion(now);
        let prior = window.window;
        window.on_congestion(now);
        assert!(window.peak < prior as f64);
        let mut control = Control::Window(window);
        for _ in 0..50 {
            run(&mut control, now, rtt, &mut packet);
            now += rtt;
        }
        let Control::Window(window) = control else {
            unreachable!()
        };
        // Fast convergence lowered W_max to 119 segments, while the
        // Reno-friendly coefficient still changes only at cwnd_prior = 140.
        let estimated = window.epoch.unwrap().reno / MSS as f64;
        assert!((122.0..=125.0).contains(&estimated), "{estimated}");
    }

    #[test]
    fn an_idle_application_does_not_grow_the_window() {
        let now = Instant::now();
        let mut control = Control::new(Algorithm::Cubic, MSS as usize, now);
        let before = control.window();
        control.on_settled(&Settled {
            now,
            prior_in_flight: MSS,
            in_flight: 0,
            starved: true,
            acked: &[(0, MSS)],
            lost: &[],
            rtt: None,
            smoothed_rtt: Duration::from_millis(1),
            min_rtt: Duration::from_millis(1),
            window_limited: false,
            recovering: false,
            next_packet: 1,
        });
        assert_eq!(control.window(), before);
    }
}
