//! 用同一条合成发送和确认序列比较两个本地版本的 BBR 控制器。
//! 只计控制器工作量。固定时钟与轮换顺序，结果由 bench_bbr.py 检查。
#![allow(dead_code, unused_imports)]
mod candidate;
mod old;
use std::{
    collections::VecDeque,
    hint::black_box,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

// 每个初始阶段都独立测量，避免隐藏随机起点的差异。
static PHASE: AtomicUsize = AtomicUsize::new(0);

type State = (u64, u64, u64, u64, u64);
type Work = fn(usize, usize, usize, u64, bool, &str, &mut Vec<u64>) -> State;
macro_rules! variant {
    ($m:ident) => {
        fn $m<const RECORD: bool>(
            depth: usize,
            batch: usize,
            rounds: usize,
            us: u64,
            gaps: bool,
            profile: &str,
            trace: &mut Vec<u64>,
        ) -> State {
            let epoch = Instant::now();
            let mut controller = $m::Config::new(32, $m::Profile::named(profile)).build(
                epoch,
                1350,
                Duration::from_micros(us),
            );
            let mut outstanding = VecDeque::with_capacity(depth + batch + 1);
            let mut lost = Vec::with_capacity(batch);
            let mut ack = Vec::with_capacity(batch);
            let mut flight = 0u64;
            let mut sent = 0u64;
            let mut check = 0u64;
            let mut total = 0u64;
            let step = Duration::from_nanos(us * 1000 * batch as u64 / depth as u64);
            let mut clock = epoch;
            for i in 0..rounds {
                clock += step;

                while outstanding.len() < depth {
                    if gaps && sent % 41 == 17 {
                        sent += 1;
                    }
                    let bytes = if sent.is_multiple_of(67) { 1080 } else { 1350 };
                    flight += bytes;
                    let delay = controller
                        .deadline(clock, bytes)
                        .saturating_duration_since(clock)
                        .as_nanos() as u64;
                    if RECORD {
                        trace.push(delay);
                    }
                    check = check.rotate_left(5) ^ delay;
                    controller.on_packet_sent(clock, sent, bytes, flight, true);
                    sent += 1;
                    total += bytes;
                    outstanding.push_back((sent - 1, bytes));
                }
                lost.clear();
                ack.clear();
                let prior = flight;
                // 整批内保持升序，偶尔让最早的一个确认推迟到下一批。
                let delayed = if gaps && i % 31 == 10 {
                    outstanding.pop_front()
                } else {
                    None
                };
                for _ in 0..batch {
                    let (n, b) = outstanding.pop_front().unwrap();
                    flight -= b;
                    if gaps && n % 133 == 83 {
                        lost.push((n, b));
                    } else {
                        ack.push((n, b));
                    }
                }
                if let Some(packet) = delayed {
                    outstanding.push_front(packet);
                }
                controller.on_packets(clock, prior, &ack, &lost, Duration::from_micros(us));
                if RECORD {
                    trace.push(controller.window());
                    trace.push(controller.pacing_rate());
                }
                check = check.rotate_left(13) ^ controller.window() ^ controller.pacing_rate();
                if i % 4096 == 2000 && gaps {
                    clock += Duration::from_millis(61);
                }
            }
            (
                sent,
                total,
                check,
                controller.window(),
                controller.pacing_rate(),
            )
        }
    };
}
variant!(old);
variant!(candidate);
fn main() {
    let variants: [(&str, Work, Work); 2] = [
        ("old", old::<true>, old::<false>),
        ("candidate", candidate::<true>, candidate::<false>),
    ];
    // 维持的在途包数、每次确认数、RTT 微秒数、是否留空号和报丢、参数组。
    let settings = [
        (64usize, 2usize, 500u64, false, "standard"),
        (128, 16, 750, false, "standard"),
        (2048, 4, 50000, false, "standard"),
        (2048, 32, 50000, true, "standard"),
        (8192, 32, 150000, false, "aggressive"),
        (8192, 64, 150000, true, "conservative"),
    ];
    let packets: usize = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "500000".into())
        .parse()
        .unwrap();

    assert!(packets >= 64);
    for phase in 0..7 {
        PHASE.store(phase, Ordering::Relaxed);
        for (idx, &(depth, batch, rtt, gaps, profile)) in settings.iter().enumerate() {
            let mut expect = None;
            let mut trace = Vec::new();
            let mut reference = Vec::new();
            let count = packets / batch;
            // 第零轮仅预热，同时核对间隔、窗口、速率与传输量。
            for round in 0..=4 {
                for turn in 0..variants.len() {
                    let (name, verify, timed) =
                        variants[(turn + round + idx + phase) % variants.len()];
                    let fun = if round == 0 { verify } else { timed };
                    let start = Instant::now();
                    let result =
                        black_box(fun(depth, batch, count, rtt, gaps, profile, &mut trace));
                    let elapsed = start.elapsed().as_nanos();
                    if round == 0 {
                        // 预热时逐个数值比较，计时版本在编译时移除轨迹写入。
                        assert_eq!(trace.len(), count * (batch + 2) + depth - batch);
                        if turn == 0 {
                            reference = std::mem::take(&mut trace);
                        } else {
                            if let Some(at) = trace.iter().zip(&reference).position(|(a, b)| a != b)
                            {
                                panic!(
                                    "set {idx}, phase {phase}, sample {at}: {} vs {}",
                                    reference[at], trace[at]
                                );
                            }
                            trace = Vec::new();
                            reference = Vec::new();
                        }
                    }
                    if let Some(v) = expect {
                        assert_eq!(v, result, "{name}, {idx}, round {round} phase {phase}")
                    } else {
                        expect = Some(result)
                    }
                    if round > 0 {
                        println!(
                            r#"{{"set":{idx},"phase":{phase},"round":{round},"variant":"{name}","batch":{batch},"window":{depth},"rtt_us":{rtt},"gaps":{gaps},"profile":"{profile}","ns":{elapsed},"packets":{},"bytes":{},"checksum":{},"cwnd":{},"rate":{}}}"#,
                            count * batch + depth - batch,
                            result.1,
                            result.2,
                            result.3,
                            result.4
                        );
                    }
                }
            }
        }
    }
}
