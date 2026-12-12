use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use kcp::Kcp;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    time::{self, Instant},
};

use super::{Config, defaulted, fec, smux};

pub(super) enum Endpoint {
    Client(Arc<crate::outbound::Socks5Datagrams>),
    Server(Arc<UdpSocket>, SocketAddr),
}

impl Endpoint {
    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        match self {
            Self::Client(socket) => socket.send(packet).await?,
            Self::Server(socket, peer) => socket.send_to(packet, peer).await?,
        };
        Ok(())
    }
}

// KCP emits UDP datagrams synchronously. Drain the queue after every state
// transition so the network writer can apply backpressure between updates.
struct Output(mpsc::UnboundedSender<Vec<u8>>);
impl io::Write for Output {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        self.0
            .send(packet.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(packet.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) async fn run(
    id: u32,
    cfg: Arc<Config>,
    endpoint: Endpoint,
    mut input: mpsc::Receiver<Vec<u8>>,
    side: smux::Side,
) -> io::Result<()> {
    let opts = &cfg.options;
    let (tx, mut output) = mpsc::unbounded_channel();
    let mut kcp = Kcp::new_stream(id, Output(tx));
    let (fast, interval, resend, nc) = opts.tuning();
    kcp.set_nodelay(fast, interval, resend, nc);
    let window = |n, default| defaulted(n, default).clamp(1, 65535) as u16;
    kcp.set_wndsize(window(opts.sndwnd, 128), window(opts.rcvwnd, 512));
    let overhead = cfg.cipher.overhead() + cfg.code.overhead();
    let mtu = defaulted(opts.mtu, 1350).clamp(1, 1500) as usize;
    let mtu = mtu
        .checked_sub(overhead)
        .filter(|&n| n >= 50)
        .unwrap_or(1400 - overhead);
    kcp.set_mtu(mtu).map_err(io::Error::other)?;
    let mut encoder = fec::Encoder::default();
    let mut decoder = fec::Decoder::default();
    let (mut stream, pipe) = tokio::io::duplex(128 * 1024);
    let mux = smux::run(pipe, side, cfg.options.clone());
    tokio::pin!(mux);
    let start = Instant::now();
    let mut tick = time::interval(Duration::from_millis(interval as u64));
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let mut upload = vec![0; kcp.mss() * 16];
    let mut download = Vec::new();
    // kcp-go allows a full batch of 64 maximum-size datagrams up front.
    const BURST: f64 = 64.0 * 1500.0;
    let rate = f64::from(opts.ratelimit as u32);
    let mut credit = BURST;
    let mut refreshed = start;
    kcp.update(0).map_err(io::Error::other)?;
    loop {
        tokio::select! {
            result = &mut mux => return result,
            _ = tick.tick() => {}
            packet = input.recv() => {
                let Some(packet) = packet else { return Ok(()) };
                for segment in decoder.decode(&cfg.code, &packet) {
                    if segment.len() >= 24 && kcp::get_conv(&segment) == id {
                        let _ = kcp.input(&segment);
                    }
                }
                if opts.acknodelay {
                    kcp.flush_ack().map_err(io::Error::other)?;
                }
            }
            read = stream.read(&mut upload), if kcp.wait_snd() < usize::from(kcp.snd_wnd()) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                kcp.send(&upload[..n]).map_err(io::Error::other)?;
                kcp.flush().map_err(io::Error::other)?;
            }
        }
        kcp.update(start.elapsed().as_millis() as u32)
            .map_err(io::Error::other)?;
        if kcp.is_dead_link() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        while let Ok(packet) = output.try_recv() {
            for frame in encoder.encode(&cfg.code, packet, Duration::from_millis(200))? {
                let wire = cfg.cipher.seal(&frame)?;
                if rate > 0.0 {
                    let now = Instant::now();
                    credit = (credit + (now - refreshed).as_secs_f64() * rate).min(BURST)
                        - wire.len() as f64;
                    refreshed = now;
                    if credit < 0.0 {
                        time::sleep(Duration::from_secs_f64(-credit / rate)).await;
                    }
                }
                endpoint.send(&wire).await?;
            }
        }
        while let Ok(n) = kcp.peeksize() {
            download.resize(n, 0);
            let n = kcp.recv(&mut download).map_err(io::Error::other)?;
            tokio::select! {
                result = &mut mux => return result,
                result = stream.write_all(&download[..n]) => result?,
            }
        }
    }
}
