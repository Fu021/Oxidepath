//! One set of queues per device. A peer lends its tunnel and buffers to
//! exactly one job at a time. Network I/O stays in the peer task.
use std::{io, mem, net::IpAddr, ops::Range, sync::Arc};

use boringtun::noise::{Tunn, TunnResult, errors::WireGuardError};
use tokio::{
    sync::{Mutex, mpsc, oneshot},
    task::JoinHandle,
};

use super::{QUEUE_SIZE, invalid};

pub(super) fn count(configured: i64) -> io::Result<usize> {
    // A configuration must not be able to spawn an unbounded number of tasks.
    match configured {
        0 => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Ok(set) = rustix::thread::sched_getaffinity(None)
                && set.count() > 0
            {
                return Ok(set.count() as usize);
            }
            Ok(std::thread::available_parallelism().map_or(1, usize::from))
        }
        1..=1024 => Ok(configured as usize),
        _ => Err(invalid("invalid WireGuard worker count")),
    }
}

#[derive(Clone)]
pub(super) struct Workers {
    encryption: mpsc::Sender<Job>,
    decryption: mpsc::Sender<Job>,
    handshake: mpsc::Sender<Job>,
}

impl Workers {
    pub(super) fn start(
        count: usize,
        // The node name when wireguard-go's verbose routine logs are enabled.
        debug: Option<std::sync::Arc<str>>,
        tasks: &mut Vec<JoinHandle<io::Result<()>>>,
    ) -> Self {
        let mut group = |kind: &'static str| {
            let (sender, receiver) = mpsc::channel::<Job>(QUEUE_SIZE);
            let shared = Arc::new(Mutex::new(receiver));
            for id in 1..=count {
                let queue = Arc::clone(&shared);
                let debug = debug.clone();
                tasks.push(tokio::spawn(async move {
                    if let Some(name) = debug {
                        crate::logging::print(
                            crate::config::LogLevel::Debug,
                            &format!("[WG]({name}) Routine: {kind} worker {id} - started"),
                        );
                    }
                    loop {
                        let next = queue.lock().await.recv().await;
                        let Some(job) = next else { return Ok(()) };
                        job.execute();
                    }
                }));
            }
            sender
        };
        Self {
            encryption: group("encryption"),
            decryption: group("decryption"),
            handshake: group("handshake"),
        }
    }
}

struct Buffers {
    tunnel: Box<Tunn>,
    input: Vec<u8>,
    output: Vec<u8>,
}

struct Job {
    buffers: Buffers,
    received: Option<(IpAddr, Range<usize>)>,
    reply: oneshot::Sender<(Buffers, Output)>,
}

// BoringTun returns slices into the caller's output buffer. Carry the
// offsets across the task boundary without copying or extending lifetimes.
enum Output {
    Done,
    Error(WireGuardError),
    Network(Range<usize>),
    Tunnel(Range<usize>, IpAddr),
}

impl Job {
    fn execute(self) {
        let mut buffers = self.buffers;
        let Buffers {
            tunnel,
            input,
            output,
        } = &mut buffers;
        let start = output.as_ptr() as usize;
        let range = |packet: &[u8]| {
            let offset = packet.as_ptr() as usize - start;
            offset..offset + packet.len()
        };
        let result = match self.received {
            Some((source, span)) => tunnel.decapsulate(Some(source), &input[span], output),
            None => tunnel.encapsulate(input, output),
        };
        let result = match result {
            TunnResult::Done => Output::Done,
            TunnResult::Err(e) => Output::Error(e),
            TunnResult::WriteToNetwork(data) => Output::Network(range(data)),
            TunnResult::WriteToTunnelV4(data, addr) => Output::Tunnel(range(data), addr.into()),
            TunnResult::WriteToTunnelV6(data, addr) => Output::Tunnel(range(data), addr.into()),
        };
        let _ = self.reply.send((buffers, result));
    }
}

pub(super) struct Crypto {
    tunnel: Option<Box<Tunn>>,
    workers: Workers,
}

impl Crypto {
    pub(super) fn new(tunnel: Tunn, workers: Workers) -> Self {
        Self {
            tunnel: Some(Box::new(tunnel)),
            workers,
        }
    }

    pub(super) fn local(&mut self) -> &mut Tunn {
        self.tunnel
            .as_deref_mut()
            .expect("peer owns its idle tunnel")
    }

    pub(super) async fn process<'a>(
        &mut self,
        input: &mut Vec<u8>,
        received: Option<(IpAddr, Range<usize>)>,
        output: &'a mut Vec<u8>,
    ) -> io::Result<TunnResult<'a>> {
        let queue = match &received {
            None => &self.workers.encryption,
            Some((_, span)) if input[span.start] == 4 => &self.workers.decryption,
            Some(_) => &self.workers.handshake,
        };
        let (reply, response) = oneshot::channel();
        let job = Job {
            buffers: Buffers {
                tunnel: self.tunnel.take().expect("one job per peer"),
                input: mem::take(input),
                output: mem::take(output),
            },
            received,
            reply,
        };
        let closed = || io::Error::other("WireGuard worker stopped");
        queue.send(job).await.map_err(|_| closed())?;
        let (buffers, result) = response.await.map_err(|_| closed())?;
        self.tunnel = Some(buffers.tunnel);
        *input = buffers.input;
        *output = buffers.output;
        Ok(match result {
            Output::Done => TunnResult::Done,
            Output::Error(e) => TunnResult::Err(e),
            Output::Network(r) => TunnResult::WriteToNetwork(&mut output[r]),
            Output::Tunnel(r, IpAddr::V4(ip)) => TunnResult::WriteToTunnelV4(&mut output[r], ip),
            Output::Tunnel(r, IpAddr::V6(ip)) => TunnResult::WriteToTunnelV6(&mut output[r], ip),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::{PublicKey, StaticSecret};
    use std::time::Duration;
    use tokio::time::timeout;

    #[test]
    fn counts_are_bounded_before_spawning() {
        assert!(count(0).unwrap() > 0);
        assert_eq!(count(8).unwrap(), 8);
        assert_eq!(count(1024).unwrap(), 1024);
        for invalid in [-1, 1025, i64::MAX] {
            assert!(count(invalid).is_err());
        }
    }

    #[tokio::test]
    async fn shared_groups_stop_with_the_last_peer() {
        let mut tasks = Vec::new();
        let first = Workers::start(2, None, &mut tasks);
        let second = first.clone();
        drop(first);
        assert_eq!(tasks.len(), 6);
        assert!(tasks.iter().all(|task| !task.is_finished()));
        drop(second);
        timeout(Duration::from_secs(2), async {
            for task in tasks {
                task.await.unwrap().unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn peer_dispatches_by_direction_and_decoded_type_without_copying_buffers() {
        let (encryption, mut encrypt) = mpsc::channel(1);
        let (decryption, mut decrypt) = mpsc::channel(1);
        let (handshake, mut handshake_rx) = mpsc::channel(1);
        let key = StaticSecret::from([1; 32]);
        let remote = PublicKey::from(&StaticSecret::from([2; 32]));
        let tunnel = Tunn::new(key, remote, None, None, 1, None);
        let mut peer = Crypto::new(
            tunnel,
            Workers {
                encryption,
                decryption,
                handshake,
            },
        );
        let mut input = vec![0; 20];
        let mut output = vec![0; 256];
        let addresses = (input.as_ptr(), output.as_ptr());
        let source = IpAddr::from([127, 0, 0, 1]);
        // Deliberately truncated inbound packets still have to reach the
        // right queue after removing an outer AmneziaWG prefix.
        for (kind, queue) in [(1, &mut handshake_rx), (4, &mut decrypt), (0, &mut encrypt)] {
            input[5] = kind;
            let received = (kind != 0).then_some((source, 5..20));
            let drive = async {
                let job: Job = queue.recv().await.unwrap();
                assert_eq!(job.buffers.input.as_ptr(), addresses.0);
                assert_eq!(job.buffers.output.as_ptr(), addresses.1);
                job.execute();
            };
            let (result, ()) =
                tokio::join!(peer.process(&mut input, received, &mut output), async {
                    timeout(Duration::from_secs(2), drive).await.unwrap()
                });
            if kind == 0 {
                assert!(
                    matches!(result.unwrap(), TunnResult::WriteToNetwork(init) if init.len() == 148)
                );
            } else {
                assert!(matches!(result.unwrap(), TunnResult::Err(_)));
            }
            assert_eq!((input.as_ptr(), output.as_ptr()), addresses);
        }
    }
}
