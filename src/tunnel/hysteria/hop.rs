use std::{future::pending, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use quinn::AsyncUdpSocket;
use rand::seq::IndexedRandom;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at};

use crate::tunnel::quic;

pub(crate) struct PortHopping {
    ports: Vec<u16>,
    interval: Duration,
}

impl PortHopping {
    pub fn parse(ports: &str, seconds: i64, allowed: impl Fn(u16) -> bool) -> io::Result<Self> {
        let mut usable = Vec::new();
        for range in ports.split(',') {
            let (start, end) = match range.split_once('-') {
                Some((start, end)) => (parse_port(start)?, parse_port(end)?),
                None => {
                    let port = parse_port(range)?;
                    (port, port)
                }
            };
            usable.extend((start.min(end)..=start.max(end)).filter(|&port| allowed(port)));
        }
        if usable.is_empty() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let nanos = match seconds {
            0 => Some(10_000_000_000),
            seconds => seconds
                .checked_mul(1_000_000_000)
                .filter(|&nanos| nanos > 0),
        }
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid Hysteria hop interval")
        })?;
        Ok(Self {
            ports: usable,
            interval: Duration::from_nanos(nanos as u64),
        })
    }

    fn choose(&self, address: SocketAddr) -> SocketAddr {
        SocketAddr::new(address.ip(), *self.ports.choose(&mut rand::rng()).unwrap())
    }

    pub async fn socket<D, Open>(
        self,
        address: SocketAddr,
        dial: impl Fn(SocketAddr) -> Open + Send + 'static,
    ) -> io::Result<(SocketAddr, Arc<dyn AsyncUdpSocket>)>
    where
        D: quic::Datagram,
        Open: Future<Output = io::Result<D>> + Send + 'static,
    {
        let initial = self.choose(address);
        let current = dial(initial).await?;
        let mut timer = interval_at(Instant::now() + self.interval, self.interval);
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let socket = quic::relayed_socket(
            initial,
            Datagram {
                address,
                hopping: self,
                timer,
                dial,
                opening: None,
                current,
                previous: None,
            },
        );
        Ok((initial, socket))
    }
}

fn parse_port(value: &str) -> io::Result<u16> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid Hysteria hopping port");
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    value.parse().map_err(|_| invalid())
}

struct Datagram<D, Dial, Open> {
    address: SocketAddr,
    hopping: PortHopping,
    timer: Interval,
    dial: Dial,
    opening: Option<Pin<Box<Open>>>,
    current: D,
    previous: Option<D>,
}

impl<D, Dial, Open> quic::Datagram for Datagram<D, Dial, Open>
where
    D: quic::Datagram,
    Dial: Fn(SocketAddr) -> Open + Send + 'static,
    Open: Future<Output = io::Result<D>> + Send + 'static,
{
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.current.send(packet).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            tokio::select! {
                packet = self.current.receive() => return packet,
                packet = async {
                    match &mut self.previous {
                        Some(previous) => previous.receive().await,
                        None => pending().await,
                    }
                } => match packet {
                    Ok(packet) => return Ok(packet),
                    Err(_) => self.previous = None,
                },
                opened = async {
                    match &mut self.opening {
                        Some(opening) => opening.await,
                        None => pending().await,
                    }
                } => {
                    self.opening = None;
                    if let Ok(transport) = opened {
                        // Receive on the old port until the next hop to cover packets already in flight.
                        self.previous = Some(std::mem::replace(&mut self.current, transport));
                    }
                },
                _ = self.timer.tick(), if self.opening.is_none() => {
                    let remote = self.hopping.choose(self.address);
                    self.opening = Some(Box::pin((self.dial)(remote)));
                }
            }
        }
    }
}
