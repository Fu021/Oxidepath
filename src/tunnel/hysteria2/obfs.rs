use std::{
    collections::{HashMap, VecDeque},
    fmt,
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use blake2::{Blake2b, Digest, digest::consts::U32};
use quinn::{
    AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use rand::Rng;

use crate::tunnel::quic::bind_address;

const SALT_SIZE: usize = 8;
const GECKO_FLAG: u8 = 0x80;
const GECKO_HEADER_SIZE: usize = 5;
const MIN_CHUNKS: u8 = 2;
const MAX_CHUNKS: u8 = 8;
const MAX_PENDING_RECEIVE: usize = 8;
const MAX_WIRE_SIZE: usize = 2048;
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone)]
pub(crate) struct Obfuscation {
    password_hash: Blake2b<U32>,
    gecko: Option<PacketSizes>,
}

#[derive(Clone, Copy)]
struct PacketSizes {
    minimum: usize,
    maximum: usize,
}

impl Obfuscation {
    pub fn new(kind: &str, password: &str, minimum: i64, maximum: i64) -> io::Result<Option<Self>> {
        if kind.is_empty() {
            return Ok(None);
        }
        if password.is_empty() {
            return Err(invalid("missing Hysteria2 obfs password"));
        }
        let gecko = match kind {
            "salamander" => None,
            "gecko" => {
                let minimum = if minimum == 0 { 512 } else { minimum };
                let maximum = if maximum == 0 { 1200 } else { maximum };
                if minimum < 1 || minimum > maximum || maximum > MAX_WIRE_SIZE as i64 {
                    return Err(invalid("invalid Gecko packet size range"));
                }
                Some(PacketSizes {
                    minimum: minimum as usize,
                    maximum: maximum as usize,
                })
            }
            _ => return Err(invalid("unknown Hysteria2 obfs type")),
        };
        let password_hash = Blake2b::<U32>::new_with_prefix(password.as_bytes());
        Ok(Some(Self {
            password_hash,
            gecko,
        }))
    }

    pub fn endpoint(&self, remote: SocketAddr) -> io::Result<Endpoint> {
        let socket = UdpSocket::bind(bind_address(remote))?;
        socket.set_nonblocking(true)?;
        let runtime = Arc::new(TokioRuntime);
        let socket = runtime.wrap_udp_socket(socket)?;
        let wire = vec![0; MAX_WIRE_SIZE * socket.max_receive_segments()];
        let socket = ObfuscatedSocket {
            socket,
            remote,
            codec: self.clone(),
            next_message: AtomicU8::new(1),
            sending: Mutex::new(None),
            receiving: Mutex::new(ReceiveState {
                wire,
                ..ReceiveState::default()
            }),
        };
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Arc::new(socket),
            runtime,
        )
    }

    fn encode(&self, packet: &[u8]) -> Vec<u8> {
        let salt: [u8; SALT_SIZE] = rand::random();
        let mut wire = Vec::with_capacity(SALT_SIZE + packet.len());
        wire.extend_from_slice(&salt);
        wire.extend_from_slice(packet);
        self.xor(&salt, &mut wire[SALT_SIZE..]);
        wire
    }

    fn xor(&self, salt: &[u8], packet: &mut [u8]) {
        let mut hash = self.password_hash.clone();
        hash.update(salt);
        let key = hash.finalize();
        for (byte, mask) in packet.iter_mut().zip(key.iter().cycle()) {
            *byte ^= mask;
        }
    }

    fn encode_gecko(&self, id: u8, packet: &[u8], sizes: PacketSizes) -> VecDeque<Vec<u8>> {
        let mut random = rand::rng();
        let count = random.random_range(MIN_CHUNKS..=MAX_CHUNKS);
        let chunk_length = packet.len() / usize::from(count);
        (0..count)
            .map(|index| {
                let start = usize::from(index) * chunk_length;
                let end = if index + 1 == count {
                    packet.len()
                } else {
                    start + chunk_length
                };
                let chunk = &packet[start..end];
                let size = SALT_SIZE + GECKO_HEADER_SIZE + chunk.len();
                let padding = if size > sizes.maximum {
                    0
                } else {
                    random.random_range(size.max(sizes.minimum)..=sizes.maximum) - size
                };
                let mut frame = Vec::with_capacity(GECKO_HEADER_SIZE + padding + chunk.len());
                frame.extend_from_slice(&[GECKO_FLAG, id, (index << 4) | count]);
                frame.extend_from_slice(&(padding as u16).to_be_bytes());
                frame.resize(GECKO_HEADER_SIZE + padding, 0);
                random.fill(&mut frame[GECKO_HEADER_SIZE..]);
                frame.extend_from_slice(chunk);
                self.encode(&frame)
            })
            .collect()
    }
}

struct ObfuscatedSocket {
    socket: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    codec: Obfuscation,
    next_message: AtomicU8,
    sending: Mutex<Option<PendingWrite>>,
    receiving: Mutex<ReceiveState>,
}

struct PendingWrite {
    packet: Vec<u8>,
    frames: VecDeque<Vec<u8>>,
}

#[derive(Default)]
struct ReceiveState {
    wire: Vec<u8>,
    fragments: HashMap<u8, PartialPacket>,
    queued: VecDeque<(RecvMeta, Vec<u8>)>,
}

struct PartialPacket {
    expires: Instant,
    chunks: Vec<Option<Vec<u8>>>,
}

impl fmt::Debug for ObfuscatedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObfuscatedSocket")
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

impl ObfuscatedSocket {
    fn send_wire(&self, transmit: &Transmit<'_>, contents: &[u8]) -> io::Result<()> {
        self.socket.try_send(&Transmit {
            contents,
            segment_size: None,
            ..transmit.clone()
        })
    }
}

impl AsyncUdpSocket for ObfuscatedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.socket).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let packet = transmit.contents;
        if transmit
            .segment_size
            .is_some_and(|segment| segment < packet.len())
        {
            return Err(invalid(
                "segmented QUIC transmit on a Hysteria2 obfs socket",
            ));
        }
        let Some(sizes) = self
            .codec
            .gecko
            .filter(|_| packet.first().is_some_and(|byte| byte & GECKO_FLAG != 0))
        else {
            return self.send_wire(transmit, &self.codec.encode(packet));
        };
        let mut sending = self.sending.lock().unwrap();
        if sending
            .as_ref()
            .is_none_or(|pending| pending.packet != packet)
        {
            let id = self.next_message.fetch_add(1, Ordering::Relaxed);
            *sending = Some(PendingWrite {
                packet: packet.to_vec(),
                frames: self.codec.encode_gecko(id, packet, sizes),
            });
        }
        let pending = sending.as_mut().unwrap();
        while let Some(frame) = pending.frames.front() {
            self.send_wire(transmit, frame)?;
            pending.frames.pop_front();
        }
        *sending = None;
        Ok(())
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.receiving.lock().unwrap();
        let ReceiveState {
            wire,
            fragments,
            queued,
        } = &mut *state;
        for _ in 0..8 {
            let mut delivered = 0;
            for (buffer, meta) in buffers.iter_mut().zip(metadata.iter_mut()) {
                let Some((received, packet)) = queued.pop_front() else {
                    break;
                };
                buffer[..packet.len()].copy_from_slice(&packet);
                *meta = received;
                delivered += 1;
            }
            if delivered != 0 {
                return Poll::Ready(Ok(delivered));
            }
            let mut raw_meta = [RecvMeta::default()];
            let mut raw_buffer = [IoSliceMut::new(wire)];
            let received = ready!(
                self.socket
                    .poll_recv(context, &mut raw_buffer, &mut raw_meta)
            )?;
            let meta = raw_meta[0];
            if received == 0 || meta.addr != self.remote || meta.stride == 0 {
                continue;
            }
            let Some(received) = wire.get_mut(..meta.len) else {
                continue;
            };
            for wire in received.chunks_mut(meta.stride) {
                let Some((salt, packet)) = wire.split_at_mut_checked(SALT_SIZE) else {
                    continue;
                };
                if packet.is_empty() {
                    continue;
                }
                self.codec.xor(salt, packet);
                let plaintext = if self.codec.gecko.is_some() && packet[0] & GECKO_FLAG != 0 {
                    accept_fragment(fragments, packet)
                } else {
                    Some(packet.to_vec())
                };
                if let Some(packet) = plaintext
                    && !packet.is_empty()
                    && buffers
                        .first()
                        .is_some_and(|buffer| packet.len() <= buffer.len())
                {
                    let length = packet.len();
                    queued.push_back((
                        RecvMeta {
                            len: length,
                            stride: length,
                            ecn: None,
                            ..meta
                        },
                        packet,
                    ));
                }
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

fn accept_fragment(fragments: &mut HashMap<u8, PartialPacket>, frame: &[u8]) -> Option<Vec<u8>> {
    let header: [u8; GECKO_HEADER_SIZE] = frame.get(..GECKO_HEADER_SIZE)?.try_into().ok()?;
    let [_, id, counts, high, low] = header;
    let count = counts & 0x0f;
    let index = counts >> 4;
    if !(MIN_CHUNKS..=MAX_CHUNKS).contains(&count) || index >= count {
        return None;
    }
    let payload = frame.get(GECKO_HEADER_SIZE + usize::from(u16::from_be_bytes([high, low]))..)?;
    let now = Instant::now();
    fragments.retain(|_, partial| partial.expires > now);
    let full = fragments.len() >= MAX_PENDING_RECEIVE;
    let partial = match fragments.entry(id) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) if !full => entry.insert(PartialPacket {
            expires: now + FRAGMENT_TIMEOUT,
            chunks: vec![None; usize::from(count)],
        }),
        _ => return None,
    };
    let index = usize::from(index);
    if partial.chunks.len() != usize::from(count) || partial.chunks[index].is_some() {
        return None;
    }
    partial.chunks[index] = Some(payload.to_vec());
    if partial.chunks.iter().any(Option::is_none) {
        return None;
    }
    let packet = fragments
        .remove(&id)?
        .chunks
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    Some(packet)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
