use std::{
    collections::VecDeque,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll, ready},
};

use aws_lc_rs::digest::{Context as Digest, SHA256};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};

const SALT_LEN: usize = 16;
const WECHAT_LEN: usize = 13;
const MAX_WIRE: usize = u16::MAX as usize;

#[derive(Clone)]
pub(super) struct Obfuscation {
    key: Option<Digest>,
    wechat: bool,
}

impl Obfuscation {
    pub fn new(password: &[u8], wechat: bool) -> Option<Self> {
        if password.is_empty() && !wechat {
            return None;
        }
        let key = (!password.is_empty()).then(|| {
            let mut digest = Digest::new(&SHA256);
            digest.update(password);
            digest
        });
        Some(Self { key, wechat })
    }

    pub fn wrap(&self, socket: Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> {
        Arc::new(Socket {
            socket,
            codec: self.clone(),
            serial: AtomicU32::new(u32::from(rand::random::<u16>())),
            incoming: Mutex::new(Incoming {
                wire: vec![0; MAX_WIRE],
                queued: VecDeque::new(),
            }),
        })
    }

    fn xor(&self, salt: &[u8], bytes: &mut [u8]) {
        let Some(mut digest) = self.key.clone() else {
            return;
        };
        digest.update(salt);
        let hash = digest.finish();
        for (byte, mask) in bytes.iter_mut().zip(hash.as_ref().iter().cycle()) {
            *byte ^= mask;
        }
    }
}

struct Socket {
    socket: Arc<dyn AsyncUdpSocket>,
    codec: Obfuscation,
    serial: AtomicU32,
    incoming: Mutex<Incoming>,
}

struct Incoming {
    wire: Vec<u8>,
    queued: VecDeque<(RecvMeta, Vec<u8>)>,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HysteriaPacketSocket")
            .field("wechat", &self.codec.wechat)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut wire = Vec::with_capacity(WECHAT_LEN + SALT_LEN + transmit.contents.len());
        if self.codec.wechat {
            wire.extend_from_slice(&[0xa1, 0x08]);
            wire.extend_from_slice(&self.serial.fetch_add(1, Ordering::Relaxed).to_be_bytes());
            wire.extend_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
        }
        if self.codec.key.is_some() {
            let salt: [u8; SALT_LEN] = rand::random();
            wire.extend_from_slice(&salt);
            let start = wire.len();
            wire.extend_from_slice(transmit.contents);
            self.codec.xor(&salt, &mut wire[start..]);
        } else {
            wire.extend_from_slice(transmit.contents);
        }
        self.socket.try_send(&Transmit {
            contents: &wire,
            segment_size: None,
            ..transmit.clone()
        })
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().unwrap();
        let Incoming { wire, queued } = &mut *incoming;
        for _ in 0..8 {
            let mut count = 0;
            for (buffer, meta) in buffers.iter_mut().zip(metadata.iter_mut()) {
                let Some((packet_meta, packet)) = queued.pop_front() else {
                    break;
                };
                if let Some(output) = buffer.get_mut(..packet.len()) {
                    output.copy_from_slice(&packet);
                    *meta = packet_meta;
                    count += 1;
                } else {
                    break;
                }
            }
            if count != 0 {
                return Poll::Ready(Ok(count));
            }
            let mut raw_meta = [RecvMeta::default()];
            let mut raw_buffer = [IoSliceMut::new(wire)];
            let received = ready!(
                self.socket
                    .poll_recv(context, &mut raw_buffer, &mut raw_meta)
            )?;
            let meta = raw_meta[0];
            if received == 0 || meta.stride == 0 {
                continue;
            }
            let Some(wire) = wire.get_mut(..meta.len) else {
                continue;
            };
            for frame in wire.chunks_mut(meta.stride) {
                let offset = if self.codec.wechat { WECHAT_LEN } else { 0 };
                let Some(mut packet) = frame.get_mut(offset..) else {
                    continue;
                };
                if self.codec.key.is_some() {
                    let Some((salt, payload)) = packet.split_at_mut_checked(SALT_LEN) else {
                        continue;
                    };
                    self.codec.xor(salt, payload);
                    packet = payload;
                }
                if !packet.is_empty() {
                    let length = packet.len();
                    queued.push_back((
                        RecvMeta {
                            len: length,
                            stride: length,
                            ecn: None,
                            ..meta
                        },
                        packet.to_vec(),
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
