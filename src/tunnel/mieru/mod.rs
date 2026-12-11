//! mieru: sessions multiplexed over encrypted TCP streams or UDP datagrams, keyed by
//! a user name and password and a two-minute time slot.

pub(crate) mod packet;
pub(crate) mod pattern;
pub(crate) mod stream;
pub(crate) mod wire;

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

use crate::tunnel::{Target, sudoku};

use pattern::Effective;
use wire::{Cipher, NONCE};

/// Bytes buffered between a session's user and its pump in each direction.
const SESSION_BUFFER: usize = 256 * 1024;
const REPLAY_WINDOW: Duration = Duration::from_secs(360);
pub(crate) const SOCKS_CONNECT: u8 = 1;
pub(crate) const SOCKS_UDP_ASSOCIATE: u8 = 3;

pub(crate) struct User {
    name: String,
    hashed: [u8; 32],
}

/// The server's users, tried by the nonce's user hint first.
pub(crate) struct Users {
    list: Vec<User>,
    hint_mandatory: bool,
}

impl Users {
    pub fn new(users: impl IntoIterator<Item = (String, String)>, hint_mandatory: bool) -> Self {
        Self {
            list: users
                .into_iter()
                .map(|(name, password)| User {
                    hashed: wire::hash_password(&password, &name),
                    name,
                })
                .collect(),
            hint_mandatory,
        }
    }

    /// Finds the user and time slot whose key opens `ciphertext` under `nonce`.
    pub fn discover(&self, nonce: &[u8; NONCE], ciphertext: &[u8]) -> Option<(Cipher, Vec<u8>)> {
        let (hinted, others): (Vec<_>, Vec<_>) = self
            .list
            .iter()
            .partition(|user| wire::hint_matches(&user.name, nonce));
        let candidates = hinted
            .into_iter()
            .chain(others.into_iter().filter(|_| !self.hint_mandatory));
        for user in candidates {
            for key in wire::keys(&user.hashed) {
                let cipher = Cipher::new(key, user.name.clone(), None);
                if let Some(plaintext) = cipher.open_with(nonce, ciphertext) {
                    return Some((cipher, plaintext));
                }
            }
        }
        None
    }
}

/// Remembers the first bytes of encrypted metadata to spot replayed handshakes.
struct ReplayCache {
    current: HashMap<[u8; 16], Option<SocketAddr>>,
    previous: HashMap<[u8; 16], Option<SocketAddr>>,
    rotated: Instant,
}

static REPLAY: LazyLock<Mutex<ReplayCache>> = LazyLock::new(|| {
    Mutex::new(ReplayCache {
        current: HashMap::new(),
        previous: HashMap::new(),
        rotated: Instant::now(),
    })
});

/// `IsDuplicate`: seen before, from another source when a source is given.
pub(crate) fn is_replay(signature: &[u8], source: Option<SocketAddr>) -> bool {
    let Some(signature) = signature
        .get(..16)
        .and_then(|signature| <[u8; 16]>::try_from(signature).ok())
    else {
        return false;
    };
    let mut cache = REPLAY.lock().expect("replay cache");
    if cache.rotated.elapsed() > REPLAY_WINDOW {
        cache.previous = std::mem::take(&mut cache.current);
        cache.rotated = Instant::now();
    }
    let duplicate = |tag: &Option<SocketAddr>| tag.is_none() || source.is_none() || *tag != source;
    if let Some(tag) = cache.current.get(&signature) {
        return duplicate(tag);
    }
    cache.current.insert(signature, source);
    cache.previous.get(&signature).is_some_and(duplicate)
}

/// One proxied connection carried by an underlay.
pub(crate) struct Session {
    io: DuplexStream,
    pub user: String,
    /// The client's address as the underlay sees it.
    pub remote: SocketAddr,
}

impl Session {
    /// The user's end and the pump's end of a new session.
    pub(crate) fn pair(user: String, remote: SocketAddr) -> (Self, DuplexStream) {
        let (io, pump) = tokio::io::duplex(SESSION_BUFFER);
        (Self { io, user, remote }, pump)
    }
}

impl AsyncRead for Session {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(context, buffer)
    }
}

impl AsyncWrite for Session {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(context)
    }
}

/// The traffic pattern shared by an endpoint's underlays.
pub(crate) type Pattern = Arc<Effective>;

/// A SOCKS5 request without the method negotiation, as mieru sends inside a session.
pub(crate) fn request(command: u8, target: &Target) -> io::Result<Vec<u8>> {
    let mut request = vec![5, command, 0];
    sudoku::encode_address(target, &mut request)?;
    Ok(request)
}

/// Reads a SOCKS5 request or reply header and its address.
pub(crate) async fn read_socks(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(u8, Target)> {
    let mut header = [0; 4];
    io.read_exact(&mut header).await?;
    if header[0] != 5 {
        return Err(invalid(format!("invalid version: {}", header[0])));
    }
    let mut address = vec![header[3]];
    let rest = match header[3] {
        1 => 6,
        4 => 18,
        3 => {
            let length = io.read_u8().await?;
            address.push(length);
            usize::from(length) + 2
        }
        kind => return Err(invalid(format!("unknown address type {kind}"))),
    };
    let start = address.len();
    address.resize(start + rest, 0);
    io.read_exact(&mut address[start..]).await?;
    let (target, _) =
        sudoku::decode_address(&address).ok_or_else(|| invalid("invalid SOCKS5 address"))?;
    Ok((header[1], target))
}

/// `PacketOverStreamTunnel`: a datagram framed as `0x00 | length | data | 0xff`.
pub(crate) fn frame_datagram(datagram: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(datagram.len()).map_err(|_| invalid("packet too long"))?;
    let mut framed = Vec::with_capacity(datagram.len() + 4);
    framed.push(0);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(datagram);
    framed.push(0xFF);
    Ok(framed)
}

/// Takes one framed datagram from the front of `buffer`, if complete.
pub(crate) fn take_datagram(buffer: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if buffer.len() < 3 {
        return Ok(None);
    }
    if buffer[0] != 0 {
        return Err(invalid(format!(
            "packet prefix 0x{:x} is not 0x00",
            buffer[0]
        )));
    }
    let length = usize::from(u16::from_be_bytes([buffer[1], buffer[2]]));
    if buffer.len() < length + 4 {
        return Ok(None);
    }
    if buffer[3 + length] != 0xFF {
        return Err(invalid(format!(
            "packet suffix 0x{:x} is not 0xff",
            buffer[3 + length]
        )));
    }
    let datagram = buffer[3..3 + length].to_vec();
    buffer.drain(..length + 4);
    Ok(Some(datagram))
}

pub(crate) fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
