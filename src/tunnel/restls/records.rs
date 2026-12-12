use std::{io, ops::Range, sync::Arc};

use futures_util::StreamExt;
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_util::{
    bytes::BytesMut,
    codec::{FramedRead, LengthDelimitedCodec},
};

use super::{BAD, Config, DENIED, Negotiated};
use crate::tunnel::BoxedProxyStream;

const MAX: usize = 16384;
const AUTH: usize = 12;
type Wire<T> = FramedRead<T, LengthDelimitedCodec>;

pub(super) fn wire<T: AsyncRead>(stream: T) -> Wire<T> {
    LengthDelimitedCodec::builder()
        .length_field_offset(3)
        .length_field_length(2)
        .length_adjustment(5)
        .num_skip(0)
        .max_frame_length(MAX + 2048)
        .new_read(stream)
}

pub(super) async fn next<T: AsyncRead + Unpin>(socket: &mut Wire<T>) -> io::Result<BytesMut> {
    socket.next().await.ok_or(io::ErrorKind::UnexpectedEof)?
}

struct Direction {
    config: Arc<Config>,
    base: blake3::Hasher,
    counter: u64,
    finished: Vec<u8>,
    nonce: bool,
    server: bool,
}

impl Direction {
    fn new(config: &Arc<Config>, hs: &Negotiated, server: bool) -> Self {
        let mut base = blake3::Hasher::new_keyed(&config.key);
        base.update(&hs.random);
        base.update(if server {
            b"server-to-client"
        } else {
            b"client-to-server"
        });
        Self {
            config: config.clone(),
            base,
            counter: 0,
            finished: if server {
                Vec::new()
            } else {
                hs.finished.clone()
            },
            nonce: if server { hs.explicit } else { hs.gcm },
            server,
        }
    }

    fn offset(&self) -> usize {
        if self.nonce { 13 } else { 5 }
    }

    fn tag(&self, frame: &[u8]) -> blake3::Hash {
        let offset = self.offset();
        self.base
            .clone()
            .update(&self.counter.to_be_bytes())
            .update(&self.finished)
            .update(&frame[..offset])
            .update(&frame[offset + 8..])
            .finalize()
    }

    fn mask(&self, frame: &mut [u8]) {
        let start = self.offset() + AUTH;
        let hash = self
            .base
            .clone()
            .update(&self.counter.to_be_bytes())
            .update(&frame[start..frame.len().min(start + 32)])
            .finalize();
        for (byte, m) in frame[start - 4..start].iter_mut().zip(hash.as_bytes()) {
            *byte ^= m;
        }
    }

    fn advance(&mut self) {
        self.finished.clear();
        self.counter += 1;
    }

    fn open<'a>(&mut self, frame: &'a mut [u8]) -> io::Result<(&'a [u8], u8)> {
        let offset = self.offset();
        let start = offset + AUTH;
        if frame.len() < start
            || frame[..3] != [23, 3, 3]
            || (self.nonce && frame[5..13] != (self.counter + 1).to_be_bytes())
        {
            return Err(BAD.into());
        }
        if !bool::from(self.tag(frame).as_bytes()[..8].ct_eq(&frame[offset..offset + 8])) {
            return Err(DENIED.into());
        }
        self.mask(frame);
        let len = usize::from(u16::from_be_bytes([frame[start - 4], frame[start - 3]]));
        let replies = match frame[start - 2] {
            0 => 0,
            1 => frame[start - 1],
            _ => return Err(BAD.into()),
        };
        let data = frame.get(start..start + len).ok_or(BAD)?;
        self.advance();
        Ok((data, replies))
    }

    fn seal(&mut self, data: &[u8]) -> (Vec<u8>, usize, bool) {
        let line = self.config.script.get(self.counter as usize);
        let response = line.and_then(|l| l.response);
        let mut target = line.map_or_else(
            || {
                if self.server {
                    data.len()
                        .max(self.config.minimum + rand::random_range(0..100))
                } else {
                    data.len()
                }
            },
            super::Line::target,
        );
        let offset = self.offset();
        let start = offset + AUTH;
        let limit = MAX + 5 - start;
        let n = data.len().min(target).min(limit);
        if self.server && data.is_empty() && target < AUTH + self.config.minimum {
            target = self.config.minimum;
        } else if !self.server && target == 0 {
            target = 19 + rand::random_range(0..100);
        }
        let mut frame = vec![0; start + target.min(limit)];
        let length = (frame.len() - 5) as u16;
        frame[..3].copy_from_slice(&[23, 3, 3]);
        frame[3..5].copy_from_slice(&length.to_be_bytes());
        if self.nonce {
            frame[5..13].copy_from_slice(&(self.counter + 1).to_be_bytes());
        }
        frame[start - 4..start - 2].copy_from_slice(&(n as u16).to_be_bytes());
        if let Some(count) = response {
            frame[start - 2..start].copy_from_slice(&[1, count]);
        }
        frame[start..start + n].copy_from_slice(&data[..n]);
        rand::rng().fill_bytes(&mut frame[start + n..]);
        self.mask(&mut frame);
        let tag = self.tag(&frame);
        frame[offset..offset + 8].copy_from_slice(&tag.as_bytes()[..8]);
        self.advance();
        // The client interrupts its write on any response command, even <0.
        // The server waits only when it requested at least one reply.
        let wait = response.is_some_and(|count| !self.server || count > 0);
        (frame, n, wait)
    }

    // One scripted command can stop a write halfway through the buffer.
    // A forced reply uses queued data if available, otherwise a padding record.
    async fn send<T: AsyncWrite + Unpin>(
        &mut self,
        socket: &mut T,
        buffer: &[u8],
        pending: &mut Range<usize>,
        mut forced: bool,
    ) -> io::Result<bool> {
        while forced || pending.start < pending.end {
            let (record, n, wait) = self.seal(&buffer[pending.clone()]);
            socket.write_all(&record).await?;
            socket.flush().await?;
            pending.start += n;
            if wait && !forced {
                return Ok(true);
            }
            forced = false;
        }
        Ok(false)
    }
}

pub(super) enum Peer {
    Server(Wire<BoxedProxyStream>),
    Client(Box<rustls_shaped::ClientConnection>),
}

async fn close_upload(
    socket: &mut (impl AsyncWrite + Unpin),
    tls: &mut rustls_shaped::ClientConnection,
) -> io::Result<()> {
    tls.send_close_notify();
    let mut alert = Vec::new();
    while tls.wants_write() {
        if tls.write_tls(&mut alert)? == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    socket.write_all(&alert).await?;
    socket.flush().await
}

// The handshake target can send TLS 1.3 session tickets after the switch.
// Accept only records authenticated by the original TLS session. Never pass
// target plaintext to the proxy protocol.
fn ticket(tls: &mut rustls_shaped::ClientConnection, mut frame: &[u8]) -> io::Result<()> {
    while !frame.is_empty() {
        if tls.read_tls(&mut frame)? == 0 {
            return Err(BAD.into());
        }
        let state = tls.process_new_packets().map_err(io::Error::other)?;
        if state.peer_has_closed() || state.plaintext_bytes_to_read() != 0 {
            return Err(DENIED.into());
        }
    }
    Ok(())
}

pub(super) fn start<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: Wire<T>,
    config: &Arc<Config>,
    hs: Negotiated,
    peer: Peer,
) -> DuplexStream {
    let server = matches!(peer, Peer::Server(_));
    let read = Direction::new(config, &hs, !server);
    let write = Direction::new(config, &hs, server);
    let tls12 = !hs.tls13;
    let (app, pipe) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = pump(socket, pipe, read, write, peer, tls12).await;
    });
    app
}

// The reader must keep making progress while the application is writing, as
// a scripted response can unblock the very next fragment of the same write.
async fn pump<T: AsyncRead + AsyncWrite + Unpin>(
    mut socket: Wire<T>,
    mut pipe: DuplexStream,
    mut read: Direction,
    mut write: Direction,
    peer: Peer,
    tls12: bool,
) -> io::Result<()> {
    let (mut origin, mut tls) = match peer {
        Peer::Server(origin) => (Some(origin), None),
        Peer::Client(tls) => (None, Some(tls)),
    };
    let mut waiting = false;
    let mut buffer = vec![0; MAX];
    let mut pending = 0..0;
    let mut close = None;
    let mut upload_closed = false;
    loop {
        tokio::select! {
            data = next(&mut socket) => {
                let mut frame = data?;
                if frame[0] == 21 {
                    // TLS 1.2 exposes the client's close_notify as an alert.
                    // The origin may still have a final response after EOF.
                    if tls12 && write.server && !upload_closed {
                        pipe.shutdown().await?;
                        upload_closed = true;
                        waiting = false;
                    } else {
                        return Ok(());
                    }
                } else {
                    if upload_closed && write.server { return Err(BAD.into()); }
                    let (data, replies) = match read.open(&mut frame) {
                        Ok(opened) => opened,
                        Err(error) => {
                            let Some(tls) = tls.as_mut() else { return Err(error) };
                            ticket(tls, &frame)?;
                            read.advance();
                            continue;
                        }
                    };
                    if write.server {
                        // The server answers commands independently of application writes.
                        waiting = false;
                        for _ in 0..replies {
                            let (frame, _, _) = write.seal(&[]);
                            socket.get_mut().write_all(&frame).await?;
                        }
                        if replies > 0 { socket.get_mut().flush().await?; }
                    } else if !upload_closed {
                        // The client resumes its interrupted write before processing
                        // the peer's command, including when both sides requested replies.
                        waiting = write.send(socket.get_mut(), &buffer, &mut pending, false).await?;
                        for _ in 0..replies {
                            waiting = write.send(socket.get_mut(), &buffer, &mut pending, true).await?;
                        }
                    }
                    pipe.write_all(data).await?;
                }
            }
            result = async { next(origin.as_mut().unwrap()).await }, if origin.is_some() => {
                match result {
                    Ok(frame) if frame.len() < 50 => close = Some(frame),
                    Ok(mut frame) if frame[..3] == [23, 3, 3] => {
                        if write.nonce {
                            frame[5..13].copy_from_slice(&(write.counter + 1).to_be_bytes());
                        }
                        socket.get_mut().write_all(&frame).await?;
                        socket.get_mut().flush().await?;
                        write.advance();
                    }
                    _ => origin = None,
                }
            }
            result = pipe.read(&mut buffer), if pending.is_empty() && (write.server || !upload_closed) => {
                let n = result?;
                if n == 0 {
                    if tls12 && let Some(tls) = &mut tls {
                        close_upload(socket.get_mut(), tls).await?;
                        upload_closed = true;
                        continue;
                    }
                    if let Some(frame) = close { socket.get_mut().write_all(&frame).await?; }
                    return socket.get_mut().shutdown().await;
                }
                pending = 0..n;
            }
        }
        if !waiting && !pending.is_empty() {
            waiting = write
                .send(socket.get_mut(), &buffer, &mut pending, false)
                .await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(gcm: bool) -> Negotiated {
        Negotiated {
            random: [7; 32],
            tls13: !gcm,
            gcm,
            explicit: gcm,
            finished: b"client finished".to_vec(),
        }
    }

    #[test]
    fn records_bind_direction_handshake_and_counter() {
        let config = Config::new("test", "32<2, 24", 15).unwrap();
        for gcm in [false, true] {
            let hs = handshake(gcm);
            let mut sender = Direction::new(&config, &hs, false);
            let mut receiver = Direction::new(&config, &hs, false);
            let (frame, n, wait) = sender.seal(b"payload");
            assert_eq!(n, 7);
            assert!(wait);
            let mut reversed = Direction::new(&config, &hs, true);
            assert!(reversed.open(&mut frame.clone()).is_err());
            let mut stale = Direction::new(&config, &hs, false);
            stale.finished.push(0);
            assert!(stale.open(&mut frame.clone()).is_err());
            for index in 0..frame.len() {
                let mut damaged = frame.clone();
                damaged[index] ^= 1;
                assert!(receiver.open(&mut damaged).is_err());
            }
            assert_eq!(
                receiver.open(&mut frame.clone()).unwrap(),
                (&b"payload"[..], 2)
            );
            assert!(receiver.open(&mut frame.clone()).is_err());
            let (mut next, _, wait) = sender.seal(b"more");
            assert!(!wait);
            assert_eq!(receiver.open(&mut next).unwrap(), (&b"more"[..], 0));
        }
    }

    #[test]
    fn zero_response_interrupts_only_the_client() {
        let config = Config::new("test", "64<0,64,64<1", 15).unwrap();
        for server in [false, true] {
            let hs = handshake(false);
            let mut sender = Direction::new(&config, &hs, server);
            let mut receiver = Direction::new(&config, &hs, server);
            for (expected_wait, replies) in [(!server, 0), (false, 0), (true, 1)] {
                let (mut frame, _, wait) = sender.seal(b"data");
                assert_eq!(wait, expected_wait);
                assert_eq!(receiver.open(&mut frame).unwrap(), (&b"data"[..], replies));
            }
        }
    }

    #[tokio::test]
    async fn cancelled_read_preserves_record_boundaries() -> io::Result<()> {
        use futures_util::FutureExt;

        let config = Config::new("test", "400,650", 15)?;
        let hs = handshake(false);
        let mut sender = Direction::new(&config, &hs, false);
        let (first, _, _) = sender.seal(b"first");
        let (second, _, _) = sender.seal(b"second");
        for split in [1, 4, 5, 6, first.len() - 1] {
            let (mut tx, rx) = tokio::io::duplex(first.len() + second.len());
            let mut frames = wire(rx);
            tx.write_all(&first[..split]).await?;
            // Another branch of pump's select can win after the five-byte header.
            assert!(next(&mut frames).now_or_never().is_none());
            tx.write_all(&first[split..]).await?;
            tx.write_all(&second).await?;
            tx.shutdown().await?;
            assert_eq!(next(&mut frames).await?.as_ref(), first.as_slice());
            assert_eq!(next(&mut frames).await?.as_ref(), second.as_slice());
            assert!(frames.next().await.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_write_resumes_before_padding() -> io::Result<()> {
        let config = Config::new("test", "3<1,2<1,1<1,40,60", 15)?;
        for gcm in [false, true] {
            let hs = handshake(gcm);
            let mut sender = Direction::new(&config, &hs, false);
            let mut receiver = Direction::new(&config, &hs, false);
            let mut records = Vec::new();
            let data = b"abcdefgh";
            let mut pending = 0..data.len();
            assert!(sender.send(&mut records, data, &mut pending, false).await?);
            assert_eq!(pending, 3..8);
            assert!(sender.send(&mut records, data, &mut pending, false).await?);
            assert_eq!(pending, 5..8);
            // A forced response can carry more of the blocked write. The
            // response itself must not block on its own command.
            assert!(!sender.send(&mut records, data, &mut pending, true).await?);
            assert_eq!(pending, 8..8);
            assert!(!sender.send(&mut records, data, &mut pending, true).await?);
            let mut frames = wire(records.as_slice());
            for part in [b"abc".as_slice(), b"de", b"f", b"gh", b""] {
                let mut frame = next(&mut frames).await?;
                assert_eq!(receiver.open(&mut frame)?.0, part);
            }
            assert!(frames.next().await.is_none());
        }
        Ok(())
    }

    #[test]
    fn script_bounds_and_empty_records() {
        for invalid in ["32768", "20000?12769", "1~32768", "32<255", "100<1x", "-1"] {
            assert!(Config::new("test", invalid, 0).is_err());
        }
        let config = Config::new("test", ", 0,20000~12768,2?4<1", 0).unwrap();
        assert_eq!(config.script.len(), 3);
        let fixed = config.script[2].target();
        assert!((2..6).contains(&fixed));
        assert_eq!(fixed, config.script[2].target());
        let hs = handshake(false);
        let mut sender = Direction::new(&config, &hs, true);
        let mut receiver = Direction::new(&config, &hs, true);
        let (mut empty, n, _) = sender.seal(b"x");
        assert_eq!(n, 0);
        assert!(receiver.open(&mut empty).unwrap().0.is_empty());
        let (mut padded, n, _) = sender.seal(b"x");
        assert_eq!(n, 1);
        assert_eq!(padded.len(), MAX + 5);
        assert_eq!(receiver.open(&mut padded).unwrap().0, b"x");
    }
}
