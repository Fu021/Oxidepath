use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::{
    error::Unspecified,
    hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt},
    rand,
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod aez;
mod lea;
mod methods;

use methods::{Aead, Keystream, MAX_KEY, Method};
pub(crate) use methods::{Session, TAG_LEN, crypto_error};

const MAX_CHUNK: usize = 0x3fff;
pub(crate) const LENGTH_RECORD: usize = 2 + TAG_LEN;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct TrojanOptions {
    pub enabled: bool,
    pub method: String,
    pub password: String,
}

impl TrojanOptions {
    pub fn cipher(&self) -> io::Result<Option<Cipher>> {
        if !self.enabled {
            return Ok(None);
        }
        if self.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Trojan Shadowsocks encryption requires a password",
            ));
        }
        let method = if self.method.is_empty() {
            "AES-128-GCM"
        } else {
            &self.method
        };
        Cipher::parse(method, &self.password).map(Some)
    }
}

/// A Shadowsocks method other than AEAD-2022 with its password-derived key.
#[derive(Clone)]
pub(crate) struct Cipher {
    method: Method,
    key: [u8; MAX_KEY],
}

struct KeyLength(usize);

impl KeyType for KeyLength {
    fn len(&self) -> usize {
        self.0
    }
}

impl Cipher {
    /// Methods accepted by mihomo's outbound, by exact name.
    pub fn parse_exact(method: &str, password: &str) -> Option<Self> {
        Some(Self::new(Method::parse(method)?, password))
    }

    /// Methods accepted by mihomo's Shadowsocks inbound. AEAD methods and `none`
    /// use exact names; stream methods, `dummy` and the original AEAD methods
    /// also match case-insensitively, as its fallback listener does.
    pub fn parse_inbound(method: &str, password: &str) -> Option<Self> {
        if let Some(parsed @ (Method::Aead(_) | Method::None)) = Method::parse(method) {
            return Some(Self::new(parsed, password));
        }
        let upper = method.to_ascii_uppercase();
        let parsed = match upper.as_str() {
            "DUMMY" => Method::None,
            "AEAD_AES_128_GCM" => Method::Aead(Aead::Aes128Gcm),
            "AEAD_AES_192_GCM" => Method::Aead(Aead::Aes192Gcm),
            "AEAD_AES_256_GCM" => Method::Aead(Aead::Aes256Gcm),
            "AEAD_CHACHA20_POLY1305" => Method::Aead(Aead::ChaCha20Poly1305),
            "AEAD_XCHACHA20_POLY1305" => Method::Aead(Aead::XChaCha20Poly1305),
            "AEAD_CHACHA8_POLY1305" => Method::Aead(Aead::ChaCha8Poly1305),
            "AEAD_XCHACHA8_POLY1305" => Method::Aead(Aead::XChaCha8Poly1305),
            "AEAD_AES_128_CCM" => Method::Aead(Aead::Aes128Ccm),
            "AEAD_AES_192_CCM" => Method::Aead(Aead::Aes192Ccm),
            "AEAD_AES_256_CCM" => Method::Aead(Aead::Aes256Ccm),
            _ => match Method::parse(&method.to_ascii_lowercase())? {
                Method::Stream(stream) => Method::Stream(stream),
                Method::Aead(
                    aead @ (Aead::Aes128Gcm
                    | Aead::Aes192Gcm
                    | Aead::Aes256Gcm
                    | Aead::ChaCha20Poly1305
                    | Aead::XChaCha20Poly1305
                    | Aead::ChaCha8Poly1305
                    | Aead::XChaCha8Poly1305
                    | Aead::Aes128Ccm
                    | Aead::Aes192Ccm
                    | Aead::Aes256Ccm),
                ) => Method::Aead(aead),
                _ => return None,
            },
        };
        Some(Self::new(parsed, password))
    }

    /// The Trojan-Go `shadowsocks` layer, which accepts the original AEAD methods.
    pub fn parse(method: &str, password: &str) -> io::Result<Self> {
        let aead = match method.to_ascii_uppercase().as_str() {
            "AES-128-GCM" | "AEAD_AES_128_GCM" => Aead::Aes128Gcm,
            "AES-192-GCM" | "AEAD_AES_192_GCM" => Aead::Aes192Gcm,
            "AES-256-GCM" | "AEAD_AES_256_GCM" => Aead::Aes256Gcm,
            "CHACHA20-IETF-POLY1305" | "AEAD_CHACHA20_POLY1305" => Aead::ChaCha20Poly1305,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported Shadowsocks AEAD cipher {method:?}"),
                ));
            }
        };
        Ok(Self::new(Method::Aead(aead), password))
    }

    fn new(method: Method, password: &str) -> Self {
        // EVP_BytesToKey with MD5, as in the original Shadowsocks.
        let mut key = [0; MAX_KEY];
        let mut previous = None::<md5::Digest>;
        for block in key[..method.key_len()].chunks_mut(16) {
            let mut context = md5::Context::new();
            if let Some(digest) = previous {
                context.consume(digest.0);
            }
            context.consume(password.as_bytes());
            let digest = context.finalize();
            block.copy_from_slice(&digest.0[..block.len()]);
            previous = Some(digest);
        }
        Self { method, key }
    }

    /// Whether the method frames data in AEAD chunks, which multi-user inbounds
    /// need to identify the user.
    pub fn is_aead(&self) -> bool {
        matches!(self.method, Method::Aead(_))
    }

    pub fn salt_len(&self) -> usize {
        self.method.salt_len()
    }

    fn key(&self) -> &[u8] {
        &self.key[..self.method.key_len()]
    }

    fn aead(&self) -> io::Result<Aead> {
        match self.method {
            Method::Aead(aead) => Ok(aead),
            _ => Err(crypto_error()),
        }
    }

    /// The AEAD session for `salt`, keyed with HKDF-SHA1 as in SIP004.
    pub fn session(&self, salt: &[u8]) -> io::Result<Session> {
        let aead = self.aead()?;
        let prk = Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(self.key());
        let mut key = [0; MAX_KEY];
        let key = &mut key[..aead.key_len()];
        prk.expand(&[b"ss-subkey"], KeyLength(key.len()))
            .and_then(|okm| okm.fill(key))
            .map_err(|_: Unspecified| crypto_error())?;
        Session::new(aead, key)
    }

    fn append_random(&self, frame: &mut Vec<u8>) -> io::Result<usize> {
        let start = frame.len();
        frame.resize(start + self.salt_len(), 0);
        rand::fill(&mut frame[start..]).map_err(|_| crypto_error())?;
        Ok(start)
    }

    pub fn append_salt(&self, frame: &mut Vec<u8>) -> io::Result<Session> {
        let start = self.append_random(frame)?;
        self.session(&frame[start..])
    }

    fn keystream(&self, iv: &[u8], encrypt: bool) -> io::Result<Option<Keystream>> {
        match self.method {
            Method::Stream(stream) => Keystream::new(stream, self.key(), iv, encrypt).map(Some),
            _ => Ok(None),
        }
    }

    /// Bytes a UDP packet adds around its plaintext.
    pub fn packet_overhead(&self) -> usize {
        self.salt_len() + if self.is_aead() { TAG_LEN } else { 0 }
    }

    /// Clears `buffer`, then fills it with a packet whose plaintext `write`
    /// appends.
    pub fn seal_packet(
        &self,
        buffer: &mut Vec<u8>,
        write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        buffer.clear();
        self.append_random(buffer)?;
        let salt_len = buffer.len();
        write(buffer)?;
        match self.method {
            Method::Aead(_) => {
                let tag = self
                    .session(&buffer[..salt_len])?
                    .seal(&mut buffer[salt_len..])?;
                buffer.extend_from_slice(&tag);
            }
            Method::Stream(_) => {
                let (iv, plaintext) = buffer.split_at_mut(salt_len);
                if let Some(mut keystream) = self.keystream(iv, true)? {
                    keystream.apply(plaintext);
                }
            }
            Method::None => {}
        }
        Ok(())
    }

    /// Decrypts a UDP packet in place and returns its plaintext.
    pub fn open_packet<'a>(&self, packet: &'a mut [u8]) -> Option<&'a mut [u8]> {
        if packet.len() < self.packet_overhead() {
            return None;
        }
        let (salt, body) = packet.split_at_mut(self.salt_len());
        match self.method {
            Method::Aead(_) => self.session(salt).ok()?.open(body).ok(),
            Method::Stream(_) => {
                self.keystream(salt, false).ok()??.apply(body);
                Some(body)
            }
            Method::None => Some(body),
        }
    }

    pub fn stream<S>(&self, socket: S) -> Stream<S> {
        Stream {
            socket,
            cipher: self.clone(),
            reader: StreamReader {
                key: None,
                keystream: None,
                phase: Phase::Salt,
                frame: vec![0; self.salt_len()],
                offset: 0,
            },
            destination: None,
            flushing_destination: false,
            writer: StreamWriter {
                key: None,
                keystream: None,
                frame: Vec::new(),
                offset: 0,
            },
        }
    }

    pub fn try_open_header(&self, salt: &[u8], length_record: &[u8]) -> Option<(Session, usize)> {
        if length_record.len() != LENGTH_RECORD {
            return None;
        }
        let mut key = self.session(salt).ok()?;
        let mut copy = [0u8; LENGTH_RECORD];
        copy.copy_from_slice(length_record);
        let data = key.open(&mut copy).ok()?;
        let length = usize::from(u16::from_be_bytes((&*data).try_into().ok()?));
        if length > MAX_CHUNK {
            return None;
        }
        Some((key, length))
    }

    pub fn stream_after_header<S>(&self, socket: S, key: Session, payload_len: usize) -> Stream<S> {
        Stream {
            socket,
            cipher: self.clone(),
            reader: StreamReader {
                key: Some(key),
                keystream: None,
                phase: Phase::Payload,
                frame: vec![0; payload_len + TAG_LEN],
                offset: 0,
            },
            destination: None,
            flushing_destination: false,
            writer: StreamWriter {
                key: None,
                keystream: None,
                frame: Vec::new(),
                offset: 0,
            },
        }
    }
}

pub(crate) struct Stream<S> {
    socket: S,
    cipher: Cipher,
    reader: StreamReader,
    destination: Option<Vec<u8>>,
    flushing_destination: bool,
    writer: StreamWriter,
}

enum Phase {
    Salt,
    Length,
    Payload,
    Plaintext,
}

struct StreamReader {
    key: Option<Session>,
    keystream: Option<Keystream>,
    phase: Phase,
    frame: Vec<u8>,
    offset: usize,
}

impl StreamReader {
    fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        socket: &mut S,
        cipher: &Cipher,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match cipher.method {
            Method::Aead(_) => {}
            Method::Stream(_) => return self.poll_read_stream(socket, cipher, context, output),
            Method::None => return Pin::new(socket).poll_read(context, output),
        }
        while output.remaining() != 0 {
            if matches!(self.phase, Phase::Plaintext) {
                let count = output.remaining().min(self.frame.len() - self.offset);
                output.put_slice(&self.frame[self.offset..self.offset + count]);
                self.offset += count;
                if self.offset == self.frame.len() {
                    self.phase = Phase::Length;
                    self.frame.resize(LENGTH_RECORD, 0);
                    self.offset = 0;
                }
                if count != 0 {
                    break;
                }
            }
            while self.offset < self.frame.len() {
                let mut input = ReadBuf::new(&mut self.frame[self.offset..]);
                ready!(Pin::new(&mut *socket).poll_read(context, &mut input))?;
                if input.filled().is_empty() {
                    return if self.offset == 0 && matches!(self.phase, Phase::Salt | Phase::Length)
                    {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
                self.offset += input.filled().len();
            }
            match self.phase {
                Phase::Salt => {
                    self.key = Some(cipher.session(&self.frame)?);
                    self.frame.resize(LENGTH_RECORD, 0);
                    self.phase = Phase::Length;
                }
                Phase::Length | Phase::Payload => {
                    let data = self.key.as_mut().unwrap().open(&mut self.frame)?;
                    if matches!(self.phase, Phase::Length) {
                        let length = usize::from(u16::from_be_bytes((&*data).try_into().unwrap()));
                        if length > MAX_CHUNK {
                            return Poll::Ready(Err(crypto_error()));
                        }
                        self.frame.resize(length + TAG_LEN, 0);
                        self.phase = Phase::Payload;
                    } else {
                        let length = data.len();
                        self.frame.truncate(length);
                        self.phase = Phase::Plaintext;
                    }
                }
                Phase::Plaintext => unreachable!(),
            }
            self.offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    /// Stream methods send an IV, then XOR the rest of the connection.
    fn poll_read_stream<S: AsyncRead + Unpin>(
        &mut self,
        socket: &mut S,
        cipher: &Cipher,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.keystream.is_none() {
            while self.offset < self.frame.len() {
                let mut input = ReadBuf::new(&mut self.frame[self.offset..]);
                ready!(Pin::new(&mut *socket).poll_read(context, &mut input))?;
                if input.filled().is_empty() {
                    return Poll::Ready(if self.offset == 0 {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                self.offset += input.filled().len();
            }
            self.keystream = cipher.keystream(&self.frame, false)?;
        }
        let start = output.filled().len();
        ready!(Pin::new(&mut *socket).poll_read(context, output))?;
        if let Some(keystream) = &mut self.keystream {
            keystream.apply(&mut output.filled_mut()[start..]);
        }
        Poll::Ready(Ok(()))
    }
}

struct StreamWriter {
    key: Option<Session>,
    keystream: Option<Keystream>,
    frame: Vec<u8>,
    offset: usize,
}

impl StreamWriter {
    fn queue(&mut self, cipher: &Cipher, payload: &[u8]) -> io::Result<()> {
        match cipher.method {
            Method::Aead(_) => {}
            Method::Stream(_) => {
                if self.keystream.is_none() {
                    let start = cipher.append_random(&mut self.frame)?;
                    self.keystream = cipher.keystream(&self.frame[start..], true)?;
                }
                let start = self.frame.len();
                self.frame.extend_from_slice(payload);
                if let Some(keystream) = &mut self.keystream {
                    keystream.apply(&mut self.frame[start..]);
                }
                return Ok(());
            }
            Method::None => {
                self.frame.extend_from_slice(payload);
                return Ok(());
            }
        }
        if self.key.is_none() {
            self.key = Some(cipher.append_salt(&mut self.frame)?);
        }
        let key = self.key.as_mut().unwrap();
        let mut length = (payload.len() as u16).to_be_bytes();
        let tag = key.seal(&mut length)?;
        self.frame.extend_from_slice(&length);
        self.frame.extend_from_slice(&tag);
        let start = self.frame.len();
        self.frame.extend_from_slice(payload);
        let tag = key.seal(&mut self.frame[start..])?;
        self.frame.extend_from_slice(&tag);
        Ok(())
    }

    fn poll_drain<S: AsyncWrite + Unpin>(
        &mut self,
        socket: &mut S,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.offset < self.frame.len() {
            let count =
                ready!(Pin::new(&mut *socket).poll_write(context, &self.frame[self.offset..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += count;
        }
        self.frame.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> Stream<S> {
    /// The first write can carry the address and application data in one AEAD
    /// chunk. A read or explicit flush must still support server-first protocols.
    pub(crate) fn with_destination(mut self, address: Vec<u8>) -> Self {
        self.destination = Some(address);
        self
    }

    fn queue_payload(&mut self, payload: &[u8]) -> io::Result<usize> {
        if let Some(mut address) = self.destination.take() {
            let count = payload.len().min(MAX_CHUNK - address.len());
            address.extend_from_slice(&payload[..count]);
            self.writer.queue(&self.cipher, &address)?;
            Ok(count)
        } else {
            let count = payload.len().min(MAX_CHUNK);
            if count > 0 {
                self.writer.queue(&self.cipher, &payload[..count])?;
            }
            Ok(count)
        }
    }

    fn start_if_idle(&mut self) -> io::Result<()> {
        if self.destination.is_some() {
            self.queue_payload(&[])?;
            self.flushing_destination = true;
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() != 0 && (stream.destination.is_some() || stream.flushing_destination)
        {
            ready!(Pin::new(&mut *stream).poll_flush(context))?;
        }
        stream
            .reader
            .poll_read(&mut stream.socket, &stream.cipher, context, output)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.writer.poll_drain(&mut stream.socket, context))?;
        if payload.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = stream.queue_payload(payload)?;
        if !stream.writer.frame.is_empty() {
            let _ = stream.writer.poll_drain(&mut stream.socket, context)?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        stream.start_if_idle()?;
        ready!(stream.writer.poll_drain(&mut stream.socket, context))?;
        ready!(Pin::new(&mut stream.socket).poll_flush(context))?;
        stream.flushing_destination = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        stream.start_if_idle()?;
        ready!(stream.writer.poll_drain(&mut stream.socket, context))?;
        Pin::new(&mut stream.socket).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn first_write_reserves_address_space_and_survives_short_writes() -> io::Result<()> {
        let cipher = Cipher::parse("aes-128-gcm", "test")?;
        let (a, b) = duplex(31);
        let address = vec![1, 127, 0, 0, 1, 0, 80];
        let body = vec![0xa5; MAX_CHUNK + 100];
        let mut writer = cipher.stream(a).with_destination(address.clone());
        let mut reader = cipher.stream(b);
        let send = async {
            let n = writer.write(&body).await?;
            assert_eq!(n + address.len(), MAX_CHUNK);
            writer.write_all(&body[n..]).await?;
            writer.shutdown().await
        };
        let mut received = Vec::new();
        tokio::try_join!(send, reader.read_to_end(&mut received))?;
        assert_eq!(received, [address, body].concat());
        Ok(())
    }

    #[tokio::test]
    async fn read_first_sends_address_before_waiting_for_greeting() -> io::Result<()> {
        let cipher = Cipher::parse("aes-128-gcm", "test")?;
        let (a, b) = duplex(5);
        let address = vec![1, 127, 0, 0, 1, 0, 80];
        let mut client = cipher.stream(a).with_destination(address.clone());
        let mut server = cipher.stream(b);
        let greet = async {
            let mut received = [0; 7];
            server.read_exact(&mut received).await?;
            assert_eq!(received.as_slice(), address);
            server.write_all(b"hello").await?;
            server.flush().await
        };
        let mut greeting = [0; 5];
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(greet, client.read_exact(&mut greeting))
        })
        .await??;
        assert_eq!(&greeting, b"hello");
        Ok(())
    }
}
