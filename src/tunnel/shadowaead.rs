use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::{
    aead::{
        AES_128_GCM, AES_192_GCM, AES_256_GCM, Aad, Algorithm, BoundKey, CHACHA20_POLY1305,
        MAX_TAG_LEN, NONCE_LEN, Nonce, NonceSequence, OpeningKey, SealingKey, UnboundKey,
    },
    error::Unspecified,
    hkdf::{HKDF_SHA1_FOR_LEGACY_USE_ONLY, KeyType, Salt},
    rand,
};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_KEY: usize = 32;
const MAX_CHUNK: usize = 0x3fff;
pub(crate) const LENGTH_RECORD: usize = 2 + MAX_TAG_LEN;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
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

#[derive(Clone)]
pub(crate) struct Cipher {
    algorithm: &'static Algorithm,
    key: [u8; MAX_KEY],
}

struct KeyLength(usize);

impl KeyType for KeyLength {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Default)]
pub(crate) struct Sequence(u128);

impl NonceSequence for Sequence {
    fn advance(&mut self) -> Result<Nonce, Unspecified> {
        if self.0 >= 1 << (8 * NONCE_LEN) {
            return Err(Unspecified);
        }
        let nonce = self.0.to_le_bytes();
        self.0 += 1;
        Nonce::try_assume_unique_for_key(&nonce[..NONCE_LEN])
    }
}

impl Cipher {
    pub fn parse_exact(method: &str, password: &str) -> Option<Self> {
        let algorithm = match method {
            "aes-128-gcm" => &AES_128_GCM,
            "aes-192-gcm" => &AES_192_GCM,
            "aes-256-gcm" => &AES_256_GCM,
            "chacha20-ietf-poly1305" => &CHACHA20_POLY1305,
            _ => return None,
        };
        Some(Self::new(algorithm, password))
    }

    pub fn parse(method: &str, password: &str) -> io::Result<Self> {
        let algorithm = match method.to_ascii_uppercase().as_str() {
            "AES-128-GCM" | "AEAD_AES_128_GCM" => &AES_128_GCM,
            "AES-192-GCM" | "AEAD_AES_192_GCM" => &AES_192_GCM,
            "AES-256-GCM" | "AEAD_AES_256_GCM" => &AES_256_GCM,
            "CHACHA20-IETF-POLY1305" | "AEAD_CHACHA20_POLY1305" => &CHACHA20_POLY1305,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported Shadowsocks AEAD cipher {method:?}"),
                ));
            }
        };
        Ok(Self::new(algorithm, password))
    }

    fn new(algorithm: &'static Algorithm, password: &str) -> Self {
        let mut key = [0; MAX_KEY];
        let mut previous = None::<md5::Digest>;
        for block in key[..algorithm.key_len()].chunks_mut(16) {
            let mut context = md5::Context::new();
            if let Some(digest) = previous {
                context.consume(digest.0);
            }
            context.consume(password.as_bytes());
            let digest = context.finalize();
            block.copy_from_slice(&digest.0[..block.len()]);
            previous = Some(digest);
        }
        Self { algorithm, key }
    }

    pub fn key_len(&self) -> usize {
        self.algorithm.key_len()
    }

    pub fn session_key(&self, salt: &[u8]) -> Result<UnboundKey, Unspecified> {
        let prk =
            Salt::new(HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(&self.key[..self.key_len()]);
        let mut key = [0; MAX_KEY];
        let key = &mut key[..self.key_len()];
        prk.expand(&[b"ss-subkey"], KeyLength(key.len()))?
            .fill(key)?;
        UnboundKey::new(self.algorithm, key)
    }

    pub fn append_salt(&self, frame: &mut Vec<u8>) -> io::Result<UnboundKey> {
        frame.resize(self.key_len(), 0);
        rand::fill(frame).map_err(|_| crypto_error())?;
        self.session_key(frame).map_err(|_| crypto_error())
    }

    pub fn stream<S>(&self, socket: S) -> Stream<S> {
        Stream {
            socket,
            cipher: self.clone(),
            reader: StreamReader {
                key: None,
                phase: Phase::Salt,
                frame: vec![0; self.key_len()],
                offset: 0,
            },
            destination: None,
            flushing_destination: false,
            writer: StreamWriter {
                key: None,
                frame: Vec::new(),
                offset: 0,
            },
        }
    }

    pub fn try_open_header(
        &self,
        salt: &[u8],
        length_record: &[u8],
    ) -> Option<(OpeningKey<Sequence>, usize)> {
        if length_record.len() != LENGTH_RECORD {
            return None;
        }
        let unbound = self.session_key(salt).ok()?;
        let mut key = OpeningKey::new(unbound, Sequence::default());
        let mut copy = [0u8; LENGTH_RECORD];
        copy.copy_from_slice(length_record);
        let data = key.open_in_place(Aad::empty(), &mut copy).ok()?;
        let length = usize::from(u16::from_be_bytes(data.try_into().ok()?));
        if length > MAX_CHUNK {
            return None;
        }
        Some((key, length))
    }

    pub fn stream_after_header<S>(
        &self,
        socket: S,
        key: OpeningKey<Sequence>,
        payload_len: usize,
    ) -> Stream<S> {
        Stream {
            socket,
            cipher: self.clone(),
            reader: StreamReader {
                key: Some(key),
                phase: Phase::Payload,
                frame: vec![0; payload_len + MAX_TAG_LEN],
                offset: 0,
            },
            destination: None,
            flushing_destination: false,
            writer: StreamWriter {
                key: None,
                frame: Vec::new(),
                offset: 0,
            },
        }
    }
}

pub(crate) fn zero_nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; NONCE_LEN])
}

pub(crate) fn crypto_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Shadowsocks AEAD operation failed",
    )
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
    key: Option<OpeningKey<Sequence>>,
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
                    let key = cipher
                        .session_key(&self.frame)
                        .map_err(|_| crypto_error())?;
                    self.key = Some(OpeningKey::new(key, Sequence::default()));
                    self.frame.resize(LENGTH_RECORD, 0);
                    self.phase = Phase::Length;
                }
                Phase::Length | Phase::Payload => {
                    let data = self
                        .key
                        .as_mut()
                        .unwrap()
                        .open_in_place(Aad::empty(), &mut self.frame)
                        .map_err(|_| crypto_error())?;
                    if matches!(self.phase, Phase::Length) {
                        let length = usize::from(u16::from_be_bytes(data.try_into().unwrap()));
                        if length > MAX_CHUNK {
                            return Poll::Ready(Err(crypto_error()));
                        }
                        self.frame.resize(length + MAX_TAG_LEN, 0);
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
}

struct StreamWriter {
    key: Option<SealingKey<Sequence>>,
    frame: Vec<u8>,
    offset: usize,
}

impl StreamWriter {
    fn queue(&mut self, cipher: &Cipher, payload: &[u8]) -> io::Result<()> {
        if self.key.is_none() {
            let key = cipher.append_salt(&mut self.frame)?;
            self.key = Some(SealingKey::new(key, Sequence::default()));
        }
        let key = self.key.as_mut().unwrap();
        let mut length = (payload.len() as u16).to_be_bytes();
        let tag = key
            .seal_in_place_separate_tag(Aad::empty(), &mut length)
            .map_err(|_| crypto_error())?;
        self.frame.extend_from_slice(&length);
        self.frame.extend_from_slice(tag.as_ref());
        let start = self.frame.len();
        self.frame.extend_from_slice(payload);
        let tag = key
            .seal_in_place_separate_tag(Aad::empty(), &mut self.frame[start..])
            .map_err(|_| crypto_error())?;
        self.frame.extend_from_slice(tag.as_ref());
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
