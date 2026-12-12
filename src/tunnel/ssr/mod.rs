//! ShadowsocksR composes an optional wire disguise, an independent stream cipher
//! in each direction, and protocol-specific authentication and framing.

mod cipher;
mod obfs;
mod protocol;

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::tunnel::BoxedProxyStream;

use self::{
    cipher::{Method, derive_key},
    obfs::{Obfs, Records},
    protocol::{Framing, Protocol},
};

pub(crate) struct Client {
    method: Method,
    key: Vec<u8>,
    obfs: Obfs,
    protocol: Protocol,
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn random_bytes(buffer: &mut Vec<u8>, count: usize) {
    let start = buffer.len();
    buffer.resize(start + count, 0);
    rand::rng().fill(&mut buffer[start..]);
}

fn unix_time() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

pub(crate) struct Settings<'a> {
    pub cipher: &'a str,
    pub password: &'a str,
    pub obfs: &'a str,
    pub obfs_param: String,
    pub protocol: &'a str,
    pub protocol_param: &'a str,
}

impl Client {
    pub(crate) fn new(settings: Settings<'_>, host: String, port: i64) -> io::Result<Self> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidInput, message);
        let address = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let method = Method::parse(settings.cipher).ok_or_else(|| {
            let name = settings.cipher.to_ascii_uppercase();
            if name == "DUMMY"
                || matches!(
                    name.as_str(),
                    "AEAD_AES_128_GCM"
                        | "AEAD_AES_192_GCM"
                        | "AEAD_AES_256_GCM"
                        | "AEAD_AES_128_CCM"
                        | "AEAD_AES_192_CCM"
                        | "AEAD_AES_256_CCM"
                        | "AEAD_CHACHA20_POLY1305"
                        | "AEAD_XCHACHA20_POLY1305"
                        | "AEAD_CHACHA8_POLY1305"
                        | "AEAD_XCHACHA8_POLY1305"
                        | "AES-128-GCM"
                        | "AES-192-GCM"
                        | "AES-256-GCM"
                        | "AES-128-CCM"
                        | "AES-192-CCM"
                        | "AES-256-CCM"
                        | "CHACHA20-IETF-POLY1305"
                        | "XCHACHA20-IETF-POLY1305"
                        | "CHACHA8-IETF-POLY1305"
                        | "XCHACHA8-IETF-POLY1305"
                )
            {
                invalid(format!(
                    "{} is not none or a supported stream cipher in ssr",
                    settings.cipher
                ))
            } else {
                invalid(format!(
                    "ssr {address} cipher: {} initialize error: cipher not supported",
                    settings.cipher
                ))
            }
        })?;
        let key = derive_key(settings.password.as_bytes(), method.key_size());
        let obfs = obfs::Kind::parse(settings.obfs).ok_or_else(|| {
            invalid(format!(
                "ssr {address} initialize obfs error: Obfs {} not supported",
                settings.obfs
            ))
        })?;
        let obfs = Obfs::new(obfs, settings.obfs_param, host, port);
        let protocol =
            Protocol::new(settings.protocol, settings.protocol_param, &key).ok_or_else(|| {
                invalid(format!(
                    "ssr {address} initialize protocol error: protocol {} not supported",
                    settings.protocol
                ))
            })?;
        Ok(Self {
            method,
            key,
            obfs,
            protocol,
        })
    }

    pub(crate) async fn connect(
        &self,
        mut io: BoxedProxyStream,
        address: &[u8],
    ) -> io::Result<BoxedProxyStream> {
        if self.obfs.is_plain() && self.protocol.is_origin() && self.method.iv_size() == 0 {
            io.write_all(address).await?;
            io.flush().await?;
            return Ok(io);
        }
        let iv = self.iv();
        let (framing, mut first) =
            self.protocol
                .start(&self.key, &iv, address, self.obfs.overhead());
        let mut encrypt = self.method.stream(&self.key, &iv, true);
        encrypt.apply(&mut first)?;
        let records = self.obfs.start(&mut io, &self.key, &iv, &first).await?;
        io.flush().await?;
        Ok(Box::new(Stream {
            io: Some(io),
            framing,
            records,
            method: self.method,
            key: self.key.clone(),
            encrypt,
            decrypt: None,
            pending: Vec::new(),
            sent: 0,
            wire: Vec::new(),
            encrypted: Vec::new(),
            frames: Vec::new(),
            plain: Vec::new(),
            read: 0,
        }))
    }

    fn iv(&self) -> Vec<u8> {
        let mut iv = Vec::new();
        random_bytes(&mut iv, self.method.iv_size());
        iv
    }

    pub(crate) fn packet(&self, mut body: Vec<u8>) -> io::Result<Vec<u8>> {
        self.protocol.encode_packet(&self.key, &mut body);
        let mut wire = self.iv();
        self.method
            .stream(&self.key, &wire, true)
            .apply(&mut body)?;
        wire.append(&mut body);
        Ok(wire)
    }

    pub(crate) fn unpack<'a>(&self, packet: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let (iv, body) = packet
            .split_at_mut_checked(self.method.iv_size())
            .ok_or_else(|| invalid_data("short SSR datagram IV"))?;
        self.method.stream(&self.key, iv, false).apply(body)?;
        let length = self.protocol.decode_packet(&self.key, body)?;
        Ok(&body[..length])
    }
}

struct Stream {
    io: Option<BoxedProxyStream>,
    framing: Framing,
    records: Records,
    method: Method,
    key: Vec<u8>,
    encrypt: cipher::Stream,
    decrypt: Option<cipher::Stream>,
    pending: Vec<u8>,
    sent: usize,
    wire: Vec<u8>,
    encrypted: Vec<u8>,
    frames: Vec<u8>,
    plain: Vec<u8>,
    read: usize,
}

impl Stream {
    fn receive(&mut self, input: &[u8]) -> io::Result<()> {
        self.wire.extend_from_slice(input);
        self.records.decode(&mut self.wire, &mut self.encrypted)?;
        if self.decrypt.is_none() {
            let size = self.method.iv_size();
            if self.encrypted.len() < size {
                return Ok(());
            }
            self.decrypt = Some(
                self.method
                    .stream(&self.key, &self.encrypted[..size], false),
            );
            self.encrypted.drain(..size);
        }
        self.decrypt
            .as_mut()
            .expect("SSR read cipher")
            .apply(&mut self.encrypted)?;
        self.frames.append(&mut self.encrypted);
        let mut decoded = 0;
        loop {
            let size = self
                .framing
                .decode(&mut self.frames[decoded..], &mut self.plain)?;
            if size == 0 {
                break;
            }
            decoded += size;
        }
        self.frames.drain(..decoded);
        Ok(())
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let io = self.io.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            let amount = ready!(Pin::new(io).poll_write(cx, &self.pending[self.sent..]))?;
            if amount == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += amount;
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            if this.read < this.plain.len() {
                let end = this.plain.len().min(this.read + buf.remaining());
                buf.put_slice(&this.plain[this.read..end]);
                this.read = end;
                return Poll::Ready(Ok(()));
            }
            this.plain.clear();
            this.read = 0;
            let Some(io) = this.io.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let mut raw = [0; 8192];
            let mut received = ReadBuf::new(&mut raw);
            ready!(Pin::new(io).poll_read(cx, &mut received))?;
            if received.filled().is_empty() {
                if this.wire.is_empty() && this.encrypted.is_empty() && this.frames.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            this.receive(received.filled())?;
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.io.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.poll_pending(cx))?;
        let amount = buf.len().min(32 * 1024);
        let mut encrypted = Vec::new();
        self.framing.encode(&buf[..amount], &mut encrypted);
        self.encrypt.apply(&mut encrypted)?;
        self.pending = self.records.encode(encrypted);
        let _ = self.poll_pending(cx)?;
        Poll::Ready(Ok(amount))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_pending(cx))?;
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        // mihomo's SSR wrappers don't expose CloseWrite. Its relay closes
        // the wrapped socket when either direction completes.
        self.io.take();
        self.plain.clear();
        self.read = 0;
        Poll::Ready(Ok(()))
    }
}
