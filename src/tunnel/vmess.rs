use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{AES_128, EncryptingKey, UnboundCipherKey},
    digest::{self, SHA256},
    error::Unspecified,
    hmac, rand,
};
use futures_util::{Sink, SinkExt, Stream as _, StreamExt};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::{
    bytes::{Buf, Bytes, BytesMut},
    codec::{Decoder, Encoder, Framed},
};

use super::{Target, vless::encode_target};

const TAG_SIZE: usize = 16;
const MAX_FRAME: usize = 16_384;
pub(crate) const MAX_PAYLOAD: usize = 15_000;
const CHUNK_STREAM: u8 = 1;
const MASK_LENGTH: u8 = 4;
const GLOBAL_PADDING: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Cipher {
    AesGcm = 3,
    ChaCha20 = 4,
    None = 5,
}

pub(crate) enum Command<'a> {
    Connect(&'a Target),
    Datagram(&'a Target),
    Multiplex,
}

pub(crate) struct Client {
    command_key: [u8; 16],
    auth_key: EncryptingKey,
    cipher: Cipher,
    global_padding: bool,
}

pub(crate) struct Handshake {
    pub request: Vec<u8>,
    codec: Codec,
}

impl Client {
    pub fn new(uuid: [u8; 16], cipher: Cipher, global_padding: bool) -> io::Result<Self> {
        let mut key = md5::Context::new();
        key.consume(uuid);
        key.consume(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let command_key = key.finalize().0;
        let auth_key = derive::<16>(&command_key, &[b"AES Auth ID Encryption"]);
        let auth_key =
            EncryptingKey::ecb(UnboundCipherKey::new(&AES_128, &auth_key).map_err(crypto_error)?)
                .map_err(crypto_error)?;
        Ok(Self {
            command_key,
            auth_key,
            cipher,
            global_padding: global_padding && cipher != Cipher::None,
        })
    }

    pub fn handshake(&self, command: Command<'_>) -> io::Result<Handshake> {
        let (command, target) = match command {
            Command::Connect(target) => (1, Some(target)),
            Command::Datagram(target) => (2, Some(target)),
            Command::Multiplex => (3, None),
        };
        let options = if self.cipher == Cipher::None {
            if command == 2 { CHUNK_STREAM } else { 0 }
        } else {
            CHUNK_STREAM
                | MASK_LENGTH
                | if self.global_padding {
                    GLOBAL_PADDING
                } else {
                    0
                }
        };
        let request_key = random::<16>()?;
        let request_iv = random::<16>()?;
        let [response_token, padding] = random::<2>()?;
        let padding = padding & 15;
        let mut header = Vec::with_capacity(64);
        header.push(1);
        header.extend_from_slice(&request_iv);
        header.extend_from_slice(&request_key);
        header.extend_from_slice(&[
            response_token,
            options,
            (padding << 4) | self.cipher as u8,
            0,
            command,
        ]);
        if let Some(target) = target {
            encode_target(target, &mut header)?;
        }
        let padding_start = header.len();
        header.resize(padding_start + usize::from(padding), 0);
        rand::fill(&mut header[padding_start..]).map_err(crypto_error)?;
        let checksum = header.iter().fold(0x811c_9dc5_u32, |checksum, byte| {
            (checksum ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
        });
        header.extend_from_slice(&checksum.to_be_bytes());

        let mut auth = [0; 16];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        auth[..8].copy_from_slice(&now.as_secs().to_be_bytes());
        rand::fill(&mut auth[8..12]).map_err(crypto_error)?;
        let crc = crc32fast::hash(&auth[..12]);
        auth[12..].copy_from_slice(&crc.to_be_bytes());
        self.auth_key.encrypt(&mut auth).map_err(crypto_error)?;

        let nonce = random::<8>()?;
        let mut request = Vec::with_capacity(header.len() + 58);
        request.extend_from_slice(&auth);
        request.extend_from_slice(&(header.len() as u16).to_be_bytes());
        self.seal_header(
            &mut request,
            16,
            &auth,
            &nonce,
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
        )?;
        request.extend_from_slice(&nonce);
        let body_start = request.len();
        request.extend_from_slice(&header);
        self.seal_header(
            &mut request,
            body_start,
            &auth,
            &nonce,
            b"VMess Header AEAD Key",
            b"VMess Header AEAD Nonce",
        )?;

        let response_key = digest::digest(&SHA256, &request_key).as_ref()[..16]
            .try_into()
            .unwrap();
        let response_iv = digest::digest(&SHA256, &request_iv).as_ref()[..16]
            .try_into()
            .unwrap();
        let codec = Codec {
            response: Some(Response {
                key: response_key,
                iv: response_iv,
                token: response_token,
                size: None,
            }),
            reader: (options & CHUNK_STREAM != 0)
                .then(|| Frames::new(self.cipher, &response_key, response_iv, self.global_padding))
                .transpose()?,
            writer: (options & CHUNK_STREAM != 0)
                .then(|| Frames::new(self.cipher, &request_key, request_iv, self.global_padding))
                .transpose()?,
            frame: None,
        };
        Ok(Handshake { request, codec })
    }

    fn seal_header(
        &self,
        request: &mut Vec<u8>,
        offset: usize,
        auth: &[u8; 16],
        nonce: &[u8; 8],
        key_label: &[u8],
        nonce_label: &[u8],
    ) -> io::Result<()> {
        let key = derive::<16>(&self.command_key, &[key_label, auth, nonce]);
        let iv = derive(&self.command_key, &[nonce_label, auth, nonce]);
        let tag = aead_key(&aead::AES_128_GCM, &key)?
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(auth),
                &mut request[offset..],
            )
            .map_err(crypto_error)?;
        request.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

impl Handshake {
    pub fn bind<Transport: AsyncRead + AsyncWrite>(self, stream: Transport) -> Stream<Transport> {
        Stream {
            framed: Framed::new(stream, self.codec),
            data: Bytes::new(),
        }
    }
}

fn random<const SIZE: usize>() -> io::Result<[u8; SIZE]> {
    let mut bytes = [0; SIZE];
    rand::fill(&mut bytes).map_err(crypto_error)?;
    Ok(bytes)
}

fn derive<const SIZE: usize>(seed: &[u8; 16], path: &[&[u8]]) -> [u8; SIZE] {
    hmac_path(path, seed)[..SIZE].try_into().unwrap()
}

fn hmac_path(path: &[&[u8]], bytes: &[u8]) -> [u8; 32] {
    let Some((salt, parent)) = path.split_last() else {
        let root = hmac::Key::new(hmac::HMAC_SHA256, b"VMess AEAD KDF");
        return hmac::sign(&root, bytes).as_ref().try_into().unwrap();
    };
    let mut inner = vec![0x36; 64];
    let mut outer = [0x5c; 96];
    for (index, value) in salt.iter().enumerate() {
        inner[index] ^= value;
        outer[index] ^= value;
    }
    inner.extend_from_slice(bytes);
    outer[64..].copy_from_slice(&hmac_path(parent, &inner));
    hmac_path(parent, &outer)
}

fn aead_key(algorithm: &'static aead::Algorithm, key: &[u8]) -> io::Result<LessSafeKey> {
    UnboundKey::new(algorithm, key)
        .map(LessSafeKey::new)
        .map_err(crypto_error)
}

fn crypto_error(_: Unspecified) -> io::Error {
    invalid("VMess cryptographic operation failed")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Response {
    key: [u8; 16],
    iv: [u8; 16],
    token: u8,
    size: Option<usize>,
}

impl Response {
    fn consume(&mut self, input: &mut BytesMut) -> io::Result<bool> {
        if self.size.is_none() {
            if input.len() < 2 + TAG_SIZE {
                return Ok(false);
            }
            let mut encrypted = input.split_to(2 + TAG_SIZE);
            let size = self.open(
                &mut encrypted,
                b"AEAD Resp Header Len Key",
                b"AEAD Resp Header Len IV",
            )?;
            let size = usize::from(u16::from_be_bytes(size.try_into().unwrap()));
            if !(4..=259).contains(&size) {
                return Err(invalid("invalid VMess response size"));
            }
            self.size = Some(size);
        }
        let size = self.size.unwrap();
        if input.len() < size + TAG_SIZE {
            return Ok(false);
        }
        let mut encrypted = input.split_to(size + TAG_SIZE);
        let header = self.open(
            &mut encrypted,
            b"AEAD Resp Header Key",
            b"AEAD Resp Header IV",
        )?;
        if header[0] != self.token || usize::from(header[3]) != header.len() - 4 {
            return Err(invalid("invalid VMess response header"));
        }
        Ok(true)
    }

    fn open<'a>(
        &self,
        header: &'a mut [u8],
        key_label: &[u8],
        nonce_label: &[u8],
    ) -> io::Result<&'a [u8]> {
        let key = derive::<16>(&self.key, &[key_label]);
        let nonce = derive(&self.iv, &[nonce_label]);
        aead_key(&aead::AES_128_GCM, &key)?
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), header)
            .map(|header| &*header)
            .map_err(crypto_error)
    }
}

struct Frames {
    key: Option<LessSafeKey>,
    iv: [u8; 12],
    count: u32,
    mask: Option<Shake128Reader>,
    global_padding: bool,
}

impl Frames {
    fn new(cipher: Cipher, key: &[u8; 16], iv: [u8; 16], global_padding: bool) -> io::Result<Self> {
        let key = match cipher {
            Cipher::AesGcm => Some(aead_key(&aead::AES_128_GCM, key)?),
            Cipher::ChaCha20 => {
                let first = md5::compute(key).0;
                let second = md5::compute(first).0;
                let mut key = [0; 32];
                key[..16].copy_from_slice(&first);
                key[16..].copy_from_slice(&second);
                Some(aead_key(&aead::CHACHA20_POLY1305, &key)?)
            }
            Cipher::None => None,
        };
        let mask = key.is_some().then(|| {
            let mut shake = Shake128::default();
            shake.update(&iv);
            shake.finalize_xof()
        });
        Ok(Self {
            key,
            iv: iv[..12].try_into().unwrap(),
            count: 0,
            mask,
            global_padding,
        })
    }

    fn mask(&mut self) -> u16 {
        let mut bytes = [0; 2];
        if let Some(mask) = &mut self.mask {
            mask.read(&mut bytes);
        }
        u16::from_be_bytes(bytes)
    }

    fn padding(&mut self) -> usize {
        if self.global_padding {
            usize::from(self.mask() % 64)
        } else {
            0
        }
    }

    fn nonce(&mut self) -> io::Result<Nonce> {
        let counter =
            u16::try_from(self.count).map_err(|_| invalid("VMess frame nonce exhausted"))?;
        self.count += 1;
        self.iv[..2].copy_from_slice(&counter.to_be_bytes());
        Ok(Nonce::assume_unique_for_key(self.iv))
    }

    fn open(&mut self, data: &mut BytesMut) -> io::Result<()> {
        if self.key.is_some() {
            let nonce = self.nonce()?;
            let length = self
                .key
                .as_ref()
                .unwrap()
                .open_in_place(nonce, Aad::empty(), data.as_mut())
                .map_err(crypto_error)?
                .len();
            data.truncate(length);
        }
        Ok(())
    }

    fn seal(&mut self, data: &[u8], output: &mut BytesMut) -> io::Result<()> {
        let padding = self.padding();
        let length = data.len() + padding + self.key.as_ref().map_or(0, |_| TAG_SIZE);
        output.reserve(2 + length);
        output.extend_from_slice(&((length as u16) ^ self.mask()).to_be_bytes());
        let offset = output.len();
        output.extend_from_slice(data);
        if self.key.is_some() {
            let nonce = self.nonce()?;
            let tag = self
                .key
                .as_ref()
                .unwrap()
                .seal_in_place_separate_tag(nonce, Aad::empty(), &mut output[offset..])
                .map_err(crypto_error)?;
            output.extend_from_slice(tag.as_ref());
        }
        let offset = output.len();
        output.resize(offset + padding, 0);
        rand::fill(&mut output[offset..]).map_err(crypto_error)?;
        Ok(())
    }
}

struct Codec {
    response: Option<Response>,
    reader: Option<Frames>,
    writer: Option<Frames>,
    frame: Option<(usize, usize)>,
}

impl Decoder for Codec {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        if let Some(response) = &mut self.response {
            if !response.consume(input)? {
                return Ok(None);
            }
            self.response = None;
        }
        let Some(reader) = &mut self.reader else {
            return Ok((!input.is_empty()).then(|| input.split().freeze()));
        };
        if self.frame.is_none() {
            if input.len() < 2 {
                return Ok(None);
            }
            let padding = reader.padding();
            let size = usize::from(input.get_u16() ^ reader.mask());
            if size > MAX_FRAME || size < padding {
                return Err(invalid("invalid VMess data frame length"));
            }
            self.frame = Some((size, padding));
        }
        let (size, padding) = self.frame.unwrap();
        if input.len() < size {
            return Ok(None);
        }
        let mut data = input.split_to(size);
        data.truncate(size - padding);
        reader.open(&mut data)?;
        self.frame = None;
        Ok(Some(data.freeze()))
    }

    fn decode_eof(&mut self, input: &mut BytesMut) -> io::Result<Option<Bytes>> {
        let data = self.decode(input)?;
        if data.is_none() && (self.response.is_some() || self.frame.is_some() || !input.is_empty())
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(data)
    }
}

impl Encoder<&[u8]> for Codec {
    type Error = io::Error;

    fn encode(&mut self, data: &[u8], output: &mut BytesMut) -> io::Result<()> {
        match &mut self.writer {
            Some(writer) => writer.seal(data, output),
            None => {
                output.extend_from_slice(data);
                Ok(())
            }
        }
    }
}

pub(crate) struct Stream<Transport> {
    framed: Framed<Transport, Codec>,
    data: Bytes,
}

impl<Transport: AsyncRead + AsyncWrite + Unpin> Stream<Transport> {
    pub async fn send_packet(&mut self, data: &[u8]) -> io::Result<()> {
        if data.len() > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UDP packet too large",
            ));
        }
        self.framed.send(data).await
    }

    pub async fn receive_packet(&mut self) -> io::Result<Bytes> {
        self.framed
            .next()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof)?
    }
}

impl<Transport: AsyncRead + Unpin> AsyncRead for Stream<Transport> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while stream.data.is_empty() {
            match ready!(Pin::new(&mut stream.framed).poll_next(context)) {
                Some(Ok(data)) => stream.data = data,
                Some(Err(error)) => return Poll::Ready(Err(error)),
                None => return Poll::Ready(Ok(())),
            }
        }
        let count = stream.data.len().min(output.remaining());
        output.put_slice(&stream.data[..count]);
        stream.data.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl<Transport: AsyncWrite + Unpin> AsyncWrite for Stream<Transport> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut framed = Pin::new(&mut self.get_mut().framed);
        ready!(framed.as_mut().poll_ready(context))?;
        let count = input.len().min(MAX_PAYLOAD);
        framed.start_send(&input[..count])?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().framed).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().framed).poll_close(context)
    }
}
