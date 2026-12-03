use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{
        AES_128, DecryptionContext, EncryptingKey, EncryptionContext, StreamingDecryptingKey,
        StreamingEncryptingKey, UnboundCipherKey,
    },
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
const AUTHENTICATED_LENGTH: u8 = 16;
const CFB_BUFFER_OVERHEAD: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Cipher {
    AesCfb = 1,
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
    authentication: Authentication,
    cipher: Cipher,
    global_padding: bool,
    authenticated_length: bool,
}

enum Authentication {
    Aead(Box<EncryptingKey>),
    Legacy([u8; 16]),
}

pub(crate) struct Handshake {
    pub request: Vec<u8>,
    codec: Codec,
}

impl Client {
    pub fn new(
        uuid: [u8; 16],
        cipher: Cipher,
        legacy: bool,
        global_padding: bool,
        authenticated_length: bool,
    ) -> io::Result<Self> {
        let mut key = md5::Context::new();
        key.consume(uuid);
        key.consume(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let command_key = key.finalize().0;
        let authentication = if legacy {
            Authentication::Legacy(alter_id(uuid))
        } else {
            let key = derive::<16>(&command_key, &[b"AES Auth ID Encryption"]);
            Authentication::Aead(Box::new(
                EncryptingKey::ecb(aes_key(&key)?).map_err(crypto_error)?,
            ))
        };
        Ok(Self {
            command_key,
            authentication,
            cipher,
            global_padding,
            authenticated_length,
        })
    }

    pub fn handshake(&self, command: Command<'_>) -> io::Result<Handshake> {
        let (command, target) = match command {
            Command::Connect(target) => (1, Some(target)),
            Command::Datagram(target) => (2, Some(target)),
            Command::Multiplex => (3, None),
        };
        let options = match self.cipher {
            Cipher::None if command != 2 => 0,
            Cipher::None | Cipher::AesCfb => CHUNK_STREAM,
            Cipher::AesGcm | Cipher::ChaCha20 => {
                (CHUNK_STREAM | MASK_LENGTH)
                    | (u8::from(self.global_padding) * GLOBAL_PADDING)
                    | (u8::from(self.authenticated_length) * AUTHENTICATED_LENGTH)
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
        let checksum = checksum(&header);
        header.extend_from_slice(&checksum.to_be_bytes());

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs()
            .to_be_bytes();
        let (request, response_key, response_iv, response_cipher) = match &self.authentication {
            Authentication::Aead(auth_key) => (
                self.aead_request(auth_key, timestamp, &header)?,
                response_secret(&request_key),
                response_secret(&request_iv),
                ResponseCipher::Aead,
            ),
            Authentication::Legacy(alter_id) => {
                let mut time_hash = md5::Context::new();
                for _ in 0..4 {
                    time_hash.consume(timestamp);
                }
                let key =
                    EncryptingKey::cfb128(aes_key(&self.command_key)?).map_err(crypto_error)?;
                key.less_safe_encrypt(
                    &mut header,
                    EncryptionContext::Iv128(time_hash.finalize().0.into()),
                )
                .map_err(crypto_error)?;
                let mut request = Vec::with_capacity(16 + header.len());
                request.extend_from_slice(&legacy_auth(alter_id, timestamp));
                request.extend_from_slice(&header);
                let response_key = md5::compute(request_key).0;
                let response_iv = md5::compute(request_iv).0;
                let cipher = cfb_decrypt(&response_key, response_iv)?;
                (
                    request,
                    response_key,
                    response_iv,
                    ResponseCipher::Cfb(cipher),
                )
            }
        };
        let length_key = (options & AUTHENTICATED_LENGTH != 0)
            .then(|| (derive::<16>(&request_key, &[b"auth_len"]), request_iv));
        let mut reader = None;
        let mut writer = None;
        if options & CHUNK_STREAM != 0 {
            let mut incoming =
                Frames::new(self.cipher, &response_key, response_iv, options, length_key)?;
            let mut outgoing =
                Frames::new(self.cipher, &request_key, request_iv, options, length_key)?;
            if self.cipher == Cipher::AesCfb {
                if matches!(response_cipher, ResponseCipher::Aead) {
                    incoming.cfb = Some(Cfb::Decrypt(cfb_decrypt(&response_key, response_iv)?));
                }
                outgoing.cfb = Some(Cfb::Encrypt(
                    StreamingEncryptingKey::less_safe_cfb128(
                        aes_key(&request_key)?,
                        EncryptionContext::Iv128(request_iv.into()),
                    )
                    .map_err(crypto_error)?,
                ));
            }
            reader = Some(incoming);
            writer = Some(outgoing);
        }
        let codec = Codec {
            response: Some(Response {
                cipher: response_cipher,
                key: response_key,
                iv: response_iv,
                token: response_token,
                size: None,
            }),
            reader,
            writer,
            response_cfb_body: self.cipher == Cipher::AesCfb,
            frame: None,
        };
        Ok(Handshake { request, codec })
    }

    fn aead_request(
        &self,
        auth_key: &EncryptingKey,
        timestamp: [u8; 8],
        header: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut auth = [0; 16];
        auth[..8].copy_from_slice(&timestamp);
        rand::fill(&mut auth[8..12]).map_err(crypto_error)?;
        let crc = crc32fast::hash(&auth[..12]);
        auth[12..].copy_from_slice(&crc.to_be_bytes());
        auth_key.encrypt(&mut auth).map_err(crypto_error)?;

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
        request.extend_from_slice(header);
        self.seal_header(
            &mut request,
            body_start,
            &auth,
            &nonce,
            b"VMess Header AEAD Key",
            b"VMess Header AEAD Nonce",
        )?;

        Ok(request)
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

fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5_u32, |checksum, byte| {
        (checksum ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

fn response_secret(secret: &[u8; 16]) -> [u8; 16] {
    digest::digest(&SHA256, secret).as_ref()[..16]
        .try_into()
        .unwrap()
}

fn alter_id(uuid: [u8; 16]) -> [u8; 16] {
    let mut hash = md5::Context::new();
    hash.consume(uuid);
    hash.consume(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
    loop {
        let derived = hash.clone().finalize().0;
        if derived != uuid {
            return derived;
        }
        hash.consume(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
    }
}

fn legacy_auth(key: &[u8; 16], timestamp: [u8; 8]) -> [u8; 16] {
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (index, byte) in key.iter().enumerate() {
        inner[index] ^= byte;
        outer[index] ^= byte;
    }
    let mut digest = md5::Context::new();
    digest.consume(inner);
    digest.consume(timestamp);
    let mut auth = md5::Context::new();
    auth.consume(outer);
    auth.consume(digest.finalize().0);
    auth.finalize().0
}

fn aes_key(key: &[u8; 16]) -> io::Result<UnboundCipherKey> {
    UnboundCipherKey::new(&AES_128, key).map_err(crypto_error)
}

fn cfb_decrypt(key: &[u8; 16], iv: [u8; 16]) -> io::Result<StreamingDecryptingKey> {
    StreamingDecryptingKey::cfb128(aes_key(key)?, DecryptionContext::Iv128(iv.into()))
        .map_err(crypto_error)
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
    cipher: ResponseCipher,
    key: [u8; 16],
    iv: [u8; 16],
    token: u8,
    size: Option<usize>,
}

enum ResponseCipher {
    Aead,
    Cfb(StreamingDecryptingKey),
}

impl Response {
    fn consume(&mut self, input: &mut BytesMut) -> io::Result<bool> {
        if let ResponseCipher::Cfb(cipher) = &mut self.cipher {
            if self.size.is_none() {
                if input.len() < 4 {
                    return Ok(false);
                }
                let mut header = [0; 4 + CFB_BUFFER_OVERHEAD];
                cipher
                    .less_safe_update(&input.split_to(4), &mut header)
                    .map_err(crypto_error)?;
                if header[0] != self.token {
                    return Err(invalid("invalid VMess response header"));
                }
                self.size = Some(usize::from(header[3]));
            }
            let size = self.size.unwrap();
            if input.len() < size {
                return Ok(false);
            }
            input.advance(size);
            return Ok(true);
        }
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
    cfb: Option<Cfb>,
    iv: [u8; 12],
    count: u32,
    mask: Option<Shake128Reader>,
    global_padding: bool,
    length_cipher: Option<(LessSafeKey, [u8; 12])>,
}

enum Cfb {
    Encrypt(StreamingEncryptingKey),
    Decrypt(StreamingDecryptingKey),
}

impl Frames {
    fn new(
        cipher: Cipher,
        key: &[u8; 16],
        iv: [u8; 16],
        options: u8,
        length_key: Option<([u8; 16], [u8; 16])>,
    ) -> io::Result<Self> {
        let key = Self::key(cipher, key)?;
        let mask = (options & (MASK_LENGTH | GLOBAL_PADDING) != 0).then(|| {
            let mut shake = Shake128::default();
            shake.update(&iv);
            shake.finalize_xof()
        });
        let length_cipher = match length_key {
            Some((key, iv)) => {
                Self::key(cipher, &key)?.map(|key| (key, iv[..12].try_into().unwrap()))
            }
            None => None,
        };
        Ok(Self {
            key,
            cfb: None,
            iv: iv[..12].try_into().unwrap(),
            count: 0,
            mask,
            global_padding: options & GLOBAL_PADDING != 0,
            length_cipher,
        })
    }

    fn key(cipher: Cipher, key: &[u8; 16]) -> io::Result<Option<LessSafeKey>> {
        match cipher {
            Cipher::AesGcm => aead_key(&aead::AES_128_GCM, key).map(Some),
            Cipher::ChaCha20 => {
                let first = md5::compute(key).0;
                let second = md5::compute(first).0;
                let mut key = [0; 32];
                key[..16].copy_from_slice(&first);
                key[16..].copy_from_slice(&second);
                aead_key(&aead::CHACHA20_POLY1305, &key).map(Some)
            }
            Cipher::None | Cipher::AesCfb => Ok(None),
        }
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

    fn nonce(&self, mut iv: [u8; 12]) -> io::Result<Nonce> {
        let counter =
            u16::try_from(self.count).map_err(|_| invalid("VMess frame nonce exhausted"))?;
        iv[..2].copy_from_slice(&counter.to_be_bytes());
        Ok(Nonce::assume_unique_for_key(iv))
    }

    fn prefix_size(&self) -> usize {
        2 + if self.length_cipher.is_some() {
            TAG_SIZE
        } else {
            0
        }
    }

    fn open_length(&mut self, input: &mut BytesMut) -> io::Result<usize> {
        if let Some(Cfb::Decrypt(cipher)) = &mut self.cfb {
            let mut length = [0; 2 + CFB_BUFFER_OVERHEAD];
            cipher
                .less_safe_update(&input.split_to(2), &mut length)
                .map_err(crypto_error)?;
            return Ok(usize::from(u16::from_be_bytes([length[0], length[1]])));
        }
        match &self.length_cipher {
            Some((key, iv)) => {
                let mut encrypted = input.split_to(self.prefix_size());
                let length = key
                    .open_in_place(self.nonce(*iv)?, Aad::empty(), &mut encrypted)
                    .map_err(crypto_error)?;
                Ok(usize::from(u16::from_be_bytes(length.try_into().unwrap())) + TAG_SIZE)
            }
            None => Ok(usize::from(input.get_u16() ^ self.mask())),
        }
    }

    fn seal_length(&mut self, length: usize, output: &mut BytesMut) -> io::Result<()> {
        if let Some((key, iv)) = &self.length_cipher {
            let mut encoded = ((length - TAG_SIZE) as u16).to_be_bytes();
            let tag = key
                .seal_in_place_separate_tag(self.nonce(*iv)?, Aad::empty(), &mut encoded)
                .map_err(crypto_error)?;
            output.extend_from_slice(&encoded);
            output.extend_from_slice(tag.as_ref());
        } else {
            output.extend_from_slice(&((length as u16) ^ self.mask()).to_be_bytes());
        }
        Ok(())
    }

    fn open(&mut self, data: &mut BytesMut) -> io::Result<()> {
        if let Some(Cfb::Decrypt(cipher)) = &mut self.cfb {
            if data.len() < 4 {
                return Err(invalid("invalid VMess CFB frame length"));
            }
            let mut plaintext = BytesMut::zeroed(data.len() + CFB_BUFFER_OVERHEAD);
            cipher
                .less_safe_update(data, &mut plaintext)
                .map_err(crypto_error)?;
            plaintext.truncate(data.len());
            if plaintext.get_u32() != checksum(&plaintext) {
                return Err(invalid("invalid VMess CFB frame checksum"));
            }
            *data = plaintext;
            return Ok(());
        }
        if let Some(key) = &self.key {
            let length = key
                .open_in_place(self.nonce(self.iv)?, Aad::empty(), data.as_mut())
                .map_err(crypto_error)?
                .len();
            self.count += 1;
            data.truncate(length);
        }
        Ok(())
    }

    fn seal(&mut self, data: &[u8], output: &mut BytesMut) -> io::Result<()> {
        if let Some(Cfb::Encrypt(cipher)) = &mut self.cfb {
            let length = data.len() + 4;
            let mut frame = Vec::with_capacity(2 + length);
            frame.extend_from_slice(&(length as u16).to_be_bytes());
            frame.extend_from_slice(&checksum(data).to_be_bytes());
            frame.extend_from_slice(data);
            let start = output.len();
            output.resize(start + frame.len() + CFB_BUFFER_OVERHEAD, 0);
            cipher
                .less_safe_update(&frame, &mut output[start..])
                .map_err(crypto_error)?;
            output.truncate(start + frame.len());
            return Ok(());
        }
        let nonce = self.key.as_ref().map(|_| self.nonce(self.iv)).transpose()?;
        let padding = self.padding();
        let length = data.len() + padding + self.key.as_ref().map_or(0, |_| TAG_SIZE);
        output.reserve(self.prefix_size() + length);
        self.seal_length(length, output)?;
        let offset = output.len();
        output.extend_from_slice(data);
        if let Some((key, nonce)) = self.key.as_ref().zip(nonce) {
            let tag = key
                .seal_in_place_separate_tag(nonce, Aad::empty(), &mut output[offset..])
                .map_err(crypto_error)?;
            self.count += 1;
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
    response_cfb_body: bool,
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
            if let Some(response) = self.response.take()
                && let ResponseCipher::Cfb(cipher) = response.cipher
                && self.response_cfb_body
                && let Some(reader) = &mut self.reader
            {
                reader.cfb = Some(Cfb::Decrypt(cipher));
            }
        }
        let Some(reader) = &mut self.reader else {
            return Ok((!input.is_empty()).then(|| input.split().freeze()));
        };
        if self.frame.is_none() {
            if input.len() < reader.prefix_size() {
                return Ok(None);
            }
            let padding = reader.padding();
            let size = reader.open_length(input)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_frame_limit_allows_the_last_nonce_and_rejects_the_next_frame() {
        for cipher in [Cipher::AesGcm, Cipher::ChaCha20] {
            for length_key in [None, Some(([8; 16], [9; 16]))] {
                let make_frames = || Frames::new(cipher, &[2; 16], [3; 16], 0, length_key).unwrap();
                let mut writer = make_frames();
                let mut reader = make_frames();
                writer.count = u32::from(u16::MAX);
                reader.count = u32::from(u16::MAX);

                let payload = b"last frame";
                let mut wire = BytesMut::new();
                writer.seal(payload, &mut wire).unwrap();
                assert_eq!(reader.open_length(&mut wire).unwrap(), wire.len());
                reader.open(&mut wire).unwrap();
                assert_eq!(&wire[..], payload);

                let mut next = BytesMut::new();
                let write_error = writer.seal(payload, &mut next).unwrap_err();
                assert_eq!(write_error.to_string(), "VMess frame nonce exhausted");
                assert!(next.is_empty());

                let read_error = reader.open(&mut BytesMut::new()).unwrap_err();
                assert_eq!(read_error.to_string(), "VMess frame nonce exhausted");
                if length_key.is_some() {
                    let mut prefix = BytesMut::zeroed(reader.prefix_size());
                    let length_error = reader.open_length(&mut prefix).unwrap_err();
                    assert_eq!(length_error.to_string(), "VMess frame nonce exhausted");
                }
            }
        }
    }
}
