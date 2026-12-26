use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    cipher::{
        AES_128, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
        StreamingDecryptingKey, StreamingEncryptingKey, UnboundCipherKey,
    },
    digest::{self, SHA256},
    error::Unspecified,
    hmac, rand,
};
use futures_util::{
    Sink, SinkExt, Stream as _, StreamExt,
    stream::{SplitSink, SplitStream},
};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::{
    bytes::{Buf, Bytes, BytesMut},
    codec::{Decoder, Encoder, Framed},
};

use super::{
    Target, buffer,
    vless::{encode_target, read_target},
};

const TAG_SIZE: usize = 16;
const MAX_FRAME: usize = 16_384;
pub(crate) const MAX_PAYLOAD: usize = 15_000;
/// 转发缓冲为分块首部、校验值与填充留出的长度。
const HEADROOM: usize = 114;
const CHUNK_STREAM: u8 = 1;
const MASK_LENGTH: u8 = 4;
const GLOBAL_PADDING: u8 = 8;
const AUTHENTICATED_LENGTH: u8 = 16;
const CFB_BUFFER_OVERHEAD: usize = 15;
/// Smallest AEAD request: auth ID, sealed length, nonce and a sealed 42-byte header.
const AEAD_MINIMUM: usize = 16 + 2 + TAG_SIZE + 8 + TAG_SIZE + 42;
/// Smallest legacy request: auth ID and the fixed 38-byte header.
const LEGACY_MINIMUM: usize = 16 + 38;
const TIMESTAMP_WINDOW: u64 = 120;
const LEGACY_REFRESH: u64 = 10;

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
        let command_key = command_key(uuid);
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

        let timestamp = crate::ntp::unix_seconds().to_be_bytes();
        let (request, response_key, response_iv, response_cipher) = match &self.authentication {
            Authentication::Aead(auth_key) => (
                self.aead_request(auth_key, timestamp, &header)?,
                response_secret(&request_key),
                response_secret(&request_iv),
                ResponseCipher::Aead,
            ),
            Authentication::Legacy(alter_id) => {
                let key =
                    EncryptingKey::cfb128(aes_key(&self.command_key)?).map_err(crypto_error)?;
                key.less_safe_encrypt(
                    &mut header,
                    EncryptionContext::Iv128(time_iv(timestamp).into()),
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
            prefix: None,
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
        Stream::new(stream, self.codec, 0)
    }
}

fn command_key(uuid: [u8; 16]) -> [u8; 16] {
    let mut key = md5::Context::new();
    key.consume(uuid);
    key.consume(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    key.finalize().0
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

fn time_iv(timestamp: [u8; 8]) -> [u8; 16] {
    let mut time_hash = md5::Context::new();
    for _ in 0..4 {
        time_hash.consume(timestamp);
    }
    time_hash.finalize().0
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
    /// 与各 VMess 实现一样在耗尽后回绕，拒绝回绕会让长连接中断。
    count: u16,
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

    fn nonce(&self, mut iv: [u8; 12]) -> Nonce {
        iv[..2].copy_from_slice(&self.count.to_be_bytes());
        Nonce::assume_unique_for_key(iv)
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
                    .open_in_place(self.nonce(*iv), Aad::empty(), &mut encrypted)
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
                .seal_in_place_separate_tag(self.nonce(*iv), Aad::empty(), &mut encoded)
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
                .open_in_place(self.nonce(self.iv), Aad::empty(), data.as_mut())
                .map_err(crypto_error)?
                .len();
            self.count = self.count.wrapping_add(1);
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
        let nonce = self.key.as_ref().map(|_| self.nonce(self.iv));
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
            self.count = self.count.wrapping_add(1);
            output.extend_from_slice(tag.as_ref());
        }
        let offset = output.len();
        output.resize(offset + padding, 0);
        rand::fill(&mut output[offset..]).map_err(crypto_error)?;
        Ok(())
    }
}

pub(crate) struct Codec {
    /// Bytes sent ahead of the first frame, such as a server response header.
    prefix: Option<Vec<u8>>,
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
            input.reserve(buffer::LARGE - input.len());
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
        if let Some(prefix) = self.prefix.take() {
            output.extend_from_slice(&prefix);
        }
        match &mut self.writer {
            Some(writer) => writer.seal(data, output),
            None => {
                output.extend_from_slice(data);
                Ok(())
            }
        }
    }
}

impl Encoder<Bytes> for Codec {
    type Error = io::Error;

    fn encode(&mut self, data: Bytes, output: &mut BytesMut) -> io::Result<()> {
        Encoder::<&[u8]>::encode(self, &data, output)
    }
}

/// 让开头若干字节与其后的数据分开写出：mihomo 的服务端把应答头与首块分开发送。
pub(crate) struct Opening<Transport> {
    transport: Transport,
    left: usize,
}

impl<Transport: AsyncRead + Unpin> AsyncRead for Opening<Transport> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.transport).poll_read(context, output)
    }
}

impl<Transport: AsyncWrite + Unpin> AsyncWrite for Opening<Transport> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.left == 0 {
            return Pin::new(&mut self.transport).poll_write(context, input);
        }
        let input = &input[..input.len().min(self.left)];
        // 这次额外的写出不应让外层重复登记预留长度。
        let (written, _) =
            buffer::measured(|| Pin::new(&mut self.transport).poll_write(context, input));
        let count = ready!(written)?;
        self.left -= count;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.transport).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.transport).poll_shutdown(context)
    }
}

type Transported<Transport> = Framed<Opening<Transport>, Codec>;
pub(crate) type PacketSink<Transport> = SplitSink<Transported<Transport>, Bytes>;
pub(crate) type PacketSource<Transport> = SplitStream<Transported<Transport>>;

pub(crate) struct Stream<Transport> {
    framed: Transported<Transport>,
    data: io::Result<Bytes>,
}

impl<Transport: AsyncRead + AsyncWrite> Stream<Transport> {
    /// 开头的 `opening` 个字节单独写出，之后每个分块写出一次。
    fn new(transport: Transport, codec: Codec, opening: usize) -> Self {
        let transport = Opening {
            transport,
            left: opening,
        };
        let mut framed = Framed::new(transport, codec);
        framed.set_backpressure_boundary(1);
        Self {
            framed,
            data: Ok(Bytes::new()),
        }
    }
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

    /// Splits a datagram session into independent frame writer and reader halves.
    pub fn into_packets(self) -> (PacketSink<Transport>, PacketSource<Transport>) {
        self.framed.split()
    }
}

impl<Transport: AsyncRead + Unpin> Stream<Transport> {
    fn poll_chunk(&mut self, context: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        // 默认的 8 KiB 装不下一个分块。
        let buffer = self.framed.read_buffer_mut();
        if buffer.is_empty() {
            buffer.reserve(buffer::LARGE);
        }
        let next = Pin::new(&mut self.framed).poll_next(context);
        if next.is_pending() && self.framed.read_buffer().is_empty() {
            // 空闲连接不留缓冲。
            *self.framed.read_buffer_mut() = BytesMut::new();
        }
        next
    }
}

impl<Transport: AsyncRead + Unpin> AsyncRead for Stream<Transport> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        let start = output.filled().len();
        let mut data = std::mem::replace(&mut stream.data, Ok(Bytes::new()))?;
        loop {
            if !data.is_empty() {
                let count = data.len().min(output.remaining());
                output.put_slice(&data[..count]);
                if count < data.len() {
                    data.advance(count);
                    stream.data = Ok(data);
                    break;
                }
                // 一次网络读取常有两个分块。仅在读缓冲还有数据且能再放下
                // 一个完整分块时继续，慢速或交互连接不等下一块。
                if output.remaining() < MAX_FRAME || stream.framed.read_buffer().is_empty() {
                    break;
                }
            }
            // 不再引用读缓冲，腾出的空间才能重复使用。
            drop(data);
            let copied = output.filled().len() > start;
            data = match stream.poll_chunk(context) {
                Poll::Ready(Some(Ok(data))) => data,
                Poll::Ready(Some(Err(error))) if copied => {
                    // 先交付前面成功读取的字节，下次读再报告后续分块的错误。
                    stream.data = Err(error);
                    break;
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(error)),
                Poll::Ready(None) => break,
                Poll::Pending if copied => break,
                Poll::Pending => return Poll::Pending,
            };
        }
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
        let framed = &mut self.get_mut().framed;
        buffer::reserve(HEADROOM);
        ready!(Sink::<&[u8]>::poll_ready(Pin::new(&mut *framed), context))?;
        if framed.codec().writer.is_none() && framed.codec().prefix.is_none() {
            // 不加密也不分块的正文原样写出，不经编码缓冲。
            return Pin::new(framed.get_mut()).poll_write(context, input);
        }
        let count = input.len().min(MAX_PAYLOAD);
        Pin::new(framed).start_send(&input[..count])?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let framed = &mut self.get_mut().framed;
        ready!(Sink::<&[u8]>::poll_flush(Pin::new(framed), context))?;
        // 转发层只在暂时没有数据时刷新，空闲连接不必留着缓冲。
        *framed.write_buffer_mut() = BytesMut::new();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Sink::<&[u8]>::poll_close(Pin::new(&mut self.get_mut().framed), context)
    }
}

/// The request a VMess client makes after authenticating.
pub(crate) enum Request {
    Connect(Target),
    Datagram(Target),
    Multiplex,
}

pub(crate) struct ServerUser {
    pub name: String,
    pub uuid: [u8; 16],
    pub alter_id: i64,
}

struct Identity {
    name: String,
    command_key: [u8; 16],
    auth: DecryptingKey,
    alter_ids: Vec<[u8; 16]>,
}

/// Accepts AEAD and legacy `alterId` VMess requests like sing-vmess.
pub(crate) struct Server {
    identities: Vec<Identity>,
    legacy: bool,
    replay: Mutex<ReplayFilter>,
    legacy_ids: Mutex<LegacyIds>,
    /// Monotonic and NTP-adjusted Unix time when the keys were first generated.
    created: (Instant, u64),
}

#[derive(Default)]
struct ReplayFilter {
    seen: HashMap<[u8; 16], Instant>,
    cleaned: Option<Instant>,
}

impl ReplayFilter {
    const WINDOW: Duration = Duration::from_secs(TIMESTAMP_WINDOW);

    fn check(&mut self, id: [u8; 16]) -> bool {
        let now = Instant::now();
        if self
            .cleaned
            .is_none_or(|cleaned| now.duration_since(cleaned) >= Self::WINDOW)
        {
            self.seen
                .retain(|_, seen| now.duration_since(*seen) < Self::WINDOW);
            self.cleaned = Some(now);
        }
        match self.seen.get(&id) {
            Some(seen) if now.duration_since(*seen) < Self::WINDOW => false,
            _ => {
                self.seen.insert(id, now);
                true
            }
        }
    }
}

/// Legacy auth IDs for every alter ID and accepted timestamp.
#[derive(Default)]
struct LegacyIds {
    window: Option<(u64, u64)>,
    ids: HashMap<[u8; 16], (usize, u64)>,
}

impl Server {
    pub fn new(users: impl IntoIterator<Item = ServerUser>) -> io::Result<Self> {
        let mut identities: Vec<Identity> = Vec::new();
        for user in users {
            let command_key = command_key(user.uuid);
            let key = derive::<16>(&command_key, &[b"AES Auth ID Encryption"]);
            let auth = DecryptingKey::ecb(aes_key(&key)?).map_err(crypto_error)?;
            let mut alter_ids = Vec::new();
            let mut current = user.uuid;
            for _ in 0..user.alter_id.max(0) {
                current = alter_id(current);
                alter_ids.push(current);
            }
            let identity = Identity {
                name: user.name,
                command_key,
                auth,
                alter_ids,
            };
            // Users are keyed by name, so a later entry replaces an earlier one.
            match identities
                .iter_mut()
                .find(|existing| existing.name == identity.name)
            {
                Some(existing) => *existing = identity,
                None => identities.push(identity),
            }
        }
        Ok(Self {
            legacy: identities
                .iter()
                .any(|identity| !identity.alter_ids.is_empty()),
            identities,
            replay: Mutex::default(),
            legacy_ids: Mutex::default(),
            created: (Instant::now(), unix_time()?),
        })
    }

    /// Reads and authenticates a request, returning the user name, the
    /// request and a stream for the request body.
    pub async fn accept<Transport: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut transport: Transport,
    ) -> io::Result<(&str, Request, Stream<Transport>)> {
        let minimum = if self.legacy {
            LEGACY_MINIMUM
        } else {
            AEAD_MINIMUM
        };
        let mut request = vec![0; minimum];
        transport.read_exact(&mut request).await?;
        let auth: [u8; 16] = request[..16].try_into().unwrap();
        // sing-vmess checks AEAD auth IDs against the system clock and only
        // feeds the NTP-adjusted clock to the legacy alterId window.
        let system = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let (index, header, legacy) = match self.aead_user(&auth, system)? {
            Some(index) => {
                let identity = &self.identities[index];
                let header =
                    read_aead_header(&mut transport, &mut request, &identity.command_key).await?;
                (index, header, false)
            }
            None => {
                let (index, timestamp) = self
                    .legacy_user(&auth, unix_time()?)
                    .ok_or_else(|| denied("unknown VMess user"))?;
                let identity = &self.identities[index];
                let header = read_legacy_header(
                    &mut transport,
                    &request[16..],
                    &identity.command_key,
                    timestamp,
                )
                .await?;
                (index, header, true)
            }
        };
        if header[0] != 1 {
            return Err(invalid("unsupported VMess version"));
        }
        let request_iv: [u8; 16] = header[1..17].try_into().unwrap();
        let request_key: [u8; 16] = header[17..33].try_into().unwrap();
        let token = header[33];
        let options = header[34];
        let cipher = match header[35] & 15 {
            1 => Cipher::AesCfb,
            3 => Cipher::AesGcm,
            4 => Cipher::ChaCha20,
            5 => Cipher::None,
            _ => return Err(invalid("unsupported VMess security")),
        };
        let mut fields = &header[38..];
        let command = match header[37] {
            1 => Request::Connect(read_target(&mut fields).await?),
            2 if options == 0 => return Err(invalid("VMess datagrams require chunk streams")),
            2 => Request::Datagram(read_target(&mut fields).await?),
            3 => Request::Multiplex,
            _ => return Err(invalid("unsupported VMess command")),
        };
        if fields.len() < usize::from(header[35] >> 4) + 4 {
            return Err(invalid("truncated VMess request header"));
        }
        let chunked =
            options & CHUNK_STREAM != 0 || matches!(cipher, Cipher::AesGcm | Cipher::ChaCha20);
        if cipher == Cipher::AesCfb && !chunked {
            return Err(invalid("unsupported VMess CFB stream"));
        }
        let (response_key, response_iv) = if legacy {
            (md5::compute(request_key).0, md5::compute(request_iv).0)
        } else {
            (response_secret(&request_key), response_secret(&request_iv))
        };
        let length_key = (options & AUTHENTICATED_LENGTH != 0)
            .then(|| (derive::<16>(&request_key, &[b"auth_len"]), request_iv));
        let (mut reader, mut writer) = if chunked {
            (
                Some(Frames::new(
                    cipher,
                    &request_key,
                    request_iv,
                    options,
                    length_key,
                )?),
                Some(Frames::new(
                    cipher,
                    &response_key,
                    response_iv,
                    options,
                    length_key,
                )?),
            )
        } else {
            (None, None)
        };
        let response = [token, options, 0, 0];
        let prefix = if legacy {
            let mut encryptor = cfb_encrypt(&response_key, response_iv)?;
            let mut prefix = vec![0; response.len() + CFB_BUFFER_OVERHEAD];
            encryptor
                .less_safe_update(&response, &mut prefix)
                .map_err(crypto_error)?;
            prefix.truncate(response.len());
            // The legacy response header and a CFB body share one cipher stream.
            if let Some(writer) = writer.as_mut().filter(|_| cipher == Cipher::AesCfb) {
                writer.cfb = Some(Cfb::Encrypt(encryptor));
            }
            prefix
        } else {
            if let Some(writer) = writer.as_mut().filter(|_| cipher == Cipher::AesCfb) {
                writer.cfb = Some(Cfb::Encrypt(cfb_encrypt(&response_key, response_iv)?));
            }
            aead_response(&response_key, &response_iv, response)?
        };
        if let Some(reader) = reader.as_mut().filter(|_| cipher == Cipher::AesCfb) {
            reader.cfb = Some(Cfb::Decrypt(cfb_decrypt(&request_key, request_iv)?));
        }
        let opening = prefix.len();
        let codec = Codec {
            prefix: Some(prefix),
            response: None,
            reader,
            writer,
            response_cfb_body: false,
            frame: None,
        };
        let stream = Stream::new(transport, codec, opening);
        Ok((&self.identities[index].name, command, stream))
    }

    fn aead_user(&self, auth: &[u8; 16], now: u64) -> io::Result<Option<usize>> {
        for (index, identity) in self.identities.iter().enumerate() {
            let mut decoded = *auth;
            identity
                .auth
                .decrypt(&mut decoded, DecryptionContext::None)
                .map_err(crypto_error)?;
            let checksum = u32::from_be_bytes(decoded[12..].try_into().unwrap());
            if crc32fast::hash(&decoded[..12]) != checksum {
                continue;
            }
            let timestamp = i64::from_be_bytes(decoded[..8].try_into().unwrap());
            if timestamp.unsigned_abs().abs_diff(now) > TIMESTAMP_WINDOW {
                return Err(denied("VMess request timestamp is out of range"));
            }
            if !self.replay.lock().unwrap().check(decoded) {
                return Err(denied("replayed VMess request"));
            }
            return Ok(Some(index));
        }
        Ok(None)
    }

    fn legacy_user(&self, auth: &[u8; 16], now: u64) -> Option<(usize, u64)> {
        if !self.legacy {
            return None;
        }
        let window = self.legacy_window(now);
        let mut legacy = self.legacy_ids.lock().unwrap();
        if legacy.window != Some(window) {
            let mut ids = HashMap::new();
            for (index, identity) in self.identities.iter().enumerate() {
                for alter_id in &identity.alter_ids {
                    for timestamp in window.0..=window.1 {
                        ids.insert(
                            legacy_auth(alter_id, timestamp.to_be_bytes()),
                            (index, timestamp),
                        );
                    }
                }
            }
            *legacy = LegacyIds {
                window: Some(window),
                ids,
            };
        }
        legacy.ids.get(auth).copied()
    }

    /// The timestamps sing-vmess accepts at `now`. It generates the keys when
    /// the service starts and again on a 10-second ticker; each run covers
    /// 120 seconds ahead and only goes back to the previous run.
    fn legacy_window(&self, now: u64) -> (u64, u64) {
        let (started, created) = self.created;
        let elapsed = started.elapsed().as_secs();
        if elapsed < LEGACY_REFRESH {
            return (
                created.saturating_sub(TIMESTAMP_WINDOW),
                created + TIMESTAMP_WINDOW,
            );
        }
        // Unix time at the latest tick, then the tick before it.
        let generated = now.saturating_sub(elapsed % LEGACY_REFRESH);
        (
            generated.saturating_sub(LEGACY_REFRESH),
            generated + TIMESTAMP_WINDOW,
        )
    }
}

async fn read_aead_header(
    transport: &mut (impl AsyncRead + Unpin),
    request: &mut Vec<u8>,
    command_key: &[u8; 16],
) -> io::Result<Vec<u8>> {
    if request.len() < AEAD_MINIMUM {
        let start = request.len();
        request.resize(AEAD_MINIMUM, 0);
        transport.read_exact(&mut request[start..]).await?;
    }
    let auth: [u8; 16] = request[..16].try_into().unwrap();
    let nonce: [u8; 8] = request[34..42].try_into().unwrap();
    let mut length = request[16..34].to_vec();
    let length = open_request(
        command_key,
        &auth,
        &nonce,
        &mut length,
        b"VMess Header AEAD Key_Length",
        b"VMess Header AEAD Nonce_Length",
    )?;
    let length = usize::from(u16::from_be_bytes(length.try_into().unwrap()));
    let end = 42 + length + TAG_SIZE;
    if request.len() < end {
        let start = request.len();
        request.resize(end, 0);
        transport.read_exact(&mut request[start..]).await?;
    }
    let header = open_request(
        command_key,
        &auth,
        &nonce,
        &mut request[42..end],
        b"VMess Header AEAD Key",
        b"VMess Header AEAD Nonce",
    )?;
    if header.len() <= 38 {
        return Err(invalid("truncated VMess request header"));
    }
    Ok(header.to_vec())
}

fn open_request<'a>(
    command_key: &[u8; 16],
    auth: &[u8; 16],
    nonce: &[u8; 8],
    sealed: &'a mut [u8],
    key_label: &[u8],
    nonce_label: &[u8],
) -> io::Result<&'a [u8]> {
    let key = derive::<16>(command_key, &[key_label, auth, nonce]);
    let iv = derive(command_key, &[nonce_label, auth, nonce]);
    aead_key(&aead::AES_128_GCM, &key)?
        .open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(auth), sealed)
        .map(|opened| &*opened)
        .map_err(crypto_error)
}

/// Decrypts the legacy header; only its address, padding and checksum
/// lengths are known after the fixed part, so the rest is read in steps.
async fn read_legacy_header(
    transport: &mut (impl AsyncRead + Unpin),
    fixed: &[u8],
    command_key: &[u8; 16],
    timestamp: u64,
) -> io::Result<Vec<u8>> {
    let mut cipher = cfb_decrypt(command_key, time_iv(timestamp.to_be_bytes()))?;
    let mut header = Vec::with_capacity(64);
    cfb_append(&mut cipher, fixed, &mut header)?;
    if header[37] != 3 {
        legacy_read(transport, &mut cipher, &mut header, 3).await?;
        let address = match header[40] {
            1 => 4,
            3 => 16,
            2 => {
                legacy_read(transport, &mut cipher, &mut header, 1).await?;
                usize::from(header[41])
            }
            _ => return Err(invalid("invalid VMess address type")),
        };
        legacy_read(transport, &mut cipher, &mut header, address).await?;
    }
    let trailer = usize::from(header[35] >> 4) + 4;
    legacy_read(transport, &mut cipher, &mut header, trailer).await?;
    Ok(header)
}

async fn legacy_read(
    transport: &mut (impl AsyncRead + Unpin),
    cipher: &mut StreamingDecryptingKey,
    header: &mut Vec<u8>,
    length: usize,
) -> io::Result<()> {
    let mut encrypted = vec![0; length];
    transport.read_exact(&mut encrypted).await?;
    cfb_append(cipher, &encrypted, header)
}

fn cfb_append(
    cipher: &mut StreamingDecryptingKey,
    encrypted: &[u8],
    output: &mut Vec<u8>,
) -> io::Result<()> {
    let start = output.len();
    output.resize(start + encrypted.len() + CFB_BUFFER_OVERHEAD, 0);
    cipher
        .less_safe_update(encrypted, &mut output[start..])
        .map_err(crypto_error)?;
    output.truncate(start + encrypted.len());
    Ok(())
}

fn cfb_encrypt(key: &[u8; 16], iv: [u8; 16]) -> io::Result<StreamingEncryptingKey> {
    StreamingEncryptingKey::less_safe_cfb128(aes_key(key)?, EncryptionContext::Iv128(iv.into()))
        .map_err(crypto_error)
}

fn aead_response(key: &[u8; 16], iv: &[u8; 16], header: [u8; 4]) -> io::Result<Vec<u8>> {
    let mut response = Vec::with_capacity(2 + TAG_SIZE + header.len() + TAG_SIZE);
    for (plain, key_label, nonce_label) in [
        (
            &(header.len() as u16).to_be_bytes()[..],
            &b"AEAD Resp Header Len Key"[..],
            &b"AEAD Resp Header Len IV"[..],
        ),
        (
            &header[..],
            &b"AEAD Resp Header Key"[..],
            &b"AEAD Resp Header IV"[..],
        ),
    ] {
        let start = response.len();
        response.extend_from_slice(plain);
        let tag = aead_key(&aead::AES_128_GCM, &derive::<16>(key, &[key_label]))?
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(derive(iv, &[nonce_label])),
                Aad::empty(),
                &mut response[start..],
            )
            .map_err(crypto_error)?;
        response.extend_from_slice(tag.as_ref());
    }
    Ok(response)
}

fn unix_time() -> io::Result<u64> {
    Ok(crate::ntp::unix_seconds())
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    fn reader() -> (tokio::io::DuplexStream, Stream<tokio::io::DuplexStream>) {
        let (writer, transport) = duplex(1 << 16);
        let codec = Codec {
            prefix: None,
            response: None,
            reader: Some(Frames::new(Cipher::None, &[0; 16], [0; 16], 0, None).unwrap()),
            writer: None,
            response_cfb_body: false,
            frame: None,
        };
        (writer, Stream::new(transport, codec, 0))
    }

    #[tokio::test]
    async fn stream_reads_buffered_chunks_together_but_packets_stay_separate() {
        let wire = b"\0\x03one\0\x03two";
        let (mut writer, mut stream) = reader();
        writer.write_all(wire).await.unwrap();
        let mut output = vec![0; buffer::LARGE];
        let count = stream.read(&mut output).await.unwrap();
        assert_eq!(&output[..count], b"onetwo");

        let (mut writer, mut stream) = reader();
        writer.write_all(wire).await.unwrap();
        assert_eq!(&stream.receive_packet().await.unwrap()[..], b"one");
        assert_eq!(&stream.receive_packet().await.unwrap()[..], b"two");
    }

    #[tokio::test]
    async fn stream_keeps_a_partial_chunk_and_does_not_wait_for_more() {
        let (mut writer, mut stream) = reader();
        writer.write_all(b"\0\x03one\0\x03t").await.unwrap();
        let mut output = vec![0; buffer::LARGE];
        let count = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut output))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&output[..count], b"one");
        writer.write_all(b"wo").await.unwrap();
        assert_eq!(stream.read(&mut output[..1]).await.unwrap(), 1);
        assert_eq!(output[0], b't');
        let count = stream.read(&mut output).await.unwrap();
        assert_eq!(&output[..count], b"wo");
    }

    #[tokio::test]
    async fn stream_delivers_complete_chunks_before_a_later_read_error() {
        let (mut writer, mut stream) = reader();
        writer.write_all(b"\0\x03one\0\x03t").await.unwrap();
        writer.shutdown().await.unwrap();
        let mut output = vec![0; buffer::LARGE];
        let count = stream.read(&mut output).await.unwrap();
        assert_eq!(&output[..count], b"one");
        assert_eq!(
            stream.read(&mut output).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
        );
    }

    #[tokio::test]
    async fn server_accepts_client_requests_and_rejects_aead_replays() {
        let uuid = [7; 16];
        let target = Target {
            host: "example.test".into(),
            port: 443,
        };
        let server = Server::new([ServerUser {
            name: "user".into(),
            uuid,
            alter_id: 2,
        }])
        .unwrap();
        for legacy in [false, true] {
            for cipher in [
                Cipher::AesGcm,
                Cipher::ChaCha20,
                Cipher::None,
                Cipher::AesCfb,
            ] {
                let client = Client::new(uuid, cipher, legacy, !legacy, !legacy).unwrap();
                let handshake = client.handshake(Command::Connect(&target)).unwrap();
                let request = handshake.request.clone();
                let (mut near, far) = duplex(1 << 16);
                near.write_all(&request).await.unwrap();
                let mut near = handshake.bind(near);
                near.write_all(b"ping").await.unwrap();
                near.flush().await.unwrap();
                let (user, accepted, mut far) = server.accept(far).await.unwrap();
                assert_eq!(user, "user");
                assert!(matches!(accepted, Request::Connect(ref host) if host.host == target.host));
                let mut received = [0; 4];
                far.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"ping");
                far.write_all(b"pong").await.unwrap();
                far.flush().await.unwrap();
                near.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"pong");

                let (mut replay, far) = duplex(1 << 16);
                replay.write_all(&request).await.unwrap();
                let replayed = server.accept(far).await;
                assert_eq!(replayed.is_ok(), legacy, "legacy={legacy}");
            }
        }
    }

    #[test]
    fn aead_frame_counter_wraps_like_other_implementations() {
        for cipher in [Cipher::AesGcm, Cipher::ChaCha20] {
            for length_key in [None, Some(([8; 16], [9; 16]))] {
                let make_frames = || Frames::new(cipher, &[2; 16], [3; 16], 0, length_key).unwrap();
                let mut writer = make_frames();
                let mut reader = make_frames();
                writer.count = u16::MAX;
                reader.count = u16::MAX;
                for payload in [b"last frame", b"next frame"] {
                    let mut wire = BytesMut::new();
                    writer.seal(payload, &mut wire).unwrap();
                    assert_eq!(reader.open_length(&mut wire).unwrap(), wire.len());
                    reader.open(&mut wire).unwrap();
                    assert_eq!(&wire[..], payload);
                }
                assert_eq!(writer.count, 1);
            }
        }
    }
}
