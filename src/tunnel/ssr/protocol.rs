mod chain;

use std::{io, sync::Mutex};

use adler2::adler32_slice;
use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;

use self::chain::{Chain, Padding, XorShift};
use super::{
    cipher::{Rc4, derive_key},
    invalid_data, random_bytes, unix_time,
};

#[derive(Clone, Copy)]
pub(super) enum Hash {
    Md5,
    Sha1,
}

impl Hash {
    pub(super) fn mac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        fn calculate<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
            let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        match self {
            Self::Md5 => calculate::<Hmac<md5_digest::Md5>>(key, data),
            Self::Sha1 => calculate::<Hmac<Sha1>>(key, data),
        }
    }
}

fn verify(expected: &[u8], actual: &[u8]) -> io::Result<()> {
    if bool::from(expected.ct_eq(actual)) {
        Ok(())
    } else {
        Err(invalid_data("invalid SSR authentication tag"))
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Origin,
    Sha1V4,
    Aes(Hash),
    Chain { variant_b: bool },
}

pub(super) struct Protocol {
    kind: Kind,
    salt: &'static str,
    uid: [u8; 4],
    user_key: Vec<u8>,
    auth: Mutex<(u32, u32)>,
}

impl Protocol {
    pub(super) fn new(name: &str, param: &str, key: &[u8]) -> Option<Self> {
        let (kind, salt) = match name {
            "origin" => (Kind::Origin, "origin"),
            "auth_sha1_v4" => (Kind::Sha1V4, "auth_sha1_v4"),
            "auth_aes128_md5" => (Kind::Aes(Hash::Md5), "auth_aes128_md5"),
            "auth_aes128_sha1" => (Kind::Aes(Hash::Sha1), "auth_aes128_sha1"),
            "auth_chain_a" => (Kind::Chain { variant_b: false }, "auth_chain_a"),
            "auth_chain_b" => (Kind::Chain { variant_b: true }, "auth_chain_b"),
            _ => return None,
        };
        let mut params = param.split(':');
        // Go `strconv.ParseUint(id, 10, 32)`：只接受十进制数字，不接受正负号。
        let id = params
            .next()
            .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|id| id.parse::<u32>().ok());
        let secret = params.next();
        if secret.is_some() && id.is_none() && matches!(kind, Kind::Aes(_) | Kind::Chain { .. }) {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("Wrong protocol-param for {salt}, only digits are expected before ':'"),
            );
        }
        let user = id.zip(secret);
        let (uid, user_key) = user
            .and_then(|(id, secret)| {
                let user_key = match kind {
                    Kind::Aes(Hash::Md5) => md5::compute(secret).0.to_vec(),
                    Kind::Aes(Hash::Sha1) => Sha1::digest(secret).to_vec(),
                    Kind::Chain { .. } if !secret.is_empty() => secret.as_bytes().to_vec(),
                    _ => return None,
                };
                Some((id.to_le_bytes(), user_key))
            })
            .unwrap_or_else(|| (rand::random(), key.to_vec()));
        Some(Self {
            kind,
            salt,
            uid,
            user_key,
            auth: Mutex::default(),
        })
    }

    pub(super) fn is_origin(&self) -> bool {
        matches!(self.kind, Kind::Origin)
    }

    fn auth_data(&self) -> [u8; 12] {
        let mut auth = self.auth.lock().expect("SSR client ID");
        if auth.1 == 0 || auth.1 > 0xff000000 {
            *auth = (rand::random(), rand::random::<u32>() & 0xffffff);
        }
        auth.1 += 1;
        let mut data = [0; 12];
        data[..4].copy_from_slice(&unix_time().to_le_bytes());
        data[4..8].copy_from_slice(&auth.0.to_le_bytes());
        data[8..].copy_from_slice(&auth.1.to_le_bytes());
        data
    }

    fn encrypted_auth(&self, first: u16, second: u16) -> [u8; 16] {
        let secret = STANDARD.encode(&self.user_key) + self.salt;
        let key = derive_key(secret.as_bytes(), 16);
        let mut block = [0; 16];
        block[..12].copy_from_slice(&self.auth_data());
        block[12..14].copy_from_slice(&first.to_le_bytes());
        block[14..].copy_from_slice(&second.to_le_bytes());
        // One CBC block with an all-zero IV is equivalent to this block encryption.
        Aes128::new(GenericArray::from_slice(&key))
            .encrypt_block(GenericArray::from_mut_slice(&mut block));
        block
    }

    pub(super) fn start(
        &self,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        obfs_overhead: u16,
    ) -> (Framing, Vec<u8>) {
        if self.is_origin() {
            return (Framing::Origin, data.to_vec());
        }
        let mac_key = [iv, key].concat();
        let mut out = Vec::new();
        let framing = match self.kind {
            Kind::Origin => unreachable!(),
            Kind::Sha1V4 => {
                let prefix = padding_prefix(sha1_padding(data.len() + 12), true);
                let length = (6 + prefix.len() + 12 + data.len() + 10) as u16;
                let length = length.to_be_bytes();
                let crc = crc32fast::hash(&[&length, self.salt.as_bytes(), key].concat());
                out.extend_from_slice(&length);
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&prefix);
                out.extend_from_slice(&self.auth_data());
                out.extend_from_slice(data);
                out.extend_from_slice(&Hash::Sha1.mac(&mac_key, &out)[..10]);
                Framing::Sha1V4
            }
            Kind::Aes(hash) => {
                let padding =
                    rand::rng().random_range(0..if data.len() > 400 { 512 } else { 1024 });
                let length = (35 + padding + data.len()) as u16;
                random_bytes(&mut out, 1);
                out.extend_from_slice(&hash.mac(&mac_key, &out)[..6]);
                out.extend_from_slice(&self.uid);
                out.extend_from_slice(&self.encrypted_auth(length, padding as u16));
                out.extend_from_slice(&hash.mac(&mac_key, &out[7..])[..4]);
                random_bytes(&mut out, padding);
                out.extend_from_slice(data);
                out.extend_from_slice(&hash.mac(&self.user_key, &out)[..4]);
                Framing::Aes(AesFrames {
                    hash,
                    key: self.user_key.clone(),
                    overhead: usize::from(obfs_overhead) + 9,
                    send: 1,
                    receive: 1,
                })
            }
            Kind::Chain { variant_b } => {
                let overhead = obfs_overhead + 4;
                random_bytes(&mut out, 4);
                let client_hash = Hash::Md5.mac(&mac_key, &out);
                out.extend_from_slice(&client_hash[..8]);
                out.extend_from_slice(
                    &(read_u32(&self.uid) ^ read_u32(&client_hash[8..])).to_le_bytes(),
                );
                out.extend_from_slice(&self.encrypted_auth(overhead, 0));
                let server_hash = Hash::Md5.mac(&self.user_key, &out[12..]);
                out.extend_from_slice(&server_hash[..4]);
                let mut chain = Chain::new(
                    self.user_key.clone(),
                    client_hash,
                    server_hash,
                    Padding::new(variant_b, key, overhead),
                );
                chain.encode(data, &mut out);
                Framing::Chain(Box::new(chain))
            }
        };
        (framing, out)
    }

    pub(super) fn encode_packet(&self, key: &[u8], payload: &mut Vec<u8>) {
        match self.kind {
            Kind::Aes(hash) => {
                payload.extend_from_slice(&self.uid);
                payload.extend_from_slice(&hash.mac(&self.user_key, payload)[..4]);
            }
            Kind::Chain { .. } => {
                let auth: [u8; 3] = rand::random();
                let hash = Hash::Md5.mac(key, &auth);
                rc4_for(&self.user_key, &hash).apply(payload);
                random_bytes(payload, XorShift::new(&hash).modulo(127));
                payload.extend_from_slice(&auth);
                payload.extend_from_slice(&(read_u32(&self.uid) ^ read_u32(&hash)).to_le_bytes());
                payload.push(Hash::Md5.mac(&self.user_key, payload)[0]);
            }
            _ => {}
        }
    }

    pub(super) fn decode_packet(&self, key: &[u8], packet: &mut [u8]) -> io::Result<usize> {
        match self.kind {
            Kind::Aes(hash) if packet.len() >= 4 => {
                let end = packet.len() - 4;
                verify(&hash.mac(key, &packet[..end])[..4], &packet[end..])?;
                Ok(end)
            }
            Kind::Chain { .. } if packet.len() >= 9 => {
                let tag = packet.len() - 1;
                verify(
                    &Hash::Md5.mac(&self.user_key, &packet[..tag])[..1],
                    &packet[tag..],
                )?;
                let auth = tag - 7;
                let hash = Hash::Md5.mac(key, &packet[auth..tag]);
                let end = auth
                    .checked_sub(XorShift::new(&hash).modulo(127))
                    .ok_or_else(|| invalid_data("invalid SSR datagram padding"))?;
                rc4_for(&self.user_key, &hash).apply(&mut packet[..end]);
                Ok(end)
            }
            Kind::Origin | Kind::Sha1V4 => Ok(packet.len()),
            _ => Err(invalid_data("short SSR datagram")),
        }
    }
}

fn rc4_for(key: &[u8], hash: &[u8]) -> Rc4 {
    let secret = STANDARD.encode(key) + &STANDARD.encode(hash);
    Rc4::new(&derive_key(secret.as_bytes(), 16))
}

fn read_u32(input: &[u8]) -> u32 {
    u32::from_le_bytes(input[..4].try_into().expect("32-bit field"))
}

fn sha1_padding(size: usize) -> usize {
    match size {
        1201.. => 0,
        401..=1200 => rand::rng().random_range(0..256),
        _ => rand::rng().random_range(0..512),
    }
}

fn padding_prefix(padding: usize, big_endian: bool) -> Vec<u8> {
    let mut prefix = if padding < 128 {
        vec![(padding + 1) as u8]
    } else {
        let size = (padding + 3) as u16;
        let size = if big_endian {
            size.to_be_bytes()
        } else {
            size.to_le_bytes()
        };
        vec![255, size[0], size[1]]
    };
    random_bytes(&mut prefix, padding);
    prefix
}

fn payload_start(frame: &[u8], big_endian: bool) -> io::Result<usize> {
    let start = match frame[4] {
        255 if frame.len() >= 11 => {
            let field = [frame[5], frame[6]];
            usize::from(if big_endian {
                u16::from_be_bytes(field)
            } else {
                u16::from_le_bytes(field)
            })
        }
        255 | 0 => return Err(invalid_data("invalid SSR padding")),
        size => usize::from(size),
    } + 4;
    if start > frame.len() - 4 {
        return Err(invalid_data("invalid SSR padding"));
    }
    Ok(start)
}

pub(super) struct AesFrames {
    hash: Hash,
    key: Vec<u8>,
    overhead: usize,
    send: u32,
    receive: u32,
}

impl AesFrames {
    fn padding(&self, size: usize, total: usize) -> usize {
        if total >= 32768 - self.overhead {
            return 0;
        }
        match 1460 - size as i32 - 9 {
            0 => 0,
            -1459..=-1 => rand::rng().random_range(0..(2911 - size)),
            ..=-1460 => rand::rng().random_range(0..32),
            remaining => rand::rng().random_range(0..remaining as usize),
        }
    }
}

pub(super) enum Framing {
    Origin,
    Sha1V4,
    Aes(AesFrames),
    Chain(Box<Chain>),
}

impl Framing {
    pub(super) fn encode(&mut self, input: &[u8], output: &mut Vec<u8>) {
        match self {
            Self::Origin => output.extend_from_slice(input),
            Self::Chain(chain) => {
                for data in input.chunks(2800) {
                    chain.encode(data, output);
                }
            }
            Self::Sha1V4 | Self::Aes(_) => {
                for data in input.chunks(8100) {
                    let begin = output.len();
                    match self {
                        Self::Aes(aes) => {
                            let key = [&aes.key[..], &aes.send.to_le_bytes()].concat();
                            aes.send = aes.send.wrapping_add(1);
                            let prefix =
                                padding_prefix(aes.padding(data.len(), input.len()), false);
                            let length = ((8 + prefix.len() + data.len()) as u16).to_le_bytes();
                            output.extend_from_slice(&length);
                            output.extend_from_slice(&aes.hash.mac(&key, &length)[..2]);
                            output.extend_from_slice(&prefix);
                            output.extend_from_slice(data);
                            output.extend_from_slice(&aes.hash.mac(&key, &output[begin..])[..4]);
                        }
                        _ => {
                            let prefix = padding_prefix(sha1_padding(data.len()), true);
                            let length = ((8 + prefix.len() + data.len()) as u16).to_be_bytes();
                            output.extend_from_slice(&length);
                            output.extend_from_slice(
                                &(crc32fast::hash(&length) as u16).to_le_bytes(),
                            );
                            output.extend_from_slice(&prefix);
                            output.extend_from_slice(data);
                            output
                                .extend_from_slice(&adler32_slice(&output[begin..]).to_le_bytes());
                        }
                    }
                }
            }
        }
    }

    pub(super) fn decode(&mut self, input: &mut [u8], output: &mut Vec<u8>) -> io::Result<usize> {
        match self {
            Self::Origin => {
                output.extend_from_slice(input);
                return Ok(input.len());
            }
            Self::Chain(chain) => return chain.decode(input, output),
            _ => {}
        }
        if input.len() < 4 {
            return Ok(0);
        }
        let field = [input[0], input[1]];
        let (length, mac_key) = match self {
            Self::Aes(aes) => {
                let key = [&aes.key[..], &aes.receive.to_le_bytes()].concat();
                verify(&aes.hash.mac(&key, &field)[..2], &input[2..4])?;
                (u16::from_le_bytes(field), key)
            }
            _ => {
                let crc = (crc32fast::hash(&field) as u16).to_le_bytes();
                if crc != input[2..4] {
                    return Err(invalid_data("invalid SSR frame CRC"));
                }
                (u16::from_be_bytes(field), Vec::new())
            }
        };
        let length = usize::from(length);
        if !(9..8192).contains(&length) {
            return Err(invalid_data("invalid SSR frame length"));
        }
        let Some(frame) = input.get(..length) else {
            return Ok(0);
        };
        let end = length - 4;
        match self {
            Self::Aes(aes) => {
                verify(&aes.hash.mac(&mac_key, &frame[..end])[..4], &frame[end..])?;
                aes.receive = aes.receive.wrapping_add(1);
            }
            _ if adler32_slice(&frame[..end]) != read_u32(&frame[end..]) => {
                return Err(invalid_data("invalid SSR frame checksum"));
            }
            _ => {}
        }
        let start = payload_start(frame, matches!(self, Self::Sha1V4))?;
        output.extend_from_slice(&frame[start..end]);
        Ok(length)
    }
}
