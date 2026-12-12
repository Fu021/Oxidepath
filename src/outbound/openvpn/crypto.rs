//! OpenVPN key method 2 PRF, control protection and packet replay window.
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use aes::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use subtle::ConstantTimeEq;

use super::invalid;

#[derive(Debug, Clone, Copy)]
pub(super) enum Digest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    pub(super) fn parse(name: &str) -> io::Result<Self> {
        match name.trim().to_ascii_uppercase().as_str() {
            "MD5" => Ok(Self::Md5),
            "SHA-1" | "SHA1" => Ok(Self::Sha1),
            "" | "SHA256" => Ok(Self::Sha256),
            "SHA384" => Ok(Self::Sha384),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(invalid("unsupported OpenVPN digest")),
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    pub(super) fn size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(super) fn tag(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! authenticate {
            ($algorithm:ty) => {{
                let mut mac =
                    Hmac::<$algorithm>::new_from_slice(key).expect("HMAC accepts any key length");
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes().to_vec()
            }};
        }
        match self {
            Self::Md5 => authenticate!(md5_digest::Md5),
            Self::Sha1 => authenticate!(sha1::Sha1),
            Self::Sha256 => authenticate!(sha2::Sha256),
            Self::Sha384 => authenticate!(sha2::Sha384),
            Self::Sha512 => authenticate!(sha2::Sha512),
        }
    }
}

fn prf<const N: usize>(secret: &[u8], seed: &[u8]) -> [u8; N] {
    let mut output = [0; N];
    let (left, right) = secret.split_at(secret.len() / 2);
    for (hash, key) in [(Digest::Md5, left), (Digest::Sha1, right)] {
        let mut a = seed.to_vec();
        for chunk in output.chunks_mut(hash.size()) {
            a = hash.tag(key, &[&a]);
            let block = hash.tag(key, &[&a, seed]);
            for (dst, src) in chunk.iter_mut().zip(block) {
                *dst ^= src;
            }
        }
    }
    output
}

pub(super) fn derive(
    client: &[u8; 112],
    server: &[u8],
    local: &[u8; 8],
    remote: &[u8; 8],
) -> [u8; 256] {
    let seed = [
        b"OpenVPN master secret".as_slice(),
        &client[48..80],
        &server[..32],
    ]
    .concat();
    let master = prf::<48>(&client[..48], &seed);
    let seed = [
        b"OpenVPN key expansion".as_slice(),
        &client[80..],
        &server[32..64],
        local,
        remote,
    ]
    .concat();
    prf(&master, &seed)
}

#[derive(Default)]
pub(super) struct Window {
    highest: u32,
    seen: u64,
}

impl Window {
    pub(super) fn accept(&mut self, id: u32) -> bool {
        if id > self.highest {
            self.seen = self.seen.checked_shl(id - self.highest).unwrap_or(0);
            self.highest = id;
        }
        let bit = 1u64.checked_shl(self.highest - id).unwrap_or(0);
        if bit == 0 || self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

pub(super) struct Protection {
    keys: [u8; 256],
    auth: Option<Digest>,
    send: usize,
    recv: usize,
    pub wrapped: Vec<u8>,
}

impl Protection {
    pub(super) fn parse(
        auth: &str,
        crypt: &str,
        v2: &str,
        direction: &str,
        digest: Digest,
    ) -> io::Result<Option<Self>> {
        let (send, recv) = match direction {
            "" => (0, 0),
            "0" => (0, 128),
            "1" => (128, 0),
            _ => return Err(invalid("invalid OpenVPN key direction")),
        };
        let modes = [auth, crypt, v2]
            .iter()
            .filter(|s| !s.trim().is_empty())
            .count();
        if modes == 0 {
            return Ok(None);
        }
        if modes > 1 {
            return Err(invalid("conflicting OpenVPN control keys"));
        }
        let signed = !auth.trim().is_empty();
        let (keys, wrapped) = if !v2.trim().is_empty() {
            let block = pem::parse(v2).map_err(invalid)?;
            if block.tag() != "OpenVPN tls-crypt-v2 client key" || block.contents().len() <= 256 {
                return Err(invalid("invalid OpenVPN tls-crypt-v2 key"));
            }
            let (keys, wrapped) = block.contents().split_at(256);
            (keys.try_into().unwrap(), wrapped.to_vec())
        } else {
            let input = if signed { auth } else { crypt };
            let body: String = input
                .lines()
                .map(str::trim)
                .filter(|line| {
                    !line.starts_with('#')
                        && !line.starts_with("-----BEGIN OpenVPN Static key")
                        && !line.starts_with("-----END OpenVPN Static key")
                })
                .collect();
            let mut keys = [0; 256];
            hex::decode_to_slice(body, &mut keys).map_err(invalid)?;
            (keys, Vec::new())
        };
        Ok(Some(Self {
            keys,
            auth: signed.then_some(digest),
            send: if signed { send } else { 128 },
            recv: if signed { recv } else { 0 },
            wrapped,
        }))
    }

    fn transform(key: &[u8], tag: &[u8], data: &mut [u8]) {
        ctr::Ctr128BE::<aes::Aes256>::new((&key[..32]).into(), (&tag[..16]).into())
            .apply_keystream(data);
    }

    fn wrap(&self, header: &[u8], pid: &[u8], data: &[u8]) -> Vec<u8> {
        let key = &self.keys[self.send..];
        if let Some(digest) = self.auth {
            let tag = digest.tag(&key[64..64 + digest.size()], &[pid, header, data]);
            [header, &tag, pid, data].concat()
        } else {
            let tag = Digest::Sha256.tag(&key[64..96], &[header, pid, data]);
            let mut frame = [header, pid, &tag, data].concat();
            Self::transform(key, &tag, &mut frame[49..]);
            if header[0] >> 3 == 10 {
                frame.extend_from_slice(&self.wrapped)
            }
            frame
        }
    }

    fn unwrap(&self, frame: &[u8]) -> Option<([u8; 8], Vec<u8>)> {
        let key = &self.keys[self.recv..];
        if let Some(digest) = self.auth {
            let end = 9 + digest.size();
            let pid = frame.get(end..end + 8)?;
            let data = &frame[end + 8..];
            let tag = digest.tag(&key[64..64 + digest.size()], &[pid, &frame[..9], data]);
            if !bool::from(tag.ct_eq(&frame[9..end])) {
                return None;
            }
            Some((pid.try_into().ok()?, data.to_vec()))
        } else {
            let mut data = frame.get(49..)?.to_vec();
            Self::transform(key, &frame[17..49], &mut data);
            let tag = Digest::Sha256.tag(&key[64..96], &[&frame[..17], &data]);
            if !bool::from(tag.ct_eq(&frame[17..49])) {
                return None;
            }
            Some((frame[9..17].try_into().ok()?, data))
        }
    }
}

pub(super) struct ControlKeys {
    protection: Option<std::sync::Arc<Protection>>,
    timestamp: u32,
    sent: u32,
    peer_time: u32,
    window: Window,
}

impl ControlKeys {
    pub(super) fn new(protection: Option<std::sync::Arc<Protection>>) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        Self {
            protection,
            timestamp,
            sent: 0,
            peer_time: 0,
            window: Window::default(),
        }
    }

    pub(super) fn encode(&mut self, header: &[u8], data: &[u8]) -> io::Result<Vec<u8>> {
        let Some(keys) = &self.protection else {
            return Ok([header, data].concat());
        };
        self.sent = self
            .sent
            .checked_add(1)
            .ok_or_else(|| invalid("OpenVPN control ID exhausted"))?;
        let id = [self.sent.to_be_bytes(), self.timestamp.to_be_bytes()].concat();
        Ok(keys.wrap(header, &id, data))
    }

    pub(super) fn decode(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let Some(keys) = &self.protection else {
            return Some(frame.get(9..)?.to_vec());
        };
        let (pid, data) = keys.unwrap(frame)?;
        let time = u32::from_be_bytes(pid[4..].try_into().ok()?);
        if time < self.peer_time {
            return None;
        }
        if time > self.peer_time {
            self.window = Window::default();
            self.peer_time = time;
        }
        let id = u32::from_be_bytes(pid[..4].try_into().ok()?);
        (id != 0 && self.window.accept(id)).then_some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::Window;

    #[test]
    fn replay_window_tracks_late_packets_and_large_gaps() {
        let mut window = Window::default();
        assert!(window.accept(1024));
        assert!(!window.accept(1024));
        assert!(window.accept(961));
        assert!(!window.accept(960));
        assert!(window.accept(1088));
        assert!(!window.accept(1024));
        assert!(window.accept(1025));
        assert!(window.accept(u32::MAX));
        assert!(!window.accept(0));
    }
}
