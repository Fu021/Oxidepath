//! Datagram framing shared by the two ends of an mKCP conversation.
use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
};
use std::io;

#[derive(Clone, Copy)]
enum Header {
    None,
    Srtp,
    Utp,
    Wechat,
    Dtls,
    Wireguard,
}

pub(super) struct Codec {
    header: Header,
    key: Option<LessSafeKey>,
}

pub(super) struct Sequence {
    epoch: u16,
    number: u32,
    length: u16,
}

impl Sequence {
    pub fn new() -> Self {
        Self {
            epoch: rand::random(),
            number: 0,
            length: 17,
        }
    }
}

fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5, |hash, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
    })
}

impl Codec {
    pub fn new(header: &str, seed: &str) -> io::Result<Self> {
        let header = match header.to_ascii_lowercase().as_str() {
            "srtp" => Header::Srtp,
            "utp" => Header::Utp,
            "wechat" | "wechat-video" => Header::Wechat,
            "dtls" => Header::Dtls,
            "wireguard" => Header::Wireguard,
            _ => Header::None,
        };
        let key = if seed.is_empty() {
            None
        } else {
            let hashed = digest(&SHA256, seed.as_bytes());
            let key = UnboundKey::new(&AES_128_GCM, &hashed.as_ref()[..16])
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            Some(LessSafeKey::new(key))
        };
        Ok(Self { header, key })
    }

    fn header_len(&self) -> usize {
        match self.header {
            Header::None => 0,
            Header::Wechat | Header::Dtls => 13,
            _ => 4,
        }
    }

    // The reference excludes the 12-byte random nonce from its MSS calculation.
    pub fn overhead(&self) -> usize {
        self.header_len() + if self.key.is_some() { 16 } else { 6 }
    }

    fn write_header(&self, seq: &mut Sequence, buf: &mut Vec<u8>) {
        let n = seq.number;
        seq.number = n.wrapping_add(1);
        let serial = u32::from(seq.epoch).wrapping_add(seq.number);
        match self.header {
            Header::None => {}
            Header::Srtp => {
                buf.extend_from_slice(&[0xb5, 0xe8]);
                buf.extend_from_slice(&(serial as u16).to_be_bytes());
            }
            Header::Utp => {
                buf.extend_from_slice(&seq.epoch.to_be_bytes());
                buf.extend_from_slice(&[1, 0]);
            }
            Header::Wechat => {
                buf.extend_from_slice(&[0xa1, 8]);
                buf.extend_from_slice(&serial.to_be_bytes());
                buf.extend_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Header::Dtls => {
                buf.extend_from_slice(&[23, 254, 253]);
                buf.extend_from_slice(&seq.epoch.to_be_bytes());
                buf.extend_from_slice(&[0, 0]);
                buf.extend_from_slice(&n.to_be_bytes());
                buf.extend_from_slice(&seq.length.to_be_bytes());
                seq.length += 17;
                if seq.length > 100 {
                    seq.length -= 50;
                }
            }
            Header::Wireguard => buf.extend_from_slice(&[4, 0, 0, 0]),
        }
    }

    pub fn seal(&self, seq: &mut Sequence, segment: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(segment.len() + 42);
        self.write_header(seq, &mut out);
        if let Some(key) = &self.key {
            let nonce = rand::random::<[u8; 12]>();
            out.extend_from_slice(&nonce);
            let start = out.len();
            out.extend_from_slice(segment);
            let tag = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    &mut out[start..],
                )
                .map_err(|_| io::ErrorKind::InvalidData)?;
            out.extend_from_slice(tag.as_ref());
        } else {
            let start = out.len();
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&(segment.len() as u16).to_be_bytes());
            out.extend_from_slice(segment);
            let hash = checksum(&out[start + 4..]);
            out[start..start + 4].copy_from_slice(&hash.to_be_bytes());
            for i in start + 4..out.len() {
                out[i] ^= out[i - 4];
            }
        }
        Ok(out)
    }

    pub fn open<'a>(&self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        let body = packet.get_mut(self.header_len()..)?;
        if let Some(key) = &self.key {
            let (nonce, data) = body.split_at_mut_checked(12)?;
            let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
            return Some(key.open_in_place(nonce, Aad::empty(), data).ok()?);
        }
        if body.len() < 6 {
            return None;
        }
        for i in (4..body.len()).rev() {
            body[i] ^= body[i - 4];
        }
        let size = u16::from_be_bytes([body[4], body[5]]) as usize;
        (size == body.len() - 6 && body[..4] == checksum(&body[4..]).to_be_bytes())
            .then_some(&body[6..])
    }
}

pub(super) const ACK: u8 = 0;
pub(super) const DATA: u8 = 1;
pub(super) const TERMINATE: u8 = 2;
pub(super) const PING: u8 = 3;
pub(super) const DATA_HEADER: usize = 18;

pub(super) struct Segment<'a> {
    pub id: u16,
    pub command: u8,
    pub closing: bool,
    pub fields: [u32; 3],
    pub payload: &'a [u8],
}

pub(super) fn read(data: &[u8]) -> Option<(Segment<'_>, &[u8])> {
    let prefix = data.get(..16)?;
    let id = u16::from_be_bytes([prefix[0], prefix[1]]);
    let command = prefix[2];
    let closing = prefix[3] & 1 != 0;
    let fields = [4, 8, 12].map(|i| u32::from_be_bytes(prefix[i..i + 4].try_into().unwrap()));
    let (start, len) = match command {
        DATA => (
            DATA_HEADER,
            u16::from_be_bytes(data.get(16..18)?.try_into().ok()?) as usize,
        ),
        ACK => (17, usize::from(*data.get(16)?) * 4),
        _ => (16, 0),
    };
    let (payload, rest) = data.get(start..)?.split_at_checked(len)?;
    Some((
        Segment {
            id,
            command,
            closing,
            fields,
            payload,
        },
        rest,
    ))
}

pub(super) fn write(id: u16, cmd: u8, closing: bool, fields: [u32; 3], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATA_HEADER + payload.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[cmd, u8::from(closing)]);
    for value in fields {
        out.extend_from_slice(&value.to_be_bytes());
    }
    match cmd {
        DATA => out.extend_from_slice(&(payload.len() as u16).to_be_bytes()),
        ACK => out.push((payload.len() / 4) as u8),
        _ => {}
    }
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_authenticators_reject_truncation_and_corruption() {
        for seed in ["", "test-key"] {
            let codec = Codec::new("wechat-video", seed).unwrap();
            let mut seq = Sequence::new();
            for len in 18..22 {
                let plain = vec![0x55; len];
                let mut packet = codec.seal(&mut seq, &plain).unwrap();
                for n in 0..packet.len() {
                    assert!(codec.open(&mut packet[..n].to_vec()).is_none());
                }
                assert_eq!(codec.open(&mut packet.clone()), Some(plain.as_slice()));
                *packet.last_mut().unwrap() ^= 1;
                assert!(codec.open(&mut packet).is_none());
            }
        }
    }
}
