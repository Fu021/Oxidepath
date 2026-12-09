use std::{collections::BTreeMap, io, ops::RangeInclusive, sync::Arc};

use aws_lc_rs::rand;
use base64::{Engine, engine::general_purpose::STANDARD};
use blake2::{
    Blake2s256, Blake2sMac,
    digest::{Digest, KeyInit, Mac, consts::U16},
};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::{DatagramTransport, invalid};

const INITIATION: u8 = 1;
const TRANSPORT: u8 = 4;
const PACKET_SIZES: [usize; 4] = [148, 92, 64, 32];
const MAX_DATAGRAM: usize = 65_507;

pub(super) fn pad_transport(packet: &mut Vec<u8>, mtu: usize) {
    // Unpadded data can have a handshake length and be dropped by a legacy peer.
    let size = packet.len();
    let last_unit = if size > mtu { size % mtu } else { size };
    packet.resize(
        size + last_unit.next_multiple_of(16).min(mtu) - last_unit,
        0,
    );
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    version: i64,
    jc: usize,
    jmin: usize,
    jmax: usize,
    s1: usize,
    s2: usize,
    s3: usize,
    s4: usize,
    h1: Header,
    h2: Header,
    h3: Header,
    h4: Header,
    header_protection_key: String,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Header {
    Integer(u32),
    Text(String),
}

impl Default for Header {
    fn default() -> Self {
        Self::Text(String::new())
    }
}

impl Header {
    fn range(&self, default: u32) -> io::Result<RangeInclusive<u32>> {
        let (start, end) = match self {
            Self::Integer(value) => (*value, *value),
            Self::Text(text) if text.is_empty() => (default, default),
            Self::Text(text) => {
                let (start, end) = text.split_once('-').unwrap_or((text, text));
                (
                    start.parse().map_err(invalid)?,
                    end.parse().map_err(invalid)?,
                )
            }
        };
        if start > end {
            return Err(invalid("invalid AmneziaWG magic header range"));
        }
        Ok(start..=end)
    }
}

impl Options {
    pub(super) fn validate_config(&self) -> io::Result<()> {
        if !self.header_protection_key.is_empty() {
            STANDARD
                .decode(&self.header_protection_key)
                .map_err(invalid)?;
        }
        Ok(())
    }

    pub(super) fn profile(&self) -> io::Result<Profile> {
        let has_special_junk = ["i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3"]
            .into_iter()
            .any(|field| {
                self.extra
                    .get(field)
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|value| !value.is_empty())
            });
        if self.version == 3 || !self.header_protection_key.is_empty() || has_special_junk {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported AmneziaWG profile",
            ));
        }
        let headers = [
            self.h1.range(1)?,
            self.h2.range(2)?,
            self.h3.range(3)?,
            self.h4.range(4)?,
        ];
        let mut sorted = headers.clone();
        sorted.sort_by_key(|range| *range.start());
        if sorted
            .windows(2)
            .any(|ranges| ranges[0].end() >= ranges[1].start())
        {
            return Err(invalid("AmneziaWG magic headers overlap"));
        }
        let padding = [self.s1, self.s2, self.s3, self.s4];
        if self.jmin > self.jmax
            || self.jmax > MAX_DATAGRAM
            || padding
                .iter()
                .zip(PACKET_SIZES)
                .any(|(&padding, length)| padding > MAX_DATAGRAM - length)
        {
            return Err(invalid("invalid AmneziaWG padding"));
        }
        Ok(Profile {
            headers,
            padding,
            junk_count: self.jc,
            junk_size: self.jmin..=self.jmax,
        })
    }
}

pub(super) struct Profile {
    headers: [RangeInclusive<u32>; 4],
    padding: [usize; 4],
    junk_count: usize,
    junk_size: RangeInclusive<usize>,
}

impl Profile {
    fn find(&self, data: &[u8]) -> Option<usize> {
        self.headers
            .iter()
            .zip(self.padding)
            .enumerate()
            .find_map(|(index, (headers, padding))| {
                let length = PACKET_SIZES[index] + padding;
                if data.len() < length || (index != 3 && data.len() != length) {
                    return None;
                }
                let bytes = data.get(padding..padding + 4)?.try_into().ok()?;
                headers
                    .contains(&u32::from_le_bytes(bytes))
                    .then_some(index)
            })
    }
}

pub(super) struct Codec {
    profile: Arc<Profile>,
    local_mac1: [u8; 32],
    remote_mac1: [u8; 32],
    output: Vec<u8>,
}

impl Codec {
    pub(super) fn new(profile: Arc<Profile>, local: &[u8; 32], remote: &[u8; 32]) -> Self {
        Self {
            profile,
            local_mac1: mac1_key(local),
            remote_mac1: mac1_key(remote),
            output: Vec::new(),
        }
    }

    pub(super) fn receive<'a>(&self, frame: &'a mut [u8]) -> Option<&'a [u8]> {
        let index = self.profile.find(frame)?;
        let packet = &mut frame[self.profile.padding[index]..];
        let mac = matches!(index, 0 | 1).then(|| packet.len() - 32);
        if let Some(offset) = mac
            && !bool::from(
                mac1(&self.local_mac1, &packet[..offset]).ct_eq(&packet[offset..offset + 16]),
            )
        {
            return None;
        }
        packet[..4].copy_from_slice(&((index + 1) as u32).to_le_bytes());
        if let Some(offset) = mac {
            let mac = mac1(&self.local_mac1, &packet[..offset]);
            packet[offset..offset + 16].copy_from_slice(&mac);
        }
        Some(packet)
    }

    pub(super) async fn send(
        &mut self,
        transport: &mut DatagramTransport,
        packet: &[u8],
    ) -> io::Result<()> {
        use ::rand::Rng;

        let kind = packet[0];
        if kind == INITIATION {
            for _ in 0..self.profile.junk_count {
                let length = ::rand::rng().random_range(self.profile.junk_size.clone());
                self.fill_junk(length)?;
                transport.send(&self.output).await?;
            }
        }
        let index = usize::from(kind - INITIATION);
        let padding = self.profile.padding[index];
        if packet.len() + padding > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AmneziaWG packet is too large",
            ));
        }
        self.fill_junk(padding)?;
        self.output.extend_from_slice(packet);
        let packet = &mut self.output[padding..];
        let header = ::rand::rng().random_range(self.profile.headers[index].clone());
        packet[..4].copy_from_slice(&header.to_le_bytes());
        if kind < TRANSPORT && kind != 3 {
            let offset = packet.len() - 32;
            let mac = mac1(&self.remote_mac1, &packet[..offset]);
            packet[offset..offset + 16].copy_from_slice(&mac);
        }
        transport.send(&self.output).await
    }

    fn fill_junk(&mut self, length: usize) -> io::Result<()> {
        self.output.resize(length, 0);
        rand::fill(&mut self.output).map_err(io::Error::other)
    }
}

fn mac1_key(public_key: &[u8; 32]) -> [u8; 32] {
    let mut digest = Blake2s256::new();
    Digest::update(&mut digest, b"mac1----");
    Digest::update(&mut digest, public_key);
    digest.finalize().into()
}

fn mac1(key: &[u8; 32], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("32-byte BLAKE2s key");
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}
