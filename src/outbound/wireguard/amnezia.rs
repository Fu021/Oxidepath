mod cookie;
mod junk;

use std::{io, ops::RangeInclusive, sync::Arc};

use aws_lc_rs::rand;
use base64::{Engine, engine::general_purpose::STANDARD};
use blake2::{
    Blake2s256, Blake2sMac,
    digest::{Digest, KeyInit, Mac, consts::U16},
};
use serde::{Deserialize, Deserializer, de::Error as _};
use subtle::ConstantTimeEq;

use super::{DatagramTransport, invalid};
use crate::outbound::scalar::Scalar;

const INITIATION: u8 = 1;
const RESPONSE: u8 = 2;
const COOKIE: u8 = 3;
const TRANSPORT: u8 = 4;
const PACKET_SIZES: [usize; 4] = [148, 92, 64, 32];
const MAX_DATAGRAM: usize = 65_507;
const MAX_SEGMENT: usize = 65_535;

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
    #[serde(deserialize_with = "integer")]
    version: i64,
    #[serde(deserialize_with = "integer")]
    jc: i64,
    #[serde(deserialize_with = "integer")]
    jmin: i64,
    #[serde(deserialize_with = "integer")]
    jmax: i64,
    #[serde(deserialize_with = "integer")]
    s1: i64,
    #[serde(deserialize_with = "integer")]
    s2: i64,
    #[serde(deserialize_with = "integer")]
    s3: i64,
    #[serde(deserialize_with = "integer")]
    s4: i64,
    #[serde(deserialize_with = "text")]
    h1: String,
    #[serde(deserialize_with = "text")]
    h2: String,
    #[serde(deserialize_with = "text")]
    h3: String,
    #[serde(deserialize_with = "text")]
    h4: String,
    #[serde(deserialize_with = "text")]
    header_protection_key: String,
    #[serde(flatten)]
    handshake_junk: junk::Options,
}

fn integer<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .integer()
            .ok_or_else(|| D::Error::custom("invalid AmneziaWG integer")),
    }
}

fn text<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Option::<Scalar>::deserialize(input)?
        .map(Scalar::text)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(D::Error::custom)
}

fn header_range(text: &str, default: u32) -> io::Result<RangeInclusive<u32>> {
    if text.is_empty() {
        return Ok(default..=default);
    }
    let (start, end) = text.split_once('-').unwrap_or((text, text));
    let start = start.parse::<u32>().map_err(invalid)?;
    let end = end.parse::<u32>().map_err(invalid)?;
    if start > end {
        return Err(invalid("invalid AmneziaWG magic header range"));
    }
    Ok(if start <= u32::from(TRANSPORT) {
        default..=default
    } else {
        start..=end
    })
}

fn choose_value<T>(range: &RangeInclusive<T>) -> T
where
    T: ::rand::distr::uniform::SampleUniform + Copy + PartialOrd,
{
    use ::rand::Rng;

    let (&min, &max) = (range.start(), range.end());
    if min == max {
        min
    } else {
        ::rand::rng().random_range(min..max)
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
        if self.version == 3 || !self.header_protection_key.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported AmneziaWG profile",
            ));
        }
        let headers = [
            header_range(&self.h1, 1)?,
            header_range(&self.h2, 2)?,
            header_range(&self.h3, 3)?,
            header_range(&self.h4, 4)?,
        ];
        let mut sorted = headers.clone();
        sorted.sort_by_key(|range| *range.start());
        if sorted
            .windows(2)
            .any(|ranges| ranges[0].end() >= ranges[1].start())
        {
            return Err(invalid("AmneziaWG magic headers overlap"));
        }
        let padding = [
            usize::try_from(self.s1).map_err(invalid)?,
            usize::try_from(self.s2).map_err(invalid)?,
            usize::try_from(self.s3).map_err(invalid)?,
            usize::try_from(self.s4).map_err(invalid)?,
        ];
        let sizes = std::array::from_fn(|index| PACKET_SIZES[index].saturating_add(padding[index]));
        let mut ordered_sizes = sizes;
        ordered_sizes.sort_unstable();
        if ordered_sizes[3] >= MAX_SEGMENT
            || ordered_sizes.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(invalid("invalid AmneziaWG padding"));
        }
        let junk_minimum = usize::try_from(self.jmin).map_err(invalid)?;
        let junk_maximum = usize::try_from(self.jmax).map_err(invalid)?;
        let junk_count = usize::try_from(self.jc).map_err(invalid)?;
        if junk_minimum > junk_maximum
            || junk_maximum >= MAX_SEGMENT
            || (junk_count > 0 && junk_minimum == junk_maximum && junk_maximum + 1 == MAX_SEGMENT)
        {
            return Err(invalid("invalid AmneziaWG random junk size"));
        }
        Ok(Profile {
            headers,
            padding,
            sizes,
            junk_count,
            junk_size: junk_minimum..=junk_maximum,
            handshake_junk: self.handshake_junk.compile()?,
        })
    }
}

pub(super) struct Profile {
    headers: [RangeInclusive<u32>; 4],
    padding: [usize; 4],
    sizes: [usize; 4],
    junk_count: usize,
    junk_size: RangeInclusive<usize>,
    handshake_junk: junk::HandshakeJunk,
}

impl Profile {
    fn find(&self, data: &[u8]) -> Option<usize> {
        const DATA: usize = (TRANSPORT - INITIATION) as usize;
        if let Some(index) = self.sizes.iter().position(|size| *size == data.len())
            && self.type_at(data, self.padding[index])? == index
        {
            return Some(index);
        }
        (data.len() >= self.sizes[DATA] && self.type_at(data, self.padding[DATA])? == DATA)
            .then_some(DATA)
    }

    fn type_at(&self, data: &[u8], padding: usize) -> Option<usize> {
        let bytes = data.get(padding..padding + 4)?.try_into().ok()?;
        let kind = u32::from_le_bytes(bytes);
        self.headers.iter().position(|range| range.contains(&kind))
    }
}

pub(super) struct Codec {
    profile: Arc<Profile>,
    local_mac1: [u8; 32],
    remote_mac1: [u8; 32],
    cookie: cookie::State,
    output: Vec<u8>,
}

impl Codec {
    pub(super) fn new(profile: Arc<Profile>, local: &[u8; 32], remote: &[u8; 32]) -> Self {
        Self {
            profile,
            local_mac1: key(b"mac1----", local),
            remote_mac1: key(b"mac1----", remote),
            cookie: cookie::State::new(local, remote),
            output: Vec::new(),
        }
    }

    pub(super) fn receive<'a>(&mut self, frame: &'a mut [u8]) -> Option<&'a [u8]> {
        let index = self.profile.find(frame)?;
        let packet = &mut frame[self.profile.padding[index]..];
        let kind = index as u8 + INITIATION;
        if matches!(kind, INITIATION | RESPONSE) {
            let offset = packet.len() - 32;
            let mac = keyed_mac(&self.local_mac1, &packet[..offset]);
            if !bool::from(mac.ct_eq(&packet[offset..offset + 16])) {
                return None;
            }
            self.cookie
                .received_handshake(packet, u32::from(kind), &self.local_mac1);
        } else {
            if kind == COOKIE {
                self.cookie.receive_reply(packet)?;
            }
            packet[..4].copy_from_slice(&u32::from(kind).to_le_bytes());
        }
        Some(packet)
    }

    pub(super) async fn send(
        &mut self,
        transport: &mut DatagramTransport,
        packet: &[u8],
    ) -> io::Result<()> {
        let kind = packet[0];
        if kind == INITIATION {
            for junk in self
                .profile
                .handshake_junk
                .generate(self.profile.junk_count)
                .await?
            {
                transport.send(&junk).await?;
            }
            for _ in 0..self.profile.junk_count {
                let length = choose_value(&self.profile.junk_size);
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
        let header = choose_value(&self.profile.headers[index]);
        packet[..4].copy_from_slice(&header.to_le_bytes());
        match kind {
            INITIATION | RESPONSE => self.cookie.sent_handshake(packet, &self.remote_mac1),
            COOKIE => self.cookie.send_reply(packet)?,
            _ => {}
        }
        transport.send(&self.output).await?;
        if kind != COOKIE {
            self.profile.handshake_junk.count_packet();
        }
        Ok(())
    }

    fn fill_junk(&mut self, length: usize) -> io::Result<()> {
        self.output.resize(length, 0);
        rand::fill(&mut self.output).map_err(io::Error::other)
    }
}

fn key(label: &[u8], public_key: &[u8; 32]) -> [u8; 32] {
    let mut digest = Blake2s256::new();
    Digest::update(&mut digest, label);
    Digest::update(&mut digest, public_key);
    digest.finalize().into()
}

fn keyed_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac =
        <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("valid BLAKE2s key length");
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}
