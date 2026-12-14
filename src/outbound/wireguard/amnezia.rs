mod cookie;
mod junk;
pub(super) mod timing;
mod v3;

use std::{io, ops::RangeInclusive, sync::Arc};

use aws_lc_rs::rand;
use blake2::{
    Blake2s256, Blake2sMac,
    digest::{Digest, KeyInit, Mac, consts::U16},
};
use chacha20::cipher::StreamCipher;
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

fn alignment_padding(size: usize, mtu: usize) -> usize {
    // Unpadded data can have a handshake length and be dropped by a legacy peer.
    let last_unit = if size > mtu { size % mtu } else { size };
    last_unit.next_multiple_of(16).min(mtu) - last_unit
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
    #[serde(flatten)]
    v3: v3::Options,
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

fn range(text: &str, default: u32) -> io::Result<RangeInclusive<u32>> {
    if text.is_empty() {
        return Ok(default..=default);
    }
    let (start, end) = text.split_once('-').unwrap_or((text, text));
    let start = start.parse::<u32>().map_err(invalid)?;
    let end = end.parse::<u32>().map_err(invalid)?;
    if start > end {
        return Err(invalid("invalid AmneziaWG magic header range"));
    }
    Ok(start..=end)
}

fn choose_value<T>(range: &RangeInclusive<T>, inclusive: bool) -> T
where
    T: ::rand::distr::uniform::SampleUniform + Copy + PartialOrd,
{
    use ::rand::Rng;

    let (&min, &max) = (range.start(), range.end());
    if min == max {
        min
    } else if inclusive {
        ::rand::rng().random_range(range.clone())
    } else {
        ::rand::rng().random_range(min..max)
    }
}

impl Options {
    pub(super) fn validate_config(&self) -> io::Result<()> {
        self.v3.validate_config()
    }

    pub(super) fn profile(&self) -> io::Result<Profile> {
        let version_three = self.version == 3;
        if !version_three && self.v3.has_settings() {
            return Err(invalid("AmneziaWG v3 settings in a legacy profile"));
        }
        let mut headers = [
            range(&self.h1, 1)?,
            range(&self.h2, 2)?,
            range(&self.h3, 3)?,
            range(&self.h4, 4)?,
        ];
        if !version_three {
            for (index, header) in headers.iter_mut().enumerate() {
                if *header.start() <= u32::from(TRANSPORT) {
                    let default = index as u32 + u32::from(INITIATION);
                    *header = default..=default;
                }
            }
        }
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
            || (!version_three && ordered_sizes.windows(2).any(|pair| pair[0] == pair[1]))
        {
            return Err(invalid("invalid AmneziaWG padding"));
        }
        let junk_minimum = usize::try_from(self.jmin).map_err(invalid)?;
        let junk_maximum = usize::try_from(self.jmax).map_err(invalid)?;
        let junk_count = usize::try_from(self.jc).map_err(invalid)?;
        if junk_minimum > junk_maximum
            || junk_maximum >= MAX_SEGMENT
            || (!version_three
                && junk_count > 0
                && junk_minimum == junk_maximum
                && junk_maximum + 1 == MAX_SEGMENT)
        {
            return Err(invalid("invalid AmneziaWG random junk size"));
        }
        let protocol = if version_three {
            Protocol::V3 {
                profile: self.v3.compile(&padding)?,
                packets: self.handshake_junk.compile_v3()?,
            }
        } else {
            Protocol::Legacy(self.handshake_junk.compile()?)
        };
        Ok(Profile {
            headers,
            padding,
            sizes,
            junk_count,
            junk_size: junk_minimum..=junk_maximum,
            protocol,
        })
    }
}

pub(super) struct Profile {
    headers: [RangeInclusive<u32>; 4],
    padding: [usize; 4],
    sizes: [usize; 4],
    junk_count: usize,
    junk_size: RangeInclusive<usize>,
    protocol: Protocol,
}

enum Protocol {
    Legacy(junk::HandshakeJunk),
    V3 {
        profile: v3::Profile,
        packets: junk::V3Packets,
    },
}

impl Profile {
    pub(super) fn is_v3(&self) -> bool {
        self.v3().is_some()
    }

    pub(super) fn transport_prefix(&self) -> usize {
        self.padding[usize::from(TRANSPORT - INITIATION)]
    }

    pub(super) fn initial_prefix(&self) -> usize {
        // Legacy framing happens at send time. Header protection must
        // always have the validated space for a full random nonce.
        match self.v3() {
            Some(profile) if !profile.protected() => 0,
            _ => self.transport_prefix(),
        }
    }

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

    fn find_v3(&self, data: &[u8], mask: [u8; 4], trailers: bool) -> Option<usize> {
        self.sizes.iter().enumerate().position(|(index, &size)| {
            let valid_size = data.len() == size
                || (data.len() > size
                    && (index == usize::from(TRANSPORT - INITIATION) || trailers));
            valid_size
                && self.headers[index].contains(&v3::unmask_type(
                    data[self.padding[index]..self.padding[index] + 4]
                        .try_into()
                        .unwrap(),
                    mask,
                ))
        })
    }

    fn type_at(&self, data: &[u8], padding: usize) -> Option<usize> {
        let bytes = data.get(padding..padding + 4)?.try_into().ok()?;
        let kind = u32::from_le_bytes(bytes);
        self.headers.iter().position(|range| range.contains(&kind))
    }

    fn v3(&self) -> Option<&v3::Profile> {
        match &self.protocol {
            Protocol::V3 { profile, .. } => Some(profile),
            Protocol::Legacy(_) => None,
        }
    }

    pub(super) fn disables_cookies(&self) -> bool {
        self.v3().is_some_and(|profile| profile.disable_cookies)
    }

    pub(super) fn timers(&self, keepalive: u16) -> Option<timing::Timers> {
        self.v3()
            .and_then(|profile| profile.timings.clone())
            .map(|profile| timing::Timers::new(profile, keepalive))
    }

    pub(super) fn has_timers(&self) -> bool {
        self.v3().is_some_and(|profile| profile.timings.is_some())
    }
}

pub(super) struct Codec {
    profile: Arc<Profile>,
    local_mac1: [u8; 32],
    remote_mac1: [u8; 32],
    cookie: cookie::State,
    udp_window: usize,
    output: Vec<u8>,
}

impl Codec {
    pub(super) fn new(profile: Arc<Profile>, local: &[u8; 32], remote: &[u8; 32]) -> Self {
        Self {
            profile,
            local_mac1: key(b"mac1----", local),
            remote_mac1: key(b"mac1----", remote),
            cookie: cookie::State::new(local, remote),
            udp_window: v3::DEFAULT_UDP_WINDOW,
            output: Vec::new(),
        }
    }

    pub(super) fn receive<'a>(&mut self, frame: &'a mut [u8]) -> Option<&'a [u8]> {
        let mut cipher = self.profile.v3().and_then(|profile| profile.cipher(frame));
        let mask = cipher.as_mut().map(v3::header_mask).unwrap_or_default();
        let index = match self.profile.v3() {
            Some(profile) => self.profile.find_v3(frame, mask, profile.random_trailers)?,
            None => self.profile.find(frame)?,
        };
        let kind = index as u8 + INITIATION;
        let end = if kind == TRANSPORT {
            frame.len()
        } else {
            self.profile.sizes[index]
        };
        let packet = &mut frame[self.profile.padding[index]..end];
        if let Some(mut cipher) = cipher {
            let header = v3::unmask_type(packet[..4].try_into().unwrap(), mask);
            packet[..4].copy_from_slice(&header.to_le_bytes());
            let length = v3::crypt_len(index, packet.len());
            cipher.apply_keystream(&mut packet[4..length]);
        }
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

    pub(super) fn is_v3(&self) -> bool {
        self.profile.is_v3()
    }

    pub(super) fn transport_prefix(&self) -> usize {
        self.profile.transport_prefix()
    }

    pub(super) fn pad_transport(&mut self, packet: &mut Vec<u8>, mtu: usize, prefix: usize) {
        let size = packet.len();
        let padding = self.profile.v3().and_then(|profile| {
            let kind = usize::from(TRANSPORT - INITIATION);
            let wire_size = size + PACKET_SIZES[kind] + prefix;
            self.udp_window = self.udp_window.max(wire_size);
            profile.content_padding(wire_size, self.udp_window)
        });
        packet.resize(
            size + padding.unwrap_or_else(|| alignment_padding(size, mtu)),
            0,
        );
    }

    pub(super) async fn send(
        &mut self,
        transport: &mut DatagramTransport,
        packet: &[u8],
        transport_prefix: usize,
    ) -> io::Result<()> {
        let kind = packet[0];
        let inclusive = self.profile.v3().is_some();
        if kind == INITIATION {
            let templates = match &self.profile.protocol {
                Protocol::Legacy(handler) => handler.generate(self.profile.junk_count).await?,
                Protocol::V3 { packets, .. } => packets.generate().await?,
            };
            for junk in templates {
                transport.send(&junk).await?;
            }
            for _ in 0..self.profile.junk_count {
                let length = choose_value(&self.profile.junk_size, inclusive);
                self.fill_junk(length)?;
                transport.send(&self.output).await?;
            }
        }
        let index = usize::from(kind - INITIATION);
        let padding = if kind == TRANSPORT {
            transport_prefix
        } else {
            self.profile.padding[index]
        };
        let wire_size = padding + packet.len();
        let trailer = if kind == TRANSPORT {
            0
        } else {
            let window = if kind == COOKIE {
                v3::DEFAULT_UDP_WINDOW
            } else {
                self.udp_window
            };
            self.profile
                .v3()
                .and_then(|profile| profile.trailer(wire_size, window))
                .unwrap_or_default()
        };
        if wire_size + trailer > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AmneziaWG packet is too large",
            ));
        }
        self.fill_junk(padding)?;
        self.output.extend_from_slice(packet);
        let packet = &mut self.output[padding..];
        let header = choose_value(&self.profile.headers[index], inclusive);
        packet[..4].copy_from_slice(&header.to_le_bytes());
        match kind {
            INITIATION | RESPONSE => self.cookie.sent_handshake(packet, &self.remote_mac1),
            COOKIE => self.cookie.send_reply(packet)?,
            _ => {}
        }
        if let Some(mut cipher) = self
            .profile
            .v3()
            .and_then(|profile| profile.cipher(&self.output))
        {
            let length = v3::crypt_len(index, wire_size - padding);
            cipher.apply_keystream(&mut self.output[padding..padding + length]);
        }
        if trailer != 0 {
            self.output.resize(wire_size + trailer, 0);
            rand::fill(&mut self.output[wire_size..]).map_err(io::Error::other)?;
        }
        transport.send(&self.output).await?;
        if kind != COOKIE
            && let Protocol::Legacy(handler) = &self.profile.protocol
        {
            handler.count_packet();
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
