use std::{
    io,
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::rand;
use portable_atomic::AtomicU64;
use serde::Deserialize;
use tokio::sync::Mutex;

use super::{MAX_DATAGRAM, integer, invalid, text};

const ALPHANUMERIC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Options {
    #[serde(deserialize_with = "text")]
    i1: String,
    #[serde(deserialize_with = "text")]
    i2: String,
    #[serde(deserialize_with = "text")]
    i3: String,
    #[serde(deserialize_with = "text")]
    i4: String,
    #[serde(deserialize_with = "text")]
    i5: String,
    #[serde(deserialize_with = "text")]
    j1: String,
    #[serde(deserialize_with = "text")]
    j2: String,
    #[serde(deserialize_with = "text")]
    j3: String,
    #[serde(deserialize_with = "integer")]
    itime: i64,
}

impl Options {
    pub(super) fn compile(&self) -> io::Result<HandshakeJunk> {
        Ok(HandshakeJunk {
            special: parse_packets([&self.i1, &self.i2, &self.i3, &self.i4, &self.i5])?,
            controlled: parse_packets([&self.j1, &self.j2, &self.j3])?,
            interval: Duration::from_secs(self.itime.max(0) as u64),
            last_special: Mutex::new(None),
            counter: AtomicU64::new(0),
        })
    }

    pub(super) fn compile_v3(&self) -> io::Result<V3Packets> {
        if self.itime != 0
            || [&self.j1, &self.j2, &self.j3]
                .iter()
                .any(|spec| !spec.is_empty())
        {
            return Err(invalid(
                "AmneziaWG v3 does not accept legacy j1–j3 or itime",
            ));
        }
        [&self.i1, &self.i2, &self.i3, &self.i4, &self.i5]
            .into_iter()
            .filter_map(|value| Packet::parse_v3(value).transpose())
            .collect::<io::Result<Vec<_>>>()
            .map(V3Packets)
    }
}

pub(super) struct V3Packets(Vec<Packet>);

impl V3Packets {
    pub(super) async fn generate(&self) -> io::Result<Vec<Vec<u8>>> {
        let counter = AtomicU64::new(0);
        let mut output = Vec::with_capacity(self.0.len());
        for packet in &self.0 {
            output.push(packet.generate(&counter).await?);
        }
        Ok(output)
    }
}

pub(super) struct HandshakeJunk {
    special: Vec<Packet>,
    controlled: Vec<Packet>,
    interval: Duration,
    last_special: Mutex<Option<Instant>>,
    counter: AtomicU64,
}

impl HandshakeJunk {
    pub(super) async fn generate(&self, random_count: usize) -> io::Result<Vec<Vec<u8>>> {
        if self.special.is_empty() && self.controlled.is_empty() {
            return Ok(Vec::new());
        }
        let mut last_special = self.last_special.lock().await;
        let special = !self.special.is_empty()
            && last_special.is_none_or(|last| last.elapsed() >= self.interval);
        let packets = if special {
            &self.special
        } else {
            &self.controlled
        };
        let mut output = Vec::with_capacity(packets.len());
        for packet in packets {
            output.push(packet.generate(&self.counter).await?);
            self.counter.fetch_sub(1, Ordering::Relaxed);
        }
        if !packets.is_empty() {
            self.counter
                .fetch_add(random_count as u64, Ordering::Relaxed);
        }
        if special {
            *last_special = Some(Instant::now());
        }
        Ok(output)
    }

    pub(super) fn count_packet(&self) {
        self.counter.fetch_add(1, Ordering::Relaxed);
    }
}

fn parse_packets<const N: usize>(values: [&String; N]) -> io::Result<Vec<Packet>> {
    let count = values.iter().filter(|value| !value.is_empty()).count();
    values
        .into_iter()
        .take(count)
        .map(|value| {
            if value.is_empty() {
                return Err(invalid("AmneziaWG junk packet indices must be consecutive"));
            }
            Packet::parse(value)
        })
        .collect()
}

struct Packet {
    parts: Vec<Tag>,
    size: usize,
}

impl Packet {
    fn parse(text: &str) -> io::Result<Self> {
        let mut parts = Vec::new();
        let mut size = 0;
        let mut has_counter = false;
        let mut has_timestamp = false;
        for fragment in text.split('<').skip(1) {
            let (tag, _) = fragment
                .split_once('>')
                .filter(|(_, trailing)| !trailing.contains('>'))
                .ok_or_else(|| invalid("invalid AmneziaWG junk packet tag"))?;
            let (name, arg) = tag
                .split_once(|c: char| c.is_ascii_whitespace())
                .unwrap_or((tag, ""));
            let arg = arg.trim();
            let part = match name {
                "b" => Tag::Bytes(decode_bytes(arg)?),
                "c" if arg.is_empty() && !has_counter => {
                    has_counter = true;
                    Tag::Counter
                }
                "t" if arg.is_empty() && !has_timestamp => {
                    has_timestamp = true;
                    Tag::Timestamp
                }
                "r" | "rc" | "rd" => {
                    let length = arg.parse::<usize>().map_err(invalid)?;
                    if length > 1000 {
                        return Err(invalid("AmneziaWG random field exceeds 1000 bytes"));
                    }
                    let alphabet: &[u8] = match name {
                        "rc" => ALPHANUMERIC,
                        "rd" => DIGITS,
                        _ => b"",
                    };
                    Tag::Random { length, alphabet }
                }
                "wt" => {
                    let millis = arg.parse::<i64>().map_err(invalid)?;
                    if millis > 5000 {
                        return Err(invalid("AmneziaWG junk delay exceeds 5000 milliseconds"));
                    }
                    Tag::Wait(Duration::from_millis(millis.max(0) as u64))
                }
                _ => return Err(invalid("invalid AmneziaWG junk packet tag")),
            };
            size += part.size();
            if size > MAX_DATAGRAM {
                return Err(invalid(
                    "AmneziaWG junk packet exceeds the UDP datagram size",
                ));
            }
            parts.push(part);
        }
        if parts.is_empty() {
            return Err(invalid("AmneziaWG junk packet is missing tags"));
        }
        Ok(Self { parts, size })
    }

    fn parse_v3(mut text: &str) -> io::Result<Option<Self>> {
        let mut parts = Vec::new();
        let mut size: usize = 0;
        while let Some((_, remainder)) = text.split_once('<') {
            let (tag, rest) = remainder
                .split_once('>')
                .ok_or_else(|| invalid("unterminated AmneziaWG v3 junk packet tag"))?;
            let mut words = tag.split_whitespace();
            let name = words.next().unwrap_or_default();
            let value = words.next().unwrap_or_default();
            let part = match name {
                "b" => Tag::Bytes(decode_hex(
                    value.strip_prefix("0x").unwrap_or(value),
                    false,
                )?),
                "t" => Tag::ShortTimestamp,
                "r" | "rc" | "rd" => {
                    let length = value.parse().map_err(invalid)?;
                    let alphabet: &[u8] = match name {
                        "rc" => LETTERS,
                        "rd" => DIGITS,
                        _ => b"",
                    };
                    Tag::Random { length, alphabet }
                }
                "d" | "ds" => Tag::Zero(0),
                "dz" => Tag::Zero(value.parse().map_err(invalid)?),
                _ => return Err(invalid("invalid AmneziaWG v3 junk packet tag")),
            };
            size = size.saturating_add(part.size());
            if size > MAX_DATAGRAM {
                return Err(invalid(
                    "AmneziaWG v3 junk packet exceeds the UDP datagram size",
                ));
            }
            parts.push(part);
            text = rest;
        }
        Ok((!parts.is_empty()).then_some(Self { parts, size }))
    }

    async fn generate(&self, counter: &AtomicU64) -> io::Result<Vec<u8>> {
        let mut output = Vec::with_capacity(self.size);
        for part in &self.parts {
            match part {
                Tag::Bytes(bytes) => output.extend_from_slice(bytes),
                Tag::Counter => {
                    output.extend_from_slice(&counter.load(Ordering::Relaxed).to_be_bytes())
                }
                Tag::Timestamp | Tag::ShortTimestamp => {
                    let seconds = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_err(io::Error::other)?
                        .as_secs();
                    let encoded = seconds.to_be_bytes();
                    output.extend_from_slice(&encoded[encoded.len() - part.size()..]);
                }
                Tag::Random { length, alphabet } => {
                    let start = output.len();
                    output.resize(start + length, 0);
                    let bytes = &mut output[start..];
                    rand::fill(bytes).map_err(io::Error::other)?;
                    if !alphabet.is_empty() {
                        for byte in bytes {
                            *byte = alphabet[usize::from(*byte) % alphabet.len()];
                        }
                    }
                }
                Tag::Wait(duration) if !duration.is_zero() => tokio::time::sleep(*duration).await,
                Tag::Wait(_) => {}
                Tag::Zero(length) => output.resize(output.len() + length, 0),
            }
        }
        Ok(output)
    }
}

enum Tag {
    Bytes(Vec<u8>),
    Counter,
    Timestamp,
    ShortTimestamp,
    Random {
        length: usize,
        alphabet: &'static [u8],
    },
    Wait(Duration),
    Zero(usize),
}

impl Tag {
    fn size(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Counter | Self::Timestamp => 8,
            Self::ShortTimestamp => 4,
            Self::Random { length, .. } | Self::Zero(length) => *length,
            Self::Wait(_) => 0,
        }
    }
}

fn decode_bytes(value: &str) -> io::Result<Vec<u8>> {
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| invalid("invalid AmneziaWG junk packet hex"))?;
    decode_hex(hex, true)
}

fn decode_hex(hex: &str, legacy: bool) -> io::Result<Vec<u8>> {
    if !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        || (!legacy && (hex.is_empty() || !hex.len().is_multiple_of(2)))
    {
        return Err(invalid("invalid AmneziaWG junk packet hex"));
    }
    let padded;
    let hex = if hex.len().is_multiple_of(2) {
        hex
    } else {
        padded = format!("0{hex}");
        &padded
    };
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).map_err(invalid))
        .collect()
}
