use std::{collections::BTreeMap, io, ops::RangeInclusive};

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::body::Bytes;
use rand::{Rng, rngs::ThreadRng};
use serde::Deserialize;
use url::form_urlencoded::Serializer;

use crate::tunnel::statistics::make_id;

use super::{RangeOption, escape_path, invalid};

pub(crate) mod receive;

const BASE62: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const MAX_FIELD_LENGTH: usize = 64 * 1024;
const MIN_SESSION_SPACE: u64 = 1 << 31;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct LayoutOptions {
    x_padding_bytes: RangeOption,
    x_padding_obfs_mode: bool,
    x_padding_key: String,
    x_padding_header: String,
    x_padding_placement: String,
    x_padding_method: String,
    session_placement: String,
    session_key: String,
    session_table: String,
    session_length: RangeOption,
    seq_placement: String,
    seq_key: String,
    uplink_data_placement: String,
    uplink_data_key: String,
    uplink_chunk_size: RangeOption,
}

pub(super) struct Layout {
    padding: Padding,
    sessions: SessionIds,
    session: Metadata,
    sequence: Metadata,
    uplink: Uplink,
}

enum Metadata {
    Path,
    Header(String),
    Query(String),
    Cookie(String),
    Absent,
}

enum PaddingLocation {
    Header(String),
    QueryInHeader { header: String, key: String },
    Query(String),
    Cookie(String),
    Absent,
}

struct Padding {
    length: Option<RangeInclusive<usize>>,
    location: PaddingLocation,
    tokenish: bool,
}

enum SessionIds {
    Hex,
    Uuid,
    Characters {
        alphabet: String,
        length: RangeInclusive<usize>,
    },
}

enum Uplink {
    Body,
    Header {
        key: String,
        chunk: Option<RangeInclusive<usize>>,
    },
    Cookie {
        key: String,
        chunk: Option<RangeInclusive<usize>>,
    },
    Absent,
}

pub(super) struct Fields {
    path: String,
    query: BTreeMap<String, String>,
    pub(super) headers: HeaderMap,
}

impl Layout {
    pub(super) fn new(options: LayoutOptions) -> io::Result<Self> {
        let location = if options.x_padding_obfs_mode {
            match options.x_padding_placement.as_str() {
                "header" => PaddingLocation::Header(options.x_padding_header),
                "queryInHeader" => PaddingLocation::QueryInHeader {
                    header: options.x_padding_header,
                    key: options.x_padding_key,
                },
                "query" => PaddingLocation::Query(options.x_padding_key),
                "cookie" => PaddingLocation::Cookie(options.x_padding_key),
                _ => PaddingLocation::Absent,
            }
        } else {
            PaddingLocation::QueryInHeader {
                header: "Referer".into(),
                key: "x_padding".into(),
            }
        };
        let padding = Padding {
            length: options.x_padding_bytes.parse(100..=1000),
            location,
            tokenish: options.x_padding_obfs_mode && options.x_padding_method == "tokenish",
        };
        let uplink = match options.uplink_data_placement.as_str() {
            "" | "auto" | "body" => Uplink::Body,
            "header" => Uplink::Header {
                key: options.uplink_data_key,
                chunk: chunk_size(options.uplink_chunk_size, 3072..=4096),
            },
            "cookie" => Uplink::Cookie {
                key: options.uplink_data_key,
                chunk: chunk_size(options.uplink_chunk_size, 2048..=3072),
            },
            _ => Uplink::Absent,
        };
        Ok(Self {
            padding,
            sessions: SessionIds::new(options.session_table, options.session_length)?,
            session: Metadata::new(
                options.session_placement,
                options.session_key,
                "X-Session",
                "x_session",
            ),
            sequence: Metadata::new(options.seq_placement, options.seq_key, "X-Seq", "x_seq"),
            uplink,
        })
    }

    pub(super) fn uses_path(&self) -> bool {
        matches!(self.session, Metadata::Path) || matches!(self.sequence, Metadata::Path)
    }

    pub(super) fn session_id(&self) -> io::Result<String> {
        self.sessions.generate()
    }

    pub(super) fn apply(
        &self,
        fields: &mut Fields,
        base_url: &str,
        session: &str,
        sequence: Option<u64>,
    ) -> io::Result<()> {
        self.padding.apply(fields, base_url)?;
        if !session.is_empty() {
            self.session.apply(fields, session)?;
        }
        if let Some(sequence) = sequence {
            self.sequence.apply(fields, &sequence.to_string())?;
        }
        Ok(())
    }

    pub(super) fn packet_body(&self, data: Bytes, fields: &mut Fields) -> io::Result<Bytes> {
        let (key, range, cookie) = match &self.uplink {
            Uplink::Body => return Ok(data),
            Uplink::Header { key, chunk } => (key, chunk, false),
            Uplink::Cookie { key, chunk } => (key, chunk, true),
            Uplink::Absent => return Ok(Bytes::new()),
        };
        let range = range
            .clone()
            .ok_or_else(|| invalid("invalid XHTTP uplink chunk size"))?;
        let encoded = URL_SAFE_NO_PAD.encode(data);
        let mut rng = rand::rng();
        let mut remaining = encoded.as_str();
        let mut index = 0;
        while !remaining.is_empty() {
            let length = rng.random_range(range.clone()).min(remaining.len());
            let (chunk, rest) = remaining.split_at(length);
            if cookie {
                fields.add_cookie(&format!("{key}_{index}"), chunk)?;
            } else {
                fields.set_header(&format!("{key}-{index}"), chunk)?;
            }
            remaining = rest;
            index += 1;
        }
        Ok(Bytes::new())
    }
}

impl Metadata {
    fn new(placement: String, key: String, header_key: &str, other_key: &str) -> Self {
        let key = |default: &str| {
            if key.is_empty() {
                default.into()
            } else {
                key.clone()
            }
        };
        match placement.as_str() {
            "" | "path" => Self::Path,
            "header" => Self::Header(key(header_key)),
            "query" => Self::Query(key(other_key)),
            "cookie" => Self::Cookie(key(other_key)),
            _ => Self::Absent,
        }
    }

    fn apply(&self, fields: &mut Fields, value: &str) -> io::Result<()> {
        match self {
            Self::Path => {
                if !fields.path.ends_with('/') {
                    fields.path.push('/');
                }
                fields.path.push_str(value);
            }
            Self::Header(key) => fields.set_header(key, value)?,
            Self::Query(key) => {
                fields.query.insert(key.clone(), value.into());
            }
            Self::Cookie(key) => fields.add_cookie(key, value)?,
            Self::Absent => {}
        }
        Ok(())
    }
}

impl Padding {
    fn generate(range: RangeInclusive<usize>, tokenish: bool) -> io::Result<String> {
        let mut rng = rand::rng();
        let length = rng.random_range(range);
        if length > MAX_FIELD_LENGTH {
            return Err(invalid("XHTTP padding is too large"));
        }
        Ok(if tokenish && length != 0 {
            token_padding(&mut rng, length)
        } else {
            "X".repeat(length)
        })
    }

    fn apply(&self, fields: &mut Fields, base_url: &str) -> io::Result<()> {
        let range = self
            .length
            .clone()
            .ok_or_else(|| invalid("invalid XHTTP padding"))?;
        let value = Self::generate(range, self.tokenish)?;
        match &self.location {
            PaddingLocation::Header(name) => fields.set_header(name, &value)?,
            PaddingLocation::QueryInHeader { header, key } => {
                fields.set_header(header, &format!("{base_url}?{key}={value}"))?;
            }
            PaddingLocation::Query(key) if !key.is_empty() && !value.is_empty() => {
                fields.query.insert(key.clone(), value);
            }
            PaddingLocation::Cookie(key) if !key.is_empty() && !value.is_empty() => {
                fields.add_cookie(key, &value)?;
            }
            _ => {}
        }
        Ok(())
    }
}

impl SessionIds {
    fn new(table: String, length: RangeOption) -> io::Result<Self> {
        let alphabet = match table.as_str() {
            "" => return Ok(Self::Hex),
            "uuid" => return Ok(Self::Uuid),
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => &BASE62[10..],
            "BASE36" => &BASE62[..36],
            "Base62" => BASE62,
            "HEX" => "0123456789ABCDEF",
            "alphabet" => &BASE62[36..],
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "hex" => "0123456789abcdef",
            "number" => &BASE62[..10],
            alphabet => alphabet,
        };
        let length = length
            .parse(16..=32)
            .ok_or_else(|| invalid("invalid XHTTP session length"))?;
        if *length.start() == 0 || !alphabet.is_ascii() {
            return Err(invalid("invalid XHTTP session alphabet or length"));
        }
        let possibilities = if alphabet.len() == 1 {
            length.end().saturating_sub(*length.start()) >= (MIN_SESSION_SPACE - 1) as usize
        } else if *length.end() >= 31 {
            true
        } else {
            let alphabet_size = alphabet.len() as u64;
            let mut total = 0u64;
            for exponent in length.clone() {
                total = total.saturating_add(alphabet_size.saturating_pow(exponent as u32));
                if total >= MIN_SESSION_SPACE {
                    break;
                }
            }
            total >= MIN_SESSION_SPACE
        };
        if !possibilities {
            return Err(invalid("XHTTP session alphabet or length is too small"));
        }
        Ok(Self::Characters {
            alphabet: alphabet.into(),
            length,
        })
    }

    fn generate(&self) -> io::Result<String> {
        let id = match self {
            Self::Hex => format!("{:032x}", rand::random::<u128>()),
            Self::Uuid => make_id(),
            Self::Characters { alphabet, length } => {
                let mut rng = rand::rng();
                let length = rng.random_range(length.clone());
                if length > MAX_FIELD_LENGTH {
                    return Err(invalid("XHTTP session ID is too long"));
                }
                random_text(&mut rng, length, alphabet.as_bytes())
            }
        };
        Ok(id)
    }
}

impl Fields {
    pub(super) fn new(path: String, headers: HeaderMap) -> Self {
        Self {
            path,
            headers,
            query: BTreeMap::new(),
        }
    }

    fn set_header(&mut self, name: &str, value: &str) -> io::Result<()> {
        self.headers.insert(
            HeaderName::from_bytes(name.as_bytes()).map_err(io::Error::other)?,
            HeaderValue::from_str(value).map_err(io::Error::other)?,
        );
        Ok(())
    }

    fn add_cookie(&mut self, key: &str, value: &str) -> io::Result<()> {
        let mut cookie = Vec::new();
        if let Some(existing) = self.headers.get(header::COOKIE) {
            cookie.extend_from_slice(existing.as_bytes());
            cookie.extend_from_slice(b"; ");
        }
        cookie.extend_from_slice(key.as_bytes());
        cookie.push(b'=');
        cookie.extend_from_slice(value.as_bytes());
        self.headers.insert(
            header::COOKIE,
            HeaderValue::from_bytes(&cookie).map_err(io::Error::other)?,
        );
        Ok(())
    }

    pub(super) fn finish(self) -> (String, HeaderMap) {
        let mut path = escape_path(&self.path);
        if !self.query.is_empty() {
            path.push('?');
            path.push_str(
                &Serializer::new(String::new())
                    .extend_pairs(self.query)
                    .finish(),
            );
        }
        (path, self.headers)
    }
}

fn chunk_size(
    option: RangeOption,
    default: RangeInclusive<usize>,
) -> Option<RangeInclusive<usize>> {
    let size = option.parse(0..=0)?;
    if *size.end() == 0 {
        Some(default)
    } else {
        Some((*size.start()).max(64)..=(*size.end()).max(64))
    }
}

fn random_text(rng: &mut ThreadRng, length: usize, alphabet: &[u8]) -> String {
    (0..length)
        .map(|_| char::from(alphabet[rng.random_range(0..alphabet.len())]))
        .collect()
}

fn token_padding(rng: &mut ThreadRng, length: usize) -> String {
    let mut value = random_text(rng, (length * 5).div_ceil(4), BASE62.as_bytes());
    let mut bits: usize = value.bytes().map(huffman_bits).sum();
    while bits.div_ceil(8) > length {
        bits -= huffman_bits(value.pop().unwrap() as u8);
    }
    while bits.div_ceil(8) < length {
        value.push(if value.ends_with('X') { 'Z' } else { 'X' });
        bits += 8;
    }
    value
}

fn huffman_bits(byte: u8) -> usize {
    // HPACK Huffman code lengths from RFC 7541, Appendix B.
    const LENGTHS: [u8; 256] = [
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30,
        28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5,
        7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22,
        22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23,
        22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22,
        21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26,
        26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20,
        24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27,
        27, 28, 27, 27, 27, 27, 27, 26,
    ];
    usize::from(LENGTHS[usize::from(byte)])
}
