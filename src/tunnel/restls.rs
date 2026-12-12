//! ResTLS uses the upstream TLS handshake for authentication. Its application
//! records authenticate the inner protocol but do not encrypt the payload.
mod client;
pub(crate) use client::{Client, GROUPS};
mod records;
mod server;
pub(crate) use server::{Handshake, accept};

use std::{io, sync::Arc};

use subtle::ConstantTimeEq;

type Key = [u8; 32];
const DEFAULT_SCRIPT: &str = "250?100<1,350~100<1,600~100,300~200,300~100";
const BAD: io::ErrorKind = io::ErrorKind::InvalidData;
const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;

pub(crate) struct Config {
    key: Key,
    script: Vec<Line>,
    minimum: usize,
}

struct Line {
    base: usize,
    range: usize,
    response: Option<u8>,
}

impl Line {
    fn target(&self) -> usize {
        self.base + rand::random_range(0..self.range.max(1))
    }

    fn parse(mut input: &str) -> io::Result<Self> {
        fn number(input: &mut &str) -> io::Result<usize> {
            let digits = input.bytes().take_while(u8::is_ascii_digit).count();
            let (value, rest) = input.split_at(digits);
            *input = rest;
            if value.is_empty() {
                return Ok(0);
            }
            value
                .parse()
                .ok()
                .filter(|&n| n <= 32767)
                .ok_or_else(|| BAD.into())
        }
        let mut line = Self {
            base: number(&mut input)?,
            range: 0,
            response: None,
        };
        if let Some(kind @ (b'~' | b'?')) = input.bytes().next() {
            input = &input[1..];
            line.range = number(&mut input)?;
            if line.base + line.range > 32768 {
                return Err(BAD.into());
            }
            if kind == b'?' {
                line.base = line.target();
                line.range = 0;
            }
        }
        if let Some(rest) = input.strip_prefix('<') {
            input = rest;
            let count = number(&mut input)?;
            if count >= 255 {
                return Err(BAD.into());
            }
            line.response = Some(count as u8);
        }
        if !input.is_empty() {
            return Err(BAD.into());
        }
        Ok(line)
    }
}

impl Config {
    pub(crate) fn new(password: &str, script: &str, minimum: i64) -> io::Result<Arc<Self>> {
        let script = if script.is_empty() {
            DEFAULT_SCRIPT
        } else {
            script
        };
        let script = script
            .replace(' ', "")
            .split(',')
            .filter(|s| !s.is_empty())
            .map(Line::parse)
            .collect::<io::Result<_>>()?;
        let minimum = if minimum <= 0 {
            15
        } else {
            minimum.min(16384) as usize
        };
        Ok(Arc::new(Self {
            key: blake3::derive_key("restls-traffic-key", password.as_bytes()),
            script,
            minimum,
        }))
    }
}

fn take<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = s.split_at_checked(n)?;
    *s = tail;
    Some(head)
}

fn vector<'a>(s: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let len = take(s, width)?
        .iter()
        .fold(0usize, |size, &b| size * 256 + usize::from(b));
    take(s, len)
}

struct Hello<'a> {
    session: &'a [u8],
    ticket: &'a [u8],
    shares: &'a [u8],
    identities: &'a [u8],
}

impl<'a> Hello<'a> {
    // Starts at the handshake message header, without the TLS record header.
    fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.first() != Some(&1) {
            return None;
        }
        let mut body = raw.get(38..)?;
        let session = vector(&mut body, 1)?;
        vector(&mut body, 2)?;
        vector(&mut body, 1)?;
        let mut extensions = vector(&mut body, 2)?;
        let mut hello = Self {
            session,
            ticket: &[],
            shares: &[],
            identities: &[],
        };
        while !extensions.is_empty() {
            let id = take(&mut extensions, 2)?;
            let mut ext = vector(&mut extensions, 2)?;
            match id {
                [0, 35] => hello.ticket = ext,
                [0, 51] => hello.shares = vector(&mut ext, 2)?,
                [0, 41] => hello.identities = vector(&mut ext, 2)?,
                _ => {}
            }
        }
        Some(hello)
    }

    fn proof(&self, key: &Key) -> Option<blake3::Hash> {
        let mut hash = blake3::Hasher::new_keyed(key);
        let mut shares = self.shares;
        while !shares.is_empty() {
            hash.update(take(&mut shares, 2)?);
            hash.update(vector(&mut shares, 2)?);
        }
        let mut ids = self.identities;
        while !ids.is_empty() {
            hash.update(vector(&mut ids, 2)?);
            take(&mut ids, 4)?;
        }
        Some(hash.finalize())
    }

    fn verified(&self, key: &Key) -> bool {
        self.session.len() == 32
            && self
                .proof(key)
                .is_some_and(|hash| bool::from(hash.as_bytes()[..16].ct_eq(&self.session[..16])))
    }
}

struct Negotiated {
    random: Key,
    tls13: bool,
    gcm: bool,
    explicit: bool,
    finished: Vec<u8>,
}

impl Negotiated {
    fn parse(frame: &[u8]) -> Option<Self> {
        if frame.first() != Some(&22) || frame.get(5) != Some(&2) {
            return None;
        }
        let random = frame.get(11..43)?.try_into().ok()?;
        if random == super::shadowtls::v3::HELLO_RETRY_RANDOM {
            return None;
        }
        let start = 44 + usize::from(*frame.get(43)?);
        let suite = u16::from_be_bytes(frame.get(start..start + 2)?.try_into().ok()?);
        let tls13 = super::shadowtls::server::tls13(frame)?;
        let gcm = matches!(suite, 0xc02b | 0xc02c | 0xc02f | 0xc030);
        Some(Self {
            random,
            tls13,
            gcm,
            explicit: false,
            finished: Vec::new(),
        })
    }

    fn mask(&mut self, key: &Key, frame: &mut [u8]) -> io::Result<()> {
        self.explicit = self.gcm && frame.get(5..13) == Some(&[0; 8]);
        let offset = if self.explicit { 13 } else { 5 };
        let tag = blake3::keyed_hash(key, &self.random);
        for (byte, mask) in frame
            .get_mut(offset..offset + 16)
            .ok_or(BAD)?
            .iter_mut()
            .zip(tag.as_bytes())
        {
            *byte ^= mask;
        }
        Ok(())
    }
}
