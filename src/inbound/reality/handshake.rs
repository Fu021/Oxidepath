use std::io;

use axum::body::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
const MAX_HANDSHAKE_SIZE: usize = 64 * 1024;
const HANDSHAKE_RECORD: u8 = 22;
const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;

pub(super) struct Greeting {
    pub(super) wire: Bytes,
    pub(super) handshake: Option<Vec<u8>>,
}

pub(super) async fn read_greeting(
    stream: &mut (impl AsyncRead + Unpin),
    message_type: u8,
) -> io::Result<Greeting> {
    let mut wire = Vec::new();
    let mut handshake = Vec::new();
    let mut expected = None;
    while handshake.len() < MAX_HANDSHAKE_SIZE {
        let mut header = [0; 5];
        stream.read_exact(&mut header).await?;
        wire.extend_from_slice(&header);
        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] != HANDSHAKE_RECORD
            || header[1] != 3
            || length == 0
            || length > MAX_PLAINTEXT_RECORD
        {
            break;
        }
        let offset = wire.len();
        wire.resize(offset + length, 0);
        stream.read_exact(&mut wire[offset..]).await?;
        handshake.extend_from_slice(&wire[offset..]);
        if handshake.len() >= 4 && expected.is_none() {
            if handshake[0] != message_type {
                break;
            }
            let length =
                u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize + 4;
            if length > MAX_HANDSHAKE_SIZE {
                break;
            }
            expected = Some(length);
        }
        if let Some(length) = expected
            && handshake.len() >= length
        {
            handshake.truncate(length);
            return Ok(Greeting {
                wire: Bytes::from(wire),
                handshake: Some(handshake),
            });
        }
    }
    Ok(Greeting {
        wire: Bytes::from(wire),
        handshake: None,
    })
}

pub(super) struct Client<'a> {
    pub(super) random: [u8; 32],
    pub(super) session_id: [u8; 32],
    pub(super) server_name: &'a str,
    pub(super) x25519_share: &'a [u8],
}

impl<'a> Client<'a> {
    pub(super) fn parse(mut input: &'a [u8]) -> Option<Self> {
        take(&mut input, 6)?;
        let random = take(&mut input, 32)?.try_into().ok()?;
        let session_id = list8(&mut input)?.try_into().ok()?;
        list16(&mut input)?;
        list8(&mut input)?;
        let mut extensions = list16(&mut input)?;
        let mut tls13 = false;
        let mut server_name = None;
        let mut hybrid = None;
        let mut x25519 = None;
        while !extensions.is_empty() {
            let kind = read16(&mut extensions)?;
            let mut data = list16(&mut extensions)?;
            match kind {
                0 => {
                    let mut names = list16(&mut data)?;
                    while !names.is_empty() {
                        let [name_type] = take(&mut names, 1)? else {
                            unreachable!()
                        };
                        let name = list16(&mut names)?;
                        if *name_type == 0 {
                            server_name = std::str::from_utf8(name).ok();
                            break;
                        }
                    }
                }
                43 => {
                    tls13 = list8(&mut data)?
                        .chunks_exact(2)
                        .any(|version| version == [3, 4]);
                }
                51 => {
                    let mut key_shares = list16(&mut data)?;
                    while !key_shares.is_empty() {
                        let group = read16(&mut key_shares)?;
                        let share = list16(&mut key_shares)?;
                        match (group, share.len()) {
                            (X25519, 32) => x25519 = Some(share),
                            (X25519_MLKEM768, 1216) => hybrid = Some(&share[1184..]),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if !tls13 {
            return None;
        }
        Some(Self {
            random,
            session_id,
            server_name: server_name?,
            x25519_share: x25519.or(hybrid)?,
        })
    }
}

pub(super) struct Server {
    pub(super) cipher: u16,
    pub(super) group: u16,
}

impl Server {
    pub(super) fn parse(mut input: &[u8]) -> Option<Self> {
        take(&mut input, 4)?;
        if take(&mut input, 2)? != [3, 3] {
            return None;
        }
        take(&mut input, 32)?;
        list8(&mut input)?;
        let cipher = read16(&mut input)?;
        take(&mut input, 1)?;
        let mut extensions = list16(&mut input)?;
        let mut tls13 = false;
        let mut group = None;
        while !extensions.is_empty() {
            let kind = read16(&mut extensions)?;
            let mut data = list16(&mut extensions)?;
            match kind {
                43 => tls13 = data == [3, 4],
                51 => {
                    let name = read16(&mut data)?;
                    let size = list16(&mut data)?.len();
                    if matches!((name, size), (X25519, 32) | (X25519_MLKEM768, 1120)) {
                        group = Some(name);
                    }
                }
                _ => {}
            }
        }
        if !tls13 {
            return None;
        }
        Some(Self {
            cipher,
            group: group?,
        })
    }
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (field, remainder) = input.split_at_checked(length)?;
    *input = remainder;
    Some(field)
}

fn list8<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = *take(input, 1)?.first()?;
    take(input, usize::from(length))
}

fn read16(input: &mut &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(take(input, 2)?.try_into().ok()?))
}

fn list16<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = read16(input)?;
    take(input, usize::from(length))
}
