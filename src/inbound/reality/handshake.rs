use std::io;

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    select,
};
use tokio_util::bytes::{Buf, Bytes, BytesMut};

const MAX_PLAINTEXT_RECORD: usize = 16 * 1024;
const MAX_HANDSHAKE_SIZE: usize = 64 * 1024;
const CHANGE_CIPHER_SPEC: u8 = 20;
const CLIENT_HELLO: u8 = 1;
const HANDSHAKE_RECORD: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;

/// What arrived before either a whole ClientHello or a reason to stop waiting for one.
pub(super) struct Greeting {
    pub(super) wire: Bytes,
    pub(super) handshake: Option<Vec<u8>>,
    /// Sent by a site which did not wait for the ClientHello.
    pub(super) received: Bytes,
}

/// Mirrors the client to the site while reading the ClientHello. Only the site decides how long
/// an unfinished one may take, so a probe sees the timeouts of the site.
pub(super) async fn read_greeting(
    client: &mut (impl AsyncRead + Unpin),
    site: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<Greeting> {
    let mut wire = BytesMut::new();
    let mut received = BytesMut::new();
    let mut hello = Hello::default();
    let handshake = loop {
        wire.reserve(2048);
        let start = wire.len();
        let size = select! {
            size = client.read_buf(&mut wire) => size?,
            size = site.read_buf(&mut received) => {
                if size? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                break None;
            }
        };
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        site.write_all(&wire[start..]).await?;
        site.flush().await?;
        match hello.advance(&wire) {
            Progress::Partial => {}
            Progress::Invalid => break None,
            Progress::Complete => break Some(hello.message),
        }
    };
    Ok(Greeting {
        wire: wire.freeze(),
        handshake,
        received: received.freeze(),
    })
}

enum Progress {
    Partial,
    Invalid,
    Complete,
}

/// A ClientHello collected from one or more records.
#[derive(Default)]
struct Hello {
    /// The part of the wire which is already in the message.
    parsed: usize,
    message: Vec<u8>,
}

impl Hello {
    fn advance(&mut self, wire: &[u8]) -> Progress {
        while let Some((header, body)) = wire[self.parsed..].split_first_chunk::<5>() {
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if header[0] != HANDSHAKE_RECORD
                || header[1] != 3
                || length == 0
                || length > MAX_PLAINTEXT_RECORD
            {
                return Progress::Invalid;
            }
            let Some(body) = body.get(..length) else {
                break;
            };
            self.message.extend_from_slice(body);
            self.parsed += header.len() + length;
            let Some(&[kind, high, middle, low]) = self.message.first_chunk::<4>() else {
                continue;
            };
            let length = u32::from_be_bytes([0, high, middle, low]) as usize + 4;
            if kind != CLIENT_HELLO || length > MAX_HANDSHAKE_SIZE {
                return Progress::Invalid;
            }
            if self.message.len() >= length {
                self.message.truncate(length);
                return Progress::Complete;
            }
        }
        Progress::Partial
    }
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

/// The handshake of the cover up to the point where it waits for the client.
pub(super) enum Cover {
    Handshake {
        hello: Server,
        /// Sizes of the records after ChangeCipherSpec: EncryptedExtensions, Certificate,
        /// CertificateVerify, Finished and a ticket. All of them are zero after the first if it
        /// holds the whole flight.
        records: [usize; 5],
        /// The part of the last record which has not arrived.
        missing: usize,
    },
    /// The cover did not accept TLS 1.3 with X25519, so the client should see what it sent.
    Other(Bytes),
}

/// Follows the records of the cover as REALITY does.
pub(super) async fn read_cover(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Cover> {
    const LIMIT: usize = 16 * 1024;
    const TICKET: usize = 6;
    let mut received = BytesMut::new();
    let mut sizes = [0; 7];
    let mut hello = None;
    let mut size = 0;
    'read: loop {
        received.reserve(LIMIT);
        if stream.read_buf(&mut received).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if received.len() > LIMIT {
            break;
        }
        while let Some(index) = sizes.iter().position(|size| *size == 0) {
            if index == TICKET && received.is_empty() {
                break;
            }
            if size == 0 && received.len() > 5 {
                let expected = match index {
                    0 => received[0] == HANDSHAKE_RECORD && received[5] == 2,
                    1 => received[0] == CHANGE_CIPHER_SPEC && received[5] == 1,
                    _ => received[0] == APPLICATION_DATA,
                };
                if received[1..3] != [3, 3] || !expected {
                    break 'read;
                }
                size = 5 + usize::from(u16::from_be_bytes([received[3], received[4]]));
            }
            if size > LIMIT || (index == 1 && size > 0 && size != 6) {
                break 'read;
            }
            // Only the size matters for a flight in one record and for a ticket.
            if (index == 2 && size > 512) || (index == TICKET && size > 0) {
                sizes[index] = size;
                break;
            }
            if size == 0 || received.len() < size {
                continue 'read;
            }
            if index == 0 {
                hello = Server::parse(&received[5..size]);
                if hello.is_none() {
                    break 'read;
                }
            }
            received.advance(size);
            sizes[index] = size;
            size = 0;
        }
        let [_, _, records @ ..] = sizes;
        return Ok(Cover::Handshake {
            hello: hello.expect("the first record is a ServerHello"),
            records,
            missing: size.saturating_sub(received.len()),
        });
    }
    match hello {
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected handshake of the REALITY cover",
        )),
        None => Ok(Cover::Other(received.freeze())),
    }
}

pub(super) struct Server {
    pub(super) random: [u8; 32],
    pub(super) cipher: u16,
    pub(super) group: u16,
}

impl Server {
    pub(super) fn parse(mut input: &[u8]) -> Option<Self> {
        take(&mut input, 4)?;
        if take(&mut input, 2)? != [3, 3] {
            return None;
        }
        let random = take(&mut input, 32)?.try_into().ok()?;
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
            random,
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
