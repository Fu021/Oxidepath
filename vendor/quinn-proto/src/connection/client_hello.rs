//! Cuts the ClientHello into CRYPTO frames as quic-go does
//!
//! The server name is cut in half and its second half sent last, so that no part of an Initial
//! packet has it in one piece. The same goes for the type of an ECH extension.

use std::ops::Range;

use bytes::Bytes;

use crate::frame::Crypto;

const SERVER_NAME: u16 = 0;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Splits a message at the start of the Initial CRYPTO stream into frames, in sending order
pub(super) fn split(message: Bytes) -> Vec<Crypto> {
    let cuts = cuts(&message).unwrap_or_default();
    let mut pieces = Vec::with_capacity(2 * cuts.len() + 1);
    let mut start = 0;
    for cut in &cuts {
        pieces.push(start..cut.start);
        start = cut.end;
    }
    pieces.push(start..message.len());
    pieces.extend(cuts);
    pieces
        .into_iter()
        .filter(|piece| !piece.is_empty())
        .map(|piece| Crypto {
            offset: piece.start as u64,
            data: message.slice(piece),
        })
        .collect()
}

fn cuts(message: &[u8]) -> Option<Vec<Range<usize>>> {
    // Message header, version and random
    let mut position = 4 + 2 + 32;
    position += 1 + usize::from(*message.get(position)?); // session ID
    position += 2 + number(message, position)?; // cipher suites
    position += 1 + usize::from(*message.get(position)?); // compression methods
    position += 2;

    let mut cuts = Vec::new();
    while position < message.len() {
        let kind = number(message, position)? as u16;
        let length = number(message, position + 2)?;
        let content = position + 4;
        match kind {
            SERVER_NAME => {
                // The list has a length, its only entry a type and another length.
                let name = number(message, content + 3)?;
                let start = content + 5;
                cuts.push(start + name / 2..start + name);
            }
            ENCRYPTED_CLIENT_HELLO => {
                let start = position + 1;
                cuts.push(start..message.len().min(start + 16));
            }
            _ => {}
        }
        position = content + length;
    }
    (position == message.len()).then_some(cuts)
}

fn number(message: &[u8], position: usize) -> Option<usize> {
    let bytes = message.get(position..position + 2)?;
    Some(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(extensions: &[(u16, &[u8])]) -> Bytes {
        let mut body = Vec::new();
        for (kind, content) in extensions {
            body.extend(kind.to_be_bytes());
            body.extend((content.len() as u16).to_be_bytes());
            body.extend_from_slice(content);
        }
        let mut message = vec![0; 4 + 2 + 32];
        message.push(0);
        message.extend([0, 2, 0x13, 0x01, 1, 0]);
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        message.into()
    }

    fn check(message: Bytes, pieces: usize) -> Vec<Crypto> {
        let frames = split(message.clone());
        assert_eq!(frames.len(), pieces);
        let mut whole = vec![0; message.len()];
        for frame in &frames {
            let start = frame.offset as usize;
            whole[start..start + frame.data.len()].copy_from_slice(&frame.data);
        }
        assert_eq!(whole, message);
        frames
    }

    #[test]
    fn server_name_is_cut_in_half() {
        let name = b"\x00\x0e\x00\x00\x0bexample.com";
        let frames = check(hello(&[(0, name), (16, b"other")]), 3);
        assert_eq!(frames[2].data, b"le.com"[..]);
    }

    #[test]
    fn ech_type_is_cut() {
        let name = b"\x00\x0e\x00\x00\x0bexample.com";
        let frames = check(hello(&[(0, name), (0xfe0d, &[7; 40])]), 5);
        assert_eq!(frames[4].data[0], 0x0d);
        assert_eq!(frames[4].data.len(), 16);
    }

    #[test]
    fn other_messages_stay_whole() {
        check(hello(&[(16, b"other")]), 1);
        check(Bytes::from_static(b"\x02\x00\x00\x03abc"), 1);
    }
}
