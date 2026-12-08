use std::collections::HashMap;

use tokio_rustls::rustls::{
    Side,
    crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{DirectionalKeys, Version},
};

use super::{LIMIT, tls_host};

#[derive(Default)]
pub(super) struct Initial {
    keys: HashMap<(u32, Vec<u8>), InitialKeys>,
    crypto: Vec<u8>,
    received: Vec<u64>,
    contiguous: usize,
}

struct InitialKeys {
    keys: DirectionalKeys,
    largest: Option<u64>,
}

impl Initial {
    pub fn sniff(&mut self, mut datagram: &[u8]) -> Result<Option<String>, ()> {
        if datagram.is_empty() {
            return Err(());
        }
        let mut first = true;
        while !datagram.is_empty() {
            if datagram[0] & 0xc0 != 0xc0 {
                if first {
                    return Err(());
                }
                break;
            }
            datagram = self.packet(datagram, first)?;
            first = false;
        }
        let hello = &self.crypto[..self.contiguous];
        if hello.first().is_some_and(|&tag| tag != 1) {
            return Err(());
        }
        let Some(size) = hello.get(1..4) else {
            return Ok(None);
        };
        let length =
            usize::from(u16::from_be_bytes([size[1], size[2]])) + (usize::from(size[0]) << 16) + 4;
        if length > LIMIT {
            return Err(());
        }
        let Some(hello) = hello.get(..length) else {
            return Ok(None);
        };
        // The CRYPTO stream carries handshake messages without TLS records.
        // Frame the ClientHello so both sniffers use the same TLS decoder.
        let mut records = Vec::with_capacity(hello.len() + 20);
        for record in hello.chunks(16 * 1024) {
            records.extend_from_slice(&[22, 3, 3]);
            records.extend_from_slice(&(record.len() as u16).to_be_bytes());
            records.extend_from_slice(record);
        }
        tls_host(&records)
    }

    fn packet<'a>(&mut self, packet: &'a [u8], first: bool) -> Result<&'a [u8], ()> {
        let version = u32::from_be_bytes(packet.get(1..5).ok_or(())?.try_into().map_err(|_| ())?);
        let (tls_version, initial, retry) = match version {
            0xff00_001d => (Version::V1Draft, 0, 3),
            1 => (Version::V1, 0, 3),
            0x6b33_43cf => (Version::V2, 1, 0),
            _ => return Err(()),
        };
        let kind = (packet[0] >> 4) & 3;
        if first && kind != initial {
            return Err(());
        }
        if kind == retry {
            return Ok(&[]);
        }
        let mut fields = packet.get(5..).ok_or(())?;
        let destination = connection_id(&mut fields)?;
        connection_id(&mut fields)?;
        if kind == initial {
            let token_length = varint(&mut fields)?;
            take(&mut fields, token_length)?;
        }
        let length = varint(&mut fields)?;
        let number_offset = packet.len() - fields.len();
        let _ = take(&mut fields, length)?;
        if kind == initial {
            let packet = &packet[..number_offset + length];
            let mut buffer = packet.to_vec();
            let keys = self
                .keys
                .entry((version, destination.to_vec()))
                .or_insert_with(|| {
                    let suite = TLS13_AES_128_GCM_SHA256
                        .tls13()
                        .and_then(|suite| suite.quic_suite())
                        .expect("QUIC AES-128-GCM is available");
                    InitialKeys {
                        keys: suite.keys(destination, Side::Server, tls_version).remote,
                        largest: None,
                    }
                });
            let decrypted = keys.decrypt(packet, &mut buffer, number_offset)?;
            self.frames(decrypted)?;
        }
        Ok(fields)
    }

    fn frames(&mut self, mut frames: &[u8]) -> Result<(), ()> {
        while !frames.is_empty() {
            match varint(&mut frames)? {
                0 | 1 => {}
                frame @ (2 | 3) => {
                    varint(&mut frames)?;
                    varint(&mut frames)?;
                    let range_count = varint(&mut frames)?;
                    varint(&mut frames)?;
                    if range_count > frames.len() / 2 {
                        return Err(());
                    }
                    for _ in 0..range_count {
                        varint(&mut frames)?;
                        varint(&mut frames)?;
                    }
                    if frame == 3 {
                        for _ in 0..3 {
                            varint(&mut frames)?;
                        }
                    }
                }
                6 => {
                    let offset = varint(&mut frames)?;
                    let length = varint(&mut frames)?;
                    if offset.checked_add(length).is_none_or(|end| end > LIMIT) {
                        return Err(());
                    }
                    let data = take(&mut frames, length)?;
                    self.insert(offset, data);
                }
                _ => return Err(()),
            }
        }
        Ok(())
    }

    fn insert(&mut self, offset: usize, data: &[u8]) {
        let end = offset + data.len();
        if self.crypto.len() < end {
            self.crypto.resize(end, 0);
            self.received.resize(end.div_ceil(64), 0);
        }
        self.crypto[offset..end].copy_from_slice(data);
        for position in offset..end {
            self.received[position / 64] |= 1 << (position % 64);
        }
        while self.contiguous < self.crypto.len()
            && self.received[self.contiguous / 64] & (1 << (self.contiguous % 64)) != 0
        {
            self.contiguous += 1;
        }
    }
}

impl InitialKeys {
    fn decrypt<'a>(
        &mut self,
        packet: &[u8],
        buffer: &'a mut [u8],
        number_offset: usize,
    ) -> Result<&'a [u8], ()> {
        let sample_start = number_offset + 4;
        let sample = packet
            .get(sample_start..sample_start + self.keys.header.sample_len())
            .ok_or(())?;
        let mut first = buffer[0];
        self.keys
            .header
            .decrypt_in_place(sample, &mut first, &mut buffer[number_offset..sample_start])
            .map_err(|_| ())?;
        buffer[0] = first;
        let number_length = usize::from(first & 3) + 1;
        let header_length = number_offset + number_length;
        let (header, payload) = buffer.split_at_mut(header_length);
        let truncated = header[number_offset..]
            .iter()
            .fold(0u64, |number, &byte| (number << 8) | u64::from(byte));
        let expected = self.largest.map_or(0, |number| number + 1);
        let window = 1 << (number_length * 8);
        let candidate = (expected & !(window - 1)) | truncated;
        let number = if candidate + window / 2 <= expected && candidate + window < (1 << 62) {
            candidate + window
        } else if candidate > expected + window / 2 && candidate >= window {
            candidate - window
        } else {
            candidate
        };
        let plaintext = self
            .keys
            .packet
            .decrypt_in_place(number, header, payload)
            .map_err(|_| ())?;
        self.largest = Some(self.largest.map_or(number, |largest| largest.max(number)));
        Ok(plaintext)
    }
}

fn take<'a>(data: &mut &'a [u8], length: usize) -> Result<&'a [u8], ()> {
    let (head, rest) = data.split_at_checked(length).ok_or(())?;
    *data = rest;
    Ok(head)
}

fn connection_id<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], ()> {
    let length = usize::from(take(data, 1)?[0]);
    if length > 20 {
        return Err(());
    }
    take(data, length)
}

fn varint(data: &mut &[u8]) -> Result<usize, ()> {
    let first = *data.first().ok_or(())?;
    let length = 1 << (first >> 6);
    let encoded = take(data, length)?;
    let value = encoded[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    usize::try_from(value).map_err(|_| ())
}
