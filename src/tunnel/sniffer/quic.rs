use tokio_rustls::rustls::{
    Side,
    crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    quic::{DirectionalKeys, Version},
};

use super::{
    LIMIT, Verdict,
    tls::{client_hello, hello_size},
};

/// 一条连接的 Initial 包解密与 ClientHello 重组。
#[derive(Default)]
pub(super) struct Initial {
    /// 首个包的版本用于整条连接。
    version: Option<Kind>,
    /// Retry 会更换推导密钥的 DCID，最多保留两套。
    keys: Vec<InitialKeys>,
    crypto: Vec<u8>,
    received: Vec<u64>,
    contiguous: usize,
}

/// 各版本的包类型编号不同。
#[derive(Clone, Copy)]
struct Kind {
    tls: Version,
    initial: u8,
    retry: u8,
}

struct InitialKeys {
    destination: Vec<u8>,
    keys: DirectionalKeys,
    largest: Option<u64>,
}

enum Failure {
    /// 认证失败的包可能已损坏或属于别的密钥，忽略后继续。
    Unauthenticated,
    Invalid,
}

impl Initial {
    /// 返回 `Ok(None)` 表示还需更多数据，出错表示放弃探测。
    pub fn sniff(&mut self, mut datagram: &[u8]) -> Result<Option<String>, ()> {
        let mut first = true;
        while !datagram.is_empty() {
            datagram = self.packet(datagram, first)?;
            first = false;
        }
        let hello = &self.crypto[..self.contiguous];
        if hello.is_empty() {
            return Ok(None);
        }
        if let Some(header) = hello.first_chunk()
            && hello_size(header).is_none_or(|size| size > LIMIT)
        {
            return Err(());
        }
        match client_hello(hello) {
            Verdict::Host(host) => Ok(Some(host).filter(|host| !host.is_empty())),
            Verdict::Need(length) if length <= LIMIT => Ok(None),
            _ => Err(()),
        }
    }

    /// 处理数据报中的一个包，返回其后的数据。
    fn packet<'a>(&mut self, packet: &'a [u8], first: bool) -> Result<&'a [u8], ()> {
        if packet[0] & 0x80 == 0 {
            // 短包头没有长度字段，跟在长包头之后时占满余下的数据报。
            return if first { Err(()) } else { Ok(&[]) };
        }
        if packet[0] & 0x40 == 0 {
            return Err(());
        }
        let mut fields = &packet[1..];
        let version = take(&mut fields, 4)?;
        let version = match self.version {
            Some(version) => version,
            None => *self.version.insert(match version {
                [0xff, 0, 0, 0x1d] => Kind::new(Version::V1Draft, 0, 3),
                [0, 0, 0, 1] => Kind::new(Version::V1, 0, 3),
                [0x6b, 0x33, 0x43, 0xcf] => Kind::new(Version::V2, 1, 0),
                _ => return Err(()),
            }),
        };
        let destination = connection_id(&mut fields)?;
        if destination.is_empty() {
            return Err(());
        }
        connection_id(&mut fields)?;
        let kind = (packet[0] >> 4) & 3;
        if kind == version.retry {
            return Ok(&[]);
        }
        if kind == version.initial {
            let token = varint(&mut fields)?;
            take(&mut fields, token)?;
        }
        let length = varint(&mut fields)?;
        let number_offset = packet.len() - fields.len();
        take(&mut fields, length)?;
        if kind == version.initial {
            let packet = &packet[..number_offset + length];
            match self.decrypt(packet, number_offset, destination, version.tls) {
                Ok(plaintext) => self.frames(&plaintext)?,
                Err(Failure::Unauthenticated) => {}
                Err(Failure::Invalid) => return Err(()),
            }
        }
        Ok(fields)
    }

    /// 先试已有密钥，都不行且 DCID 没见过时再推导新的一套，认证通过才保留。
    fn decrypt(
        &mut self,
        packet: &[u8],
        number_offset: usize,
        destination: &[u8],
        version: Version,
    ) -> Result<Vec<u8>, Failure> {
        if self.keys.is_empty() {
            self.keys.push(InitialKeys::new(destination, version, None));
        }
        for keys in &mut self.keys {
            match keys.decrypt(packet, number_offset) {
                Err(Failure::Unauthenticated) => {}
                result => return result,
            }
        }
        if self.keys.iter().any(|keys| keys.destination == destination) {
            return Err(Failure::Unauthenticated);
        }
        // Retry 不重置包号。
        let largest = self.keys.iter().filter_map(|keys| keys.largest).max();
        let mut keys = InitialKeys::new(destination, version, largest);
        let plaintext = keys.decrypt(packet, number_offset)?;
        self.keys.truncate(1);
        self.keys.push(keys);
        Ok(plaintext)
    }

    fn frames(&mut self, mut frames: &[u8]) -> Result<(), ()> {
        while let Some((&kind, rest)) = frames.split_first() {
            frames = rest;
            match kind {
                0 | 1 => {}
                2 | 3 => {
                    varint(&mut frames)?;
                    varint(&mut frames)?;
                    let ranges = varint(&mut frames)?;
                    varint(&mut frames)?;
                    // 数据用完时出错，循环次数不超过帧长。
                    for _ in 0..ranges {
                        varint(&mut frames)?;
                        varint(&mut frames)?;
                    }
                    if kind == 3 {
                        for _ in 0..3 {
                            varint(&mut frames)?;
                        }
                    }
                }
                6 => {
                    let offset = varint(&mut frames)?;
                    let length = varint(&mut frames)?;
                    let data = take(&mut frames, length)?;
                    if data.is_empty() {
                        continue;
                    }
                    if offset.checked_add(length).is_none_or(|end| end > LIMIT) {
                        return Err(());
                    }
                    self.insert(offset, data);
                }
                0x1c => {
                    varint(&mut frames)?;
                    varint(&mut frames)?;
                    let reason = varint(&mut frames)?;
                    take(&mut frames, reason)?;
                }
                // Initial 包只允许以上几种帧。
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

impl Kind {
    fn new(tls: Version, initial: u8, retry: u8) -> Self {
        Self {
            tls,
            initial,
            retry,
        }
    }
}

impl InitialKeys {
    fn new(destination: &[u8], version: Version, largest: Option<u64>) -> Self {
        let suite = TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .expect("QUIC AES-128-GCM is available");
        Self {
            destination: destination.to_vec(),
            keys: suite.keys(destination, Side::Server, version).remote,
            largest,
        }
    }

    fn decrypt(&mut self, packet: &[u8], number_offset: usize) -> Result<Vec<u8>, Failure> {
        let sample_start = number_offset + 4;
        let sample = packet
            .get(sample_start..sample_start + self.keys.header.sample_len())
            .ok_or(Failure::Invalid)?;
        let mut header = packet[..sample_start].to_vec();
        let (start, number) = header.split_at_mut(number_offset);
        self.keys
            .header
            .decrypt_in_place(sample, &mut start[0], number)
            .map_err(|_| Failure::Invalid)?;
        let number_length = usize::from(start[0] & 3) + 1;
        header.truncate(number_offset + number_length);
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
        let mut payload = packet[header.len()..].to_vec();
        let length = self
            .keys
            .packet
            .decrypt_in_place(number, &header, &mut payload)
            .map_err(|_| Failure::Unauthenticated)?
            .len();
        payload.truncate(length);
        self.largest = self.largest.max(Some(number));
        Ok(payload)
    }
}

fn take<'a>(data: &mut &'a [u8], length: usize) -> Result<&'a [u8], ()> {
    let (head, rest) = data.split_at_checked(length).ok_or(())?;
    *data = rest;
    Ok(head)
}

fn connection_id<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], ()> {
    let length = usize::from(take(data, 1)?[0]);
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
