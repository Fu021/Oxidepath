//! 每个 UDP 包最多占 1400 字节。QUIC 报文可能跨多个 UDP 包，按消息号和
//! 片号独立解码。缺片不阻塞其他报文，重组只保留有限个尚未收齐的消息。

use super::codec::{Direction, Key, Layout, Packets};
use std::{collections::HashMap, io};

const MAX_WIRE: usize = 1400;
const PENDING: u16 = 32;
const MAX_PARTS: usize = 15;

pub(super) fn hello_padding(rate: f64) -> u8 {
    ((MAX_WIRE as f64 / (4. * (1. + rate))) as usize - 70).min(255) as u8
}

pub(super) struct Encoder {
    codec: Packets,
    id: u16,
    room: usize,
    plain: Vec<u8>,
    wire: Vec<u8>,
}
impl Encoder {
    pub(super) fn new(up: &Key, key: &Key, dir: Direction, layout: Layout, rate: f64) -> Self {
        Self {
            codec: Packets::new(up, key, dir, layout, rate),
            id: 0,
            room: ((MAX_WIRE / 5 * 4 - 7) as f64 / (1. + rate)) as usize,
            plain: Vec::new(),
            wire: Vec::new(),
        }
    }
    pub(super) fn send(
        &mut self,
        message: &[u8],
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if message.len() < self.room {
            self.plain.clear();
            self.plain.push(0);
            self.plain.extend_from_slice(message);
            self.wire.clear();
            self.codec.encode(&self.plain, &mut self.wire);
            return write(&self.wire);
        }
        let count = message.len().div_ceil(self.room - 3);
        if count > MAX_PARTS {
            return Ok(());
        }
        self.id = self.id.wrapping_add(1);
        let size = message.len().div_ceil(count);
        for (index, chunk) in message.chunks(size).enumerate() {
            self.plain.clear();
            self.plain.push(((count << 4) | index) as u8);
            self.plain.extend_from_slice(&self.id.to_be_bytes());
            self.plain.extend_from_slice(chunk);
            self.wire.clear();
            self.codec.encode(&self.plain, &mut self.wire);
            write(&self.wire)?;
        }
        Ok(())
    }
}

struct Partial {
    parts: Vec<Vec<u8>>,
    have: u16,
}
pub(super) struct Decoder {
    codec: Packets,
    pending: HashMap<u16, Partial>,
    plain: Vec<u8>,
}
impl Decoder {
    pub(super) fn new(up: &Key, key: &Key, dir: Direction, layout: Layout) -> Self {
        Self {
            codec: Packets::new(up, key, dir, layout, 0.),
            pending: HashMap::new(),
            plain: Vec::new(),
        }
    }
    pub(super) fn decode(&mut self, wire: &[u8]) -> Option<&[u8]> {
        if wire.len() > MAX_WIRE {
            return None;
        }
        self.plain.clear();
        self.codec.decode(wire, &mut self.plain).ok()?;
        let (&head, data) = self.plain.split_first()?;
        if head == 0 {
            return Some(&self.plain[1..]);
        }
        let count = usize::from(head >> 4);
        let index = usize::from(head & 15);
        if count < 2 || index >= count {
            return None;
        }
        let id = u16::from_be_bytes(*data.first_chunk::<2>()?);
        if self
            .pending
            .get(&id)
            .is_none_or(|part| part.parts.len() != count)
        {
            self.pending.remove(&id.wrapping_sub(PENDING));
            if self.pending.len() >= usize::from(PENDING) {
                self.pending.clear();
            }
            self.pending.insert(
                id,
                Partial {
                    parts: vec![Vec::new(); count],
                    have: 0,
                },
            );
        }
        let part = self.pending.get_mut(&id)?;
        if part.have & (1 << index) != 0 {
            return None;
        }
        part.parts[index].extend_from_slice(&data[2..]);
        part.have |= 1 << index;
        if part.have != (1 << count) - 1 {
            return None;
        }
        let parts = self.pending.remove(&id)?.parts;
        self.plain.clear();
        for data in parts {
            self.plain.extend_from_slice(&data);
        }
        Some(&self.plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragments_fit_reassemble_and_expire() {
        for layout in [Layout::Dense, Layout::LowEntropy] {
            for rate in [0., 0.13, 1.] {
                let mut tx = Encoder::new(&[3; 32], &[7; 32], Direction::Down, layout, rate);
                let mut rx = Decoder::new(&[3; 32], &[7; 32], Direction::Down, layout);
                tx.id = u16::MAX - 8;
                for i in 0..64 {
                    let data = vec![i; 1452];
                    let mut parts = Vec::new();
                    tx.send(&data, |wire| {
                        assert!(wire.len() <= MAX_WIRE);
                        parts.push(wire.to_vec());
                        Ok(())
                    })
                    .unwrap();
                    assert!(rx.decode(&parts[1]).is_none());
                    assert!(rx.decode(&parts[1]).is_none());
                    if i % 5 == 0 {
                        for p in &parts[2..] {
                            assert!(rx.decode(p).is_none());
                        }
                        assert_eq!(rx.decode(&parts[0]), Some(data.as_slice()));
                    }
                    assert!(rx.pending.len() <= usize::from(PENDING));
                }
            }
        }
    }
}
