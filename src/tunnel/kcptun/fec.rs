//! KcpTun protects the two-byte length together with the KCP segment. Plain
//! data is delivered immediately; only missing segments wait for parity.
use std::{
    collections::VecDeque,
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use reed_solomon_erasure::galois_8::ReedSolomon;

const DATA: u16 = 0xf1;
const PARITY: u16 = 0xf2;
const MAX_GROUPS: usize = 4;

#[derive(Clone)]
pub(super) struct Code(Option<Arc<ReedSolomon>>);

impl Code {
    pub(super) fn new(data: i32, parity: i32) -> Self {
        Self(
            if data > 0 && parity > 0 && i64::from(data) + i64::from(parity) <= 256 {
                ReedSolomon::new(data as usize, parity as usize)
                    .ok()
                    .map(Arc::new)
            } else {
                None
            },
        )
    }
    pub(super) fn overhead(&self) -> usize {
        if self.0.is_some() { 8 } else { 0 }
    }
    pub(super) fn conversation(&self, packet: &[u8]) -> Option<u32> {
        let segment = if self.0.is_some() {
            if packet.get(4..6)? != DATA.to_le_bytes() {
                return None;
            }
            payload(&packet[6..])?
        } else {
            packet
        };
        if segment.len() < 24 || !(81..=84).contains(&segment[4]) {
            return None;
        }
        Some(u32::from_le_bytes(segment[..4].try_into().ok()?))
    }
}

fn payload(shard: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(shard.get(..2)?.try_into().ok()?));
    shard.get(2..len)
}

#[derive(Default)]
pub(super) struct Encoder {
    seq: u32,
    group: Vec<Vec<u8>>,
    last: Option<Instant>,
}

impl Encoder {
    fn packet(&mut self, kind: u16, shard: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(6 + shard.len());
        frame.extend_from_slice(&self.seq.to_le_bytes());
        self.seq += 1;
        frame.extend_from_slice(&kind.to_le_bytes());
        frame.extend_from_slice(shard);
        frame
    }

    pub(super) fn encode(
        &mut self,
        code: &Code,
        raw: Vec<u8>,
        rto: Duration,
    ) -> io::Result<Vec<Vec<u8>>> {
        let Some(code) = &code.0 else {
            return Ok(vec![raw]);
        };
        let mut shard = Vec::with_capacity(raw.len() + 2);
        shard.extend_from_slice(&((raw.len() + 2) as u16).to_le_bytes());
        shard.extend_from_slice(&raw);
        let mut output = vec![self.packet(DATA, &shard)];
        self.group.push(shard);
        let now = Instant::now();
        let continuous = self
            .last
            .replace(now)
            .is_some_and(|last| now.duration_since(last) < rto);
        let data = code.data_shard_count();
        if self.group.len() == data {
            if continuous {
                let size = self.group.iter().map(Vec::len).max().unwrap();
                for part in &mut self.group {
                    part.resize(size, 0);
                }
                let mut parity = vec![vec![0; size]; code.parity_shard_count()];
                code.encode_sep(&self.group, &mut parity)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                for shard in parity {
                    output.push(self.packet(PARITY, &shard));
                }
            } else {
                self.seq += code.parity_shard_count() as u32;
            }
            self.group.clear();
            let n = code.total_shard_count() as u32;
            if self.seq == u32::MAX / n * n {
                self.seq = 0;
            }
        }
        Ok(output)
    }
}

struct Group {
    number: u32,
    parts: Vec<Option<Vec<u8>>>,
    count: usize,
}

#[derive(Default)]
pub(super) struct Decoder {
    groups: VecDeque<Group>,
}

impl Decoder {
    pub(super) fn decode(&mut self, code: &Code, frame: &[u8]) -> Vec<Vec<u8>> {
        let Some(code) = &code.0 else {
            return vec![frame.to_vec()];
        };
        let mut output = Vec::new();
        if frame.len() < 8 {
            return output;
        }
        let seq = u32::from_le_bytes(frame[..4].try_into().unwrap());
        let total = code.total_shard_count();
        let data = code.data_shard_count();
        let number = seq / total as u32;
        let index = seq as usize % total;
        let shard = &frame[6..];
        match u16::from_le_bytes([frame[4], frame[5]]) {
            DATA => {
                if let Some(bytes) = payload(shard) {
                    output.push(bytes.to_vec());
                }
            }
            PARITY => {}
            _ => return output,
        }
        if (index < data) != (frame[4] == DATA as u8) {
            return output;
        }
        if !self.groups.iter().any(|g| g.number == number) {
            if self.groups.len() == MAX_GROUPS {
                self.groups.pop_front();
            }
            self.groups.push_back(Group {
                number,
                parts: vec![None; total],
                count: 0,
            });
        }
        let group = self.groups.iter_mut().find(|g| g.number == number).unwrap();
        if group.count >= data || group.parts[index].is_some() {
            return output;
        }
        group.parts[index] = Some(shard.to_vec());
        group.count += 1;
        if group.count == data {
            let mut parts = std::mem::take(&mut group.parts);
            let missing: Vec<_> = (0..data).filter(|&i| parts[i].is_none()).collect();
            if !missing.is_empty() {
                let n = parts.iter().flatten().map(Vec::len).max().unwrap();
                for shard in parts.iter_mut().flatten() {
                    shard.resize(n, 0)
                }
                if code.reconstruct_data(&mut parts).is_ok() {
                    for i in missing {
                        if let Some(segment) = parts[i].as_deref().and_then(payload) {
                            output.push(segment.to_vec());
                        }
                    }
                }
            }
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parity_recovers_exact_lengths_after_loss_and_reordering() {
        let code = Code::new(4, 2);
        let mut enc = Encoder::default();
        let mut dec = Decoder::default();
        let inputs = [vec![1; 10], vec![2; 300], vec![3; 20], vec![4; 60]];
        let mut packets = Vec::new();
        for data in &inputs {
            packets.extend(
                enc.encode(&code, data.clone(), Duration::from_secs(1))
                    .unwrap(),
            );
        }
        assert_eq!(packets.len(), 6);
        let mut received = Vec::new();
        for i in [4, 2, 0, 5] {
            received.extend(dec.decode(&code, &packets[i]));
        }
        received.sort();
        assert_eq!(received, inputs);
        assert!(dec.decode(&code, &packets[5]).is_empty());
        for i in 0..8 {
            assert!(dec.decode(&code, &packets[0][..i]).is_empty());
        }
    }

    #[test]
    fn sequence_rolls_at_group_boundary() {
        let code = Code::new(2, 1);
        let mut enc = Encoder {
            seq: u32::MAX - 3,
            ..Default::default()
        };
        enc.encode(&code, vec![0; 24], Duration::ZERO).unwrap();
        enc.encode(&code, vec![1; 24], Duration::ZERO).unwrap();
        assert_eq!(enc.seq, 0);
    }
}
