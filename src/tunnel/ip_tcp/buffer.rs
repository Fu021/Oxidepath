//! Byte queues and range sets of the tunnel TCP engine. Positions are 64-bit
//! stream offsets.
use std::collections::{BTreeMap, VecDeque};

const CHUNK: usize = 16 * 1024;

/// Bytes written by the application and not yet acknowledged.
#[derive(Debug, Default)]
pub(super) struct SendBuffer {
    /// Every chunk but the last holds `CHUNK` bytes, counting the released
    /// ones at the front.
    chunks: VecDeque<Vec<u8>>,
    /// Offset of the first byte of the first chunk.
    base: u64,
    start: u64,
    end: u64,
}

impl SendBuffer {
    pub(super) fn end(&self) -> u64 {
        self.end
    }

    pub(super) fn write(&mut self, mut data: &[u8]) {
        self.end += data.len() as u64;
        while !data.is_empty() {
            if self.chunks.back().is_none_or(|chunk| chunk.len() == CHUNK) {
                self.chunks
                    .push_back(Vec::with_capacity(data.len().min(CHUNK)));
            }
            let chunk = self.chunks.back_mut().unwrap();
            let (head, rest) = data.split_at(data.len().min(CHUNK - chunk.len()));
            if chunk.capacity() - chunk.len() < head.len() {
                let wanted = (chunk.len() + head.len()).next_power_of_two();
                chunk.reserve_exact(wanted.min(CHUNK) - chunk.len());
            }
            chunk.extend_from_slice(head);
            data = rest;
        }
    }

    /// Append `length` bytes from `offset` to `target`.
    pub(super) fn copy(&self, offset: u64, length: usize, target: &mut Vec<u8>) {
        debug_assert!(offset >= self.start && offset + length as u64 <= self.end);
        let position = (offset - self.base) as usize;
        let (mut index, mut within, mut left) = (position / CHUNK, position % CHUNK, length);
        while left > 0 {
            let part = &self.chunks[index][within..];
            let part = &part[..part.len().min(left)];
            target.extend_from_slice(part);
            left -= part.len();
            index += 1;
            within = 0;
        }
    }

    /// Everything before `offset` was acknowledged.
    pub(super) fn release(&mut self, offset: u64) {
        self.start = self.start.max(offset.min(self.end));
        if self.start == self.end {
            self.chunks = VecDeque::new();
            self.base = self.end;
            return;
        }
        while self.start - self.base >= CHUNK as u64 {
            self.chunks.pop_front();
            self.base += CHUNK as u64;
        }
    }

    pub(super) fn clear(&mut self) {
        self.release(u64::MAX);
    }
}

/// The unread part of a received packet.
#[derive(Debug)]
struct Piece {
    bytes: Vec<u8>,
    start: usize,
}

impl Piece {
    fn len(&self) -> usize {
        self.bytes.len() - self.start
    }
}

/// Payloads are kept in the packets they arrived in, unless that would waste
/// most of the allocation.
fn piece(mut packet: Vec<u8>, start: usize, end: usize) -> Piece {
    if (end - start) * 2 < packet.capacity() {
        return Piece {
            bytes: packet[start..end].to_vec(),
            start: 0,
        };
    }
    packet.truncate(end);
    Piece {
        bytes: packet,
        start,
    }
}

/// Bytes received in order and not yet read, and those after a gap.
#[derive(Debug, Default)]
pub(super) struct ReceiveBuffer {
    ready: VecDeque<Piece>,
    ready_bytes: usize,
    waiting: BTreeMap<u64, Piece>,
}

/// Segments kept behind a gap, whatever their size.
const MAX_WAITING: usize = 16 * 1024;
/// Smaller payloads are gathered into shared allocations.
const SMALL: usize = 512;
const GATHER: usize = 4096;

impl ReceiveBuffer {
    pub(super) fn len(&self) -> usize {
        self.ready_bytes
    }

    /// The closest out-of-order segment starts at most max_gap bytes
    /// from the next expected byte.
    pub(super) fn gap_within(&self, next: u64, max_gap: u64) -> bool {
        self.waiting
            .first_key_value()
            .is_some_and(|(&left, _)| left.saturating_sub(next) <= max_gap)
    }

    pub(super) fn has_gap(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Queue the next bytes of the stream.
    pub(super) fn push(&mut self, packet: Vec<u8>, start: usize, end: usize) {
        self.append(piece(packet, start, end));
    }

    fn append(&mut self, piece: Piece) {
        let length = piece.len();
        self.ready_bytes += length;
        if length < SMALL {
            if let Some(last) = self.ready.back_mut()
                && last.bytes.capacity() - last.bytes.len() >= length
            {
                last.bytes.extend_from_slice(&piece.bytes[piece.start..]);
                return;
            }
            // 只有真正积压时才换用较大的块。
            if self.ready.len() > 1 {
                let mut bytes = Vec::with_capacity(GATHER);
                bytes.extend_from_slice(&piece.bytes[piece.start..]);
                self.ready.push_back(Piece { bytes, start: 0 });
                return;
            }
        }
        self.ready.push_back(piece);
    }

    /// Keep bytes that arrived after a gap. Returns whether they were kept.
    pub(super) fn hold(&mut self, offset: u64, packet: Vec<u8>, start: usize, end: usize) -> bool {
        if self.waiting.len() >= MAX_WAITING {
            return false;
        }
        let length = end - start;
        match self.waiting.get(&offset) {
            Some(existing) if existing.len() >= length => {}
            _ => {
                self.waiting.insert(offset, piece(packet, start, end));
            }
        }
        true
    }

    /// Move everything that `next` now reaches into the ready queue and
    /// return the new end of the stream.
    pub(super) fn advance(&mut self, mut next: u64) -> u64 {
        while let Some(entry) = self.waiting.first_entry() {
            let offset = *entry.key();
            if offset > next {
                break;
            }
            let mut piece = entry.remove();
            let known = next - offset;
            if known < piece.len() as u64 {
                piece.start += known as usize;
                next += piece.len() as u64;
                self.append(piece);
            }
        }
        next
    }

    pub(super) fn read(&mut self, buf: &mut tokio::io::ReadBuf<'_>) -> usize {
        let before = buf.remaining();
        while let Some(piece) = self.ready.front_mut() {
            let length = piece.len().min(buf.remaining());
            if length == 0 {
                break;
            }
            buf.put_slice(&piece.bytes[piece.start..piece.start + length]);
            piece.start += length;
            if piece.len() == 0 {
                self.ready.pop_front();
            }
        }
        let read = before - buf.remaining();
        self.ready_bytes -= read;
        if self.ready.is_empty() && self.ready.capacity() > 64 {
            self.ready = VecDeque::new();
        }
        read
    }

    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Disjoint ranges in ascending order.
#[derive(Debug, Default)]
pub(super) struct Ranges(BTreeMap<u64, u64>);

impl Ranges {
    pub(super) fn insert(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        while let Some((&from, &to)) = self.0.range(..=end).next_back() {
            if to < start {
                break;
            }
            start = start.min(from);
            end = end.max(to);
            self.0.remove(&from);
        }
        self.0.insert(start, end);
    }

    /// The range that holds `offset`.
    pub(super) fn containing(&self, offset: u64) -> Option<(u64, u64)> {
        let (&start, &end) = self.0.range(..=offset).next_back()?;
        (offset < end).then_some((start, end))
    }

    pub(super) fn remove_before(&mut self, offset: u64) {
        while let Some(entry) = self.0.first_entry() {
            let (start, end) = (*entry.key(), *entry.get());
            if start >= offset {
                break;
            }
            entry.remove();
            if end > offset {
                self.0.insert(offset, end);
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::ReadBuf;

    #[test]
    fn sent_bytes_stay_addressable_until_released() {
        let data: Vec<u8> = (0..100_000u32).map(|n| (n % 251) as u8).collect();
        let mut buffer = SendBuffer::default();
        for part in data.chunks(777) {
            buffer.write(part);
        }
        for (offset, length) in [(0, 10), (16_380, 10), (30_000, 40_000), (99_990, 10)] {
            let mut copied = Vec::new();
            buffer.copy(offset as u64, length, &mut copied);
            assert_eq!(copied, data[offset..offset + length]);
        }
        buffer.release(50_000);
        assert_eq!(buffer.chunks.len(), 4);
        buffer.write(b"tail");
        let mut copied = Vec::new();
        buffer.copy(99_998, 6, &mut copied);
        assert_eq!(copied[2..], *b"tail");
        buffer.release(100_004);
        assert!(buffer.chunks.is_empty());
        buffer.write(b"more");
        copied.clear();
        buffer.copy(100_004, 4, &mut copied);
        assert_eq!(copied, b"more");
    }

    #[test]
    fn overlapping_segments_are_put_in_order_once() {
        let data: Vec<u8> = (0..1000u32).map(|n| n as u8).collect();
        let mut buffer = ReceiveBuffer::default();
        for (start, end) in [(500, 700), (600, 900), (500, 650), (950, 1000), (640, 660)] {
            assert!(buffer.hold(start as u64, data.clone(), start, end));
        }
        assert_eq!(buffer.advance(100), 100);
        buffer.push(data.clone(), 0, 520);
        assert_eq!(buffer.advance(520), 900);
        assert!(buffer.has_gap());
        buffer.push(data.clone(), 900, 960);
        assert_eq!(buffer.advance(960), 1000);
        assert!(!buffer.has_gap());
        assert_eq!(buffer.len(), 1000);
        let mut storage = [0; 1000];
        let mut read = ReadBuf::new(&mut storage);
        assert_eq!(buffer.read(&mut read), 1000);
        assert_eq!(read.filled(), data);
        assert_eq!(buffer.len(), 0);
    }

    #[test]
    fn many_tiny_payloads_share_allocations() {
        let mut buffer = ReceiveBuffer::default();
        for _ in 0..10_000 {
            buffer.push(vec![7; 41], 40, 41);
        }
        let held: usize = buffer.ready.iter().map(|p| p.bytes.capacity()).sum();
        assert!(held < 20_000, "{held}");
    }

    #[test]
    fn ranges_merge_and_shrink() {
        let mut ranges = Ranges::default();
        ranges.insert(10, 20);
        ranges.insert(30, 40);
        ranges.insert(50, 60);
        ranges.insert(20, 30);
        assert_eq!(ranges.containing(15), Some((10, 40)));
        assert_eq!(ranges.containing(40), None);
        ranges.insert(35, 55);
        assert_eq!(ranges.containing(59), Some((10, 60)));
        ranges.remove_before(25);
        assert_eq!(ranges.containing(25), Some((25, 60)));
        assert_eq!(ranges.containing(24), None);
        ranges.remove_before(60);
        assert!(ranges.0.is_empty());
    }
}
