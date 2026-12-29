use std::{net::SocketAddr, num::NonZeroUsize};

use hyper::body::Bytes;
use lru::LruCache;

pub(crate) struct Fragment<Address = SocketAddr> {
    pub packet: u16,
    pub index: usize,
    pub count: usize,
    pub source: Option<Address>,
    pub payload: Bytes,
}

pub(crate) struct Reassembly<Address = SocketAddr> {
    packets: LruCache<u16, Datagram<Address>>,
    limit: usize,
}

struct Datagram<Address> {
    source: Option<Address>,
    parts: Vec<Option<Bytes>>,
    remaining: usize,
    size: usize,
}

impl<Address: Eq> Reassembly<Address> {
    pub fn new(limit: usize) -> Self {
        Self {
            packets: LruCache::new(NonZeroUsize::new(16).unwrap()),
            limit,
        }
    }

    pub fn receive(&mut self, fragment: Fragment<Address>) -> Option<(Address, Vec<u8>)> {
        if fragment.index >= fragment.count || fragment.payload.len() > self.limit {
            return None;
        }
        if fragment.count == 1 {
            return Some((fragment.source?, fragment.payload.to_vec()));
        }
        // 包号会回绕。分片数不同说明旧包缺片，留着它会让同号的新包一直凑不齐。
        if self
            .packets
            .peek(&fragment.packet)
            .is_some_and(|datagram| datagram.parts.len() != fragment.count)
        {
            self.packets.pop(&fragment.packet);
        }
        let datagram = self
            .packets
            .get_or_insert_mut(fragment.packet, || Datagram {
                source: None,
                parts: vec![None; fragment.count],
                remaining: fragment.count,
                size: 0,
            });
        if datagram.parts[fragment.index].is_some()
            || matches!((&datagram.source, &fragment.source), (Some(old), Some(new)) if old != new)
        {
            return None;
        }
        if datagram.source.is_none() {
            datagram.source = fragment.source;
        }
        datagram.size += fragment.payload.len();
        if datagram.size > self.limit {
            self.packets.pop(&fragment.packet);
            return None;
        }
        datagram.parts[fragment.index] = Some(fragment.payload);
        datagram.remaining -= 1;
        if datagram.remaining != 0 {
            return None;
        }
        let datagram = self.packets.pop(&fragment.packet)?;
        let source = datagram.source?;
        let mut payload = Vec::with_capacity(datagram.size);
        for part in datagram.parts.into_iter().flatten() {
            payload.extend_from_slice(&part);
        }
        Some((source, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragment(index: usize, count: usize, payload: &'static [u8]) -> Fragment<u8> {
        Fragment {
            packet: 7,
            index,
            count,
            source: Some(1),
            payload: Bytes::from_static(payload),
        }
    }

    #[test]
    fn a_reused_packet_id_replaces_the_incomplete_datagram() {
        let mut fragments = Reassembly::new(64);
        assert!(fragments.receive(fragment(0, 3, b"old")).is_none());
        assert!(fragments.receive(fragment(0, 2, b"new")).is_none());
        assert_eq!(
            fragments.receive(fragment(1, 2, b"er")),
            Some((1, b"newer".to_vec()))
        );
    }

    #[test]
    fn a_repeated_fragment_keeps_the_first_copy() {
        let mut fragments = Reassembly::new(64);
        assert!(fragments.receive(fragment(0, 2, b"a")).is_none());
        assert!(fragments.receive(fragment(0, 2, b"x")).is_none());
        assert_eq!(
            fragments.receive(fragment(1, 2, b"b")),
            Some((1, b"ab".to_vec()))
        );
    }
}
