use std::{
    io::{self, Read},
    net::{IpAddr, Ipv6Addr},
    ops::RangeInclusive,
};

use ipnet::IpNet;

use super::Rules;
use crate::dns::domain::lower_simple;

const MAX_DECOMPRESSED: u64 = 128 * 1024 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const MRS_MAGIC: &[u8; 4] = b"MRS\x01";

pub fn decode(contents: &[u8], behavior: u8) -> io::Result<(Rules, usize)> {
    if !contents.starts_with(&ZSTD_MAGIC) {
        return Err(invalid("invalid input: magic number mismatch"));
    }
    let mut decoder = zstd::stream::read::Decoder::new(contents)?;
    decoder.window_log_max(27)?;
    let mut decoded = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED + 1)
        .read_to_end(&mut decoded)?;
    if decoded.len() as u64 > MAX_DECOMPRESSED {
        return Err(invalid("MRS data exceeds the decompressed size limit"));
    }
    let mut input = Input(&decoded);
    if input.take(4)? != MRS_MAGIC {
        return Err(invalid("invalid MrsMagic bytes"));
    }
    if input.byte()? != behavior {
        return Err(invalid("invalid behavior"));
    }
    let count = input.size()?;
    let extra = input.size()?;
    input.take(extra)?;
    if input.byte()? != 1 {
        return Err(invalid("unsupported MRS rule payload version"));
    }
    let rules = match behavior {
        0 => Rules::MrsDomain(MrsDomains::read(&mut input)?),
        1 => Rules::Ipcidr(IpRanges::read(&mut input)?),
        _ => return Err(invalid("unsupported MRS behavior")),
    };
    if !input.0.is_empty() {
        return Err(invalid("unexpected data after MRS rules"));
    }
    Ok((rules, count))
}

/// A zstd-compressed MRS file around an encoded rule payload.
pub(super) fn encode(behavior: u8, count: usize, payload: &[u8]) -> Vec<u8> {
    let mut contents = Vec::with_capacity(payload.len() + 21);
    contents.extend_from_slice(MRS_MAGIC);
    contents.push(behavior);
    contents.extend_from_slice(&(count as i64).to_be_bytes());
    // Length of the reserved extra field.
    contents.extend_from_slice(&0i64.to_be_bytes());
    contents.extend_from_slice(payload);
    zstd::stream::encode_all(contents.as_slice(), 0).expect("in-memory zstd encoding")
}

/// mihomo's `IpCidrSet` payload: `(ipv6, first, last)` ranges as 16-byte pairs.
pub(super) fn encode_ranges(ranges: Vec<(bool, u128, u128)>) -> Vec<u8> {
    let mut payload = vec![1];
    payload.extend_from_slice(&(ranges.len() as i64).to_be_bytes());
    for (ipv6, first, last) in ranges {
        for value in [first, last] {
            let address = if ipv6 {
                Ipv6Addr::from(value)
            } else {
                std::net::Ipv4Addr::from(value as u32).to_ipv6_mapped()
            };
            payload.extend_from_slice(&address.octets());
        }
    }
    payload
}

/// mihomo's succinct `DomainSet` payload, built breadth-first from reversed keys.
pub(super) fn encode_domains(mut keys: Vec<Vec<u8>>) -> Vec<u8> {
    fn set(bitmap: &mut Vec<u64>, index: usize, value: bool) {
        // Go's setBit also grows the bitmap for zero bits.
        if bitmap.len() <= index >> 6 {
            bitmap.resize((index >> 6) + 1, 0);
        }
        bitmap[index >> 6] |= u64::from(value) << (index & 63);
    }
    keys.sort_unstable();
    keys.dedup();
    let (mut leaves, mut bitmap, mut labels) = (Vec::new(), Vec::new(), Vec::new());
    let (mut label_index, mut node) = (0, 0);
    let mut queue = vec![(0, keys.len())];
    let mut next = Vec::new();
    let mut column = 0;
    while !queue.is_empty() {
        for &(mut start, end) in &queue {
            if column == keys[start].len() {
                start += 1;
                set(&mut leaves, node, true);
            }
            let mut index = start;
            while index < end {
                let first = index;
                while index < end && keys[index][column] == keys[first][column] {
                    index += 1;
                }
                next.push((first, index));
                labels.push(keys[first][column]);
                set(&mut bitmap, label_index, false);
                label_index += 1;
            }
            set(&mut bitmap, label_index, true);
            label_index += 1;
            node += 1;
        }
        std::mem::swap(&mut queue, &mut next);
        next.clear();
        column += 1;
    }
    let mut payload = vec![1];
    for words in [&leaves, &bitmap] {
        payload.extend_from_slice(&(words.len() as i64).to_be_bytes());
        for word in words {
            payload.extend_from_slice(&word.to_be_bytes());
        }
    }
    payload.extend_from_slice(&(labels.len() as i64).to_be_bytes());
    payload.extend_from_slice(&labels);
    payload
}

pub struct IpRanges(Vec<RangeInclusive<IpAddr>>);

impl IpRanges {
    pub fn from_networks(networks: Vec<IpNet>) -> Self {
        let mut ranges: Vec<_> = IpNet::aggregate(&networks)
            .into_iter()
            .map(|network| network.network()..=network.broadcast())
            .collect();
        ranges.sort_unstable_by_key(|range| *range.start());
        Self(ranges)
    }

    fn read(input: &mut Input<'_>) -> io::Result<Self> {
        let entries = input.records(32)?;
        let mut ranges: Vec<RangeInclusive<IpAddr>> = Vec::new();
        for entry in entries.chunks_exact(32) {
            let (from, to) = entry.split_at(16);
            let from =
                IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(from).unwrap())).to_canonical();
            let to = IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(to).unwrap())).to_canonical();
            // mihomo keeps ranges as stored. IPv4-mapped ranges written by
            // its converter come back as IPv4 after IPv6 ranges and can be
            // out of order.
            ranges.push(from..=to);
        }
        Ok(Self(ranges))
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        // The same probes as Go's sort.Search, so unordered ranges from MRS
        // files give mihomo's results.
        let (mut low, mut high) = (0, self.0.len());
        while low < high {
            let middle = (low + high) / 2;
            if address < *self.0[middle].start() {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        low != 0 && self.0[low - 1].contains(&address)
    }

    /// Ranges in stored order.
    pub(crate) fn ranges(&self) -> &[RangeInclusive<IpAddr>] {
        &self.0
    }

    /// Sorted ranges with overlaps joined, for consumers such as nftables
    /// that reject overlapping intervals.
    #[cfg(target_os = "linux")]
    pub(crate) fn normalized(&self) -> Vec<RangeInclusive<IpAddr>> {
        let mut ranges: Vec<_> = self
            .0
            .iter()
            .filter(|range| {
                range.start().is_ipv4() == range.end().is_ipv4() && range.start() <= range.end()
            })
            .cloned()
            .collect();
        ranges.sort_unstable_by_key(|range| *range.start());
        let mut merged: Vec<RangeInclusive<IpAddr>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(last)
                    if last.end().is_ipv4() == range.start().is_ipv4()
                        && *last.end() >= *range.start() =>
                {
                    if range.end() > last.end() {
                        *last = *last.start()..=*range.end();
                    }
                }
                _ => merged.push(range),
            }
        }
        merged
    }
}

pub struct MrsDomains {
    leaves: Vec<u8>,
    labels: Vec<u8>,
    edges: Vec<u32>,
}

impl MrsDomains {
    fn read(input: &mut Input<'_>) -> io::Result<Self> {
        let leaves = input.records(8)?;
        let bitmap = input.records(8)?;
        let labels = input.records(1)?;
        let nodes = labels.len() + 1;
        let bits = labels.len() + nodes;
        if leaves.len() != nodes.div_ceil(64) * 8
            || bitmap.len() != bits.div_ceil(64) * 8
            || (nodes..leaves.len() * 8).any(|index| bit(leaves, index))
            || (bits..bitmap.len() * 8).any(|index| bit(bitmap, index))
        {
            return Err(invalid("invalid MRS domain bitmap lengths"));
        }
        let mut edges = Vec::with_capacity(nodes + 1);
        let mut edge = 0;
        let mut offset = 0;
        for node in 0..nodes {
            if node > edge {
                return Err(invalid("disconnected node in MRS domain trie"));
            }
            let start = edge;
            edges.push(start as u32);
            while offset < bits && !bit(bitmap, offset) {
                edge += 1;
                offset += 1;
            }
            if offset == bits
                || edge > labels.len()
                || labels[start..edge]
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
            {
                return Err(invalid("invalid edges in MRS domain trie"));
            }
            offset += 1;
        }
        if offset != bits {
            return Err(invalid("inconsistent MRS domain trie topology"));
        }
        edges.push(edge as u32);
        Ok(Self {
            leaves: leaves.to_vec(),
            labels: labels.to_vec(),
            edges,
        })
    }

    /// Stored keys in depth-first order, like mihomo's `DomainSet.keys`.
    pub(super) fn keys(&self) -> Vec<Vec<u8>> {
        let mut keys = Vec::new();
        let mut key = Vec::new();
        // (node, next label index); popping a node also drops its label.
        let mut stack = vec![(0usize, self.edges[0] as usize)];
        if bit(&self.leaves, 0) {
            keys.push(Vec::new());
        }
        while let Some((node, label)) = stack.last_mut() {
            if *label == self.edges[*node + 1] as usize {
                stack.pop();
                key.pop();
                continue;
            }
            let index = *label;
            *label += 1;
            key.push(self.labels[index]);
            let child = index + 1;
            if bit(&self.leaves, child) {
                keys.push(key.clone());
            }
            stack.push((child, self.edges[child] as usize));
        }
        keys
    }

    pub fn contains(&self, host: &str) -> bool {
        let key: String = lower_simple(host).chars().rev().collect();
        let key = key.as_bytes();
        let mut pending = vec![(0, 0)];
        while let Some((node, position)) = pending.pop() {
            let Some(&byte) = key.get(position) else {
                if bit(&self.leaves, node) {
                    return true;
                }
                continue;
            };
            let start = self.edges[node] as usize;
            let labels = &self.labels[start..self.edges[node + 1] as usize];
            if labels.binary_search(&b'+').is_ok() {
                return true;
            }
            if let Ok(wildcard) = labels.binary_search(&b'*') {
                let end = key[position..]
                    .iter()
                    .position(|byte| *byte == b'.')
                    .map_or(key.len(), |length| position + length);
                pending.push((start + wildcard + 1, end));
            }
            if byte != b'*'
                && let Ok(exact) = labels.binary_search(&byte)
            {
                pending.push((start + exact + 1, position + 1));
            }
        }
        false
    }
}

fn bit(bitmap: &[u8], position: usize) -> bool {
    let byte = (position / 64) * 8 + 7 - (position % 64) / 8;
    bitmap[byte] & (1 << (position % 8)) != 0
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let (contents, remaining) = self
            .0
            .split_at_checked(count)
            .ok_or_else(|| invalid("truncated MRS data"))?;
        self.0 = remaining;
        Ok(contents)
    }

    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn size(&mut self) -> io::Result<usize> {
        let value = i64::from_be_bytes(self.take(8)?.try_into().unwrap());
        usize::try_from(value).map_err(|_| invalid("invalid MRS size"))
    }

    fn records(&mut self, width: usize) -> io::Result<&'a [u8]> {
        let size = self.size()?;
        let bytes = size
            .checked_mul(width)
            .filter(|bytes| *bytes > 0)
            .ok_or_else(|| invalid("invalid MRS record count"))?;
        self.take(bytes)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
