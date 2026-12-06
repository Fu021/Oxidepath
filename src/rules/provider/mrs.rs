use std::{
    io::{self, Read},
    net::{IpAddr, Ipv6Addr},
    ops::RangeInclusive,
};

use ipnet::IpNet;

use super::Rules;
use crate::dns::domain::lower_simple;

const MAX_DECOMPRESSED: u64 = 128 * 1024 * 1024;

pub fn decode(contents: &[u8], behavior: u8) -> io::Result<(Rules, usize)> {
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
    if input.take(4)? != b"MRS\x01" {
        return Err(invalid("invalid MRS header"));
    }
    if input.byte()? != behavior {
        return Err(invalid("MRS behavior does not match the provider"));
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
            if from.is_ipv4() != to.is_ipv4()
                || from > to
                || ranges.last().is_some_and(|range| *range.end() >= from)
            {
                return Err(invalid("invalid or unordered MRS IP ranges"));
            }
            ranges.push(from..=to);
        }
        Ok(Self(ranges))
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let index = self.0.partition_point(|range| *range.start() <= address);
        index != 0 && self.0[index - 1].contains(&address)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ranges(&self) -> &[RangeInclusive<IpAddr>] {
        &self.0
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
