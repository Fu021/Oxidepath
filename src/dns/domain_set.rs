//! 只判断命中与否的域名集合，用于规则集、GeoSite 和各类过滤列表。
//!
//! 完整域名与后缀存放在一块连续内存中，用开放寻址表索引，每条只多占几个字节。
//! 查找从右到左扫描一次主机名，在每个标签边界查一次表。含 `*` 的条目数量很少，
//! 单独放在 [`DomainMap`] 中。

use std::borrow::Cow;

use super::{
    domain::{lower_simple, validate_domain_pattern},
    hosts::DomainMap,
};

/// 条目匹配域名自身。
const EXACT: u16 = 1 << 15;
/// 条目匹配全部子域名。
const SUFFIX: u16 = 1 << 14;
const LENGTH: u16 = SUFFIX - 1;
const HEADER: usize = 2;

const HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;
const HASH_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Default)]
pub struct DomainSet {
    /// 每条为两字节小端的标志与长度，随后是小写域名。
    names: Vec<u8>,
    /// `names` 中的偏移加一，零表示空位。
    slots: Vec<u32>,
    count: usize,
    wildcards: Option<Box<DomainMap<()>>>,
}

impl DomainSet {
    pub fn insert(&mut self, pattern: &str) -> bool {
        self.add(pattern).is_ok()
    }

    /// Like mihomo's `DomainSetBuilder.Insert`, failing with `invalid domain "…": reason`.
    pub(crate) fn try_insert(&mut self, pattern: &str) -> Result<(), String> {
        self.add(pattern).map_err(|reason| {
            format!(
                "invalid domain {}: {reason}",
                crate::logging::go_quote(pattern)
            )
        })
    }

    fn add(&mut self, pattern: &str) -> Result<(), String> {
        let pattern = validate_domain_pattern(pattern)?;
        let (kind, name) = if let Some(name) = pattern.strip_prefix("+.") {
            (EXACT | SUFFIX, name)
        } else if let Some(name) = pattern.strip_prefix('.') {
            (SUFFIX, name)
        } else {
            (EXACT, pattern.as_str())
        };
        if name.contains('*') || name.len() > usize::from(LENGTH) || !self.has_room(name.len()) {
            return self.wildcards.get_or_insert_default().insert(&pattern, ());
        }
        self.add_name(name.as_bytes(), kind);
        Ok(())
    }

    fn has_room(&self, length: usize) -> bool {
        self.names.len() + HEADER + length < u32::MAX as usize
    }

    fn add_name(&mut self, name: &[u8], kind: u16) {
        if self.count * 4 >= self.slots.len() * 3 {
            self.resize((self.slots.len() * 2).max(16));
        }
        let slot = match self.locate(hash(name), name) {
            Ok(offset) => {
                let header = self.header(offset) | kind;
                self.names[offset..offset + HEADER].copy_from_slice(&header.to_le_bytes());
                return;
            }
            Err(slot) => slot,
        };
        self.slots[slot] = self.names.len() as u32 + 1;
        self.names
            .extend_from_slice(&(kind | name.len() as u16).to_le_bytes());
        self.names.extend_from_slice(name);
        self.count += 1;
    }

    /// 释放构建时预留的空间，全部条目加入后调用。
    pub(crate) fn finish(mut self) -> Self {
        self.names.shrink_to_fit();
        self.resize(if self.count == 0 {
            0
        } else {
            self.count * 4 / 3 + 1
        });
        self
    }

    fn resize(&mut self, slots: usize) {
        self.slots = vec![0; slots];
        let mut offset = 0;
        while offset < self.names.len() {
            let name = self.name(offset);
            let end = offset + HEADER + name.len();
            let mut slot = first_slot(hash(name), slots);
            while self.slots[slot] != 0 {
                slot = (slot + 1) % slots;
            }
            self.slots[slot] = offset as u32 + 1;
            offset = end;
        }
    }

    fn header(&self, offset: usize) -> u16 {
        u16::from_le_bytes([self.names[offset], self.names[offset + 1]])
    }

    fn name(&self, offset: usize) -> &[u8] {
        let start = offset + HEADER;
        &self.names[start..start + usize::from(self.header(offset) & LENGTH)]
    }

    /// 条目的偏移，不存在时返回可用的空位。表至少留有一个空位。
    fn locate(&self, hash: u64, name: &[u8]) -> Result<usize, usize> {
        let mut slot = first_slot(hash, self.slots.len());
        loop {
            let Some(offset) = self.slots[slot].checked_sub(1) else {
                return Err(slot);
            };
            let offset = offset as usize;
            if self.name(offset) == name {
                return Ok(offset);
            }
            slot += 1;
            if slot == self.slots.len() {
                slot = 0;
            }
        }
    }

    pub fn contains(&self, host: &str) -> bool {
        let host = if host
            .bytes()
            .any(|byte| !byte.is_ascii() || byte.is_ascii_uppercase())
        {
            Cow::Owned(lower_simple(host))
        } else {
            Cow::Borrowed(host)
        };
        self.contains_name(host.as_bytes())
            || self
                .wildcards
                .as_ref()
                .is_some_and(|wildcards| wildcards.find(&host).is_some())
    }

    fn contains_name(&self, host: &[u8]) -> bool {
        if self.count == 0 {
            return false;
        }
        let mut state = HASH_SEED;
        for (index, byte) in host.iter().enumerate().rev() {
            state = step(state, *byte);
            if index != 0 && host[index - 1] != b'.' {
                continue;
            }
            let wanted = if index == 0 { EXACT } else { SUFFIX };
            if self
                .locate(state, &host[index..])
                .is_ok_and(|offset| self.header(offset) & wanted != 0)
            {
                return true;
            }
        }
        false
    }
}

fn step(state: u64, byte: u8) -> u64 {
    (state ^ u64::from(byte)).wrapping_mul(HASH_PRIME)
}

/// 从末尾向前计算，使一次扫描得到全部后缀的哈希。
fn hash(name: &[u8]) -> u64 {
    name.iter()
        .rev()
        .fold(HASH_SEED, |state, byte| step(state, *byte))
}

fn first_slot(hash: u64, slots: usize) -> usize {
    let mixed = (hash ^ (hash >> 32)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((u128::from(mixed) * slots as u128) >> 64) as usize
}

#[cfg(test)]
mod tests {
    use super::{super::hosts::DomainMap, DomainSet};

    #[test]
    fn matches_the_same_hosts_as_the_label_tree() {
        let patterns = [
            "example.com",
            "+.suffix.test",
            ".children.test",
            "children.test.cn",
            "*.wild.test",
            "+.*.deep.test",
            "a.*.mid.test",
            "Straße.DE",
            "x",
            ".y",
            "+.z",
            "*",
        ];
        let hosts = [
            "example.com",
            "EXAMPLE.com",
            "www.example.com",
            "suffix.test",
            "a.suffix.test",
            "a.b.suffix.test",
            "xsuffix.test",
            ".suffix.test",
            "children.test",
            "a.children.test",
            "a.wild.test",
            "a.b.wild.test",
            "q.deep.test",
            "p.q.deep.test",
            "a.b.mid.test",
            "STRASSE.de",
            "straße.de",
            "x",
            "x.",
            "a.x",
            "y",
            "a.y",
            "z",
            "a.z",
            "",
            ".",
            "*",
            "*.suffix.test",
            "unrelated",
            "un.related",
        ];
        // 逐个和累积比较，避免 `*` 掩盖其他条目。
        for count in 1..=patterns.len() {
            for selected in [&patterns[..count], &patterns[count - 1..count]] {
                let mut tree = DomainMap::default();
                let mut set = DomainSet::default();
                for pattern in selected {
                    assert_eq!(tree.insert(pattern, ()).is_ok(), set.insert(pattern));
                }
                let set = set.finish();
                for host in hosts {
                    assert_eq!(
                        set.contains(host),
                        tree.find(host).is_some(),
                        "{selected:?} {host:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn large_sets_merge_repeated_names() {
        let mut set = DomainSet::default();
        for index in 0..5_000 {
            assert!(set.insert(&format!("name{index}.test")));
            assert!(set.insert(&format!(".name{index}.test")));
        }
        assert!(!set.insert("bad..test"));
        let set = set.finish();
        assert_eq!(set.count, 5_000);
        for index in 0..5_000 {
            assert!(set.contains(&format!("name{index}.test")));
            assert!(set.contains(&format!("www.name{index}.test")));
            assert!(!set.contains(&format!("name{index}.test2")));
        }
        assert!(!set.contains("name5000.test"));
    }
}
