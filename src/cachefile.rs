//! One-time import of mihomo's `cache.db`.
//!
//! mihomo keeps proxy selections, fake-IP mappings, controller storage and
//! subscription traffic in a bbolt database. Oxidepath stores the same state in
//! its own files. When the configuration directory has a `cache.db`, each
//! Oxidepath file that does not exist yet is created from the matching bucket
//! before the configuration loads. Existing Oxidepath files always win, and
//! `cache.db` itself is only read.
//!
//! ETags are not imported: mihomo keys them by an MD5 of the cached file,
//! Oxidepath by SHA-256, so the first refresh downloads the file again.

use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    net::IpAddr,
    path::Path,
};

const MAGIC: u32 = 0xED0C_DAED;
const VERSION: u32 = 2;
const BRANCH: u16 = 0x01;
const LEAF: u16 = 0x02;
const BUCKET_LEAF: u32 = 0x01;
const PAGE_HEADER: usize = 16;
const ELEMENT: usize = 16;
const MAX_DEPTH: usize = 64;
/// Larger files are left alone rather than read into memory.
const FILE_LIMIT: u64 = 256 << 20;

const OFFSET_KEY: &[u8] = b"key-offset-fake-ip";
const CYCLE_KEY: &[u8] = b"key-cycle-fake-ip";

/// A read-only view of a bbolt database held in memory.
struct Database {
    data: Vec<u8>,
    page_size: usize,
    root: u64,
}

type Bucket = BTreeMap<Vec<u8>, Value>;

enum Value {
    Data(Vec<u8>),
    Bucket(Bucket),
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

fn u16_at(data: &[u8], offset: usize) -> io::Result<u16> {
    data.get(offset..offset + 2)
        .map(|bytes| u16::from_le_bytes(bytes.try_into().unwrap()))
        .ok_or_else(|| invalid("truncated page"))
}

fn u32_at(data: &[u8], offset: usize) -> io::Result<u32> {
    data.get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
        .ok_or_else(|| invalid("truncated page"))
}

fn u64_at(data: &[u8], offset: usize) -> io::Result<u64> {
    data.get(offset..offset + 8)
        .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap()))
        .ok_or_else(|| invalid("truncated page"))
}

fn fnv64a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

impl Database {
    fn parse(data: Vec<u8>) -> io::Result<Self> {
        // Meta pages 0 and 1 alternate between transactions; use the newest valid one.
        let meta = |offset: usize| -> Option<(u64, u32, u64)> {
            let meta = data.get(offset + PAGE_HEADER..offset + PAGE_HEADER + 64)?;
            let field = |at: usize| u32::from_le_bytes(meta[at..at + 4].try_into().unwrap());
            let wide = |at: usize| u64::from_le_bytes(meta[at..at + 8].try_into().unwrap());
            (field(0) == MAGIC && field(4) == VERSION && wide(56) == fnv64a(&meta[..56]))
                .then(|| (wide(48), field(8), wide(16)))
        };
        // bbolt falls back to the second meta page when the first is damaged;
        // its offset then depends on the page size, so try the common ones.
        let (_, size, root) = match meta(0) {
            Some(first) => match meta(first.1 as usize) {
                Some(second) if second.0 > first.0 && second.1 == first.1 => second,
                _ => first,
            },
            None => [4096, 16384, 65536]
                .into_iter()
                .find_map(|size| meta(size).filter(|meta| meta.1 as usize == size))
                .ok_or_else(|| invalid("invalid bbolt meta page"))?,
        };
        let page_size = usize::try_from(size)
            .ok()
            .filter(|size| (512..=1 << 16).contains(size) && size.is_power_of_two())
            .ok_or_else(|| invalid("invalid bbolt page size"))?;
        Ok(Self {
            data,
            page_size,
            root,
        })
    }

    fn page(&self, id: u64) -> io::Result<&[u8]> {
        let start = usize::try_from(id)
            .ok()
            .and_then(|id| id.checked_mul(self.page_size))
            .ok_or_else(|| invalid("page out of range"))?;
        let overflow = u32_at(&self.data, start + 12)? as usize;
        let end = (overflow + 1)
            .checked_mul(self.page_size)
            .and_then(|length| start.checked_add(length))
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| invalid("page out of range"))?;
        Ok(&self.data[start..end])
    }

    fn buckets(&self) -> io::Result<Bucket> {
        let mut bucket = Bucket::new();
        self.collect(self.page(self.root)?, &mut bucket, 0)?;
        Ok(bucket)
    }

    fn collect(&self, page: &[u8], bucket: &mut Bucket, depth: usize) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(invalid("bbolt tree too deep"));
        }
        let flags = u16_at(page, 8)?;
        let count = usize::from(u16_at(page, 10)?);
        for index in 0..count {
            let element = PAGE_HEADER + index * ELEMENT;
            if flags & BRANCH != 0 {
                let child = u64_at(page, element + 8)?;
                self.collect(self.page(child)?, bucket, depth + 1)?;
            } else if flags & LEAF != 0 {
                let kind = u32_at(page, element)?;
                let position = u32_at(page, element + 4)? as usize;
                let key_size = u32_at(page, element + 8)? as usize;
                let value_size = u32_at(page, element + 12)? as usize;
                let key_start = element + position;
                let value_start = key_start + key_size;
                let key = page
                    .get(key_start..value_start)
                    .ok_or_else(|| invalid("truncated leaf"))?;
                let value = page
                    .get(value_start..value_start + value_size)
                    .ok_or_else(|| invalid("truncated leaf"))?;
                let value = if kind & BUCKET_LEAF != 0 {
                    Value::Bucket(self.bucket(value, depth + 1)?)
                } else {
                    Value::Data(value.to_vec())
                };
                bucket.insert(key.to_vec(), value);
            } else {
                return Err(invalid("unexpected bbolt page type"));
            }
        }
        Ok(())
    }

    fn bucket(&self, header: &[u8], depth: usize) -> io::Result<Bucket> {
        let root = u64_at(header, 0)?;
        let mut bucket = Bucket::new();
        if root == 0 {
            // Small buckets store their only page inline after the header.
            let page = header
                .get(16..)
                .ok_or_else(|| invalid("truncated bucket"))?;
            self.collect(page, &mut bucket, depth)?;
        } else {
            self.collect(self.page(root)?, &mut bucket, depth)?;
        }
        Ok(bucket)
    }
}

/// The subset of MessagePack written by mihomo's storage entries.
mod msgpack {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub(super) enum Item<'a> {
        Bytes(&'a [u8]),
        Time(SystemTime),
        Other,
    }

    pub(super) struct Reader<'a>(pub(super) &'a [u8]);

    impl<'a> Reader<'a> {
        fn take(&mut self, length: usize) -> Option<&'a [u8]> {
            let (head, tail) = self.0.split_at_checked(length)?;
            self.0 = tail;
            Some(head)
        }

        fn number(&mut self, length: usize) -> Option<usize> {
            let bytes = self.take(length)?;
            Some(
                bytes
                    .iter()
                    .fold(0, |value, byte| value << 8 | usize::from(*byte)),
            )
        }

        pub(super) fn map_length(&mut self) -> Option<usize> {
            match *self.take(1)?.first()? {
                marker @ 0x80..=0x8f => Some(usize::from(marker & 0x0f)),
                0xde => self.number(2),
                0xdf => self.number(4),
                _ => None,
            }
        }

        pub(super) fn item(&mut self) -> Option<Item<'a>> {
            let marker = *self.take(1)?.first()?;
            let length = match marker {
                0xa0..=0xbf => usize::from(marker & 0x1f),
                0xc4 | 0xd9 => self.number(1)?,
                0xc5 | 0xda => self.number(2)?,
                0xc6 | 0xdb => self.number(4)?,
                0xc0 | 0xc2 | 0xc3 | 0x00..=0x7f | 0xe0..=0xff => return Some(Item::Other),
                0xd6 | 0xd7 | 0xc7 => {
                    let length = match marker {
                        0xd6 => 4,
                        0xd7 => 8,
                        _ => self.number(1)?,
                    };
                    let kind = self.take(1)?[0];
                    let data = self.take(length)?;
                    return Some(if kind == 0xff {
                        timestamp(data).map_or(Item::Other, Item::Time)
                    } else {
                        Item::Other
                    });
                }
                _ => return None,
            };
            self.take(length).map(Item::Bytes)
        }
    }

    fn timestamp(data: &[u8]) -> Option<SystemTime> {
        let (seconds, nanos) = match data.len() {
            4 => (u64::from(u32::from_be_bytes(data.try_into().ok()?)), 0),
            8 => {
                let value = u64::from_be_bytes(data.try_into().ok()?);
                (value & 0x3_ffff_ffff, (value >> 34) as u32)
            }
            12 => {
                let nanos = u32::from_be_bytes(data[..4].try_into().ok()?);
                let seconds = i64::from_be_bytes(data[4..].try_into().ok()?);
                (u64::try_from(seconds).ok()?, nanos)
            }
            _ => return None,
        };
        UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
    }
}

/// Decodes a `StorageData{Data, Time}` entry.
fn storage_entry(value: &[u8]) -> Option<(Vec<u8>, std::time::SystemTime)> {
    let mut reader = msgpack::Reader(value);
    let (mut data, mut time) = (None, None);
    for _ in 0..reader.map_length()? {
        let msgpack::Item::Bytes(name) = reader.item()? else {
            return None;
        };
        match (name, reader.item()?) {
            (b"Data", msgpack::Item::Bytes(bytes)) => data = Some(bytes.to_vec()),
            (b"Time", msgpack::Item::Time(value)) => time = Some(value),
            _ => {}
        }
    }
    Some((data?, time.unwrap_or(std::time::UNIX_EPOCH)))
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        _ => None,
    }
}

fn data(bucket: &Bucket) -> impl Iterator<Item = (&[u8], &[u8])> {
    bucket.iter().filter_map(|(key, value)| match value {
        Value::Data(value) => Some((key.as_slice(), value.as_slice())),
        Value::Bucket(_) => None,
    })
}

fn selections(bucket: &Bucket) -> HashMap<String, String> {
    data(bucket)
        .filter_map(|(group, member)| {
            Some((
                String::from_utf8(group.to_vec()).ok()?,
                String::from_utf8(member.to_vec()).ok()?,
            ))
        })
        .collect()
}

fn storage(bucket: &Bucket) -> Vec<(Vec<u8>, String)> {
    let mut entries = data(bucket)
        .filter_map(|(key, value)| {
            let (data, time) = storage_entry(value)?;
            Some((time, key.to_vec(), String::from_utf8(data).ok()?))
        })
        .collect::<Vec<_>>();
    // Oxidepath evicts from the front, as mihomo evicts the oldest entries.
    entries.sort_by_key(|(time, ..)| *time);
    entries
        .into_iter()
        .map(|(_, key, value)| (key, value))
        .collect()
}

/// Rebuilds a fake-IP pool from a bucket that maps both host → address and
/// address → host.
fn fake_ip(bucket: &Bucket) -> serde_json::Value {
    let lookup = |key: &[u8]| match bucket.get(key) {
        Some(Value::Data(value)) => Some(value.as_slice()),
        _ => None,
    };
    let mut entries = serde_json::Map::new();
    for (host, value) in data(bucket) {
        if host == OFFSET_KEY || host == CYCLE_KEY {
            continue;
        }
        let Some(ip) = address(value) else {
            continue;
        };
        // Only keep a mapping that its reverse entry confirms; a four-byte host
        // name could otherwise look like an address key.
        if lookup(value) != Some(host) {
            continue;
        }
        if let Ok(host) = std::str::from_utf8(host) {
            entries.insert(host.to_owned(), ip.to_string().into());
        }
    }
    serde_json::json!({
        "offset": lookup(OFFSET_KEY).and_then(address),
        "cycle": lookup(CYCLE_KEY).is_some(),
        "entries": entries,
    })
}

fn write_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::files::create_dir_all(directory)?;
    let mut file = crate::files::temporary_for(path, crate::files::FILE_MODE)?;
    io::Write::write_all(&mut file, contents)?;
    file.as_file().sync_all()?;
    // Never replace a file created concurrently by the running configuration.
    file.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

/// Imports `directory/cache.db` into missing Oxidepath state files. Problems are
/// reported and otherwise ignored, as mihomo starts without an unusable cache.
pub(crate) fn migrate(directory: &Path) {
    let path = directory.join("cache.db");
    let database = match fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= FILE_LIMIT => {
            fs::read(&path).and_then(Database::parse)
        }
        Ok(_) => return,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => Err(error),
    };
    let buckets = match database.and_then(|database| database.buckets()) {
        Ok(buckets) => buckets,
        Err(error) => {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!("[CacheFile] import {}: {error}", path.display()),
            );
            return;
        }
    };
    for (name, bucket) in &buckets {
        let Value::Bucket(bucket) = bucket else {
            continue;
        };
        let result = match name.as_slice() {
            b"selected" => import(directory, "oxidepath-selected.json", || {
                let mut json = serde_json::to_vec(&selections(bucket))?;
                json.push(b'\n');
                Ok(json)
            }),
            b"fakeip" => import(directory, "oxidepath-fakeip.json", || {
                Ok(serde_json::to_vec(&fake_ip(bucket))?)
            }),
            b"fakeip6" => import(directory, "oxidepath-fakeip6.json", || {
                Ok(serde_json::to_vec(&fake_ip(bucket))?)
            }),
            b"storage" => import(directory, "oxidepath-storage.json", || {
                crate::controller::storage::encode(storage(bucket))
            }),
            b"subscriptioninfo" => data(bucket).try_for_each(|(provider, info)| {
                let Some(info) = crate::outbound::subscription_info_json(info) else {
                    return Ok(());
                };
                let file = Path::new("oxidepath-subscriptions")
                    .join(format!("{:x}.json", md5::compute(provider)));
                import(directory, &file, || Ok(info))
            }),
            _ => Ok(()),
        };
        if let Err(error) = result {
            crate::logging::print(
                crate::config::LogLevel::Warning,
                &format!(
                    "[CacheFile] import {} bucket {}: {error}",
                    path.display(),
                    String::from_utf8_lossy(name)
                ),
            );
        }
    }
}

fn import(
    directory: &Path,
    file: impl AsRef<Path>,
    contents: impl FnOnce() -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let target = directory.join(file);
    if fs::symlink_metadata(&target).is_ok() {
        return Ok(());
    }
    match write_new(&target, &contents()?) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Pairs<'a> = &'a [(&'a [u8], &'a [u8])];

    /// Builds a two-meta-page database whose root page lists `buckets`, each
    /// stored inline.
    fn database(buckets: &[(&[u8], Pairs<'_>)]) -> Vec<u8> {
        const SIZE: usize = 4096;
        fn leaf(entries: &[(&[u8], &[u8], u32)]) -> Vec<u8> {
            let mut page = vec![0; PAGE_HEADER];
            page[8..10].copy_from_slice(&LEAF.to_le_bytes());
            page[10..12].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            let mut payload = Vec::new();
            let table = PAGE_HEADER + entries.len() * ELEMENT;
            for (index, (key, value, flags)) in entries.iter().enumerate() {
                let element = PAGE_HEADER + index * ELEMENT;
                let position = table + payload.len() - element;
                page.extend_from_slice(&flags.to_le_bytes());
                page.extend_from_slice(&(position as u32).to_le_bytes());
                page.extend_from_slice(&(key.len() as u32).to_le_bytes());
                page.extend_from_slice(&(value.len() as u32).to_le_bytes());
                payload.extend_from_slice(key);
                payload.extend_from_slice(value);
            }
            page.extend_from_slice(&payload);
            page
        }
        let inline = buckets
            .iter()
            .map(|(name, entries)| {
                let entries = entries
                    .iter()
                    .map(|(key, value)| (*key, *value, 0))
                    .collect::<Vec<_>>();
                let mut value = vec![0; 16];
                value.extend_from_slice(&leaf(&entries));
                (name.to_vec(), value)
            })
            .collect::<Vec<_>>();
        let root = leaf(
            &inline
                .iter()
                .map(|(name, value)| (name.as_slice(), value.as_slice(), BUCKET_LEAF))
                .collect::<Vec<_>>(),
        );
        let mut data = vec![0; SIZE * 3];
        for (page, txid) in [(0, 1u64), (1, 2)] {
            let meta = &mut data[page * SIZE + PAGE_HEADER..page * SIZE + PAGE_HEADER + 64];
            meta[0..4].copy_from_slice(&MAGIC.to_le_bytes());
            meta[4..8].copy_from_slice(&VERSION.to_le_bytes());
            meta[8..12].copy_from_slice(&(SIZE as u32).to_le_bytes());
            // Page 0 points at a missing root so the test proves page 1 wins.
            let root = if page == 0 { 9 } else { 2 };
            meta[16..24].copy_from_slice(&(root as u64).to_le_bytes());
            meta[48..56].copy_from_slice(&txid.to_le_bytes());
            let checksum = fnv64a(&meta[..56]);
            meta[56..64].copy_from_slice(&checksum.to_le_bytes());
        }
        data[2 * SIZE..2 * SIZE + root.len()].copy_from_slice(&root);
        data
    }

    fn storage_value(data: &[u8], seconds: u32) -> Vec<u8> {
        let mut value = vec![0x82, 0xa4];
        value.extend_from_slice(b"Data");
        value.extend_from_slice(&[0xc4, data.len() as u8]);
        value.extend_from_slice(data);
        value.push(0xa4);
        value.extend_from_slice(b"Time");
        value.extend_from_slice(&[0xd6, 0xff]);
        value.extend_from_slice(&seconds.to_be_bytes());
        value
    }

    #[test]
    fn imports_missing_files() {
        let directory = tempfile::tempdir().unwrap();
        let newer = storage_value(b"{\"b\":2}", 200);
        let older = storage_value(b"[1]", 100);
        let fake = [198u8, 18, 0, 5];
        let offset = [198u8, 18, 0, 9];
        let cache = database(&[
            (
                b"fakeip",
                &[
                    (b"example.com", &fake),
                    (&fake, b"example.com"),
                    (OFFSET_KEY, &offset),
                    (b"a.cn", &[198, 18, 0, 7]),
                ],
            ),
            (b"selected", &[(b"group", b"node")]),
            (b"storage", &[(b"first", &newer), (b"second", &older)]),
            (
                b"subscriptioninfo",
                &[(b"remote", b"upload=1; download=2; total=3; expire=4")],
            ),
        ]);
        fs::write(directory.path().join("cache.db"), cache).unwrap();
        fs::write(directory.path().join("oxidepath-storage.json"), "[]").unwrap();
        migrate(directory.path());
        let read = |name: &str| {
            serde_json::from_slice::<serde_json::Value>(
                &fs::read(directory.path().join(name)).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(
            read("oxidepath-selected.json"),
            serde_json::json!({"group": "node"})
        );
        assert_eq!(
            read("oxidepath-fakeip.json"),
            serde_json::json!({
                "offset": "198.18.0.9",
                "cycle": false,
                "entries": {"example.com": "198.18.0.5"},
            })
        );
        // Existing Oxidepath state is kept.
        assert_eq!(read("oxidepath-storage.json"), serde_json::json!([]));
        let subscription = format!("oxidepath-subscriptions/{:x}.json", md5::compute("remote"));
        assert_eq!(
            read(&subscription),
            serde_json::json!({"Upload": 1, "Download": 2, "Total": 3, "Expire": 4})
        );

        fs::remove_file(directory.path().join("oxidepath-storage.json")).unwrap();
        migrate(directory.path());
        let entries = read("oxidepath-storage.json");
        let keys = entries
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["value"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(keys, ["[1]", "{\"b\":2}"]);
    }

    #[test]
    fn rejects_corrupt_databases() {
        let mut cache = database(&[]);
        assert!(
            Database::parse(cache.clone())
                .and_then(|db| db.buckets())
                .is_ok()
        );
        cache[16] ^= 1;
        cache[4096 + 16] ^= 1;
        assert!(Database::parse(cache).is_err());
        assert!(Database::parse(vec![0; 100]).is_err());
    }
}
