use std::{
    hash::{BuildHasher, RandomState},
    num::NonZeroUsize,
    sync::{LazyLock, Mutex},
    time::Duration,
};

use lru::LruCache;
use serde::Deserialize;
use tokio::time::Instant;

use super::{Member, SelectionContext};

const STICKY_TTL: Duration = Duration::from_secs(600);
const STICKY_CAPACITY: NonZeroUsize = NonZeroUsize::new(1000).unwrap();
static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Strategy {
    #[default]
    #[serde(alias = "")]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum HashKey {
    #[default]
    #[serde(rename = "")]
    Default,
    InUser,
}

pub(super) enum LoadBalance {
    RoundRobin(Mutex<usize>),
    ConsistentHashing(HashKey),
    StickySessions {
        key: HashKey,
        sessions: Mutex<LruCache<u64, (usize, Instant)>>,
    },
}

impl LoadBalance {
    pub fn new(strategy: Strategy, key: HashKey) -> Self {
        match strategy {
            Strategy::RoundRobin => Self::RoundRobin(Mutex::default()),
            Strategy::ConsistentHashing => Self::ConsistentHashing(key),
            Strategy::StickySessions => Self::StickySessions {
                key,
                sessions: Mutex::new(LruCache::new(STICKY_CAPACITY)),
            },
        }
    }

    pub fn select<'members, 'name>(
        &self,
        members: &'members [Member<'name>],
        context: SelectionContext<'_>,
        touch: bool,
        alive: impl Fn(&Member<'name>) -> bool,
    ) -> &'members Member<'name> {
        let count = members.len();
        match self {
            Self::RoundRobin(cursor) => {
                let mut cursor = cursor.lock().unwrap();
                for offset in 0..count {
                    let index = (*cursor + offset) % count;
                    if alive(&members[index]) {
                        if touch {
                            *cursor = (index + 1) % count;
                        }
                        return &members[index];
                    }
                }
                &members[0]
            }
            Self::ConsistentHashing(key) => {
                let hash = destination_hash(context, *key, false);
                let hashed =
                    (0..5).map(|attempt| &members[jump_hash(hash.wrapping_add(attempt), count)]);
                hashed
                    .chain(members.iter())
                    .find(|member| alive(member))
                    .unwrap_or(&members[0])
            }
            Self::StickySessions { key, sessions } => {
                let hash = destination_hash(context, *key, true);
                let mut sessions = sessions.lock().unwrap();
                let cached = sessions
                    .get(&hash)
                    .copied()
                    .filter(|(index, stored)| *index < count && stored.elapsed() < STICKY_TTL);
                let mut index =
                    cached.map_or_else(|| random_bucket(hash, count), |(index, _)| index);
                for _ in 0..4 {
                    if alive(&members[index]) {
                        if cached.is_none_or(|(previous, _)| previous != index) {
                            sessions.put(hash, (index, Instant::now()));
                        }
                        return &members[index];
                    }
                    index = random_bucket(hash, count);
                }
                sessions.put(hash, (0, Instant::now()));
                &members[0]
            }
        }
    }
}

fn destination_hash(context: SelectionContext<'_>, key: HashKey, sticky: bool) -> u64 {
    if key == HashKey::InUser && !context.user.is_empty() {
        return HASHER.hash_one(context.user);
    }
    let address;
    let destination = if context.host.parse::<std::net::IpAddr>().is_ok() {
        context.host
    } else if let Some(domain) = psl::domain_str(context.host) {
        domain
    } else if let Some(ip) = context.destination {
        address = ip.to_string();
        &address
    } else {
        ""
    };
    if sticky && let Some(source) = context.source {
        HASHER.hash_one(format!("{source}{destination}"))
    } else {
        HASHER.hash_one(destination)
    }
}

fn random_bucket(hash: u64, count: usize) -> usize {
    jump_hash(hash.wrapping_add(rand::random()), count)
}

fn jump_hash(mut key: u64, buckets: usize) -> usize {
    let mut bucket = 0;
    let mut next = 0;
    while next < buckets {
        bucket = next;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        next = ((bucket + 1) as f64 * (2_147_483_648.0 / ((key >> 33) + 1) as f64)) as usize;
    }
    bucket
}
