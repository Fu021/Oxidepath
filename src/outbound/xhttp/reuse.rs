use std::{
    io,
    net::IpAddr,
    ops::RangeInclusive,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use rand::Rng;
use serde::Deserialize;
use tokio::sync::OnceCell;

use super::{Connection, RangeOption, h3, http1_upload, invalid};
use tokio_util::either::Either;

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    max_concurrency: RangeOption,
    max_connections: RangeOption,
    c_max_reuse_times: RangeOption,
    h_max_request_times: RangeOption,
    h_max_reusable_secs: RangeOption,
    h_keep_alive_period: i64,
}

/// 没有请求的 HTTP/2 连接保留多久。HTTP/3 由 QUIC 自身的期限决定，HTTP/1.1 由上传池决定。
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

struct Limits {
    concurrency: usize,
    connections: usize,
    reuse: RangeInclusive<usize>,
    requests: RangeInclusive<usize>,
    seconds: RangeInclusive<usize>,
    keep_alive: i64,
}

pub(super) struct Pool {
    limits: Limits,
    entries: Mutex<Vec<Arc<Entry>>>,
}

struct Entry {
    state: Mutex<State>,
    link: OnceCell<Link>,
}

struct State {
    usage: usize,
    uses: usize,
    reuse_limit: usize,
    requests_left: Option<usize>,
    expires: Option<Instant>,
    last_used: Instant,
    /// 是否已有任务等待空闲到期，每个连接至多一个。
    watched: bool,
}

pub(super) enum Link {
    H1(Arc<http1_upload::Pool>),
    H2(
        hyper::client::conn::http2::SendRequest<super::RequestBody>,
        IpAddr,
    ),
    H3(Arc<h3::Session>, IpAddr),
}

pub(super) struct Lease {
    entry: Arc<Entry>,
    pool: Weak<Pool>,
}

impl Pool {
    pub fn new(options: Options) -> io::Result<Arc<Self>> {
        fn range(value: RangeOption, name: &str) -> io::Result<RangeInclusive<usize>> {
            value
                .parse(0..=0)
                .ok_or_else(|| invalid(format!("invalid XHTTP {name}")))
        }
        let concurrency = range(options.max_concurrency, "max-concurrency")?;
        let connections = range(options.max_connections, "max-connections")?;
        let limits = Limits {
            concurrency: rand::rng().random_range(concurrency),
            connections: rand::rng().random_range(connections),
            reuse: range(options.c_max_reuse_times, "c-max-reuse-times")?,
            requests: range(options.h_max_request_times, "h-max-request-times")?,
            seconds: range(options.h_max_reusable_secs, "h-max-reusable-secs")?,
            keep_alive: options.h_keep_alive_period,
        };
        Ok(Arc::new(Self {
            limits,
            entries: Mutex::new(Vec::new()),
        }))
    }

    pub fn keep_alive(&self) -> i64 {
        self.limits.keep_alive
    }

    pub async fn acquire<F, Fut>(self: &Arc<Self>, connect: F) -> io::Result<Lease>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<Link>>,
    {
        let entry = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            entries.retain(|entry| {
                let state = entry
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                state.usage > 0 || entry.usable_idle(&state)
            });
            let best = if entries.is_empty()
                || self.limits.connections > 0 && entries.len() < self.limits.connections
            {
                None
            } else {
                entries
                    .iter()
                    .filter_map(|entry| {
                        let state = entry
                            .state
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        // Since mihomo v1.19.35 a busy entry past `h-max-reusable-secs` is not picked.
                        (entry.is_open()
                            && state.available(self.limits.concurrency)
                            && state
                                .expires
                                .is_none_or(|deadline| Instant::now() <= deadline))
                        .then_some((state.usage, entry))
                    })
                    .min_by_key(|(usage, _)| *usage)
                    .map(|(_, entry)| Arc::clone(entry))
            };
            if let Some(entry) = best {
                let mut state = entry
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                state.usage += 1;
                state.uses += 1;
                if let Some(left) = &mut state.requests_left {
                    *left -= 1;
                }
                drop(state);
                entry
            } else {
                let reuse_limit = rand::rng().random_range(self.limits.reuse.clone());
                let requests = rand::rng().random_range(self.limits.requests.clone());
                let seconds = rand::rng().random_range(self.limits.seconds.clone());
                let entry = Arc::new(Entry {
                    state: Mutex::new(State {
                        usage: 1,
                        uses: 0,
                        reuse_limit,
                        requests_left: (*self.limits.requests.end() > 0)
                            .then(|| requests.saturating_sub(1)),
                        expires: (*self.limits.seconds.end() > 0)
                            .then(|| {
                                Instant::now().checked_add(Duration::from_secs(seconds as u64))
                            })
                            .flatten(),
                        last_used: Instant::now(),
                        watched: false,
                    }),
                    link: OnceCell::new(),
                });
                entries.push(Arc::clone(&entry));
                entry
            }
        };
        let lease = Lease {
            entry,
            pool: Arc::downgrade(self),
        };
        lease.entry.link.get_or_try_init(connect).await?;
        Ok(lease)
    }
}

impl Entry {
    fn is_open(&self) -> bool {
        self.link.get().is_none_or(Link::open)
    }

    fn usable_idle(&self, state: &State) -> bool {
        self.link.get().is_some_and(Link::open)
            && state.available(0)
            && state
                .expires
                .is_none_or(|deadline| Instant::now() <= deadline)
    }
}

impl State {
    fn available(&self, max_concurrency: usize) -> bool {
        self.requests_left != Some(0)
            && (self.reuse_limit == 0 || self.uses < self.reuse_limit)
            && (max_concurrency == 0 || self.usage < max_concurrency)
    }
}

impl Link {
    fn open(&self) -> bool {
        match self {
            Self::H1(_) => true,
            Self::H2(connection, _) => !connection.is_closed(),
            Self::H3(session, _) => session.is_open(),
        }
    }

    pub fn h2(connection: Connection, remote: IpAddr) -> io::Result<Self> {
        match connection {
            Either::Right(connection) => Ok(Self::H2(connection, remote)),
            Either::Left(_) => Err(invalid("XHTTP HTTP/1.1 transport cannot multiplex")),
        }
    }
}

impl Lease {
    fn link(&self) -> io::Result<&Link> {
        self.entry
            .link
            .get()
            .ok_or_else(|| invalid("XHTTP pooled connection is unavailable"))
    }

    pub fn connection(&self) -> io::Result<(h3::Link, IpAddr)> {
        match self.link()? {
            Link::H2(connection, remote) => {
                Ok((h3::Link::Tcp(Either::Right(connection.clone())), *remote))
            }
            Link::H3(session, remote) => Ok((h3::Link::Quic(Arc::clone(session)), *remote)),
            Link::H1(_) => Err(invalid("XHTTP HTTP/1.1 transport cannot multiplex")),
        }
    }

    pub fn http1(&self) -> io::Result<Arc<http1_upload::Pool>> {
        match self.link()? {
            Link::H1(pool) => Ok(Arc::clone(pool)),
            _ => Err(invalid("missing XHTTP HTTP/1.1 upload pool")),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut entries = pool
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut state = self
            .entry
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.usage = state.usage.saturating_sub(1);
        state.last_used = Instant::now();
        if state.usage > 0 {
            return;
        }
        if !self.entry.usable_idle(&state) {
            entries.retain(|entry| !Arc::ptr_eq(entry, &self.entry));
        } else if !state.watched
            && matches!(self.entry.link.get(), Some(Link::H2(..)))
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            state.watched = true;
            runtime.spawn(close_idle(
                Weak::clone(&self.pool),
                Arc::downgrade(&self.entry),
            ));
        }
    }
}

/// 连接空闲到期后移出连接池，最后一个引用释放时随即关闭。
async fn close_idle(pool: Weak<Pool>, entry: Weak<Entry>) {
    let mut due = Instant::now() + IDLE_TIMEOUT;
    loop {
        tokio::time::sleep_until(due.into()).await;
        let (Some(pool), Some(entry)) = (pool.upgrade(), entry.upgrade()) else {
            return;
        };
        let mut entries = pool
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut state = entry
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        due = state.last_used + IDLE_TIMEOUT;
        if state.usage > 0 {
            state.watched = false;
            return;
        }
        if due <= Instant::now() {
            entries.retain(|other| !Arc::ptr_eq(other, &entry));
            return;
        }
    }
}
