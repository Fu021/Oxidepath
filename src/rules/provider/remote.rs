use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    net::IpAddr,
    path::Path,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use async_compression::tokio::bufread::GzipDecoder;
use aws_lc_rs::digest::{SHA256, digest};
use futures_util::TryStreamExt;
use http_body_util::BodyExt;
use hyper::{
    StatusCode,
    header::{
        ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, COOKIE, ETAG, HOST, HeaderMap,
        HeaderName, HeaderValue, IF_NONE_MATCH, LOCATION, PROXY_AUTHORIZATION, RANGE, USER_AGENT,
    },
};
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncReadExt, time};
use tokio_util::io::StreamReader;
use url::Url;

use crate::{config::DEFAULT_USER_AGENT, runtime::Snapshot};

mod http;

pub struct RemoteProvider {
    url: Url,
    proxy: String,
    headers: HeaderMap,
    limit: usize,
    etag_support: bool,
    zero_trust: bool,
}

pub enum Download {
    Changed {
        contents: Vec<u8>,
        etag: Option<HeaderValue>,
    },
    NotModified,
}

impl RemoteProvider {
    pub fn new(
        url: &str,
        proxy: String,
        headers: HashMap<String, Vec<String>>,
        limit: i64,
        etag_support: bool,
    ) -> io::Result<Self> {
        let url = Url::parse(url).map_err(io::Error::other)?;
        if !is_http(&url) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an HTTP or HTTPS provider URL",
            ));
        }
        let mut parsed = HeaderMap::new();
        for (name, values) in headers {
            let name = HeaderName::try_from(name).map_err(io::Error::other)?;
            for value in values {
                let mut value = HeaderValue::try_from(value).map_err(io::Error::other)?;
                value.set_sensitive(true);
                parsed.append(&name, value);
            }
        }
        let limit = if limit > 0 {
            usize::try_from(limit).unwrap_or(usize::MAX)
        } else {
            usize::MAX
        };
        Ok(Self {
            url,
            proxy,
            headers: parsed,
            limit,
            etag_support,
            zero_trust: false,
        })
    }

    /// Verifies HTTPS origins only against the embedded Mozilla roots.
    pub(crate) fn zero_trust(mut self) -> Self {
        self.zero_trust = true;
        self
    }

    pub(crate) fn etag_support(&self) -> bool {
        self.etag_support
    }

    pub(crate) fn url(&self) -> &str {
        self.url.as_str()
    }

    pub async fn download(
        &self,
        snapshot: &Snapshot,
        etag: Option<HeaderValue>,
        observe_headers: impl AsyncFnOnce(&HeaderMap),
    ) -> io::Result<Download> {
        time::timeout(
            Duration::from_secs(20),
            self.fetch(Some(snapshot), etag, observe_headers, true),
        )
        .await?
    }

    pub(crate) async fn download_database(
        &self,
        snapshot: Option<&Snapshot>,
    ) -> io::Result<Vec<u8>> {
        let Download::Changed { contents, .. } = time::timeout(
            Duration::from_secs(90),
            self.fetch(snapshot, None, async |_| {}, true),
        )
        .await??
        else {
            return Err(io::Error::other("unexpected 304 database response"));
        };
        Ok(contents)
    }

    /// Downloads a successful response body within `limit`.
    pub(crate) async fn download_within(
        &self,
        snapshot: &Snapshot,
        limit: Duration,
    ) -> io::Result<Vec<u8>> {
        let Download::Changed { contents, .. } =
            time::timeout(limit, self.fetch(Some(snapshot), None, async |_| {}, true)).await??
        else {
            return Err(io::Error::other("unexpected conditional response"));
        };
        Ok(contents)
    }

    pub(crate) async fn download_response_body(&self, snapshot: &Snapshot) -> io::Result<Vec<u8>> {
        let Download::Changed { contents, .. } = time::timeout(
            Duration::from_secs(90),
            self.fetch(Some(snapshot), None, async |_| {}, false),
        )
        .await??
        else {
            return Err(io::Error::other("unexpected conditional response"));
        };
        Ok(contents)
    }

    async fn fetch(
        &self,
        snapshot: Option<&Snapshot>,
        etag: Option<HeaderValue>,
        observe_headers: impl AsyncFnOnce(&HeaderMap),
        require_success: bool,
    ) -> io::Result<Download> {
        let mut headers = self.headers.clone();
        let user_agent = snapshot.map_or(DEFAULT_USER_AGENT, |snapshot| &snapshot.config.global_ua);
        if !user_agent.is_empty() && !headers.contains_key(USER_AGENT) {
            headers.insert(
                USER_AGENT,
                HeaderValue::from_str(user_agent).map_err(io::Error::other)?,
            );
        }
        let gzip = !headers.contains_key(ACCEPT_ENCODING) && !headers.contains_key(RANGE);
        if gzip {
            headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        }
        let conditional = self.etag_support && etag.is_some();
        if conditional && let Some(etag) = etag {
            headers.insert(IF_NONE_MATCH, etag);
        }
        let mut url = self.url.clone();
        let mut redirects = 0;
        let (response, _connection) = loop {
            let (response, connection) = http::get(
                snapshot,
                &self.proxy,
                &url,
                headers.clone(),
                self.zero_trust,
            )
            .await?;
            if !matches!(
                response.status(),
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) || !response.headers().contains_key(LOCATION)
            {
                break (response, connection);
            }
            let location = response.headers()[LOCATION]
                .to_str()
                .map_err(io::Error::other)?;
            let next = url.join(location).map_err(io::Error::other)?;
            if redirects == 10 || !is_http(&next) {
                return Err(io::Error::other("invalid provider redirect"));
            }
            if url.origin() != next.origin() {
                headers.remove(HOST);
            }
            if !same_redirect_domain(&url, &next) {
                for field in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION] {
                    headers.remove(field);
                }
            }
            url = next;
            redirects += 1;
        };
        observe_headers(response.headers()).await;
        if response.status() == StatusCode::NOT_MODIFIED && conditional {
            return Ok(Download::NotModified);
        }
        if require_success && !response.status().is_success() {
            return Err(io::Error::other(response.status().to_string()));
        }
        let etag = self
            .etag_support
            .then(|| response.headers().get(ETAG).cloned())
            .flatten();
        let compressed = gzip
            && response
                .headers()
                .get(CONTENT_ENCODING)
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
        let stream = StreamReader::new(
            response
                .into_body()
                .into_data_stream()
                .map_err(io::Error::other),
        );
        let limit = self.limit as u64;
        let mut contents = Vec::new();
        if compressed {
            let mut decoder = GzipDecoder::new(stream);
            decoder.multiple_members(true);
            decoder.take(limit).read_to_end(&mut contents).await?;
        } else {
            stream.take(limit).read_to_end(&mut contents).await?;
        }
        Ok(Download::Changed { contents, etag })
    }
}

fn is_http(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.host().is_some()
}

fn same_redirect_domain(previous: &Url, next: &Url) -> bool {
    let (Some(prev), Some(curr)) = (previous.host_str(), next.host_str()) else {
        return false;
    };
    let prev = prev.trim_end_matches('.');
    let curr = curr.trim_end_matches('.');
    if prev.eq_ignore_ascii_case(curr) {
        return true;
    }
    if prev.parse::<IpAddr>().is_ok() || curr.parse::<IpAddr>().is_ok() {
        return false;
    }
    let prev = prev.to_ascii_lowercase();
    let curr = curr.to_ascii_lowercase();
    curr.ends_with(&prev) && curr.as_bytes().get(curr.len() - prev.len() - 1) == Some(&b'.')
}

#[derive(Default, Deserialize, Serialize)]
struct EtagEntry {
    hash: String,
    etag: String,
}

static ETAG_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// mihomo 资源获取器在连续失败 `failures` 次后的重试间隔：从 `min(10 秒, interval)` 起每次翻倍，
/// 不超过 `interval`。没有失败时返回 `None`。
pub(crate) fn backoff(interval: Duration, failures: u32) -> Option<Duration> {
    if failures == 0 {
        return None;
    }
    let min = interval.min(Duration::from_secs(10));
    if min >= interval {
        return Some(interval);
    }
    let scaled = min.as_secs_f64() * 2f64.powi(failures.min(64) as i32);
    Some(if scaled >= interval.as_secs_f64() {
        interval
    } else {
        Duration::from_secs_f64(scaled).max(min)
    })
}

/// 订阅定时器按更新时间计算的等待时间，没有更新时间时立即到期。
pub(crate) fn first_wait(
    interval: Duration,
    updated_at: Option<std::time::SystemTime>,
) -> Duration {
    updated_at.map_or(Duration::ZERO, |updated| {
        interval.saturating_sub(updated.elapsed().unwrap_or_default())
    })
}

/// mihomo 资源获取器定时或文件变化时的刷新日志；`Ok` 表示内容是否变化。
pub(crate) fn log_update(name: &str, result: &io::Result<bool>) {
    use crate::{config::LogLevel, logging};

    match result {
        Err(error) => logging::print(
            LogLevel::Error,
            &format!("[Provider] {name} pull error: {error}"),
        ),
        Ok(true) => logging::print(
            LogLevel::Info,
            &format!("[Provider] {name}'s content update"),
        ),
        Ok(false) => logging::log(LogLevel::Debug, || {
            format!("[Provider] {name}'s content doesn't change")
        }),
    }
}

/// 本地内容早于一个更新间隔时，mihomo 在首次定时之前先强制刷新。
pub(crate) fn log_stale(name: &str) {
    crate::logging::print(
        crate::config::LogLevel::Warning,
        &format!("[Provider] {name} not updated for a long time, force refresh"),
    );
}

pub(crate) fn content_hash(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes).as_ref().try_into().unwrap()
}

fn hash_hex(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in hash {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(crate) fn lookup_etag(directory: &Path, url: &str, hash: &[u8; 32]) -> Option<HeaderValue> {
    let _guard = ETAG_LOCK.get_or_init(Mutex::default).lock().unwrap();
    let path = directory.join("oxidepath-etag.json");
    let data = fs::read(path).ok()?;
    let map: BTreeMap<String, EtagEntry> = serde_json::from_slice(&data).ok()?;
    let entry = map.get(url)?;
    if entry.hash != hash_hex(hash) || entry.etag.is_empty() {
        return None;
    }
    HeaderValue::from_str(&entry.etag).ok()
}

pub(crate) fn store_etag(directory: &Path, url: &str, hash: &[u8; 32], etag: Option<&HeaderValue>) {
    let _guard = ETAG_LOCK.get_or_init(Mutex::default).lock().unwrap();
    let path = directory.join("oxidepath-etag.json");
    let mut map: BTreeMap<String, EtagEntry> = fs::read(&path)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default();
    let etag_text = etag
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    map.insert(
        url.to_owned(),
        EtagEntry {
            hash: hash_hex(hash),
            etag: etag_text,
        },
    );
    let Ok(bytes) = serde_json::to_vec(&map) else {
        return;
    };
    let Ok(()) = crate::files::create_dir_all(directory) else {
        return;
    };
    let Ok(mut temp) = crate::files::temporary_for(&path, crate::files::FILE_MODE) else {
        return;
    };
    use std::io::Write;
    if temp.write_all(&bytes).is_ok() && temp.as_file().sync_all().is_ok() {
        let _ = temp.persist(path);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::backoff;

    #[test]
    fn backoff_follows_reference_fetcher() {
        let secs = Duration::from_secs;
        assert_eq!(backoff(secs(300), 0), None);
        let steps: Vec<_> = (1..=5)
            .map(|failures| backoff(secs(300), failures).unwrap())
            .collect();
        assert_eq!(steps, [secs(20), secs(40), secs(80), secs(160), secs(300)]);
        // Intervals up to 10 seconds retry at the interval itself.
        assert_eq!(backoff(secs(5), 3), Some(secs(5)));
        assert_eq!(backoff(secs(15), 1), Some(secs(15)));
        assert_eq!(backoff(secs(3600), u32::MAX), Some(secs(3600)));
    }
}
