use std::{collections::HashMap, io, time::Duration};

use async_compression::tokio::bufread::GzipDecoder;
use futures_util::TryStreamExt;
use http_body_util::BodyExt;
use hyper::{
    StatusCode,
    header::{
        ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, COOKIE, ETAG, HOST, HeaderMap,
        HeaderName, HeaderValue, IF_NONE_MATCH, LOCATION, PROXY_AUTHORIZATION, RANGE, USER_AGENT,
    },
};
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
        })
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
            let (response, connection) =
                http::get(snapshot, &self.proxy, &url, headers.clone()).await?;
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
                for field in [AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION, HOST] {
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
