use std::{collections::HashMap, io, sync::OnceLock, time::Duration};

use reqwest::{
    Client, StatusCode,
    header::{ETAG, HeaderMap, HeaderName, HeaderValue, IF_NONE_MATCH},
};
use url::Url;

pub struct RemoteProvider {
    url: Url,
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
        headers: HashMap<String, Vec<String>>,
        limit: i64,
        etag_support: bool,
    ) -> io::Result<Self> {
        let url = Url::parse(url).map_err(io::Error::other)?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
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
            headers: parsed,
            limit,
            etag_support,
        })
    }

    pub async fn download(
        &self,
        etag: Option<HeaderValue>,
        observe_headers: impl AsyncFnOnce(&HeaderMap),
    ) -> io::Result<Download> {
        static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
        let client = CLIENT
            .get_or_init(|| {
                Client::builder()
                    .no_proxy()
                    .timeout(Duration::from_secs(20))
                    .user_agent(concat!("oxidepath/", env!("CARGO_PKG_VERSION")))
                    .build()
                    .map_err(|error| error.to_string())
            })
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?;
        let mut request = client.get(self.url.clone()).headers(self.headers.clone());
        let conditional = self.etag_support && etag.is_some();
        if conditional && let Some(etag) = etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let mut response = request.send().await.map_err(request_error)?;
        observe_headers(response.headers()).await;
        if response.status() == StatusCode::NOT_MODIFIED && conditional {
            return Ok(Download::NotModified);
        }
        if !response.status().is_success() {
            return Err(io::Error::other(response.status().to_string()));
        }
        let etag = self
            .etag_support
            .then(|| response.headers().get(ETAG).cloned())
            .flatten();
        let mut contents = Vec::new();
        while contents.len() < self.limit {
            let Some(chunk) = response.chunk().await.map_err(request_error)? else {
                break;
            };
            let remaining = self.limit - contents.len();
            contents.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        }
        Ok(Download::Changed { contents, etag })
    }
}

fn request_error(error: reqwest::Error) -> io::Error {
    io::Error::other(error.without_url())
}
