use std::{io, sync::Arc};

use axum::body::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request,
    body::Incoming,
    client::conn::{http1, http2},
    header::{HOST, USER_AGENT},
    http::uri::Authority,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::Rng;
use serde::Deserialize;
use tokio::{
    sync::oneshot,
    time::{Instant, sleep_until},
};

use super::{Delay, Options, ProxyIo};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Generator {
    steps: Vec<Step>,
}

fn flag<'de, D: serde::Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    match serde_json::Value::deserialize(input)? {
        serde_json::Value::Bool(value) => Ok(value),
        serde_json::Value::Number(value) if value.is_i64() => Ok(value.as_i64() != Some(0)),
        serde_json::Value::String(value) => value.parse().map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("invalid TLSMirror step flag")),
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Step {
    host: String,
    path: String,
    method: String,
    headers: Vec<Header>,
    next_step: Vec<Transfer>,
    #[serde(deserialize_with = "flag")]
    connection_ready: bool,
    #[serde(deserialize_with = "flag")]
    connection_recall_exit: bool,
    wait_time: Delay,
    #[serde(deserialize_with = "flag")]
    h2_do_not_wait_for_download_finish: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Header {
    name: String,
    value: String,
    values: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Transfer {
    weight: i32,
    goto_location: i64,
}

enum Sender {
    Http1(http1::SendRequest<Empty<Bytes>>),
    Http2(http2::SendRequest<Empty<Bytes>>),
}

impl Options {
    pub(crate) async fn start_traffic(
        self: &Arc<Self>,
        mut session: impl ProxyIo + 'static,
        alpn: &[u8],
        closed: tokio_util::sync::CancellationToken,
    ) -> io::Result<()> {
        let Some(generator) = self
            .embedded_traffic_generator
            .as_ref()
            .filter(|g| !g.steps.is_empty())
        else {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut session, &mut tokio::io::sink()).await;
            });
            return Ok(());
        };
        let h2 = match alpn {
            b"h2" => true,
            b"http/1.1" | b"" => false,
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        let (ready, wait) = oneshot::channel();
        let options = Arc::clone(self);
        tokio::spawn(async move {
            let generator = options.embedded_traffic_generator.as_ref().unwrap();
            tokio::select! {
                _ = generator.run(session, h2, ready, &closed) => {}
                // A closed transport also wakes a long step delay.
                _ = closed.cancelled() => {}
            }
        });
        if generator.steps.iter().any(|step| step.connection_ready) {
            wait.await.map_err(|_| io::ErrorKind::ConnectionAborted)?;
        }
        Ok(())
    }
}

impl Generator {
    async fn run(
        &self,
        io: impl ProxyIo + 'static,
        h2: bool,
        ready: oneshot::Sender<()>,
        closed: &tokio_util::sync::CancellationToken,
    ) -> io::Result<()> {
        let io = TokioIo::new(io);
        let mut sender = if h2 {
            let (tx, driver) = http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(driver);
            Sender::Http2(tx)
        } else {
            let (tx, driver) = http1::handshake(io).await.map_err(io::Error::other)?;
            tokio::spawn(driver);
            Sender::Http1(tx)
        };
        let mut ready = Some(ready);
        let mut current = 0;
        while let Some(step) = self.steps.get(current) {
            let request = step.request(h2)?;
            let start = Instant::now();
            let response = match &mut sender {
                Sender::Http1(tx) => {
                    tx.ready().await.map_err(io::Error::other)?;
                    tx.send_request(request).await
                }
                Sender::Http2(tx) => tx.send_request(request).await,
            }
            .map_err(io::Error::other)?;
            let drain = drain_body(response.into_body());
            if h2 && step.h2_do_not_wait_for_download_finish {
                tokio::spawn(drain);
            } else {
                drain.await?;
            }
            sleep_until(start + step.wait_time.duration()).await;
            if step.connection_ready
                && let Some(tx) = ready.take()
            {
                let _ = tx.send(());
            }
            if step.connection_recall_exit && closed.is_cancelled() {
                break;
            }
            current = step.next(current).ok_or(io::ErrorKind::InvalidInput)?;
        }
        Ok(())
    }
}

async fn drain_body(mut body: Incoming) -> io::Result<()> {
    while let Some(frame) = body.frame().await {
        frame.map_err(io::Error::other)?;
    }
    Ok(())
}

impl Step {
    fn request(&self, h2: bool) -> io::Result<Request<Empty<Bytes>>> {
        // The entire configured path goes into URL.Path, including '?'.
        const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
            .remove(b'-')
            .remove(b'_')
            .remove(b'.')
            .remove(b'~')
            .remove(b'$')
            .remove(b'&')
            .remove(b'+')
            .remove(b',')
            .remove(b'/')
            .remove(b':')
            .remove(b';')
            .remove(b'=')
            .remove(b'@');
        let authority = self.host.parse::<Authority>().map_err(io::Error::other)?;
        let host = authority.host();
        let mut path = utf8_percent_encode(&self.path, ESCAPE).to_string();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let uri = if h2 {
            format!("https://{host}{path}")
        } else {
            path
        };
        let mut request = Request::builder().uri(uri).header(HOST, host);
        if !self.method.is_empty() {
            request = request.method(self.method.as_str());
        }
        for header in &self.headers {
            if header.name.is_empty() || header.name.eq_ignore_ascii_case("host") {
                continue;
            }
            if !header.value.is_empty() {
                request = request.header(&header.name, &header.value);
            }
            for value in &header.values {
                request = request.header(&header.name, value);
            }
        }
        let mut request = request.body(Empty::new()).map_err(io::Error::other)?;
        request.headers_mut().entry(USER_AGENT).or_insert_with(|| {
            hyper::header::HeaderValue::from_static(if h2 {
                "Go-http-client/2.0"
            } else {
                "Go-http-client/1.1"
            })
        });
        Ok(request)
    }

    fn next(&self, current: usize) -> Option<usize> {
        if self.next_step.is_empty() {
            return Some(current + 1);
        }
        let total = self
            .next_step
            .iter()
            .fold(0i32, |sum, step| sum.wrapping_add(step.weight));
        if total <= 0 {
            return None;
        }
        let selected = rand::rng().random_range(0..total);
        let mut cursor = 0i32;
        for step in &self.next_step {
            // The reference tests the cursor before adding this weight.
            if cursor >= selected {
                return usize::try_from(step.goto_location).ok();
            }
            cursor = cursor.wrapping_add(step.weight);
        }
        Some(current + 1)
    }
}
