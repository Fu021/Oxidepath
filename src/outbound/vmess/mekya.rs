use std::{io, net::IpAddr, sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    http::{Request, Uri, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioIo;
use tokio::{
    io::DuplexStream,
    sync::{Mutex, mpsc},
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

use crate::tunnel::{
    BoxedProxyStream, go_http2,
    mekya::{self, Options},
    mkcp,
};

#[derive(Clone)]
enum Sender {
    H1(Arc<Mutex<http1::SendRequest<Full<Bytes>>>>),
    H2(http2::SendRequest<Full<Bytes>>),
}

impl Sender {
    async fn new(socket: BoxedProxyStream, h2: bool) -> io::Result<Self> {
        let io = TokioIo::new(socket);
        if h2 {
            let (sender, connection) = go_http2::handshake(io).await.map_err(io::Error::other)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Self::H2(sender))
        } else {
            let (sender, connection) = http1::handshake(io).await.map_err(io::Error::other)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Self::H1(Arc::new(Mutex::new(sender))))
        }
    }

    async fn post(
        mut self,
        url: Uri,
        id: Arc<str>,
        body: Vec<u8>,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let uri = match &self {
            Self::H1(_) => url
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .parse()
                .map_err(io::Error::other)?,
            Self::H2(_) => url.clone(),
        };
        let mut req = Request::post(uri)
            .header(
                header::HOST,
                url.authority().ok_or(io::ErrorKind::InvalidInput)?.as_str(),
            )
            .header("x-session-id", id.as_ref())
            .body(Full::new(Bytes::from(body)))
            .map_err(io::Error::other)?;
        let response = match &mut self {
            Self::H1(sender) => {
                req.headers_mut().insert(
                    header::USER_AGENT,
                    header::HeaderValue::from_static("Go-http-client/1.1"),
                );
                let mut sender = sender.lock().await;
                sender.ready().await.map_err(io::Error::other)?;
                sender.send_request(req).await
            }
            Self::H2(sender) => {
                *req.version_mut() = hyper::Version::HTTP_2;
                sender.ready().await.map_err(io::Error::other)?;
                sender.send_request(req).await
            }
        }
        .map_err(io::Error::other)?;
        let mut incoming = response.into_body();
        let mut pending = Vec::new();
        while let Some(frame) = incoming.frame().await {
            if let Ok(bytes) = frame.map_err(io::Error::other)?.into_data() {
                pending.extend_from_slice(&bytes);
                let mut rest = &pending[..];
                while let Some((packet, tail)) = mekya::split(rest) {
                    tx.send(packet.to_vec())
                        .await
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    rest = tail;
                }
                let consumed = pending.len() - rest.len();
                pending.drain(..consumed);
            }
        }
        Ok(())
    }
}

pub(super) struct Client {
    url: Uri,
    kcp: Arc<mkcp::Config>,
    pool_size: usize,
    delay: Duration,
    poll: Duration,
    limit: usize,
}

impl Client {
    pub fn new(host: &str, port: u16, opts: Options) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid Mekya URL");
        let raw = if opts.url.is_empty() {
            if host.contains(':') && !host.starts_with('[') {
                format!("https://[{host}]:{port}/")
            } else {
                format!("https://{host}:{port}/")
            }
        } else if opts.url.starts_with("//") {
            format!("https:{}", opts.url)
        } else {
            opts.url
        };
        let url: Uri = raw
            .split('#')
            .next()
            .unwrap_or_default()
            .parse()
            .map_err(|_| invalid())?;
        let path = url.path().as_bytes();
        if url.scheme_str() != Some("https")
            || url.host().is_none_or(str::is_empty)
            || path.iter().enumerate().any(|(i, &b)| {
                b == b'%'
                    && !path
                        .get(i + 1..i + 3)
                        .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            })
            || url.authority().is_some_and(|a| {
                a.as_str().rsplit(']').next().unwrap_or("").contains(':')
                    && url.port_u16().is_none()
            })
        {
            return Err(invalid());
        }
        Ok(Self {
            url,
            kcp: Arc::new(opts.kcp),
            pool_size: opts.h2_pool_size.clamp(1, 16) as usize,
            delay: Duration::from_millis(opts.max_write_delay.max(0) as u64),
            // 固定版缺省时间隔为零，会不停发出空请求。上游随后改为缺省 200 毫秒（#3678）。
            poll: Duration::from_millis(match opts.polling_interval_initial {
                ..=0 => 200,
                interval => interval as u64,
            }),
            limit: opts.max_request_size.max(0) as usize,
        })
    }

    pub async fn connect<F, Fut>(self: &Arc<Self>, dial: F) -> io::Result<(DuplexStream, IpAddr)>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = io::Result<(BoxedProxyStream, bool, IpAddr)>>,
    {
        let (socket, h2, remote) = dial().await?;
        let mut pool = vec![Sender::new(socket, h2).await?];
        let count = if h2 { self.pool_size } else { 2 };
        for _ in 1..count {
            let (socket, negotiated, _) = dial().await?;
            pool.push(Sender::new(socket, negotiated).await?);
        }
        let bridge = mkcp::over_packets(self.kcp.clone(), false, 256)?;
        let cfg = self.clone();
        tokio::spawn(async move {
            let _ = cfg.run(pool, bridge.incoming, bridge.outgoing).await;
        });
        Ok((bridge.app, remote))
    }

    async fn run(
        &self,
        pool: Vec<Sender>,
        tx: mpsc::Sender<Vec<u8>>,
        mut rx: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let id: Arc<str> = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>()).into();
        let mut next = None;
        let mut cursor = 0;
        let mut requests = JoinSet::new();
        loop {
            while requests.len() >= 64 {
                requests.join_next().await;
            }
            while requests.try_join_next().is_some() {}
            let first = if next.is_some() {
                next.take()
            } else {
                match timeout(self.poll, rx.recv()).await {
                    Ok(None) => return Ok(()),
                    Ok(Some(packet)) => Some(packet),
                    Err(_) => None,
                }
            };
            let mut body = Vec::new();
            if let Some(packet) = first {
                if self.limit != 0 && packet.len() + 2 > self.limit {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                mekya::append(&mut body, &packet)?;
                let deadline = Instant::now() + self.delay;
                while let Ok(Some(packet)) = timeout_at(deadline, rx.recv()).await {
                    if self.limit != 0 && body.len() + 2 + packet.len() > self.limit {
                        next = Some(packet);
                        break;
                    }
                    mekya::append(&mut body, &packet)?;
                }
            }
            let sender = pool[cursor].clone();
            cursor = (cursor + 1) % pool.len();
            requests.spawn(sender.post(self.url.clone(), id.clone(), body, tx.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_polling_interval_does_not_flood_the_server() {
        for (interval, expected) in [(0, 200), (-1, 200), (1, 1), (95, 95)] {
            let options = Options {
                polling_interval_initial: interval,
                ..Options::default()
            };
            let client = Client::new("mirror.test", 443, options).unwrap();
            assert_eq!(client.poll, Duration::from_millis(expected));
        }
    }
}
