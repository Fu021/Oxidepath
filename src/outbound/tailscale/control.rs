//! Coordination server client: `/key`, the ts2021 Noise upgrade and HTTP/2 requests on it.
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    time::timeout,
};

use super::{
    keys::{MachinePublic, NodePublic, Private},
    noise,
    tailcfg::{self, CAPABILITY_VERSION, LB_HEADER},
    tls,
};
use crate::{
    config::Config,
    dns::Resolver,
    outbound::Dialing,
    tunnel::{BoxedProxyStream, Target, dial_endpoint_with, dial_via_proxy},
};

const UPGRADE: &str = "tailscale-control-protocol";
const EARLY_MAGIC: &[u8] = b"\xff\xff\xffTS";
const HTTPS_FALLBACK_DELAY: Duration = Duration::from_millis(500);

/// TCP connections on behalf of the node, honouring `dialer-proxy` and socket options.
#[derive(Clone)]
pub(super) struct Dial {
    pub id: String,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    pub config: Arc<Config>,
    pub resolver: Option<Arc<Resolver>>,
}

impl Dial {
    pub(super) async fn tcp(&self, host: &str, port: u16) -> io::Result<BoxedProxyStream> {
        let target = Target {
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port,
        };
        if self.dialer_proxy.is_empty() {
            let (stream, _) = dial_endpoint_with(
                &target,
                &self.config,
                self.resolver.as_deref(),
                Some(&self.dialing),
            )
            .await?;
            Ok(Box::new(stream))
        } else {
            let (stream, _) = dial_via_proxy(
                &self.id,
                &self.dialer_proxy,
                &target,
                &self.config,
                self.resolver.as_ref(),
            )
            .await?;
            Ok(stream)
        }
    }
}

/// The parsed `control-url`.
#[derive(Clone, Debug)]
pub(super) struct ControlUrl {
    pub text: String,
    pub https: bool,
    pub host: String,
    pub port: Option<u16>,
}

pub(super) const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";

impl ControlUrl {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        let text = if text.is_empty() {
            DEFAULT_CONTROL_URL
        } else {
            text
        };
        let text = text.trim_end_matches('/').to_owned();
        let url = url::Url::parse(&text)
            .map_err(|e| io::Error::other(format!("invalid control URL {text:?}: {e}")))?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => {
                return Err(io::Error::other(
                    "invalid ServerURL scheme, must be http or https",
                ));
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| io::Error::other(format!("invalid control URL {text:?}")))?
            .to_owned();
        Ok(Self {
            text,
            https,
            host,
            port: url.port(),
        })
    }

    fn default_port(&self) -> u16 {
        self.port.unwrap_or(if self.https { 443 } else { 80 })
    }

    fn bare_host(&self) -> &str {
        self.host.trim_start_matches('[').trim_end_matches(']')
    }

    /// `(http, https)` upgrade ports, as `ts2021.NewClient` chooses them.
    fn upgrade_ports(&self) -> (Option<u16>, Option<u16>) {
        let private = match self.bare_host().parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback(),
            Ok(IpAddr::V6(ip)) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
            Err(_) => self.host == "localhost",
        };
        match (self.port, self.https) {
            (Some(port), true) => (Some(80), Some(port)),
            (Some(port), false) => (Some(port), (!private).then_some(443)),
            (None, false) if private => (Some(80), None),
            (None, _) => (Some(80), Some(443)),
        }
    }

    fn https_url(&self, path: &str) -> String {
        let mut text = self.text.clone();
        if let Some(rest) = text.strip_prefix("http:") {
            text = format!("https:{rest}");
        }
        format!("{text}{path}")
    }
}

/// `loadServerPubKeys`: the control server's Noise key over plain HTTP(S).
pub(super) async fn server_key(dial: &Dial, url: &ControlUrl) -> io::Result<MachinePublic> {
    let path = format!("/key?v={CAPABILITY_VERSION}");
    let full = format!("{}{path}", url.text);
    let fetch = async {
        let stream = dial.tcp(&url.host, url.default_port()).await?;
        let stream: BoxedProxyStream = if url.https {
            Box::new(tls::connect(stream, url.bare_host(), tls::Verify::Roots).await?)
        } else {
            stream
        };
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(connection);
        let uri_path = url::Url::parse(&full)
            .map(|u| match u.query() {
                Some(query) => format!("{}?{query}", u.path()),
                None => u.path().to_owned(),
            })
            .unwrap_or(path.clone());
        let host = match url.port {
            Some(port) => format!("{}:{port}", url.host),
            None => url.host.clone(),
        };
        let request = hyper::Request::get(uri_path)
            .header("host", host)
            .header("user-agent", "Go-http-client/1.1")
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        if status != 200 {
            return Err(io::Error::other(format!(
                "fetch control key: {} {}",
                status.as_u16(),
                status.canonical_reason().unwrap_or("")
            )));
        }
        let parsed: tailcfg::OverTlsPublicKeyResponse = serde_json::from_slice(&body)
            .map_err(|e| io::Error::other(format!("fetch control key response: {e}")))?;
        Ok(parsed.public_key)
    };
    match timeout(Duration::from_secs(30), fetch).await {
        Ok(result) => result.map_err(|e| {
            if e.to_string().starts_with("fetch control key") {
                e
            } else {
                io::Error::new(e.kind(), format!("fetch control key: Get {full:?}: {e}"))
            }
        }),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("fetch control key: Get {full:?}: context deadline exceeded"),
        )),
    }
}

/// A stream with already-buffered bytes replayed first.
pub(super) struct Prefixed<T> {
    prefix: Vec<u8>,
    offset: usize,
    inner: T,
}

impl<T> Prefixed<T> {
    pub(super) fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let take = buf.remaining().min(this.prefix.len() - this.offset);
            buf.put_slice(&this.prefix[this.offset..this.offset + take]);
            this.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Prefixed<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

type NoiseStream = Prefixed<noise::Conn<BufReader<BoxedProxyStream>>>;

/// An HTTP/2 client multiplexed over one Noise connection.
#[derive(Clone)]
pub(super) struct Client {
    sender: h2::client::SendRequest<Bytes>,
    url: ControlUrl,
}

async fn upgrade(
    dial: &Dial,
    url: &ControlUrl,
    port: u16,
    tls: bool,
    machine: &Private,
    control: &MachinePublic,
) -> io::Result<NoiseStream> {
    let stream = dial.tcp(&url.host, port).await?;
    let stream: BoxedProxyStream = if tls {
        // Noise 自带加密与认证，证书错误只记录，不阻断升级。
        Box::new(tls::connect(stream, url.bare_host(), tls::Verify::None).await?)
    } else {
        stream
    };
    let (initiation, pending) = noise::initiate(machine, control, CAPABILITY_VERSION);
    let host = if (tls && port == 443) || (!tls && port == 80) {
        url.host.clone()
    } else {
        format!("{}:{port}", url.host)
    };
    let request = format!(
        "POST /ts2021 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: upgrade\r\nUpgrade: {UPGRADE}\r\nX-Tailscale-Handshake: {}\r\nAccept-Encoding: identity\r\n\r\n",
        STANDARD.encode(initiation)
    );
    let mut stream = BufReader::new(stream);
    stream.get_mut().write_all(request.as_bytes()).await?;
    stream.get_mut().flush().await?;
    let mut status = String::new();
    stream.read_line(&mut status).await?;
    let mut upgrade_header = None;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("upgrade")
        {
            upgrade_header = Some(value.trim().to_owned());
        }
    }
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "101" {
        let text = status
            .trim_end()
            .split_once(' ')
            .map_or("", |(_, text)| text)
            .to_owned();
        return Err(io::Error::other(format!(
            "unexpected HTTP response: {text}"
        )));
    }
    if upgrade_header.as_deref() != Some(UPGRADE) {
        return Err(io::Error::other(format!(
            "server switched to unexpected protocol {:?}",
            upgrade_header.unwrap_or_default()
        )));
    }
    let mut conn = pending.finish(stream).await?;
    let mut header = [0u8; 9];
    conn.read_exact(&mut header).await?;
    if &header[..EARLY_MAGIC.len()] == EARLY_MAGIC {
        let length = u32::from_be_bytes(header[5..9].try_into().unwrap()) as usize;
        if length > 10 << 20 {
            return Err(io::Error::other("invalid early payload length"));
        }
        let mut payload = vec![0u8; length];
        conn.read_exact(&mut payload).await?;
        Ok(Prefixed::new(Vec::new(), conn))
    } else {
        Ok(Prefixed::new(header.to_vec(), conn))
    }
}

impl Client {
    /// Dials the Noise channel over HTTP, falling back to HTTPS like `controlhttp.Dialer`.
    pub(super) async fn connect(
        dial: &Dial,
        url: &ControlUrl,
        machine: &Private,
        control: &MachinePublic,
    ) -> io::Result<Self> {
        let (http, https) = url.upgrade_ports();
        let attempt = async {
            let plain = async {
                match http {
                    Some(port) => upgrade(dial, url, port, false, machine, control).await,
                    None => Err(io::Error::other("no HTTP port")),
                }
            };
            let secure = async {
                match https {
                    Some(port) => upgrade(dial, url, port, true, machine, control).await,
                    None => Err(io::Error::other("no HTTPS port")),
                }
            };
            tokio::pin!(plain, secure);
            let delay = tokio::time::sleep(if http.is_some() {
                HTTPS_FALLBACK_DELAY
            } else {
                Duration::ZERO
            });
            tokio::pin!(delay);
            let mut plain_error = None;
            let mut secure_error = None;
            let mut secure_started = https.is_some() && http.is_none();
            loop {
                tokio::select! {
                    result = &mut plain, if plain_error.is_none() && http.is_some() => match result {
                        Ok(stream) => return Ok(stream),
                        Err(error) => {
                            plain_error = Some(error);
                            if https.is_none() {
                                return Err(plain_error.unwrap());
                            }
                            secure_started = true;
                        }
                    },
                    _ = &mut delay, if !secure_started && https.is_some() => secure_started = true,
                    result = &mut secure, if secure_started && secure_error.is_none() => match result {
                        Ok(stream) => return Ok(stream),
                        Err(error) => {
                            secure_error = Some(error);
                            if plain_error.is_some() || http.is_none() {
                                break;
                            }
                        }
                    },
                }
            }
            Err(io::Error::other(format!(
                "all connection attempts failed (HTTP: {}, HTTPS: {})",
                plain_error.map_or_else(|| "none".into(), |e| e.to_string()),
                secure_error.map_or_else(|| "none".into(), |e| e.to_string())
            )))
        };
        let stream = timeout(Duration::from_secs(10), Box::pin(attempt))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control dial timed out"))??;
        let (sender, connection) = h2::client::Builder::new()
            .initial_window_size(4 << 20)
            .initial_connection_window_size(4 << 20)
            .handshake(stream)
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            sender,
            url: url.clone(),
        })
    }

    async fn post(
        &self,
        path: &str,
        keys: &[NodePublic],
        body: Vec<u8>,
    ) -> io::Result<(u16, h2::RecvStream)> {
        let mut sender = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(io::Error::other)?;
        let mut request = hyper::Request::post(self.url.https_url(path))
            .header("content-type", "application/json");
        for key in keys.iter().filter(|key| !key.0.is_zero()) {
            request = request.header(LB_HEADER, key.text());
        }
        let request = request.body(()).map_err(io::Error::other)?;
        let (response, mut stream) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        stream
            .send_data(Bytes::from(body), true)
            .map_err(io::Error::other)?;
        let response = response.await.map_err(io::Error::other)?;
        let status = response.status().as_u16();
        Ok((status, response.into_body()))
    }

    pub(super) async fn register(
        &self,
        request: &tailcfg::RegisterRequest,
    ) -> io::Result<tailcfg::RegisterResponse> {
        let body = serde_json::to_vec(request).map_err(io::Error::other)?;
        let (status, mut body_stream) = self
            .post(
                "/machine/register",
                &[request.old_node_key, request.node_key],
                body,
            )
            .await
            .map_err(|e| io::Error::other(format!("register request: {e}")))?;
        let body = read_all(&mut body_stream, 1 << 20).await?;
        if status == 429 {
            return Err(io::Error::other("node registration rate limited"));
        }
        if status != 200 {
            let text = String::from_utf8_lossy(&body)
                .trim()
                .chars()
                .take(200)
                .collect::<String>();
            return Err(io::Error::other(format!(
                "register request: http {status}: {text}"
            )));
        }
        serde_json::from_slice(&body)
            .map_err(|e| io::Error::other(format!("register request: {e}")))
    }

    /// Starts a map request; the stream yields length-prefixed zstd frames.
    pub(super) async fn map(&self, request: &tailcfg::MapRequest) -> io::Result<MapStream> {
        let body = serde_json::to_vec(request).map_err(io::Error::other)?;
        let (status, mut stream) = self.post("/machine/map", &[request.node_key], body).await?;
        if status != 200 {
            let body = read_all(&mut stream, 1 << 16).await.unwrap_or_default();
            let text = String::from_utf8_lossy(&body)
                .trim()
                .chars()
                .take(200)
                .collect::<String>();
            return Err(io::Error::other(format!(
                "initial fetch failed {status}: {text}"
            )));
        }
        Ok(MapStream {
            stream,
            buffer: Vec::new(),
        })
    }
}

async fn read_all(stream: &mut h2::RecvStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        let _ = stream.flow_control().release_capacity(chunk.len());
        if body.len() < limit {
            body.extend_from_slice(&chunk[..chunk.len().min(limit - body.len())]);
        }
    }
    Ok(body)
}

pub(super) struct MapStream {
    stream: h2::RecvStream,
    buffer: Vec<u8>,
}

impl MapStream {
    /// The next decoded map response, or `None` when the server ends the stream.
    pub(super) async fn next(&mut self) -> io::Result<Option<tailcfg::MapResponse>> {
        loop {
            if self.buffer.len() >= 4 {
                let size = u32::from_le_bytes(self.buffer[..4].try_into().unwrap()) as usize;
                if size > 64 << 20 {
                    return Err(io::Error::other("map response too large"));
                }
                if self.buffer.len() >= 4 + size {
                    let frame: Vec<u8> = self.buffer.drain(..4 + size).skip(4).collect();
                    let json = zstd::stream::decode_all(frame.as_slice())
                        .map_err(|e| io::Error::other(format!("zstd: {e}")))?;
                    let response = serde_json::from_slice(&json)
                        .map_err(|e| io::Error::other(format!("response: {e}")))?;
                    return Ok(Some(response));
                }
            }
            match self.stream.data().await {
                Some(chunk) => {
                    let chunk = chunk.map_err(io::Error::other)?;
                    let _ = self.stream.flow_control().release_capacity(chunk.len());
                    self.buffer.extend_from_slice(&chunk);
                }
                None => return Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_ports_follow_ts2021() {
        let ports = |text: &str| ControlUrl::parse(text).unwrap().upgrade_ports();
        assert_eq!(ports("https://127.0.0.1:18443"), (Some(80), Some(18443)));
        assert_eq!(ports("http://127.0.0.1:8080"), (Some(8080), None));
        assert_eq!(ports("http://203.0.113.1:8080"), (Some(8080), Some(443)));
        assert_eq!(ports("http://localhost"), (Some(80), None));
        assert_eq!(ports(""), (Some(80), Some(443)));
        assert_eq!(
            ControlUrl::parse("http://127.0.0.1:8080/")
                .unwrap()
                .https_url("/machine/map"),
            "https://127.0.0.1:8080/machine/map"
        );
    }
}
