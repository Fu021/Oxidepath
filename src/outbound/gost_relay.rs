use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, dial_server, dial_via_proxy, statistics::make_id},
};

use super::{
    Dialing, HealthHistory, encode_socks_address, group::invalid, mux::smux, scalar::Scalar, tls,
    websocket,
};

const CONNECT: u8 = 1;
const UDP: u8 = 0x80;
const VERSION: u8 = 1;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct GostRelayOptions {
    name: String,
    server: String,
    port: Option<Scalar>,
    forward: bool,
    udp: bool,
    ws: bool,
    ws_opts: WebsocketOptions,
    tls: bool,
    mux: bool,
    sni: String,
    username: String,
    password: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    client_fingerprint: String,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct WebsocketOptions {
    path: String,
    headers: BTreeMap<String, String>,
}

pub(crate) struct GostRelay {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub udp: bool,
    pub mux: bool,
    pub dialing: Dialing,
    pub dialer_proxy: String,
    forward: bool,
    username: String,
    password: String,
    tls: Option<tls::TransportClient>,
    /// mihomo v1.19.35 `ws: true`: a WebSocket (with `tls`, WSS) to the relay, as GOST's ws listeners.
    websocket: Option<websocket::Client>,
}

impl GostRelay {
    pub fn new(options: GostRelayOptions, directory: &Path) -> io::Result<Self> {
        let port = options
            .port
            .and_then(Scalar::integer)
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0 && !options.server.is_empty())
            .ok_or_else(|| {
                invalid(format!(
                    "gost-relay {} requires a valid server and port",
                    options.name
                ))
            })?;
        let websocket = if options.ws {
            Some(websocket::Client::new(
                &options.server,
                options.tls,
                false,
                websocket::Options {
                    // The default path of GOST's ws, wss, mws and mwss listeners.
                    path: if options.ws_opts.path.is_empty() {
                        "/ws".to_owned()
                    } else {
                        options.ws_opts.path
                    },
                    headers: options.ws_opts.headers,
                    max_early_data: 0,
                    early_data_header_name: String::new(),
                    v2ray_http_upgrade: false,
                    v2ray_http_upgrade_fast_open: false,
                },
            )?)
        } else {
            None
        };
        let tls = if options.tls {
            // Over WebSocket the server name is the relay host, then the `Host` header, then `sni`.
            let server_name = if !options.sni.is_empty() {
                options.sni.as_str()
            } else if let Some(host) = websocket
                .as_ref()
                .and_then(websocket::Client::host_override)
            {
                host
            } else {
                options.server.as_str()
            };
            let http1 = [String::from("http/1.1")];
            Some(tls::TransportClient::new(
                server_name,
                directory,
                tls::Options {
                    skip_cert_verify: options.skip_cert_verify,
                    name_cert_verify: &options.name_cert_verify,
                    fingerprint: &options.fingerprint,
                    certificate: &options.certificate,
                    private_key: &options.private_key,
                    alpn: websocket.is_some().then_some(&http1[..]),
                },
                &options.client_fingerprint,
                websocket.is_some(),
                None,
                None,
                None,
            )?)
        } else {
            None
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port,
            },
            udp: options.udp,
            mux: options.mux,
            dialing: options.dialing,
            dialer_proxy: options.dialer_proxy,
            forward: options.forward,
            username: options.username,
            password: options.password,
            tls,
            websocket,
        })
    }

    async fn send_request(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        udp: bool,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (mut stream, remote) = if self.dialer_proxy.is_empty() {
            let (stream, remote) = dial_server(
                &self.server,
                config,
                resolver.map(Arc::as_ref),
                Some(&self.dialing),
            )
            .await?;
            (Box::new(stream) as BoxedProxyStream, remote)
        } else {
            dial_via_proxy(
                &self.name,
                &self.dialer_proxy,
                &self.server,
                config,
                resolver,
            )
            .await?
        };
        if let Some(tls) = &self.tls {
            stream = Box::new(
                tls.connect_stream(stream, config, resolver.map(Arc::as_ref))
                    .await?,
            );
        }
        if let Some(websocket) = &self.websocket {
            stream = Box::new(websocket.connect(stream, &[]).await?);
            if self.mux {
                // tokio_smux writes frames without flushing. Drive the buffered
                // WebSocket independently so even an isolated SYN is flushed.
                let (local, mut remote) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut remote, &mut stream).await;
                });
                stream = Box::new(local);
            }
        }
        if self.mux {
            stream = smux::single(stream, true).await?;
        }

        let request = self.request(target, udp)?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok((stream, remote))
    }

    async fn open(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        udp: bool,
        deadline: Option<Instant>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let send = self.send_request(target, config, resolver, udp);
        let (stream, remote) = match deadline {
            Some(limit) => timeout_at(limit, send).await??,
            None => send.await?,
        };
        // Since mihomo v1.19.35 the response is read on the first read: GOST sends it
        // with the target's first bytes, so waiting for it here would stall client-first
        // protocols.
        Ok((Box::new(RelayStream::new(stream)), remote))
    }

    fn request(&self, target: &Target, udp: bool) -> io::Result<Vec<u8>> {
        let mut out = vec![VERSION, if udp { CONNECT | UDP } else { CONNECT }, 0, 0];
        if !self.username.is_empty() || !self.password.is_empty() {
            let user_length = u8::try_from(self.username.len())
                .map_err(|_| invalid("gost relay username too long"))?;
            let password_length = u8::try_from(self.password.len())
                .map_err(|_| invalid("gost relay password too long"))?;
            let mut auth = vec![user_length];
            auth.extend_from_slice(self.username.as_bytes());
            auth.push(password_length);
            auth.extend_from_slice(self.password.as_bytes());
            feature(&mut out, 1, &auth);
        }
        if !self.forward {
            let mut address = Vec::new();
            encode_socks_address(target, &mut address)?;
            feature(&mut out, 2, &address);
        }
        feature(&mut out, 4, &[0, u8::from(udp)]);
        let length = ((out.len() - 4) as u16).to_be_bytes();
        out[2..4].copy_from_slice(&length);
        Ok(out)
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        timeout(
            Duration::from_secs(10),
            self.open(target, config, resolver, false, None),
        )
        .await?
    }

    pub async fn connect_routed(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        deadline: Instant,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        self.open(target, config, resolver, false, Some(deadline))
            .await
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        deadline: Option<Instant>,
    ) -> io::Result<Association> {
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let (stream, _) = self.open(&target, config, resolver, true, deadline).await?;
        let (read, write) = tokio::io::split(stream);
        let framed = LengthDelimitedCodec::builder()
            .length_field_type::<u16>()
            .new_read(read);
        Ok(Association {
            address,
            read: framed,
            write,
        })
    }
}

fn status_text(status: u8) -> &'static str {
    match status {
        0 => "ok",
        1 => "bad request",
        2 => "unauthorized",
        3 => "forbidden",
        4 => "timeout",
        5 => "service unavailable",
        6 => "host unreachable",
        7 => "network unreachable",
        8 => "internal server error",
        _ => "unknown",
    }
}

fn feature(request: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    request.push(kind);
    request.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    request.extend_from_slice(payload);
}

pub(crate) struct Association {
    address: SocketAddr,
    read: FramedRead<tokio::io::ReadHalf<BoxedProxyStream>, LengthDelimitedCodec>,
    write: tokio::io::WriteHalf<BoxedProxyStream>,
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if address != self.address {
            return Err(invalid(format!(
                "gost relay udp association is bound to {}, got {address}",
                self.address
            )));
        }
        let length =
            u16::try_from(payload.len()).map_err(|_| invalid("gost relay udp packet too large"))?;
        self.write.write_all(&length.to_be_bytes()).await?;
        self.write.write_all(payload).await?;
        self.write.flush().await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        let data = self
            .read
            .next()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof)??;
        Ok((self.address, data.to_vec()))
    }
}

/// Strips the relay's CONNECT response before the first payload byte.
struct RelayStream {
    inner: BoxedProxyStream,
    response: Response,
}

enum Response {
    Header([u8; 4], usize),
    Features(usize),
    Done,
}

impl RelayStream {
    fn new(inner: BoxedProxyStream) -> Self {
        Self {
            inner,
            response: Response::Header([0; 4], 0),
        }
    }

    fn poll_response(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.response {
                Response::Done => return Poll::Ready(Ok(())),
                Response::Header(header, filled) => {
                    if *filled == header.len() {
                        if header[0] != VERSION {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("gost relay bad version: {}", header[0]),
                            )));
                        }
                        if header[1] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!(
                                    "gost relay connect failed with status 0x{:02x} ({})",
                                    header[1],
                                    status_text(header[1])
                                ),
                            )));
                        }
                        self.response = Response::Features(usize::from(u16::from_be_bytes([
                            header[2], header[3],
                        ])));
                        continue;
                    }
                    let mut buffer = ReadBuf::new(&mut header[*filled..]);
                    ready!(Pin::new(&mut self.inner).poll_read(context, &mut buffer))?;
                    if buffer.filled().is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    *filled += buffer.filled().len();
                }
                Response::Features(0) => self.response = Response::Done,
                Response::Features(remaining) => {
                    let mut scratch = [0; 256];
                    let limit = (*remaining).min(scratch.len());
                    let mut buffer = ReadBuf::new(&mut scratch[..limit]);
                    ready!(Pin::new(&mut self.inner).poll_read(context, &mut buffer))?;
                    if buffer.filled().is_empty() {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    *remaining -= buffer.filled().len();
                }
            }
        }
    }
}

impl AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_response(context))?;
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
