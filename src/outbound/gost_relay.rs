use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::StreamExt;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::time::timeout;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, dial_endpoint_with, dial_via_proxy, statistics::make_id},
};

use super::{
    Dialing, HealthHistory, encode_socks_address, group::invalid, mux::smux, scalar::Scalar, tls,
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
        let tls = if options.tls {
            let server_name = if options.sni.is_empty() {
                &options.server
            } else {
                &options.sni
            };
            Some(tls::TransportClient::new(
                server_name,
                directory,
                tls::Options {
                    skip_cert_verify: options.skip_cert_verify,
                    name_cert_verify: &options.name_cert_verify,
                    fingerprint: &options.fingerprint,
                    certificate: &options.certificate,
                    private_key: &options.private_key,
                    alpn: None,
                },
                &options.client_fingerprint,
                false,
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
        })
    }

    async fn open(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        udp: bool,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (mut stream, remote) = if self.dialer_proxy.is_empty() {
            let (stream, remote) = dial_endpoint_with(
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
        if self.mux {
            let options = tokio_smux::SmuxConfig {
                keep_alive_disable: true,
                ..Default::default()
            };
            let mut session =
                tokio_smux::Session::client(stream, options).map_err(io::Error::other)?;
            let opened = session.open_stream().await.map_err(io::Error::other)?;
            stream = Box::new(MuxStream {
                stream: smux::bridge(opened),
                _session: session,
            });
        }

        let request = self.request(target, udp)?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut header = [0; 4];
        stream.read_exact(&mut header).await?;
        if header[0] != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("gost relay bad version: {}", header[0]),
            ));
        }
        if header[1] != 0 {
            return Err(io::Error::other(format!(
                "gost relay connect failed with status 0x{:02x}",
                header[1]
            )));
        }
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        stream.read_exact(&mut vec![0; length]).await?;
        Ok((stream, remote))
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
            self.open(target, config, resolver, false),
        )
        .await?
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        let (stream, _) = self.open(&target, config, resolver, true).await?;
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

struct MuxStream {
    stream: DuplexStream,
    _session: tokio_smux::Session,
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
