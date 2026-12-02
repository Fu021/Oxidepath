use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use aws_lc_rs::digest::{SHA256, digest};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{Target, anytls, dial_endpoint, statistics::make_id},
};

use super::{encode_socks_address, tls};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct AnyTlsOptions {
    name: String,
    server: String,
    port: u16,
    password: String,
    alpn: Option<Vec<String>>,
    sni: String,
    skip_cert_verify: bool,
    name_cert_verify: String,
    fingerprint: String,
    certificate: String,
    private_key: String,
    udp: bool,
    client_metadata: String,
    idle_session_check_interval: i64,
    idle_session_timeout: i64,
    min_idle_session: i64,
    disable_reuse: bool,
}

pub(crate) struct AnyTls {
    pub name: String,
    pub id: String,
    pub health: super::HealthHistory,
    pub server: Target,
    pub udp: bool,
    password: [u8; 32],
    tls: tls::Client,
    session: anytls::Client,
}

pub(crate) struct AnyTlsAssociation {
    stream: DuplexStream,
    request: Option<SocketAddr>,
    received: Vec<u8>,
}

impl AnyTls {
    pub fn new(options: AnyTlsOptions, directory: &Path) -> io::Result<Self> {
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AnyTLS outbounds require a name, server and nonzero port",
            ));
        }
        let tls = tls::Client::new(
            if options.sni.is_empty() {
                &options.server
            } else {
                &options.sni
            },
            directory,
            tls::Options {
                skip_cert_verify: options.skip_cert_verify,
                name_cert_verify: &options.name_cert_verify,
                fingerprint: &options.fingerprint,
                certificate: &options.certificate,
                private_key: &options.private_key,
                alpn: options.alpn.as_deref(),
            },
        )?;
        let interval = |seconds: i64| {
            let seconds = u32::try_from(seconds).unwrap_or_default();
            Duration::from_secs(u64::from(if seconds > 5 { seconds } else { 30 }))
        };
        let session = anytls::Client::new(
            options.client_metadata,
            interval(options.idle_session_check_interval),
            interval(options.idle_session_timeout),
            usize::try_from(options.min_idle_session).unwrap_or_default(),
            options.disable_reuse,
        )?;
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: Default::default(),
            server: Target {
                host: options.server,
                port: options.port,
            },
            udp: options.udp,
            password: digest(&SHA256, options.password.as_bytes())
                .as_ref()
                .try_into()
                .unwrap(),
            tls,
            session,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(DuplexStream, IpAddr)> {
        let mut destination = Vec::with_capacity(32);
        encode_socks_address(target, &mut destination)?;
        let connect = async {
            let socket = dial_endpoint(&self.server, config, resolver).await?;
            let peer = socket.peer_addr()?.ip().to_canonical();
            Ok((self.tls.connect(socket).await?, peer))
        };
        self.session
            .open(destination, &self.password, connect)
            .await
    }

    pub async fn associate(
        &self,
        address: SocketAddr,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<AnyTlsAssociation> {
        let target = Target {
            host: "sp.v2.udp-over-tcp.arpa".into(),
            port: 0,
        };
        let (stream, _) = self.connect(&target, config, resolver).await?;
        Ok(AnyTlsAssociation {
            stream,
            request: Some(address),
            received: Vec::new(),
        })
    }
}

impl AnyTlsAssociation {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let length = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "AnyTLS UDP packet too large")
        })?;
        let mut frame = Vec::with_capacity(payload.len() + 64);
        if let Some(initial) = self.request.take() {
            frame.push(0);
            encode_socks_address(
                &Target {
                    host: initial.ip().to_string(),
                    port: initial.port(),
                },
                &mut frame,
            )?;
        }
        match address.ip() {
            IpAddr::V4(ip) => {
                frame.push(0);
                frame.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                frame.push(1);
                frame.extend_from_slice(&ip.octets());
            }
        }
        frame.extend_from_slice(&address.port().to_be_bytes());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            if let Some((address, consumed, payload)) = decode_packet(&self.received)? {
                let payload = payload.to_vec();
                self.received.drain(..consumed);
                return Ok((address, payload));
            }
            if self.stream.read_buf(&mut self.received).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

fn decode_packet(buffer: &[u8]) -> io::Result<Option<(SocketAddr, usize, &[u8])>> {
    let Some(kind) = buffer.first() else {
        return Ok(None);
    };
    let address_len = match kind {
        0 => 4,
        1 => 16,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UDP address",
            ));
        }
    };
    let header = 1 + address_len + 4;
    if buffer.len() < header {
        return Ok(None);
    }
    let ip = if *kind == 0 {
        IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&buffer[1..5]).unwrap()))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&buffer[1..17]).unwrap(),
        ))
        .to_canonical()
    };
    let port = u16::from_be_bytes(buffer[1 + address_len..3 + address_len].try_into().unwrap());
    let length = usize::from(u16::from_be_bytes(
        buffer[3 + address_len..5 + address_len].try_into().unwrap(),
    ));
    let Some(payload) = buffer.get(header..header + length) else {
        return Ok(None);
    };
    Ok(Some((SocketAddr::new(ip, port), header + length, payload)))
}
