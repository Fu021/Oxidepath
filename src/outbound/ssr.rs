use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;
use tokio::time::timeout;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, dial_endpoint_with, dial_via_proxy, ssr, statistics::make_id,
    },
};

use super::{
    Dialing, HealthHistory, datagram::DatagramTransport, encode_socks_address, group::invalid,
    scalar::Scalar, shadowsocks::decode_datagram,
};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct SsrOptions {
    name: String,
    server: Option<Scalar>,
    port: Option<Scalar>,
    password: Option<Scalar>,
    cipher: String,
    obfs: String,
    obfs_param: String,
    protocol: String,
    protocol_param: String,
    udp: bool,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Ssr {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Option<Target>,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    client: Arc<ssr::Client>,
}

impl Ssr {
    pub fn new(options: SsrOptions) -> io::Result<Self> {
        let host = options
            .server
            .ok_or_else(|| invalid("missing server"))?
            .text()
            .map_err(invalid)?;
        let password = options
            .password
            .ok_or_else(|| invalid("missing password"))?
            .text()
            .map_err(invalid)?;
        let port = options
            .port
            .and_then(Scalar::integer)
            .ok_or_else(|| invalid("invalid or missing port"))?;
        let client = ssr::Client::new(
            ssr::Settings {
                cipher: &options.cipher,
                password: &password,
                obfs: &options.obfs,
                obfs_param: options.obfs_param,
                protocol: &options.protocol,
                protocol_param: &options.protocol_param,
            },
            host.clone(),
            port,
        )?;
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            // The reference accepts an out-of-range integer in config checks,
            // then fails dialing because it cannot represent a socket port.
            server: u16::try_from(port).ok().map(|port| Target { host, port }),
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            client: Arc::new(client),
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let server = self.server.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let (socket, remote) = if self.dialer_proxy.is_empty() {
            let (socket, remote) = dial_endpoint_with(
                server,
                config,
                resolver.map(Arc::as_ref),
                Some(&self.dialing),
            )
            .await?;
            (Box::new(socket) as BoxedProxyStream, remote)
        } else {
            dial_via_proxy(&self.name, &self.dialer_proxy, server, config, resolver).await?
        };
        Ok((self.connect_chained(socket, target).await?, remote))
    }

    pub async fn connect_chained(
        &self,
        socket: BoxedProxyStream,
        target: &Target,
    ) -> io::Result<BoxedProxyStream> {
        let mut address = Vec::new();
        encode_socks_address(target, &mut address)?;
        timeout(
            Duration::from_secs(10),
            self.client.connect(socket, &address),
        )
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        let server = self.server.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let mut addresses = config
            .lookup_proxy(&server.host, server.port, resolver.map(Arc::as_ref))
            .await?;
        self.dialing.order_addresses(&mut addresses);
        let address = addresses
            .into_iter()
            .find(|address| !config.listens_on(*address, true))
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let socket = DatagramTransport::open_with(
            address,
            &self.dialer_proxy,
            config,
            resolver,
            self.dialing.socket_options(),
        )
        .await?;
        Ok(Association {
            socket,
            client: Arc::clone(&self.client),
            received: vec![0; usize::from(u16::MAX)],
        })
    }
}

pub(crate) struct Association {
    socket: DatagramTransport,
    client: Arc<ssr::Client>,
    received: Vec<u8>,
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let mut body = Vec::new();
        encode_socks_address(
            &Target {
                host: address.ip().to_string(),
                port: address.port(),
            },
            &mut body,
        )?;
        body.extend_from_slice(payload);
        let packet = self.client.packet(body)?;
        if packet.len() > 65_507 {
            return Err(invalid("SSR UDP packet too large"));
        }
        self.socket.send(&packet).await
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let size = self.socket.recv(&mut self.received).await?;
            if let Ok(body) = self.client.unpack(&mut self.received[..size])
                && let Some((source, payload)) = decode_datagram(body)
            {
                return Ok((source, payload.to_vec()));
            }
        }
    }
}
