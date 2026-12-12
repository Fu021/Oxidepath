//! OpenVPN client with a private IP stack per negotiated tunnel.
mod control;
mod crypto;
mod data;
mod exchange;

use std::{collections::BTreeMap, io, net::IpAddr, sync::Arc, time::Duration};

use serde::Deserialize;
use tokio::{sync::Mutex, time::timeout};

use super::{
    Dialing, HealthHistory,
    datagram::DatagramTransport,
    group::invalid,
    ip_dns::RemoteDns,
    ip_session::{Association, Session},
    scalar::Scalar,
    wireguard::StackOptions,
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, dial_endpoint_with, dial_via_proxy, statistics::make_id},
};
use control::{Control, Link};
use crypto::{Digest, Protection};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct OpenVpnOptions {
    name: String,
    server: String,
    port: Option<Scalar>,
    proto: String,
    dev: String,
    cipher: String,
    data_ciphers: Vec<String>,
    data_ciphers_fallback: String,
    auth: String,
    comp_lzo: String,
    ca: String,
    cert: String,
    key: String,
    tls_auth: String,
    key_direction: Option<Scalar>,
    tls_crypt: String,
    tls_crypt_v2: String,
    username: String,
    password: String,
    peer_info: BTreeMap<String, Scalar>,
    ping: i64,
    ping_restart: i64,
    tran_window: Option<i64>,
    handshake_timeout: i64,
    mtu: i64,
    #[serde(deserialize_with = "super::scalar::default_on_null")]
    ip_stack: StackOptions,
    remote_dns_resolve: bool,
    dns: Vec<String>,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct OpenVpn {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    settings: Arc<Settings>,
    mtu: i64,
    first_udp_port: u16,
    remote_dns: Option<Arc<RemoteDns>>,
    session: Mutex<Option<Arc<Session>>>,
    handshake_timeout: Duration,
}

struct Settings {
    tcp: bool,
    cipher: String,
    offered: Vec<String>,
    fallback: Option<String>,
    digest: Digest,
    lzo: bool,
    ca: String,
    cert: String,
    key: String,
    username: String,
    password: String,
    peer_info: BTreeMap<String, String>,
    protection: Option<Arc<Protection>>,
    ping: Duration,
    restart: Duration,
    transition: Duration,
}

impl OpenVpn {
    pub(super) fn new(o: OpenVpnOptions) -> io::Result<Self> {
        let port = o.port.and_then(Scalar::integer).unwrap_or_default() as u16;
        let host = o.server.trim().to_string();
        if host.is_empty() || port == 0 {
            return Err(invalid("OpenVPN requires a remote address"));
        }
        if !o.ip_stack.valid_mode() || !o.ip_stack.valid_congestion() {
            return Err(invalid("invalid OpenVPN IP stack"));
        }
        if o.handshake_timeout < 0
            || o.ping < 0
            || o.ping_restart < 0
            || o.tran_window
                .is_some_and(|n| !(0..=i64::MAX / 1_000_000_000).contains(&n))
        {
            return Err(invalid("invalid OpenVPN timeout"));
        }
        if !o.dev.is_empty() && !o.dev.trim().eq_ignore_ascii_case("tun") {
            return Err(invalid("OpenVPN requires dev tun"));
        }
        let tcp = match o.proto.trim().to_ascii_lowercase().as_str() {
            "udp" | "udp4" | "" => false,
            "tcp" | "tcp4" | "tcp-client" | "tcp4-client" => true,
            _ => return Err(invalid("unsupported OpenVPN transport")),
        };
        let cipher = data::normalize(&o.cipher);
        if !data::supported(&cipher) {
            return Err(invalid("unsupported OpenVPN cipher"));
        }
        let digest = Digest::parse(&o.auth)?;
        let direction = o
            .key_direction
            .map(Scalar::text)
            .transpose()
            .map_err(invalid)?
            .unwrap_or_default();
        let protection = Protection::parse(
            &o.tls_auth,
            &o.tls_crypt,
            &o.tls_crypt_v2,
            &direction,
            digest,
        )?
        .map(Arc::new);
        // The reference checks PEM framing on load and parses actual X.509 keys at connection time.
        pem::parse(&o.ca).map_err(invalid)?;
        let username = o.username.trim().to_string();
        if !o.cert.trim().is_empty() || !o.key.trim().is_empty() {
            pem::parse(&o.cert).map_err(invalid)?;
            pem::parse(&o.key).map_err(invalid)?;
        } else if username.is_empty() {
            return Err(invalid("OpenVPN requires a username or client certificate"));
        }
        let remote_dns = (o.remote_dns_resolve && !o.dns.is_empty())
            .then(|| RemoteDns::new(&o.dns).map(Arc::new))
            .transpose()?;
        let peer_info = o
            .peer_info
            .into_iter()
            .map(|(k, v)| v.text().map(|v| (k, v)).map_err(invalid))
            .collect::<io::Result<_>>()?;
        let settings = Settings {
            tcp,
            cipher,
            digest,
            username,
            protection,
            peer_info,
            lzo: matches!(
                o.comp_lzo.trim().to_ascii_lowercase().as_str(),
                "yes" | "adaptive"
            ),
            offered: o.data_ciphers.iter().map(|s| data::normalize(s)).collect(),
            fallback: (!o.data_ciphers_fallback.is_empty())
                .then(|| data::normalize(&o.data_ciphers_fallback)),
            ca: o.ca,
            cert: o.cert,
            key: o.key,
            password: o.password,
            ping: Duration::from_secs(o.ping as u64),
            restart: Duration::from_secs(o.ping_restart as u64),
            transition: Duration::from_secs(o.tran_window.unwrap_or(3600) as u64),
        };
        Ok(Self {
            name: o.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target { host, port },
            dialer_proxy: o.dialer_proxy,
            dialing: o.dialing,
            settings: Arc::new(settings),
            remote_dns,
            first_udp_port: o.ip_stack.first_udp_port(),
            mtu: if o.mtu == 0 { 1500 } else { o.mtu },
            handshake_timeout: Duration::from_secs(o.handshake_timeout as u64),
            session: Mutex::default(),
        })
    }

    async fn dial(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Link, IpAddr)> {
        if self.settings.tcp {
            let (stream, remote) = if self.dialer_proxy.is_empty() {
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
            return Ok((Link::tcp(stream), remote));
        }
        let mut addresses = config
            .lookup(
                &self.server.host,
                self.server.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        self.dialing.order_addresses(&mut addresses);
        let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            match DatagramTransport::open_with(
                address,
                &self.dialer_proxy,
                config,
                resolver,
                self.dialing.socket_options(),
            )
            .await
            {
                Ok(socket) => return Ok((Link::udp(socket), address.ip())),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn start(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        let (link, remote) = self.dial(config, resolver).await?;
        let mut control = Control::new(link, &self.settings);
        let (networks, data, exchange) =
            exchange::handshake(&mut control, self.settings.clone()).await?;
        let minimum = if networks.iter().any(|n| n.addr().is_ipv6()) {
            1280
        } else {
            68
        };
        if !(minimum..=65535).contains(&self.mtu) {
            return Err(invalid("invalid OpenVPN MTU"));
        }
        Session::start(
            &networks,
            self.mtu as usize,
            self.first_udp_port,
            remote,
            move |inputs, packets| control.transfer(data, exchange, inputs, packets),
        )
        .await
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        let mut shared = self.session.lock().await;
        if let Some(session) = &*shared
            && session.running()
        {
            return Ok(session.clone());
        }
        let start = self.start(config, resolver);
        let session = if self.handshake_timeout.is_zero() {
            start.await?
        } else {
            timeout(self.handshake_timeout, start).await??
        };
        *shared = Some(session.clone());
        Ok(session)
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        Box::pin(async {
            self.session(config, resolver)
                .await?
                .connect(
                    &self.dialing,
                    self.remote_dns.as_ref(),
                    target,
                    config,
                    resolver,
                )
                .await
        })
        .await
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        self.session(config, resolver)
            .await?
            .associate(&self.dialing, self.remote_dns.as_ref(), config)
            .await
    }
}
