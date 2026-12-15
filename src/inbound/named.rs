use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use serde::{Deserialize, Deserializer};
use tokio_rustls::TlsAcceptor;

use super::{
    Binding, Protocol,
    access::Credentials,
    anytls, hysteria2, hysteria2_realm, mieru, shadowquic, shadowsocks, snell, sudoku, tls, trojan,
    trusttunnel, tuic,
    tunnel::{self, Tunnel},
    vless, vmess,
};
use crate::tunnel::{vless::parse_uuid, vmess::ServerUser};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Http,
    Socks,
    Mixed,
    Shadowsocks,
    Trojan,
    Vless,
    Vmess,
    #[serde(rename = "anytls")]
    AnyTls,
    Snell,
    Hysteria2,
    #[serde(rename = "hysteria2-realm")]
    Hysteria2Realm,
    Tuic,
    ShadowQuic,
    #[serde(rename = "trusttunnel")]
    TrustTunnel,
    Sudoku,
    Mieru,
    Tunnel,
    Redir,
    Tproxy,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Ports {
    Number(u64),
    Text(String),
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum User {
    Password {
        username: Option<String>,
        password: String,
    },
    Vless {
        #[serde(default)]
        username: String,
        uuid: String,
        #[serde(default)]
        flow: String,
    },
    Vmess {
        #[serde(default)]
        username: String,
        uuid: String,
        #[serde(default, rename = "alterId")]
        alter_id: i64,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Users {
    List(Vec<User>),
    Map(BTreeMap<String, String>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Token {
    Text(String),
    List(Vec<String>),
}

pub(crate) enum RawListener {
    Standard(Box<StandardListener>),
    #[cfg(target_os = "linux")]
    Tun(Box<super::tun::RawNamedTun>),
}

impl<'de> Deserialize<'de> for RawListener {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        #[cfg(target_os = "linux")]
        if value.get("type").and_then(serde_json::Value::as_str) == Some("tun") {
            let tun = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
            return Ok(Self::Tun(Box::new(tun)));
        }
        let standard = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self::Standard(Box::new(standard)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct StandardListener {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    kind: Kind,
    listen: Option<String>,
    port: Option<Ports>,
    udp: Option<bool>,
    users: Option<Users>,
    cipher: Option<String>,
    password: Option<String>,
    jls_config: Option<super::jls::Options>,
    res_tls: Option<serde_json::Value>,
    shadow_tls: Option<serde_json::Value>,
    tlsmirror_config: Option<serde_json::Value>,
    mkcp_config: Option<serde_json::Value>,
    mekya_config: Option<serde_json::Value>,
    kcp_tun: Option<serde_json::Value>,
    simple_obfs: Option<shadowsocks::SimpleObfsOptions>,
    allow_insecure: Option<bool>,
    decryption: Option<String>,
    padding_scheme: Option<String>,
    psk: Option<String>,
    version: Option<i64>,
    mode: Option<String>,
    obfs_opts: Option<snell::ObfsOptions>,
    obfs: Option<String>,
    obfs_password: Option<String>,
    obfs_min_packet_size: Option<i64>,
    obfs_max_packet_size: Option<i64>,
    alpn: Option<Vec<String>>,
    #[serde(default, deserialize_with = "crate::outbound::hysteria2::bandwidth")]
    up: u64,
    #[serde(default, deserialize_with = "crate::outbound::hysteria2::bandwidth")]
    down: u64,
    ignore_client_bandwidth: Option<bool>,
    masquerade: Option<String>,
    udp_mtu: Option<usize>,
    max_idle_time: Option<u64>,
    token: Option<Token>,
    max_realms: Option<i64>,
    max_realms_per_ip: Option<i64>,
    trusted_proxy_header: Option<String>,
    realm_name_pattern: Option<String>,
    realm_opts: Option<crate::outbound::hysteria2::realm::Options>,
    authentication_timeout: Option<u64>,
    congestion_controller: Option<String>,
    max_udp_relay_packet_size: Option<usize>,
    jls_upstream: Option<shadowquic::Upstream>,
    quic_versions: Option<Vec<String>>,
    zero_rtt: Option<bool>,
    recv_window_conn: Option<u64>,
    recv_window: Option<u64>,
    disable_mtu_discovery: Option<bool>,
    max_datagram_frame_size: Option<i64>,
    cwnd: Option<i64>,
    bbr_profile: Option<String>,
    initial_stream_receive_window: Option<u64>,
    initial_connection_receive_window: Option<u64>,
    max_stream_receive_window: Option<u64>,
    max_connection_receive_window: Option<u64>,

    certificate: Option<String>,
    private_key: Option<String>,
    client_auth_type: Option<String>,
    client_auth_cert: Option<String>,
    ws_path: Option<String>,
    grpc_service_name: Option<String>,
    reality_config: Option<vless::reality::Options>,
    xhttp_config: Option<vless::xhttp::Options>,
    ss_option: Option<crate::tunnel::shadowaead::TrojanOptions>,
    mux_option: Option<serde_json::Value>,
    #[serde(default)]
    proxy: String,
    #[serde(default)]
    rule: String,
    network: Option<Vec<String>>,
    target: Option<String>,
    key: Option<String>,
    aead_method: Option<String>,
    padding_min: Option<i64>,
    padding_max: Option<i64>,
    table_type: Option<String>,
    handshake_timeout: Option<i64>,
    enable_pure_downlink: Option<bool>,
    custom_table: Option<String>,
    custom_tables: Option<Vec<String>>,
    disable_http_mask: Option<bool>,
    http_mask_mode: Option<String>,
    path_root: Option<String>,
    fallback: Option<String>,
    httpmask: Option<sudoku::HttpMaskOptions>,
    transport: Option<String>,
    traffic_pattern: Option<String>,
    user_hint_is_mandatory: Option<bool>,
    tcp_idle_timeout: Option<i64>,
}

pub(super) enum Server {
    Shadowsocks(shadowsocks::Server),
    Trojan(trojan::Server),
    Vless(vless::Server),
    Vmess(vmess::Server),
    AnyTls(anytls::Server),
    Snell(snell::Server),
    Hysteria2(Box<hysteria2::Server>),
    Hysteria2Realm(Box<hysteria2_realm::Server>),
    Tuic(Box<tuic::Server>),
    ShadowQuic(Box<shadowquic::Server>),
    TrustTunnel(Box<trusttunnel::Server>),
    Sudoku(Box<sudoku::Server>),
    Mieru(Box<mieru::Server>),
}

pub(crate) struct NamedListener {
    pub name: Arc<str>,
    pub users: Option<Credentials>,
    pub(super) server: Option<Server>,
    pub(super) jls: Option<super::jls::Server>,
    pub(super) restls: Option<Box<super::restls::Server>>,
    pub(super) shadow_tls: Option<Box<super::shadowtls::Options>>,
    pub(super) tls: Option<TlsAcceptor>,
    pub(super) mux: crate::outbound::mux::ListenerOptions,
    pub proxy: String,
    pub rule: String,
    addresses: Vec<SocketAddr>,
    protocol: Protocol,
    udp: bool,
    pub(crate) tunnels: Vec<Tunnel>,
    #[cfg(target_os = "linux")]
    pub(crate) tun: Option<super::tun::Config>,
}

impl NamedListener {
    pub fn parse_all(
        listeners: Vec<RawListener>,
        directory: &Path,
    ) -> Result<HashMap<Arc<str>, Arc<Self>>, String> {
        let mut named = HashMap::new();
        for (index, raw) in listeners.into_iter().enumerate() {
            let listener = Self::parse(raw, directory)
                .map_err(|error| format!("listener {index}: {error}"))?;
            let name = Arc::clone(&listener.name);
            if named.insert(name.clone(), Arc::new(listener)).is_some() {
                return Err(format!("listener {name:?} is the duplicate name"));
            }
        }
        Ok(named)
    }

    pub(crate) fn from_value(value: serde_json::Value, directory: &Path) -> Result<Self, String> {
        let raw = serde_json::from_value(value).map_err(|error| error.to_string())?;
        Self::parse(raw, directory)
    }

    fn parse(raw: RawListener, directory: &Path) -> Result<Self, String> {
        let raw = match raw {
            RawListener::Standard(standard) => *standard,
            #[cfg(target_os = "linux")]
            RawListener::Tun(tun) => return Self::parse_tun(*tun),
        };
        let address = match raw.listen.as_deref().filter(|listen| !listen.is_empty()) {
            Some(listen) => listen
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid listen address {listen:?}"))?,
            None => Ipv4Addr::UNSPECIFIED.into(),
        };
        let mut ports = match &raw.port {
            Some(Ports::Number(port)) => vec![*port as u16],
            Some(Ports::Text(text)) => parse_ports(text)?,
            None => vec![0],
        };
        let protocol = match raw.kind {
            Kind::Http => Protocol::HttpConnect,
            Kind::Socks => Protocol::Socks5,
            Kind::Mixed => Protocol::Mixed,
            Kind::Shadowsocks => Protocol::Shadowsocks,
            Kind::Trojan => Protocol::Trojan,
            Kind::Vless => Protocol::Vless,
            Kind::Vmess => Protocol::Vmess,
            Kind::AnyTls => Protocol::AnyTls,
            Kind::Snell => Protocol::Snell,
            Kind::Hysteria2 => Protocol::Hysteria2,
            Kind::Hysteria2Realm => Protocol::Hysteria2Realm,
            Kind::Tuic => Protocol::Tuic,
            Kind::ShadowQuic => Protocol::ShadowQuic,
            Kind::TrustTunnel => Protocol::TrustTunnel,
            Kind::Sudoku => Protocol::Sudoku,
            Kind::Mieru => Protocol::Mieru,
            Kind::Tunnel => return Self::parse_tunnel(raw, address, ports),
            Kind::Redir => Protocol::Redir,
            Kind::Tproxy => Protocol::Tproxy,
        };
        if raw.target.is_some() || raw.network.is_some() && protocol != Protocol::TrustTunnel {
            return Err("network and target require a tunnel listener".into());
        }
        if raw.ss_option.is_some() && protocol != Protocol::Trojan {
            return Err("ss-option requires a Trojan listener".into());
        }
        if (raw.cipher.is_some() || raw.password.is_some() || raw.simple_obfs.is_some())
            && protocol != Protocol::Shadowsocks
        {
            return Err("cipher, password and simple-obfs require a Shadowsocks listener".into());
        }
        if raw.padding_scheme.is_some() && protocol != Protocol::AnyTls {
            return Err("padding-scheme requires an AnyTLS listener".into());
        }
        if protocol != Protocol::Snell
            && (raw.psk.is_some()
                || raw.version.is_some()
                || raw.mode.is_some()
                || raw.obfs_opts.is_some())
        {
            return Err("psk, version, mode and obfs-opts require a Snell listener".into());
        }
        let tls_options = tls::Options {
            certificate: raw.certificate.as_deref().unwrap_or_default(),
            private_key: raw.private_key.as_deref().unwrap_or_default(),
            client_auth_type: raw.client_auth_type.as_deref().unwrap_or_default(),
            client_auth_cert: raw.client_auth_cert.as_deref().unwrap_or_default(),
        };
        let mut trusttunnel_udp = false;
        let mut udp_only = false;
        let jls_options = raw.jls_config.filter(|options| options.enable);
        let supports_wrapper = matches!(
            protocol,
            Protocol::Shadowsocks
                | Protocol::Snell
                | Protocol::AnyTls
                | Protocol::Trojan
                | Protocol::Vmess
                | Protocol::Vless
        );
        let shadow_tls = raw
            .shadow_tls
            .filter(|_| supports_wrapper)
            .map(serde_json::from_value::<super::shadowtls::Options>)
            .transpose()
            .map_err(|err| err.to_string())?
            .filter(|options| options.enable)
            .map(Box::new);
        let restls = raw
            .res_tls
            .filter(|_| supports_wrapper)
            .map(serde_json::from_value::<super::restls::Options>)
            .transpose()
            .map_err(|err| err.to_string())?
            .filter(|options| options.enable)
            .map(super::restls::Server::new)
            .map(Box::new);
        let inner_plaintext = raw.allow_insecure.unwrap_or_default()
            || jls_options.is_some()
            || shadow_tls.is_some()
            || restls.is_some();
        if (shadow_tls.is_some() || restls.is_some())
            && (shadow_tls.as_ref().is_some_and(|options| !options.valid())
                || (shadow_tls.is_some() && restls.is_some())
                || jls_options.is_some()
                || !tls_options.certificate.is_empty()
                || raw
                    .reality_config
                    .as_ref()
                    .is_some_and(|opts| opts.enabled()))
        {
            ports.clear();
        }
        let jls = if let Some(options) = jls_options {
            if !supports_wrapper {
                return Err("unsupported JLS listener type".into());
            }
            if (!tls_options.certificate.is_empty() && !tls_options.private_key.is_empty())
                || raw
                    .reality_config
                    .as_ref()
                    .is_some_and(|opts| opts.enabled())
            {
                ports.clear();
            }
            match super::jls::Server::new(options) {
                Ok(server) => Some(server),
                Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                    // mihomo accepts the configuration but skips this listener at startup.
                    ports.clear();
                    None
                }
                Err(error) => return Err(error.to_string()),
            }
        } else {
            None
        };
        let (users, server, tls) = if protocol == Protocol::Shadowsocks {
            if raw.allow_insecure.is_some()
                || raw.ws_path.is_some()
                || raw.grpc_service_name.is_some()
                || raw.certificate.is_some()
                || raw.private_key.is_some()
            {
                return Err(
                    "TLS, ws-path and grpc-service-name are not supported on Shadowsocks listeners"
                        .into(),
                );
            }
            let ss_users = match raw.users {
                Some(Users::Map(map)) => Some(map),
                Some(Users::List(_)) => {
                    return Err(
                        "Shadowsocks listener users must be a username-to-password mapping".into(),
                    );
                }
                None => None,
            };
            let kcp = raw
                .kcp_tun
                .map(serde_json::from_value::<crate::tunnel::kcptun::Listener>)
                .transpose()
                .map_err(|e| e.to_string())?
                .filter(|cfg| cfg.enable);
            udp_only = kcp.is_some();
            let server = shadowsocks::Server::new(
                raw.cipher.as_deref().unwrap_or_default(),
                raw.password.as_deref().unwrap_or_default(),
                ss_users,
                raw.simple_obfs,
                kcp.map(|cfg| cfg.options),
            )
            .map_err(|error| error.to_string())?;
            if !server.enabled() {
                ports.clear();
            }
            (None, Some(Server::Shadowsocks(server)), None)
        } else if protocol == Protocol::Hysteria2Realm {
            let token = match raw.token {
                Some(Token::Text(token)) => token,
                Some(Token::List(_)) => return Err("Hysteria2 Realm token must be a string".into()),
                None => String::new(),
            };
            let server = hysteria2_realm::Server::new(
                hysteria2_realm::Options {
                    token,
                    max_realms: raw.max_realms,
                    max_realms_per_ip: raw.max_realms_per_ip,
                    trusted_proxy_header: raw.trusted_proxy_header.unwrap_or_default(),
                    realm_name_pattern: raw.realm_name_pattern,
                    alpn: raw.alpn,
                },
                directory,
                tls_options,
            )
            .map_err(|error| error.to_string())?;
            if !server.enabled() {
                ports.clear();
            }
            (None, Some(Server::Hysteria2Realm(Box::new(server))), None)
        } else if protocol == Protocol::ShadowQuic {
            let users = match raw.users {
                Some(Users::List(users)) => users,
                Some(Users::Map(_)) => {
                    return Err("ShadowQUIC listener users must be a list".into());
                }
                None => Vec::new(),
            }
            .into_iter()
            .map(|user| match user {
                User::Password { username, password } => {
                    Ok((username.unwrap_or_default(), password))
                }
                _ => Err("ShadowQUIC listener users require a password"),
            })
            .collect::<Result<Vec<_>, _>>()?;
            let server = shadowquic::Server::new(shadowquic::Options {
                users,
                upstream: raw.jls_upstream.unwrap_or_default(),
                bandwidth: crate::tunnel::shadowquic::Bandwidth {
                    up: raw.up,
                    down: raw.down,
                    ignore_client: raw.ignore_client_bandwidth.unwrap_or_default(),
                },
                cwnd: raw.cwnd.unwrap_or_default(),
                alpn: raw.alpn.unwrap_or_default(),
                versions: raw.quic_versions.unwrap_or_default(),
                zero_rtt: raw.zero_rtt.unwrap_or_default(),
                max_idle_time: raw.max_idle_time.unwrap_or_default(),
                recv_window_conn: raw.recv_window_conn.unwrap_or_default(),
                recv_window: raw.recv_window.unwrap_or_default(),
                max_datagram_frame_size: raw.max_datagram_frame_size.unwrap_or_default(),
                disable_mtu_discovery: raw.disable_mtu_discovery.unwrap_or_default(),
                congestion: raw.congestion_controller.unwrap_or_default(),
            })
            .map_err(|error| error.to_string())?;
            (None, Some(Server::ShadowQuic(Box::new(server))), None)
        } else if protocol == Protocol::Tuic {
            let users = match raw.users {
                Some(Users::Map(users)) => users,
                Some(Users::List(_)) => {
                    return Err("TUIC listener users must be a UUID-to-password mapping".into());
                }
                None => BTreeMap::new(),
            };
            let tokens = match raw.token {
                Some(Token::List(tokens)) => tokens,
                Some(Token::Text(_)) => return Err("TUIC listener token must be a list".into()),
                None => Vec::new(),
            };
            let server = tuic::Server::new(
                crate::tunnel::tuic::server::Options {
                    tokens,
                    users,
                    congestion: raw.congestion_controller.unwrap_or_default(),
                    profile: raw.bbr_profile.unwrap_or_default(),
                    cwnd: raw.cwnd.unwrap_or_default(),
                    idle: raw.max_idle_time.unwrap_or_default(),
                    auth_timeout: raw.authentication_timeout.unwrap_or_default(),
                    max_fragment: raw.max_udp_relay_packet_size.unwrap_or_default(),
                },
                directory,
                tls_options,
                raw.alpn.unwrap_or_default(),
            )
            .map_err(|error| error.to_string())?;
            (None, Some(Server::Tuic(Box::new(server))), None)
        } else if protocol == Protocol::Hysteria2 {
            let users = match raw.users {
                Some(Users::Map(users)) => users,
                Some(Users::List(_)) => {
                    return Err(
                        "Hysteria2 listener users must be a username-to-password mapping".into(),
                    );
                }
                None => BTreeMap::new(),
            };
            let server = hysteria2::Server::new(
                hysteria2::Options {
                    users,
                    obfs: raw.obfs.unwrap_or_default(),
                    obfs_password: raw.obfs_password.unwrap_or_default(),
                    obfs_min_packet_size: raw.obfs_min_packet_size.unwrap_or_default(),
                    obfs_max_packet_size: raw.obfs_max_packet_size.unwrap_or_default(),
                    alpn: raw.alpn.unwrap_or_default(),
                    upload: raw.up,
                    download: raw.down,
                    ignore_client_bandwidth: raw.ignore_client_bandwidth.unwrap_or_default(),
                    masquerade: raw.masquerade.unwrap_or_default(),
                    udp_mtu: raw.udp_mtu.unwrap_or_default(),
                    idle: raw.max_idle_time.unwrap_or_default(),
                    cwnd: raw.cwnd.unwrap_or_default(),
                    bbr_profile: raw.bbr_profile.unwrap_or_default(),
                    stream_window: raw.initial_stream_receive_window.unwrap_or_default(),
                    connection_window: raw.initial_connection_receive_window.unwrap_or_default(),
                    max_stream_window: raw.max_stream_receive_window.unwrap_or_default(),
                    max_connection_window: raw.max_connection_receive_window.unwrap_or_default(),
                    realm_opts: raw.realm_opts.unwrap_or_default(),
                },
                directory,
                tls_options,
            )
            .map_err(|error| error.to_string())?;
            if !server.enabled {
                ports.clear();
            }
            (None, Some(Server::Hysteria2(Box::new(server))), None)
        } else if protocol == Protocol::TrustTunnel {
            let users = match raw.users {
                Some(Users::List(list)) => list
                    .into_iter()
                    .map(|user| match user {
                        User::Password { username, password } => {
                            Ok((username.unwrap_or_default(), password))
                        }
                        User::Vless { .. } | User::Vmess { .. } => {
                            Err("TrustTunnel listener users require a password")
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(Users::Map(_)) => {
                    return Err("TrustTunnel listener users must be a list".into());
                }
                None => Vec::new(),
            };
            // mihomo listens on TCP alone unless `network` names UDP, which adds HTTP/3.
            let networks = raw.network.as_deref().unwrap_or_default();
            let (tcp, udp) = if networks.is_empty() {
                (true, false)
            } else {
                let has = |prefix: &str| {
                    networks
                        .iter()
                        .any(|network| network.to_ascii_lowercase().starts_with(prefix))
                };
                (has("tcp"), has("udp"))
            };
            trusttunnel_udp = udp;
            // mihomo accepts the configuration and only fails when the listener starts.
            let server = match trusttunnel::Server::new(users, directory, tls_options, tcp, udp) {
                Ok(server) => Some(Server::TrustTunnel(Box::new(server))),
                Err(error) => {
                    eprintln!("oxidepath: TrustTunnel listener {:?}: {error}", raw.name);
                    None
                }
            };
            if server.is_none() || !tcp && !udp {
                ports.clear();
            }
            (None, server, None)
        } else if protocol == Protocol::Mieru {
            let users = match raw.users {
                Some(Users::Map(users)) => users,
                Some(Users::List(_)) => {
                    return Err(
                        "mieru listener users must be a username-to-password mapping".into(),
                    );
                }
                None => BTreeMap::new(),
            };
            let server = mieru::Server::new(mieru::Options {
                transport: raw.transport.unwrap_or_default(),
                users,
                traffic_pattern: raw.traffic_pattern.unwrap_or_default(),
                user_hint_is_mandatory: raw.user_hint_is_mandatory.unwrap_or_default(),
                tcp_idle_timeout: raw.tcp_idle_timeout.unwrap_or_default(),
            })?;
            udp_only = server.udp;
            (None, Some(Server::Mieru(Box::new(server))), None)
        } else if protocol == Protocol::Sudoku {
            let key = raw.key.unwrap_or_default();
            if key.is_empty() {
                return Err("sudoku inbound requires key".into());
            }
            let options = sudoku::Options {
                key,
                aead_method: raw.aead_method.unwrap_or_default(),
                padding_min: raw.padding_min,
                padding_max: raw.padding_max,
                table_type: raw.table_type.unwrap_or_default(),
                handshake_timeout: raw.handshake_timeout,
                enable_pure_downlink: raw.enable_pure_downlink,
                custom_table: raw.custom_table.unwrap_or_default(),
                custom_tables: raw.custom_tables.unwrap_or_default(),
                disable_http_mask: raw.disable_http_mask.unwrap_or_default(),
                http_mask_mode: raw.http_mask_mode.unwrap_or_default(),
                path_root: raw.path_root.unwrap_or_default(),
                fallback: raw.fallback.unwrap_or_default(),
                httpmask: raw.httpmask,
            };
            // mihomo builds the tables when the listener starts, after the config is accepted.
            let server = match sudoku::Server::new(options) {
                Ok(server) => Some(Server::Sudoku(Box::new(server))),
                Err(error) => {
                    eprintln!("oxidepath: Sudoku listener {:?}: {error}", raw.name);
                    ports.clear();
                    None
                }
            };
            (None, server, None)
        } else if protocol == Protocol::Snell {
            let server = snell::Server::new(
                raw.psk.unwrap_or_default(),
                raw.version.unwrap_or_default(),
                raw.mode.as_deref().unwrap_or_default(),
                raw.obfs_opts.unwrap_or_default(),
                raw.udp.unwrap_or_default(),
            )
            .map_err(|error| error.to_string())?;
            (None, Some(Server::Snell(server)), None)
        } else if protocol == Protocol::AnyTls {
            if raw.ws_path.is_some() || raw.grpc_service_name.is_some() {
                return Err(
                    "ws-path and grpc-service-name are not supported on AnyTLS listeners".into(),
                );
            }
            let users = match raw.users {
                Some(Users::Map(users)) => users,
                Some(Users::List(_)) => {
                    return Err(
                        "AnyTLS listener users must be a username-to-password mapping".into(),
                    );
                }
                None => BTreeMap::new(),
            };
            let server = anytls::Server::new(
                users,
                raw.padding_scheme.as_deref(),
                directory,
                tls_options,
                inner_plaintext,
            )
            .map_err(|error| error.to_string())?;
            if server.is_none() {
                ports.clear();
            }
            (None, server.map(Server::AnyTls), None)
        } else if protocol == Protocol::Vless {
            let raw_users = match raw.users {
                Some(Users::List(list)) => list,
                Some(Users::Map(_)) => return Err("VLESS listener users must be a list".into()),
                None => Vec::new(),
            };
            let users = raw_users
                .into_iter()
                .map(|user| match user {
                    User::Vless {
                        username,
                        uuid,
                        flow,
                    } => Ok((uuid, username, flow)),
                    User::Vmess { username, uuid, .. } => Ok((uuid, username, String::new())),
                    User::Password { .. } => Err("VLESS listener users require a UUID"),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let server = vless::Server::new(
                users,
                directory,
                tls_options,
                inner_plaintext,
                vless::TransportOptions {
                    decryption: raw.decryption.unwrap_or_default(),
                    websocket_path: raw.ws_path.unwrap_or_default(),
                    grpc_service: raw.grpc_service_name.unwrap_or_default(),
                    xhttp: raw.xhttp_config.unwrap_or_default(),
                    reality: raw.reality_config.unwrap_or_default(),
                },
            )
            .map_err(|error| error.to_string())?;
            if !server.enabled() {
                ports.clear();
            }
            (None, Some(Server::Vless(server)), None)
        } else if protocol == Protocol::Trojan {
            let raw_users = match raw.users {
                Some(Users::List(list)) => list,
                Some(Users::Map(_)) => return Err("Trojan listener users must be a list".into()),
                None => Vec::new(),
            };
            let users = raw_users
                .into_iter()
                .map(|user| match user {
                    User::Password { username, password } => {
                        Ok((username.unwrap_or_default(), password))
                    }
                    User::Vless { .. } | User::Vmess { .. } => {
                        Err("Trojan listener users require a password")
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            let ss_cipher = raw
                .ss_option
                .as_ref()
                .map(|options| options.cipher())
                .transpose()
                .map_err(|error| error.to_string())?
                .flatten();
            let server = trojan::Server::new(
                users,
                directory,
                tls_options,
                inner_plaintext,
                raw.ws_path.unwrap_or_default(),
                raw.grpc_service_name.unwrap_or_default(),
                ss_cipher,
            )
            .map_err(|error| error.to_string())?;
            if server.is_none() {
                ports.clear();
            }
            (None, server.map(Server::Trojan), None)
        } else if protocol == Protocol::Vmess {
            let raw_users = match raw.users {
                Some(Users::List(list)) => list,
                Some(Users::Map(_)) => return Err("VMess listener users must be a list".into()),
                None => return Err("VMess listener requires users".into()),
            };
            let users = raw_users
                .into_iter()
                .map(|user| match user {
                    User::Vless { username, uuid, .. } => Ok(ServerUser {
                        name: username,
                        uuid: parse_uuid(&uuid),
                        alter_id: 0,
                    }),
                    User::Vmess {
                        username,
                        uuid,
                        alter_id,
                    } => Ok(ServerUser {
                        name: username,
                        uuid: parse_uuid(&uuid),
                        alter_id,
                    }),
                    User::Password { .. } => Err("VMess listener users require a UUID"),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mirror = raw
                .tlsmirror_config
                .map(|mut config| {
                    // Traffic generation is a client-only option.
                    if let Some(fields) = config.as_object_mut() {
                        fields.remove("embedded-traffic-generator");
                    }
                    serde_json::from_value::<crate::tunnel::tlsmirror::Options>(config)
                })
                .transpose()
                .map_err(|error| error.to_string())?
                .filter(|cfg| cfg.enabled());
            if mirror.is_some()
                && (jls.is_some()
                    || shadow_tls.is_some()
                    || restls.is_some()
                    || !tls_options.certificate.is_empty()
                    || raw
                        .reality_config
                        .as_ref()
                        .is_some_and(|opts| opts.enabled()))
            {
                ports.clear();
            }
            let mkcp = raw
                .mkcp_config
                .map(serde_json::from_value::<crate::tunnel::mkcp::Config>)
                .transpose()
                .map_err(|error| error.to_string())?
                .filter(|cfg| cfg.enable);
            udp_only = mkcp.is_some();
            if udp_only && (jls.is_some() || shadow_tls.is_some() || restls.is_some()) {
                ports.clear();
            }
            let mekya = raw
                .mekya_config
                .map(serde_json::from_value::<crate::tunnel::mekya::Options>)
                .transpose()
                .map_err(|error| error.to_string())?
                .filter(|cfg| cfg.enable);
            let websocket_path = raw.ws_path.unwrap_or_default();
            let grpc_service = raw.grpc_service_name.unwrap_or_default();
            if mekya.is_some()
                && (udp_only || !websocket_path.is_empty() || !grpc_service.is_empty())
            {
                ports.clear();
            }
            let server = vmess::Server::new(
                users,
                directory,
                tls_options,
                vmess::TransportOptions {
                    mkcp,
                    mekya,
                    mirror,
                    websocket_path,
                    grpc_service,
                },
            )
            .map_err(|error| error.to_string())?;
            (None, Some(Server::Vmess(server)), None)
        } else {
            if raw.allow_insecure.is_some()
                || raw.ws_path.is_some()
                || raw.grpc_service_name.is_some()
            {
                return Err(
                    "allow-insecure, ws-path and grpc-service-name require a Trojan, VLESS or VMess listener"
                        .into(),
                );
            }
            let users = match raw.users {
                Some(Users::List(users)) => Some(
                    users
                        .into_iter()
                        .map(|user| match user {
                            User::Password { username, password } => Ok((
                                username.ok_or("listener users require a username")?,
                                password,
                            )),
                            User::Vless { .. } | User::Vmess { .. } => {
                                Err("HTTP and SOCKS listener users require a password")
                            }
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                ),
                Some(Users::Map(_)) => {
                    return Err("HTTP and SOCKS listener users must be a list".into());
                }
                None => None,
            }
            .map(Credentials::from_pairs);
            let tls = tls_options
                .acceptor(directory, Vec::new())
                .map_err(|error| error.to_string())?;
            (users, None, tls)
        };
        let default_udp = protocol != Protocol::Shadowsocks;
        Ok(Self {
            name: raw.name.into(),
            users,
            server,
            jls,
            restls,
            shadow_tls,
            tls,
            mux: match protocol {
                Protocol::Shadowsocks
                | Protocol::Trojan
                | Protocol::Vless
                | Protocol::Vmess
                | Protocol::Tuic
                | Protocol::Hysteria2
                | Protocol::ShadowQuic
                | Protocol::Sudoku => crate::outbound::mux::listener_options(raw.mux_option)
                    .map_err(|error| error.to_string())?,
                _ => Default::default(),
            },
            proxy: raw.proxy,
            rule: raw.rule,
            addresses: ports
                .into_iter()
                .map(|port| SocketAddr::new(address, port))
                .collect(),
            protocol,
            udp: protocol.is_quic()
                || trusttunnel_udp
                || udp_only
                || protocol.supports_udp() && raw.udp.unwrap_or(default_udp),
            tunnels: Vec::new(),
            #[cfg(target_os = "linux")]
            tun: None,
        })
    }

    #[cfg(target_os = "linux")]
    fn parse_tun(raw: super::tun::RawNamedTun) -> Result<Self, String> {
        let name: Arc<str> = raw.name.clone().into();
        let proxy = raw.proxy.clone();
        let rule = raw.rule.clone();
        let config = raw.parse()?;
        Ok(Self {
            name,
            users: None,
            server: None,
            jls: None,
            restls: None,
            shadow_tls: None,
            tls: None,
            mux: Default::default(),
            proxy,
            rule,
            addresses: Vec::new(),
            protocol: Protocol::Tun,
            udp: false,
            tunnels: Vec::new(),
            tun: Some(config),
        })
    }

    /// Tunnel listeners have no inbound binding of their own; the runtime
    /// starts their forwards next to the top-level `tunnels`.
    fn parse_tunnel(
        raw: StandardListener,
        address: IpAddr,
        ports: Vec<u16>,
    ) -> Result<Self, String> {
        let networks = raw.network.ok_or("tunnel listener requires network")?;
        let target = raw.target.ok_or("tunnel listener requires target")?;
        let name: Arc<str> = raw.name.into();
        let networks = networks
            .into_iter()
            .filter(|network| match network.as_str() {
                "tcp" | "udp" => true,
                _ => {
                    eprintln!("oxidepath: unknown tunnel network type {network:?}, skipped");
                    false
                }
            })
            .collect::<Vec<_>>();
        let addresses = ports
            .into_iter()
            .map(|port| SocketAddr::new(address, port).to_string())
            .collect::<Vec<_>>();
        let tunnels = tunnel::forwards(
            &networks,
            &addresses,
            &target,
            &raw.proxy,
            &raw.rule,
            Arc::clone(&name),
        );
        Ok(Self {
            name,
            users: None,
            server: None,
            jls: None,
            restls: None,
            shadow_tls: None,
            tls: None,
            mux: Default::default(),
            proxy: raw.proxy,
            rule: raw.rule,
            addresses: Vec::new(),
            protocol: Protocol::Mixed,
            udp: false,
            tunnels,
            #[cfg(target_os = "linux")]
            tun: None,
        })
    }

    pub fn bindings(&self) -> impl Iterator<Item = Binding> + '_ {
        self.addresses.iter().map(|&address| Binding {
            address,
            protocol: self.protocol,
            tcp: !matches!(&self.server, Some(Server::TrustTunnel(server)) if !server.tcp)
                && !matches!(&self.server, Some(Server::Shadowsocks(server)) if server.kcptun.is_some())
                && !matches!(&self.server, Some(Server::Mieru(server)) if server.udp)
                && !matches!(&self.server, Some(Server::Vmess(server)) if server.mkcp.is_some()),
            udp: self.udp,
            name: Some(Arc::clone(&self.name)),
            revision: match &self.server {
                Some(Server::Shadowsocks(server)) => server.kcptun.as_ref().map(|cfg|cfg.revision()),
                Some(Server::Vmess(server)) => server.mkcp.as_ref().map(|cfg| cfg.revision()),
                Some(Server::Hysteria2(server)) => Some(server.revision),
                Some(Server::Tuic(server)) => Some(server.revision),
                Some(Server::ShadowQuic(server)) => Some(server.revision),
                _ => None,
            },
        })
    }

    pub fn binds(&self, address: SocketAddr, udp: bool) -> bool {
        (!udp || self.udp) && self.addresses.contains(&address)
    }

    pub(crate) fn same_binding(&self, other: &Self) -> bool {
        #[cfg(target_os = "linux")]
        let same_tun = self.tun == other.tun;
        #[cfg(not(target_os = "linux"))]
        let same_tun = true;
        self.bindings().eq(other.bindings())
            && self.proxy == other.proxy
            && self.rule == other.rule
            && self.users == other.users
            && self.tls.is_some() == other.tls.is_some()
            && same_tun
    }

    pub(crate) fn same_realm(&self, previous: &Self) -> bool {
        self.addresses == previous.addresses
            && matches!(
                (&self.server, &previous.server),
                (Some(Server::Hysteria2Realm(current)), Some(Server::Hysteria2Realm(previous)))
                    if current.revision == previous.revision
            )
    }
}

fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let text = text.trim();
    if text.is_empty() || text == "*" {
        return Ok(vec![0]);
    }
    let ranges = text.split([',', '/']);
    if ranges.clone().count() > 28 {
        return Err("too many port ranges".into());
    }
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for range in ranges.filter(|range| !range.is_empty()) {
        let range = range.trim();
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let parse = |value: &str| {
            let value = value.trim_matches(['[', ']', ' ']);
            value
                .parse::<u64>()
                .map(|port| port as u16)
                .map_err(|_| format!("invalid port range {range:?}"))
        };
        let (start, end) = if range.is_empty() {
            (0, 0)
        } else {
            (parse(start)?, parse(end)?)
        };
        ports.extend((start.min(end)..=start.max(end)).filter(|port| seen.insert(*port)));
    }
    if ports.is_empty() {
        ports.push(0);
    }
    Ok(ports)
}
