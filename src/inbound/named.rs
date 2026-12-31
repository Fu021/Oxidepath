use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer};
use tokio_rustls::TlsAcceptor;

use super::{
    Binding, Protocol,
    access::Credentials,
    anytls, hysteria2, hysteria2_realm, mieru, naive, shadowquic, shadowsocks, snell, sudoku, tls,
    trojan, trusttunnel, tuic,
    tunnel::{self, Tunnel},
    vless, vmess,
};
use crate::{
    config::structure,
    ranges::U16Ranges,
    tunnel::{vless::parse_uuid, vmess::ServerUser},
};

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
    Naive,
    Sudoku,
    Mieru,
    Tunnel,
    Redir,
    Tproxy,
}

/// A listener user. mihomo ignores fields a listener type does not use, so the user is read as one
/// flat record and classified by the credential it carries.
#[derive(Deserialize)]
#[serde(try_from = "RawUser")]
enum User {
    Sudoku {
        key: String,
        alias: String,
    },
    Password {
        username: Option<String>,
        password: String,
    },
    Vless {
        username: String,
        uuid: String,
        flow: String,
    },
    Vmess {
        username: String,
        uuid: String,
        alter_id: i64,
    },
}

#[derive(Deserialize)]
struct RawUser {
    key: Option<String>,
    alias: Option<String>,
    username: Option<String>,
    password: Option<String>,
    uuid: Option<String>,
    flow: Option<String>,
    #[serde(rename = "alterId")]
    alter_id: Option<i64>,
}

impl TryFrom<RawUser> for User {
    type Error = &'static str;

    fn try_from(raw: RawUser) -> Result<Self, Self::Error> {
        if let Some(key) = raw.key {
            return Ok(Self::Sudoku {
                key,
                alias: raw.alias.unwrap_or_default(),
            });
        }
        match (raw.password, raw.uuid) {
            (Some(password), None) => Ok(Self::Password {
                username: raw.username,
                password,
            }),
            (None, Some(uuid)) if raw.flow.is_none() && raw.alter_id.is_some() => Ok(Self::Vmess {
                username: raw.username.unwrap_or_default(),
                uuid,
                alter_id: raw.alter_id.unwrap_or_default(),
            }),
            (None, Some(uuid)) => Ok(Self::Vless {
                username: raw.username.unwrap_or_default(),
                uuid,
                flow: raw.flow.unwrap_or_default(),
            }),
            _ => Err("a listener user needs either a password or a UUID"),
        }
    }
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
    Tun(Box<super::tun::RawNamedTun>),
}

impl<'de> Deserialize<'de> for RawListener {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut value = serde_json::Value::deserialize(deserializer)?;
        if value.get("type").and_then(serde_json::Value::as_str) == Some("tun") {
            structure::listener(&mut value, false).map_err(serde::de::Error::custom)?;
            let tun = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
            return Ok(Self::Tun(Box::new(tun)));
        }
        // Like mihomo, only the fields of the listener's own type are decoded, so options of
        // other types are ignored whatever their values.
        structure::listener(&mut value, true).map_err(serde::de::Error::custom)?;
        let standard = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self::Standard(Box::new(standard)))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct StandardListener {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    kind: Kind,
    listen: Option<String>,
    port: Option<String>,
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
    ech_key: Option<String>,
    ws_path: Option<String>,
    grpc_service_name: Option<String>,
    reality_config: Option<super::reality::Options>,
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
    padding_rate: Option<f64>,
    udp_mode: Option<String>,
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
    Vless(Box<vless::Server>),
    Vmess(vmess::Server),
    AnyTls(anytls::Server),
    Snell(snell::Server),
    Hysteria2(Box<hysteria2::Server>),
    Hysteria2Realm(Box<hysteria2_realm::Server>),
    Tuic(Box<tuic::Server>),
    ShadowQuic(Box<shadowquic::Server>),
    TrustTunnel(Box<trusttunnel::Server>),
    Naive(Box<naive::Server>),
    Sudoku(Box<sudoku::Server>),
    SudokuV2(Box<sudoku::Modern>),
    Mieru(Box<mieru::Server>),
}

pub(crate) struct NamedListener {
    pub name: Arc<str>,
    pub users: Option<Credentials>,
    pub(super) server: Option<Server>,
    pub(super) jls: Option<super::jls::Server>,
    pub(super) restls: Option<Box<super::restls::Server>>,
    pub(super) shadow_tls: Option<Box<super::shadowtls::Options>>,
    pub(super) reality: Option<Box<super::reality::Server>>,
    pub(super) tls: Option<TlsAcceptor>,
    pub(super) mux: crate::outbound::mux::ListenerOptions,
    pub proxy: String,
    pub rule: String,
    addresses: Vec<SocketAddr>,
    pub(crate) protocol: Protocol,
    udp: bool,
    pub(crate) tunnels: Vec<Tunnel>,
    pub(crate) tun: Option<super::tun::Config>,
    /// A setting mihomo only rejects when the listener starts, so `-t` still passes.
    pub(crate) start_error: Option<String>,
    /// Warnings mihomo logs when the listener starts, before any start error.
    pub(crate) start_warnings: Vec<String>,
}

impl NamedListener {
    /// Replaces the listen addresses of a listener that will start. The legacy
    /// inbounds use this for `host:port` lists that mix addresses.
    pub(super) fn set_addresses(&mut self, addresses: Vec<SocketAddr>) {
        if !self.addresses.is_empty() {
            self.addresses = addresses;
        }
    }

    pub fn parse_all(
        listeners: Vec<RawListener>,
        directory: &Path,
    ) -> Result<IndexMap<Arc<str>, Arc<Self>>, String> {
        let mut named = IndexMap::new();
        for (index, raw) in listeners.into_iter().enumerate() {
            let listener = Self::parse(raw, directory)
                .map_err(|error| format!("listener {index}: {error}"))?;
            let name = Arc::clone(&listener.name);
            if named.insert(name.clone(), Arc::new(listener)).is_some() {
                return Err(format!("listener {name} is the duplicate name"));
            }
        }
        Ok(named)
    }

    pub(crate) fn from_value(value: serde_json::Value, directory: &Path) -> Result<Self, String> {
        let raw = serde_json::from_value(value).map_err(|error| error.to_string())?;
        Self::parse(raw, directory)
    }

    fn parse(raw: RawListener, directory: &Path) -> Result<Self, String> {
        let mut raw = match raw {
            RawListener::Standard(standard) => *standard,
            RawListener::Tun(tun) => return Self::parse_tun(*tun),
        };
        let address = match raw.listen.as_deref().filter(|listen| !listen.is_empty()) {
            Some(listen) => listen
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid listen address {listen:?}"))?,
            None => Ipv4Addr::UNSPECIFIED.into(),
        };
        let ranges = U16Ranges::parse(raw.port.as_deref().unwrap_or_default())
            .map_err(|error| error.to_string())?;
        let mut seen = HashSet::new();
        let mut ports: Vec<_> = ranges.values().filter(|port| seen.insert(*port)).collect();
        if ports.is_empty() {
            ports.push(0);
        }
        let mut start_error = None;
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
            Kind::Naive => Protocol::Naive,
            Kind::Sudoku => Protocol::Sudoku,
            Kind::Mieru => Protocol::Mieru,
            Kind::Tunnel => return Self::parse_tunnel(raw, address, ports),
            Kind::Redir => Protocol::Redir,
            Kind::Tproxy => Protocol::Tproxy,
        };
        // mihomo's Hysteria2 and TUIC listeners generate a self-signed RSA pair when both fields
        // are empty.
        let generated = (matches!(protocol, Protocol::Hysteria2 | Protocol::Tuic)
            && raw.certificate.as_deref() == Some("")
            && raw.private_key.as_deref() == Some(""))
        .then(tls::random_key_pair)
        .transpose()
        .map_err(|error| format!("generate listener certificate: {error}"))?;
        let mut tls_options = tls::Options {
            certificate: generated.as_ref().map_or_else(
                || raw.certificate.as_deref().unwrap_or_default(),
                |(certificate, _)| certificate,
            ),
            private_key: generated.as_ref().map_or_else(
                || raw.private_key.as_deref().unwrap_or_default(),
                |(_, private_key)| private_key,
            ),
            client_auth_type: raw.client_auth_type.as_deref().unwrap_or_default(),
            client_auth_cert: raw.client_auth_cert.as_deref().unwrap_or_default(),
            ech_key: raw.ech_key.as_deref().unwrap_or_default(),
        };
        let quic_tls = matches!(
            protocol,
            Protocol::Hysteria2 | Protocol::Tuic | Protocol::TrustTunnel
        );
        let mut tls_unusable = false;
        if quic_tls {
            // mihomo requires both fields here but loads them only when the listener starts.
            for (field, value) in [
                ("certificate", &raw.certificate),
                ("private-key", &raw.private_key),
            ] {
                if value.is_none() {
                    return Err(format!("listener has unset fields: {field}"));
                }
            }
            tls_unusable = !tls::certificate_loads(
                directory,
                tls_options.certificate,
                tls_options.private_key,
            );
            if tls_unusable {
                start_error.get_or_insert_with(|| {
                    tls::certificate_error(
                        directory,
                        tls_options.certificate,
                        tls_options.private_key,
                    )
                });
                ports.clear();
            }
        } else if matches!(
            protocol,
            Protocol::HttpConnect
                | Protocol::Socks5
                | Protocol::Mixed
                | Protocol::AnyTls
                | Protocol::Trojan
                | Protocol::Vless
                | Protocol::Vmess
        ) {
            // mihomo enables listener TLS only when both the certificate and the private key are
            // set, and a pair that fails to load stops the listener from starting.
            if tls_options.certificate.is_empty() || tls_options.private_key.is_empty() {
                tls_options.certificate = "";
                tls_options.private_key = "";
            } else if !tls::certificate_loads(
                directory,
                tls_options.certificate,
                tls_options.private_key,
            ) {
                start_error.get_or_insert_with(|| {
                    tls::certificate_error(
                        directory,
                        tls_options.certificate,
                        tls_options.private_key,
                    )
                });
                ports.clear();
                tls_options.certificate = "";
                tls_options.private_key = "";
            }
        }
        if !tls_options.ech_key.is_empty()
            && !tls_options.certificate.is_empty()
            && tls::ech_keys(directory, tls_options.ech_key).is_err()
        {
            // mihomo loads ECH keys when it starts the listener, so -t still succeeds.
            start_error.get_or_insert_with(|| {
                let path = std::path::absolute(directory)
                    .unwrap_or_else(|_| directory.to_path_buf())
                    .join(tls_options.ech_key);
                let loaded = match std::fs::read(&path) {
                    Err(error) => format!(
                        "open {}: {}",
                        path.display(),
                        crate::logging::go_errno(&error)
                    ),
                    Ok(_) => "invalid ECH keys pem".into(),
                };
                format!(
                    "parse ECH keys failed, maybe format error:invalid ECH keys pem, or path error: {loaded}"
                )
            });
            ports.clear();
            tls_options.ech_key = "";
        }
        let client_auth =
            !tls_options.client_auth_type.is_empty() || !tls_options.client_auth_cert.is_empty();
        if tls_options.certificate.is_empty()
            && tls_options.private_key.is_empty()
            && (matches!(
                tls_options.client_auth_type,
                "request" | "require-any" | "verify-if-given" | "require-and-verify"
            ) || !tls_options.client_auth_cert.is_empty())
            && matches!(
                protocol,
                Protocol::Trojan
                    | Protocol::Vmess
                    | Protocol::Vless
                    | Protocol::HttpConnect
                    | Protocol::Socks5
                    | Protocol::Mixed
            )
        {
            // mihomo accepts this in -t. Trojan, VMess and VLESS listeners then fail to
            // start, while HTTP and SOCKS listeners only read client-auth with a certificate.
            if matches!(
                protocol,
                Protocol::Trojan | Protocol::Vmess | Protocol::Vless
            ) {
                start_error.get_or_insert_with(|| "client-auth requires certificate".into());
                ports.clear();
            }
            tls_options.client_auth_type = "";
            tls_options.client_auth_cert = "";
        }
        let mut http3_udp = false;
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
        // VLESS handles REALITY itself because Vision reads the TLS records.
        let any_reality = raw
            .reality_config
            .as_ref()
            .is_some_and(|options| options.enabled());
        let reality_options = if matches!(
            protocol,
            Protocol::Trojan
                | Protocol::Vmess
                | Protocol::HttpConnect
                | Protocol::Socks5
                | Protocol::Mixed
        ) {
            raw.reality_config
                .take()
                .filter(|options| options.enabled())
        } else {
            None
        };
        let wants_reality = reality_options.is_some();
        let inner_plaintext = raw.allow_insecure.unwrap_or_default()
            || jls_options.is_some()
            || shadow_tls.is_some()
            || restls.is_some()
            || wants_reality;
        if (shadow_tls.is_some() || restls.is_some())
            && (shadow_tls.as_ref().is_some_and(|options| !options.valid())
                || (shadow_tls.is_some() && restls.is_some())
                || jls_options.is_some()
                || !tls_options.certificate.is_empty()
                || any_reality)
        {
            ports.clear();
        }
        let jls = if let Some(options) = jls_options {
            if !supports_wrapper {
                return Err("unsupported JLS listener type".into());
            }
            if (!tls_options.certificate.is_empty() && !tls_options.private_key.is_empty())
                || any_reality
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
        let reality = match reality_options {
            Some(options) => {
                let certificate =
                    !tls_options.certificate.is_empty() && !tls_options.private_key.is_empty();
                // mihomo accepts these in -t, then the listener fails to start.
                if certificate
                    || client_auth
                    || jls.is_some()
                    || shadow_tls.is_some()
                    || restls.is_some()
                {
                    ports.clear();
                }
                match super::reality::Server::new(options) {
                    Ok(server) => server.map(Box::new),
                    Err(error) => {
                        start_error.get_or_insert_with(|| error.to_string());
                        ports.clear();
                        None
                    }
                }
            }
            None => None,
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
                if let Some(error) = server.start_error() {
                    start_error.get_or_insert_with(|| error.into());
                }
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
                // ShadowQUIC 监听器缺省用 BBR。显式空字符串和客户端缺省均走 CUBIC。
                congestion: raw
                    .congestion_controller
                    .unwrap_or_else(|| "bbr".to_owned()),
                profile: raw.bbr_profile.unwrap_or_default(),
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
            // A certificate that does not load leaves the listener stopped, like mihomo.
            let server = (!tls_unusable)
                .then(|| {
                    tuic::Server::new(
                        crate::tunnel::tuic::server::Options {
                            tokens,
                            users,
                            // 命名监听器缺省为 BBR。顶层 tuic-server 会显式传入空字符串。
                            congestion: raw
                                .congestion_controller
                                .unwrap_or_else(|| "bbr".to_owned()),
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
                })
                .transpose()
                .map_err(|error| error.to_string())?;
            (
                None,
                server.map(|server| Server::Tuic(Box::new(server))),
                None,
            )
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
            let server = (!tls_unusable)
                .then(|| {
                    hysteria2::Server::new(
                        hysteria2::Options {
                            users,
                            obfs: raw.obfs.unwrap_or_default(),
                            obfs_password: raw.obfs_password.unwrap_or_default(),
                            obfs_min_packet_size: raw.obfs_min_packet_size.unwrap_or_default(),
                            obfs_max_packet_size: raw.obfs_max_packet_size.unwrap_or_default(),
                            alpn: raw.alpn.unwrap_or_default(),
                            upload: raw.up,
                            download: raw.down,
                            ignore_client_bandwidth: raw
                                .ignore_client_bandwidth
                                .unwrap_or_default(),
                            masquerade: raw.masquerade.unwrap_or_default(),
                            udp_mtu: raw.udp_mtu.unwrap_or_default(),
                            idle: raw.max_idle_time.unwrap_or_default(),
                            cwnd: raw.cwnd.unwrap_or_default(),
                            bbr_profile: raw.bbr_profile.unwrap_or_default(),
                            stream_window: raw.initial_stream_receive_window.unwrap_or_default(),
                            connection_window: raw
                                .initial_connection_receive_window
                                .unwrap_or_default(),
                            max_stream_window: raw.max_stream_receive_window.unwrap_or_default(),
                            max_connection_window: raw
                                .max_connection_receive_window
                                .unwrap_or_default(),
                            realm_opts: raw.realm_opts.unwrap_or_default(),
                        },
                        directory,
                        tls_options,
                    )
                })
                .transpose()
                .map_err(|error| error.to_string())?;
            if server.as_ref().is_some_and(|server| !server.enabled) {
                ports.clear();
            }
            (
                None,
                server.map(|server| Server::Hysteria2(Box::new(server))),
                None,
            )
        } else if protocol == Protocol::Naive {
            let Some(Users::List(list)) = raw.users else {
                return Err("naive: users must be a list".into());
            };
            let mut users = BTreeMap::new();
            for user in list {
                let User::Password {
                    username: Some(name),
                    password,
                } = user
                else {
                    return Err("naive: username and password required".into());
                };
                if users.insert(name.clone(), password).is_some() {
                    return Err(format!("naive: duplicate username {name:?}"));
                }
            }
            let options = naive::Options {
                users,
                networks: raw.network.unwrap_or_default(),
                congestion: raw.congestion_controller.unwrap_or_default(),
                cwnd: raw.cwnd.unwrap_or_default(),
                profile: raw.bbr_profile.unwrap_or_default(),
            };
            let server = match naive::Server::new(options, directory, tls_options) {
                Ok(server) => {
                    http3_udp = server.quic.is_some();
                    Some(Server::Naive(Box::new(server)))
                }
                Err(error) => {
                    start_error.get_or_insert_with(|| error.to_string());
                    ports.clear();
                    None
                }
            };
            (None, server, None)
        } else if protocol == Protocol::TrustTunnel {
            let users = match raw.users {
                Some(Users::List(list)) => list
                    .into_iter()
                    .map(|user| match user {
                        User::Password { username, password } => {
                            Ok((username.unwrap_or_default(), password))
                        }
                        User::Vless { .. } | User::Vmess { .. } | User::Sudoku { .. } => {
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
            http3_udp = udp;
            let congestion = crate::tunnel::tuic::congestion_controller(
                raw.congestion_controller.as_deref().unwrap_or_default(),
                raw.cwnd.unwrap_or_default(),
                raw.bbr_profile.as_deref().unwrap_or_default(),
            );
            // mihomo accepts the configuration and only fails when the listener starts.
            let server =
                trusttunnel::Server::new(users, directory, tls_options, tcp, udp, congestion);
            let server = match server {
                Ok(server) => Some(Server::TrustTunnel(Box::new(server))),
                Err(error) => {
                    start_error.get_or_insert_with(|| error.to_string());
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
            let accounts = match raw.users {
                Some(Users::List(users)) => users
                    .into_iter()
                    .map(|user| match user {
                        User::Sudoku { key, alias } => Ok((key, alias)),
                        _ => Err("sudoku inbound requires user keys"),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(Users::Map(_)) => return Err("sudoku inbound users must be a list".into()),
                None => Vec::new(),
            };
            let server = if !accounts.is_empty() {
                if raw
                    .httpmask
                    .as_ref()
                    .is_some_and(|mask| !mask.mode.is_empty() || !mask.path_root.is_empty())
                {
                    return Err(
                        "sudoku inbound httpmask: mode and path-root are for version 1".into(),
                    );
                }
                sudoku::Modern::new(
                    &key,
                    &accounts,
                    raw.padding_rate.unwrap_or_default(),
                    raw.udp_mode.as_deref().unwrap_or_default(),
                    raw.httpmask.as_ref().is_some_and(|mask| !mask.disable),
                    raw.fallback.as_deref().unwrap_or_default().trim(),
                )
                .map(|server| {
                    udp_only = server.udp;
                    Server::SudokuV2(Box::new(server))
                })
            } else {
                if raw.udp_mode.is_some_and(|mode| !mode.is_empty()) {
                    return Err("udp-mode is for sudoku v2, which takes users".into());
                }
                let options = sudoku::Options {
                    key,
                    aead_method: raw.aead_method.unwrap_or_default(),
                    padding_rate: raw.padding_rate.unwrap_or_default(),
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
                sudoku::Server::new(options).map(|s| Server::Sudoku(Box::new(s)))
            };
            let server = match server {
                Ok(server) => Some(server),
                Err(error) => {
                    start_error.get_or_insert_with(|| error.to_string());
                    ports.clear();
                    None
                }
            };
            (None, server, None)
        } else if protocol == Protocol::Snell {
            let version = match raw.version.unwrap_or_default() {
                0 => 4,
                version => version,
            };
            if !(1..=6).contains(&version) {
                return Err(format!("snell inbound version {version} is not supported"));
            }
            // mihomo 的其余校验在监听器启动时进行，配置检查仍会通过，监听器不启动。
            let server = match snell::Server::new(
                raw.psk.unwrap_or_default(),
                version,
                raw.mode.as_deref().unwrap_or_default(),
                raw.obfs_opts.unwrap_or_default(),
                raw.udp.unwrap_or_default(),
            ) {
                Ok(server) => Some(Server::Snell(server)),
                Err(error) => {
                    start_error.get_or_insert_with(|| error.to_string());
                    ports.clear();
                    None
                }
            };
            (None, server, None)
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
                start_error.get_or_insert_with(|| {
                    "disallow using AnyTLS without certificates/shadow-tls/res-tls/jls/allow-insecure config".into()
                });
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
                    User::Password { .. } | User::Sudoku { .. } => {
                        Err("VLESS listener users require a UUID")
                    }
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
                if let Some(error) = server.reality_error() {
                    start_error.get_or_insert_with(|| error.to_owned());
                } else if server.unprotected() {
                    start_error.get_or_insert_with(|| {
                        "disallow using Vless without any certificates/shadow-tls/res-tls/jls/reality/decryption/allow-insecure config".into()
                    });
                }
                ports.clear();
            }
            (None, Some(Server::Vless(Box::new(server))), None)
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
                    User::Vless { .. } | User::Vmess { .. } | User::Sudoku { .. } => {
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
                start_error.get_or_insert_with(|| {
                    "disallow using Trojan without any certificates/shadow-tls/res-tls/jls/reality/ss/allow-insecure config".into()
                });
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
                    User::Password { .. } | User::Sudoku { .. } => {
                        Err("VMess listener users require a UUID")
                    }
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
                    || any_reality)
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
                            User::Vless { .. } | User::Vmess { .. } | User::Sudoku { .. } => {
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
        let default_udp = true;
        Ok(Self {
            name: raw.name.into(),
            users,
            server,
            jls,
            restls,
            shadow_tls,
            reality,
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
                || http3_udp
                || udp_only
                || protocol.supports_udp() && raw.udp.unwrap_or(default_udp),
            tunnels: Vec::new(),
            tun: None,
            start_error,
            start_warnings: Vec::new(),
        })
    }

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
            reality: None,
            tls: None,
            mux: Default::default(),
            proxy,
            rule,
            addresses: Vec::new(),
            protocol: Protocol::Tun,
            udp: false,
            tunnels: Vec::new(),
            tun: Some(config),
            start_error: None,
            start_warnings: Vec::new(),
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
        let addresses = ports
            .into_iter()
            .map(|port| SocketAddr::new(address, port).to_string())
            .collect::<Vec<_>>();
        // mihomo walks every address and network when the listener starts:
        // unknown networks are skipped with a warning, and the first TCP or
        // UDP forward with an invalid target fails the listener.
        let valid = tunnel::parse_target(&target).is_some();
        let mut start_warnings = Vec::new();
        let mut start_error = None;
        'start: for _ in &addresses {
            for network in &networks {
                match network.as_str() {
                    "tcp" | "udp" if valid => {}
                    "tcp" | "udp" => {
                        start_error = Some(format!("invalid target address {target}"));
                        break 'start;
                    }
                    other => start_warnings.push(format!("unknown network type: {other}, passed")),
                }
            }
        }
        let networks = networks
            .into_iter()
            .filter(|network| matches!(network.as_str(), "tcp" | "udp"))
            .collect::<Vec<_>>();
        let tunnels = if valid {
            tunnel::forwards(
                &networks,
                &addresses,
                &target,
                &raw.proxy,
                &raw.rule,
                Arc::clone(&name),
            )
        } else {
            Vec::new()
        };
        Ok(Self {
            name,
            users: None,
            server: None,
            jls: None,
            restls: None,
            shadow_tls: None,
            reality: None,
            tls: None,
            mux: Default::default(),
            proxy: raw.proxy,
            rule: raw.rule,
            addresses: Vec::new(),
            protocol: Protocol::Mixed,
            udp: false,
            tunnels,
            tun: None,
            start_error,
            start_warnings,
        })
    }

    pub fn bindings(&self) -> impl Iterator<Item = Binding> + '_ {
        self.addresses.iter().map(|&address| Binding {
            address,
            protocol: self.protocol,
            tcp: !matches!(&self.server, Some(Server::TrustTunnel(server)) if !server.tcp)
                && !matches!(&self.server, Some(Server::Naive(server)) if !server.tcp)
                && !matches!(&self.server, Some(Server::Shadowsocks(server)) if server.kcptun.is_some())
                && !matches!(&self.server, Some(Server::Mieru(server)) if server.udp)
                && !matches!(&self.server, Some(Server::SudokuV2(server)) if !server.tcp)
                && !matches!(&self.server, Some(Server::Vmess(server)) if server.mkcp.is_some()),
            udp: self.udp,
            name: Some(Arc::clone(&self.name)),
            revision: match &self.server {
                Some(Server::Shadowsocks(server)) => server.kcptun.as_ref().map(|cfg|cfg.revision()),
                Some(Server::Vmess(server)) => server.mkcp.as_ref().map(|cfg| cfg.revision()),
                Some(Server::Hysteria2(server)) => Some(server.revision),
                Some(Server::Tuic(server)) => Some(server.revision),
                Some(Server::Naive(server)) => Some(server.revision),
                Some(Server::SudokuV2(server))=>Some(server.revision),
                Some(Server::ShadowQuic(server)) => Some(server.revision),
                _ => None,
            },
        })
    }

    pub fn binds(&self, address: SocketAddr, udp: bool) -> bool {
        (!udp || self.udp) && self.addresses.contains(&address)
    }

    pub(crate) fn same_binding(&self, other: &Self) -> bool {
        self.bindings().eq(other.bindings())
            && self.proxy == other.proxy
            && self.rule == other.rule
            && self.users == other.users
            && self.tls.is_some() == other.tls.is_some()
            && self.tun == other.tun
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
