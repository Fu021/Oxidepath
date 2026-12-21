//! Top-level `ss-config`, `vmess-config` and `tuic-server` inbounds.
//!
//! They run as internal named listeners but follow the default ports'
//! lifecycle: a plain reload keeps them, while a forced reload or
//! `PATCH /configs` rebuilds the ones whose settings changed.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::named::NamedListener;

pub(crate) const SHADOWSOCKS: &str = "DEFAULT-SHADOWSOCKS";
pub(crate) const VMESS: &str = "DEFAULT-VMESS";
pub(crate) const TUIC: &str = "DEFAULT-TUIC";

const TUIC_MAX_DATAGRAM_FRAME: i64 = 1400;
const TUIC_V4_PACKET_OVERHEAD: i64 = 27;
const TUIC_V5_PACKET_OVERHEAD: i64 = 29;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct TuicServer {
    enable: bool,
    listen: String,
    token: Vec<String>,
    users: BTreeMap<String, String>,
    certificate: String,
    private_key: String,
    congestion_controller: String,
    max_idle_time: i64,
    authentication_timeout: i64,
    alpn: Vec<String>,
    max_udp_relay_packet_size: i64,
    cwnd: i64,
    #[serde(skip_deserializing)]
    bbr_profile: String,
}

impl Default for TuicServer {
    fn default() -> Self {
        Self {
            enable: false,
            listen: String::new(),
            token: Vec::new(),
            users: BTreeMap::new(),
            certificate: String::new(),
            private_key: String::new(),
            congestion_controller: String::new(),
            max_idle_time: 15000,
            authentication_timeout: 1000,
            alpn: vec!["h3".into()],
            max_udp_relay_packet_size: 1500,
            cwnd: 0,
            bbr_profile: String::new(),
        }
    }
}

impl TuicServer {
    /// The controller view of a running listener, including the defaults
    /// mihomo fills in when it starts.
    fn running(&self) -> Value {
        let overhead = if self.token.is_empty() {
            TUIC_V5_PACKET_OVERHEAD
        } else {
            TUIC_V4_PACKET_OVERHEAD
        };
        let relay = match self.max_udp_relay_packet_size {
            0 => 1500,
            size => size,
        };
        let mut fields = Map::new();
        fields.insert("enable".into(), json!(self.enable));
        fields.insert("listen".into(), json!(self.listen));
        if !self.token.is_empty() {
            fields.insert("token".into(), json!(self.token));
        }
        if !self.users.is_empty() {
            fields.insert("users".into(), json!(self.users));
        }
        fields.insert("certificate".into(), json!(self.certificate));
        fields.insert("private-key".into(), json!(self.private_key));
        fields.insert("ech-key".into(), json!(""));
        if !self.congestion_controller.is_empty() {
            fields.insert(
                "congestion-controller".into(),
                json!(self.congestion_controller),
            );
        }
        if self.max_idle_time != 0 {
            fields.insert("max-idle-time".into(), json!(self.max_idle_time));
        }
        if self.authentication_timeout != 0 {
            fields.insert(
                "authentication-timeout".into(),
                json!(self.authentication_timeout),
            );
        }
        if !self.alpn.is_empty() {
            fields.insert("alpn".into(), json!(self.alpn));
        }
        let relay = (relay + overhead).min(TUIC_MAX_DATAGRAM_FRAME) - overhead;
        if relay != 0 {
            fields.insert("max-udp-relay-packet-size".into(), json!(relay));
        }
        fields.insert(
            "cwnd".into(),
            json!(if self.cwnd == 0 { 32 } else { self.cwnd }),
        );
        if !self.bbr_profile.is_empty() {
            fields.insert("bbr-profile".into(), json!(self.bbr_profile));
        }
        fields.insert("mux-option".into(), mux_option());
        Value::Object(fields)
    }

    fn listener(&self) -> Spec {
        let addresses = split_hosts(&self.listen)?;
        let mut listener = json!({
            "name": TUIC,
            "type": "tuic",
            "listen": addresses[0].ip().to_string(),
            "port": addresses[0].port(),
            "certificate": self.certificate,
            "private-key": self.private_key,
            "max-idle-time": self.max_idle_time,
            "authentication-timeout": self.authentication_timeout,
        });
        let fields = listener.as_object_mut().unwrap();
        if !self.token.is_empty() {
            fields.insert("token".into(), json!(self.token));
        }
        if !self.users.is_empty() {
            fields.insert("users".into(), json!(self.users));
        }
        if !self.congestion_controller.is_empty() {
            fields.insert(
                "congestion-controller".into(),
                json!(self.congestion_controller),
            );
        }
        if !self.alpn.is_empty() {
            fields.insert("alpn".into(), json!(self.alpn));
        }
        if self.max_udp_relay_packet_size != 0 {
            fields.insert(
                "max-udp-relay-packet-size".into(),
                json!(self.max_udp_relay_packet_size),
            );
        }
        if self.cwnd != 0 {
            fields.insert("cwnd".into(), json!(self.cwnd));
        }
        if !self.bbr_profile.is_empty() {
            fields.insert("bbr-profile".into(), json!(self.bbr_profile));
        }
        Ok((listener, addresses))
    }
}

fn stopped_tuic() -> Value {
    json!({
        "enable": false,
        "listen": "",
        "certificate": "",
        "private-key": "",
        "ech-key": "",
        "mux-option": mux_option(),
    })
}

fn mux_option() -> Value {
    json!({"brutal": {"enabled": false}})
}

/// `PATCH /configs` body for `tuic-server`. Omitted fields keep the last
/// requested value, while `enable` always follows the body.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct TuicPatch {
    enable: bool,
    listen: Option<String>,
    token: Option<Vec<String>>,
    users: Option<BTreeMap<String, String>>,
    certificate: Option<String>,
    private_key: Option<String>,
    congestion_controller: Option<String>,
    max_idle_time: Option<i64>,
    authentication_timeout: Option<i64>,
    alpn: Option<Vec<String>>,
    max_udp_relay_packet_size: Option<i64>,
    cwnd: Option<i64>,
    bbr_profile: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Patch {
    ss_config: Option<String>,
    vmess_config: Option<String>,
    tuic_server: Option<TuicPatch>,
}

/// Requested legacy inbound settings.
#[derive(Clone, Default)]
pub(crate) struct Settings {
    pub(crate) ss_config: String,
    pub(crate) vmess_config: String,
    pub(crate) tuic_server: TuicServer,
}

impl Settings {
    pub(crate) fn patched(&self, patch: Patch) -> Self {
        let mut next = self.clone();
        if let Some(ss_config) = patch.ss_config {
            next.ss_config = ss_config;
        }
        if let Some(vmess_config) = patch.vmess_config {
            next.vmess_config = vmess_config;
        }
        if let Some(patch) = patch.tuic_server {
            let tuic = &mut next.tuic_server;
            tuic.enable = patch.enable;
            macro_rules! assign {
                ($($field:ident),*) => {$(
                    if let Some(value) = patch.$field {
                        tuic.$field = value;
                    }
                )*};
            }
            assign!(
                listen,
                token,
                users,
                certificate,
                private_key,
                congestion_controller,
                max_idle_time,
                authentication_timeout,
                alpn,
                max_udp_relay_packet_size,
                cwnd,
                bbr_profile
            );
        }
        next
    }

    /// The listeners these settings request, in mihomo's start order.
    pub(crate) fn requested(&self, directory: &Path) -> [Option<Requested>; 3] {
        [
            self.shadowsocks().map(|(identity, listener)| Requested {
                identity: identity.clone(),
                view: Value::String(identity),
                listener: build(listener, directory),
            }),
            self.vmess().map(|(identity, listener)| Requested {
                identity: identity.clone(),
                view: Value::String(identity),
                listener: build(listener, directory),
            }),
            self.tuic_server.enable.then(|| Requested {
                identity: serde_json::to_string(&self.tuic_server).unwrap(),
                view: self.tuic_server.running(),
                listener: build(self.tuic_server.listener(), directory),
            }),
        ]
    }

    fn shadowsocks(&self) -> Option<(String, Spec)> {
        if self.ss_config.is_empty() {
            return None;
        }
        let (host, cipher, password) = parse_url(&self.ss_config)?;
        let identity = format!(
            concat!(
                r#"{{"Enable":true,"Listen":{},"Password":{},"Cipher":{},"Udp":true,"#,
                r#""mux-option":{{"brutal":{{"enabled":false}}}},{},"#,
                r#""kcp-tun":{{"enable":false,"key":"","crypt":"","mode":"","conn":0,"#,
                r#""autoexpire":0,"scavengettl":0,"mtu":0,"ratelimit":0,"sndwnd":0,"rcvwnd":0,"#,
                r#""datashard":0,"parityshard":0,"dscp":0,"nocomp":false,"acknodelay":false,"#,
                r#""nodelay":0,"interval":0,"resend":0,"nc":0,"sockbuf":0,"smuxver":0,"#,
                r#""smuxbuf":0,"framesize":0,"streambuf":0,"keepalive":0}},"#,
                r#""simple-obfs":{{"Enable":false,"Mode":""}}}}"#,
            ),
            go_string(&host),
            go_string(&password),
            go_string(&cipher),
            TLS_WRAPPERS,
        );
        let listener = split_hosts(&host).map(|addresses| {
            let listener = json!({
                "name": SHADOWSOCKS,
                "type": "shadowsocks",
                "listen": addresses[0].ip().to_string(),
                "port": addresses[0].port(),
                "cipher": cipher,
                "password": password,
                "udp": true,
            });
            (listener, addresses)
        });
        Some((identity, listener))
    }

    fn vmess(&self) -> Option<(String, Spec)> {
        if self.vmess_config.is_empty() {
            return None;
        }
        let (host, username, uuid) = parse_url(&self.vmess_config)?;
        let identity = format!(
            concat!(
                r#"{{"Enable":true,"Listen":{},"Users":[{{"Username":{},"UUID":{},"AlterID":1}}],"#,
                r#""WsPath":"","GrpcServiceName":"","Certificate":"","PrivateKey":"","#,
                r#""ClientAuthType":"","ClientAuthCert":"","EchKey":"",{},"#,
                r#""reality-config":{{"Dest":"","PrivateKey":"","ShortID":null,"#,
                r#""ServerNames":null,"MaxTimeDifference":0,"Proxy":"","#,
                r#""LimitFallbackUpload":{{"AfterBytes":0,"BytesPerSec":0,"BurstBytesPerSec":0}},"#,
                r#""LimitFallbackDownload":{{"AfterBytes":0,"BytesPerSec":0,"BurstBytesPerSec":0}}}},"#,
                r#""tlsmirror-config":{{"defer-instance-derived-write-time":{{}},"#,
                r#""transport-layer-padding":{{}}}},"mekya-config":{{"kcp":{{}}}},"#,
                r#""mkcp-config":{{}},"mux-option":{{"brutal":{{"enabled":false}}}}}}"#,
            ),
            go_string(&host),
            go_string(&username),
            go_string(&uuid),
            TLS_WRAPPERS,
        );
        let listener = split_hosts(&host).map(|addresses| {
            let listener = json!({
                "name": VMESS,
                "type": "vmess",
                "listen": addresses[0].ip().to_string(),
                "port": addresses[0].port(),
                "users": [{"username": username, "uuid": uuid, "alterId": 1}],
            });
            (listener, addresses)
        });
        Some((identity, listener))
    }
}

const TLS_WRAPPERS: &str = concat!(
    r#""shadow-tls":{"Enable":false,"Version":0,"Password":"","Users":null,"#,
    r#""Handshake":{"Dest":"","Proxy":""},"HandshakeForServerName":null,"#,
    r#""StrictMode":false,"WildcardSNI":""},"#,
    r#""res-tls":{"Enable":false,"Dest":"","Password":"","RestlsScript":"","#,
    r#""MinRecordLen":0,"RateLimit":0,"Proxy":""},"#,
    r#""jls-config":{"Enable":false,"Users":null,"SNI":"","Dest":"","ALPN":null,"#,
    r#""Proxy":"","RateLimit":0}"#,
);

pub(crate) struct Requested {
    pub(crate) identity: String,
    pub(crate) view: Value,
    pub(crate) listener: Result<NamedListener, String>,
}

#[derive(Clone)]
pub(crate) struct Active {
    pub(crate) identity: String,
    pub(crate) view: Value,
    pub(crate) listener: Arc<NamedListener>,
}

/// Settings plus the listeners that are currently running.
#[derive(Clone, Default)]
pub(crate) struct State {
    pub(crate) settings: Settings,
    pub(crate) active: [Option<Active>; 3],
    /// 多地址部分启动失败后仍在监听的前序地址，按别名查找各自原来的设置。
    pub(crate) orphans: Vec<(Arc<str>, Arc<NamedListener>)>,
}

impl State {
    pub(crate) fn listener(&self, name: &str) -> Option<Arc<NamedListener>> {
        self.active
            .iter()
            .flatten()
            .find(|active| &*active.listener.name == name)
            .map(|active| Arc::clone(&active.listener))
            .or_else(|| {
                self.orphans
                    .iter()
                    .find(|(alias, _)| &**alias == name)
                    .map(|(_, listener)| Arc::clone(listener))
            })
    }

    pub(crate) fn controller_fields(&self) -> [(&'static str, Value); 3] {
        let [ss, vmess, tuic] = &self.active;
        let view = |active: &Option<Active>| active.as_ref().map(|active| active.view.clone());
        [
            ("ss-config", view(ss).unwrap_or_else(|| json!(""))),
            ("vmess-config", view(vmess).unwrap_or_else(|| json!(""))),
            ("tuic-server", view(tuic).unwrap_or_else(stopped_tuic)),
        ]
    }
}

/// Splits `scheme://user:password@host` like Go's `url.Parse`, which the
/// legacy inbounds use without checking the scheme.
fn parse_url(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (userinfo, host) = match authority.rsplit_once('@') {
        Some((userinfo, host)) => (Some(userinfo), host),
        None => (None, authority),
    };
    let decode = |text: &str| {
        percent_decode_str(text)
            .decode_utf8()
            .ok()
            .map(|text| text.into_owned())
    };
    let (user, password) = match userinfo {
        Some(userinfo) => {
            let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            (decode(user)?, decode(password)?)
        }
        None => (String::new(), String::new()),
    };
    Some((host.to_owned(), user, password))
}

/// A named listener definition and the addresses it listens on.
type Spec = Result<(Value, Vec<SocketAddr>), String>;

/// Builds the named listener, then listens on every address of the list like
/// mihomo, which binds each comma separated `host:port` separately.
fn build(listener: Spec, directory: &Path) -> Result<NamedListener, String> {
    let (value, addresses) = listener?;
    let mut listener = NamedListener::from_value(value, directory)?;
    listener.set_addresses(addresses);
    Ok(listener)
}

/// Parses a comma separated `host:port` list. An empty host listens on every
/// address.
fn split_hosts(hosts: &str) -> Result<Vec<SocketAddr>, String> {
    hosts
        .split(',')
        .map(|entry| {
            let (host, port) = entry
                .rsplit_once(':')
                .ok_or_else(|| format!("missing port in address {entry:?}"))?;
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let ip = match host {
                "" => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                // mihomo resolves only `localhost` before listening.
                "localhost" => IpAddr::V4(Ipv4Addr::LOCALHOST),
                host => host
                    .parse()
                    .map_err(|_| format!("invalid listen address in {entry:?}"))?,
            };
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("invalid port in address {entry:?}"))?;
            Ok(SocketAddr::new(ip, port))
        })
        .collect()
}

/// Quotes a string the way Go's `encoding/json` does.
fn go_string(text: &str) -> String {
    serde_json::to_string(text)
        .unwrap()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_urls_like_go() {
        assert_eq!(
            parse_url("ss://aes-128-gcm:p%40ss@127.0.0.1:8388"),
            Some(("127.0.0.1:8388".into(), "aes-128-gcm".into(), "p@ss".into()))
        );
        assert_eq!(
            parse_url("http://user@:1/x"),
            Some((":1".into(), "user".into(), String::new()))
        );
        assert_eq!(parse_url("::"), None);
        assert_eq!(parse_url("not a url"), None);
        let address = |text: &str| text.parse::<SocketAddr>().unwrap();
        assert_eq!(
            split_hosts("127.0.0.1:1,127.0.0.2:2,[::1]:3"),
            Ok(vec![
                address("127.0.0.1:1"),
                address("127.0.0.2:2"),
                address("[::1]:3")
            ])
        );
        assert_eq!(split_hosts(":9"), Ok(vec![address("[::]:9")]));
        assert_eq!(split_hosts("localhost:1"), Ok(vec![address("127.0.0.1:1")]));
        assert!(split_hosts("ip6-localhost:1").is_err());
        assert!(split_hosts("127.0.0.1").is_err());
        assert_eq!(go_string("a<&>"), r#""a\u003c\u0026\u003e""#);
    }

    #[test]
    fn tuic_view_fills_running_defaults() {
        let mut tuic = TuicServer {
            enable: true,
            token: vec!["t".into()],
            ..TuicServer::default()
        };
        let view = tuic.running();
        assert_eq!(view["cwnd"], 32);
        assert_eq!(view["max-udp-relay-packet-size"], 1373);
        tuic.token.clear();
        assert_eq!(tuic.running()["max-udp-relay-packet-size"], 1371);
    }

    #[test]
    fn tuic_patch_keeps_omitted_fields_and_resets_enable() {
        let settings = Settings {
            tuic_server: TuicServer {
                enable: true,
                listen: "127.0.0.1:1".into(),
                ..TuicServer::default()
            },
            ..Settings::default()
        };
        let patch: Patch =
            serde_json::from_str(r#"{"tuic-server":{"listen":"127.0.0.1:2"}}"#).unwrap();
        let patched = settings.patched(patch);
        assert!(!patched.tuic_server.enable);
        assert_eq!(patched.tuic_server.listen, "127.0.0.1:2");
        assert_eq!(patched.tuic_server.max_idle_time, 15000);
    }
}
