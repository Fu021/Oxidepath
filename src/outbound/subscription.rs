use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io,
};

use serde_json::{Map, Value, json};

use crate::go_url::{self, Url};

use super::disguise;

fn decode(value: &str, url_safe: bool) -> Option<String> {
    String::from_utf8(decode_bytes(value, url_safe)?).ok()
}

fn decode_bytes(value: &str, url_safe: bool) -> Option<Vec<u8>> {
    crate::go_base64::RAW_STD
        .decode(value)
        .or_else(|_| crate::go_base64::STD.decode(value))
        .or_else(|error| {
            if url_safe {
                crate::go_base64::RAW_URL
                    .decode(value)
                    .or_else(|_| crate::go_base64::URL.decode(value))
            } else {
                Err(error)
            }
        })
        .ok()
}

pub(super) fn parse(contents: &str) -> io::Result<Vec<Value>> {
    let decoded = decode(contents, false);
    let text = decoded.as_deref().unwrap_or(contents);
    let mut names = HashMap::<String, usize>::new();
    let mut taken = HashSet::<String>::new();
    let mut nodes = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches([' ', '\r']);
        let Some((scheme, body)) = line.split_once("://") else {
            continue;
        };
        let scheme = scheme.to_ascii_lowercase();
        let links = if scheme == "mierus" {
            parse_mierus(body)
        } else if let Some(link) = parse_link(&scheme, body) {
            vec![link]
        } else {
            continue;
        };
        for link in links {
            let (name, node) = match link {
                Link::Node(node) => {
                    let Some(name) = node.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    (name.to_owned(), Some(node))
                }
                Link::Consumed(name) => (name, None),
            };
            // `uniqueName`: a rejected link that already took its name still counts.
            let count = names.entry(name.clone()).or_default();
            // 固定版只按原名计数，生成的名称可能与别的节点重名，后一个会被丢弃（#2931）。
            // 这里继续往后编号，直到名称没人用过。
            let unique = loop {
                let unique = if *count == 0 {
                    name.clone()
                } else {
                    format!("{name}-{count:02}")
                };
                *count += 1;
                if !taken.contains(&unique) {
                    break unique;
                }
            };
            if let Some(mut node) = node {
                taken.insert(unique.clone());
                node.insert("name".into(), unique.into());
                nodes.push(Value::Object(node));
            }
        }
    }
    if nodes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "convert v2ray subscribe error: format invalid",
        ));
    }
    Ok(nodes)
}

/// A converted link, or the name of a link the reference rejected after naming it, which still
/// advances its duplicate-name counter.
enum Link {
    Node(Map<String, Value>),
    Consumed(String),
}

fn parse_mierus(body: &str) -> Vec<Link> {
    let Some(parsed) = Url::parse(&format!("mierus://{body}")) else {
        return Vec::new();
    };
    let server = parsed.hostname().to_owned();
    if server.is_empty() {
        return Vec::new();
    }
    let username = parsed.username().to_owned();
    let password = parsed.password().unwrap_or_default().to_owned();
    let fragment = parsed.fragment.clone();
    let query = parsed.query();
    let first = |name: &str| {
        query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    };
    let all = |name: &str| {
        query
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect::<Vec<_>>()
    };
    let profile = first("profile");
    let multiplexing = first("multiplexing");
    let handshake_mode = first("handshake-mode");
    let traffic_pattern = first("traffic-pattern");
    let ports = all("port");
    let protocols = all("protocol");
    if ports.is_empty() || ports.len() != protocols.len() {
        return Vec::new();
    }
    let base_name = if !fragment.is_empty() {
        fragment
    } else if !profile.is_empty() {
        profile
    } else {
        server.clone()
    };

    let mut nodes = Vec::with_capacity(ports.len());
    for (port, protocol) in ports.into_iter().zip(protocols) {
        let name = format!("{base_name}:{port}/{protocol}");
        let mut node = Map::new();
        node.insert("name".into(), name.clone().into());
        node.insert("type".into(), "mieru".into());
        node.insert("server".into(), server.clone().into());
        node.insert("transport".into(), protocol.into());
        node.insert("udp".into(), true.into());
        node.insert("username".into(), username.clone().into());
        node.insert("password".into(), password.clone().into());
        if port.contains('-') {
            node.insert("port-range".into(), port.into());
        } else if let Ok(port_num) = port.parse::<i64>() {
            node.insert("port".into(), port_num.into());
        } else {
            nodes.push(Link::Consumed(name));
            continue;
        }
        if !multiplexing.is_empty() {
            node.insert("multiplexing".into(), multiplexing.clone().into());
        }
        if !handshake_mode.is_empty() {
            node.insert("handshake-mode".into(), handshake_mode.clone().into());
        }
        if !traffic_pattern.is_empty() {
            node.insert("traffic-pattern".into(), traffic_pattern.clone().into());
        }
        nodes.push(Link::Node(node));
    }
    nodes
}

fn parse_link(scheme: &str, body: &str) -> Option<Link> {
    if scheme == "ssr" {
        return parse_ssr(body).map(Link::Node);
    }
    if scheme == "vmess"
        && let Ok(decoded) = crate::go_base64::RAW_STD
            .decode(body)
            .or_else(|_| crate::go_base64::STD.decode(body))
    {
        return parse_vmess_json(&decoded).map(Link::Node);
    }
    let realm = matches!(scheme, "hysteria2+realm" | "hy2+realm");
    let hysteria2 = realm || matches!(scheme, "hysteria2" | "hy2");
    let (link, ports) = if hysteria2 {
        split_hysteria2_ports(body)
    } else {
        (Cow::Borrowed(body), None)
    };
    let parsed = Url::parse(&format!("{scheme}://{link}"))?;
    let name = parsed.fragment.clone();
    match convert_link(scheme, parsed, name.clone(), hysteria2, realm, ports) {
        Some(node) => Some(Link::Node(node)),
        // These schemes take the name before validating the rest of the link.
        None if matches!(scheme, "ss" | "vless" | "vmess") => Some(Link::Consumed(name)),
        None => None,
    }
}

fn convert_link(
    scheme: &str,
    mut parsed: Url,
    mut name: String,
    hysteria2: bool,
    realm: bool,
    ports: Option<&str>,
) -> Option<Map<String, Value>> {
    if scheme == "ss" && parsed.port().is_empty() {
        // The reference decodes the legacy whole-link form with unpadded standard Base64 only and
        // drops links that are padded or URL-safe (#3649).
        let decoded = decode_bytes(&parsed.host, true)?;
        parsed = Url::parse(&format!("ss://{}", String::from_utf8_lossy(&decoded)))?;
    }
    if scheme == "vless"
        && let Ok(decoded) = crate::go_base64::RAW_STD
            .decode(&parsed.host)
            .or_else(|_| crate::go_base64::STD.decode(&parsed.host))
    {
        parsed.host = String::from_utf8_lossy(&decoded).into_owned();
    }
    let server = parsed.hostname().to_owned();
    let port = parsed.port().to_owned();
    let mut node = Map::new();
    match scheme {
        "socks" | "socks5" | "socks5h" | "http" | "https" | "anytls"
            if server.is_empty() || port.is_empty() =>
        {
            return None;
        }
        "vless" | "vmess" if server.is_empty() || port.is_empty() => return None,
        _ => {}
    }
    node.insert("server".into(), server.clone().into());
    node.insert(
        "port".into(),
        if hysteria2 && port.is_empty() {
            "443".into()
        } else {
            port.clone()
        }
        .into(),
    );
    match scheme {
        "socks" | "socks5" | "socks5h" | "http" | "https" => {
            if name.is_empty() {
                name = format!("{server}:{port}");
            }
            // The reference splits the escaped user info, decoded from Base64 when it can be.
            let auth = parsed.escaped_user();
            let auth = decode(&auth, false).unwrap_or(auth);
            let parts = auth.split(':').collect::<Vec<_>>();
            node.insert(
                "username".into(),
                parts.first().copied().unwrap_or("").into(),
            );
            node.insert(
                "password".into(),
                if parts.len() == 2 { parts[1] } else { "" }.into(),
            );
            let http = matches!(scheme, "http" | "https");
            node.insert("type".into(), if http { "http" } else { "socks5" }.into());
            node.insert("skip-cert-verify".into(), true.into());
            if scheme == "https" {
                node.insert("tls".into(), true.into());
            }
        }
        "ss" => {
            let (cipher, password) = match parsed.password() {
                Some(password) => (parsed.username().to_owned(), password.to_owned()),
                None => decode_shadowsocks_userinfo(parsed.username())?,
            };
            node.insert("type".into(), "ss".into());
            node.insert("cipher".into(), cipher.into());
            node.insert("password".into(), password.into());
            node.insert("udp".into(), true.into());
            if parsed.query_get("udp-over-tcp") == "true" || parsed.query_get("uot") == "1" {
                node.insert("udp-over-tcp".into(), true.into());
            }
            let plugin = parsed.query_get("plugin");
            if plugin.contains(';') {
                parse_shadowsocks_plugin(&plugin, &mut node);
            }
        }
        "anytls" => {
            if name.is_empty() {
                name = format!("{server}:{port}");
            }
            let password = parsed.password().unwrap_or_else(|| parsed.username());
            node.insert("type".into(), "anytls".into());
            node.insert("username".into(), parsed.username().into());
            node.insert("password".into(), password.into());
            node.insert("udp".into(), true.into());
            node.insert(
                "skip-cert-verify".into(),
                (parsed.query_get("insecure") == "1").into(),
            );
            node.insert("sni".into(), parsed.query_get("sni").into());
            node.insert("fingerprint".into(), parsed.query_get("hpkp").into());
        }
        "hysteria" => parse_hysteria(&parsed, &mut node),
        "hysteria2" | "hy2" | "hysteria2+realm" | "hy2+realm" => {
            parse_hysteria2(&parsed, ports, realm, &mut node)?;
        }
        "trojan" => parse_trojan(&parsed, &mut node),
        "tuic" => parse_tuic(&parsed, &mut node),
        "vless" | "vmess" => parse_xray_share(scheme, &parsed, &mut node)?,
        _ => return None,
    }
    node.insert("name".into(), name.into());
    Some(node)
}

/// The reference decodes the user info as unpadded URL-safe Base64, else as padded standard
/// Base64 with its error ignored, keeping the bytes decoded before it. A method and password
/// that fail the method check are decoded again as unpadded standard Base64, errors ignored.
fn decode_shadowsocks_userinfo(userinfo: &str) -> Option<(String, String)> {
    let decoded = crate::go_base64::RAW_URL
        .decode(userinfo)
        .unwrap_or_else(|_| crate::go_base64::STD.decode_prefix(userinfo));
    let (cipher, password) = String::from_utf8_lossy(&decoded)
        .split_once(':')
        .map(|(cipher, password)| (cipher.to_owned(), password.to_owned()))?;
    if verify_method(&cipher, &password) {
        return Some((cipher, password));
    }
    let text =
        String::from_utf8_lossy(&crate::go_base64::RAW_STD.decode_prefix(userinfo)).into_owned();
    Some(match text.split_once(':') {
        Some((cipher, password)) => (cipher.to_owned(), password.to_owned()),
        None => (text, String::new()),
    })
}

/// sing-shadowsocks `shadowimpl.FetchMethod`, as the reference checks a decoded share link:
/// a known method with a password, and AEAD-2022 keys in standard Base64 that are long enough.
fn verify_method(cipher: &str, password: &str) -> bool {
    const STREAM: &[&str] = &[
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "rc4-md5",
        "chacha20-ietf",
        "xchacha20",
        "chacha20",
    ];
    const AEAD: &[&str] = &[
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "chacha8-ietf-poly1305",
        "xchacha8-ietf-poly1305",
        "rabbit128-poly1305",
        "aes-128-ccm",
        "aes-192-ccm",
        "aes-256-ccm",
        "aes-128-gcm-siv",
        "aes-256-gcm-siv",
        "aegis-128l",
        "aegis-256",
        "aez-384",
        "deoxys-ii-256-128",
        "lea-128-gcm",
        "lea-192-gcm",
        "lea-256-gcm",
        "ascon128",
        "ascon128a",
    ];
    if matches!(cipher, "none" | "plain" | "dummy") {
        return true;
    }
    if STREAM.contains(&cipher) || AEAD.contains(&cipher) {
        return !password.is_empty();
    }
    let (size, single_key) = match cipher {
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-128-ccm" => (16, false),
        "2022-blake3-aes-256-gcm" | "2022-blake3-aes-256-ccm" => (32, false),
        "2022-blake3-chacha20-poly1305" | "2022-blake3-chacha8-poly1305" => (32, true),
        _ => return false,
    };
    let keys: Option<Vec<_>> = password
        .split(':')
        .map(|key| crate::go_base64::STD.decode(key).ok())
        .collect();
    !password.is_empty()
        && keys.is_some_and(|keys| {
            !(single_key && keys.len() > 1) && keys.iter().all(|key| key.len() >= size)
        })
}

fn query_value<'url>(url: &'url Url, name: &str) -> Cow<'url, str> {
    Cow::Owned(url.query_get(name))
}

fn query_bool(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

fn parse_ssr(body: &str) -> Option<Map<String, Value>> {
    let decoded = decode(body, true)?;
    let (authority, query) = decoded.split_once("/?")?;
    let [server, port, protocol, cipher, obfs, password]: [&str; 6] =
        authority.split(':').collect::<Vec<_>>().try_into().ok()?;

    fn decode_param(value: &str) -> String {
        let normalized = value.replace('+', "-").replace('/', "_");
        crate::go_base64::RAW_URL
            .decode(normalized)
            .ok()
            .and_then(|data| String::from_utf8(data).ok())
            .unwrap_or_default()
    }

    // The reference skips the link when its query has a `;` or a bad escape.
    let params = go_url::parse_query_strict(&query.replace('+', "-").replace('/', "_"))?;
    let parameter = |name: &str| {
        params
            .iter()
            .find(|(key, _)| key == name)
            .map_or_else(String::new, |(_, value)| decode_param(value))
    };
    let mut node = Map::from_iter([
        ("name".into(), parameter("remarks").into()),
        ("type".into(), "ssr".into()),
        ("server".into(), server.into()),
        ("port".into(), port.into()),
        ("protocol".into(), protocol.into()),
        ("cipher".into(), cipher.into()),
        ("obfs".into(), obfs.into()),
        ("password".into(), decode_param(password).into()),
        ("udp".into(), true.into()),
    ]);
    for (argument, field) in [
        ("obfsparam", "obfs-param"),
        ("protoparam", "protocol-param"),
    ] {
        let value = parameter(argument);
        if !value.is_empty() {
            node.insert(field.into(), value.into());
        }
    }
    Some(node)
}

fn parse_shadowsocks_plugin(plugin: &str, node: &mut Map<String, Value>) {
    let encoded = format!("pluginName={}", plugin.replace(';', "&"));
    let pairs = go_url::parse_query(&encoded);
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .unwrap_or_default()
    };
    let name = get("pluginName");
    if name.contains("obfs") {
        node.insert("plugin".into(), "obfs".into());
        node.insert(
            "plugin-opts".into(),
            json!({
                "mode": get("obfs"),
                "host": get("obfs-host"),
            }),
        );
    } else if name.contains("v2ray-plugin") {
        let mode = match get("mode") {
            "" => get("obfs"),
            value => value,
        };
        let host = match get("host") {
            "" => get("obfs-host"),
            value => value,
        };
        node.insert("plugin".into(), "v2ray-plugin".into());
        node.insert(
            "plugin-opts".into(),
            json!({
                "mode": mode,
                "host": host,
                "path": get("path"),
                "tls": plugin.contains("tls"),
            }),
        );
    }
}

fn split_hysteria2_ports(body: &str) -> (Cow<'_, str>, Option<&str>) {
    let authority_end = body.find(['/', '?', '#']).unwrap_or(body.len());
    let (authority, suffix) = body.split_at(authority_end);
    let host = authority.rsplit('@').next().unwrap_or_default();
    // Since mihomo v1.19.35 a bracketed IPv6 host keeps its port range.
    if let Some((before, ports)) = host.rsplit_once(':')
        && host.rfind(']').is_none_or(|bracket| bracket < before.len())
        && let Some((first, _)) = ports.split_once([',', '-'])
        && !first.is_empty()
    {
        let prefix = &authority[..authority.len() - ports.len()];
        return (Cow::Owned(format!("{prefix}{first}{suffix}")), Some(ports));
    }
    (Cow::Borrowed(body), None)
}

fn parse_hysteria(url: &Url, node: &mut Map<String, Value>) {
    node.insert("type".into(), "hysteria".into());
    for (query, field) in [
        ("peer", "sni"),
        ("obfs", "obfs"),
        // 覆写表达式在结构解码前执行，能区分下划线与连字符。
        ("auth", "auth_str"),
        ("protocol", "protocol"),
    ] {
        node.insert(field.into(), query_value(url, query).into_owned().into());
    }
    let alpn = query_value(url, "alpn");
    if !alpn.is_empty() {
        node.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
    for (field, legacy) in [("up", "upmbps"), ("down", "downmbps")] {
        let mut speed = query_value(url, field);
        if speed.is_empty() {
            speed = query_value(url, legacy);
        }
        node.insert(field.into(), speed.into_owned().into());
    }
    node.insert(
        "skip-cert-verify".into(),
        query_bool(&query_value(url, "insecure")).into(),
    );
}

fn parse_hysteria2(
    url: &Url,
    ports: Option<&str>,
    realm: bool,
    node: &mut Map<String, Value>,
) -> Option<()> {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "hysteria2".into());
    if realm {
        let token = go_url::path_unescape(&url.escaped_user()).unwrap_or_default();
        let path = url.escaped_path();
        let realm_id =
            go_url::path_unescape(path.strip_prefix('/').unwrap_or(&path)).unwrap_or_default();
        let stun_servers: Vec<_> = url
            .query()
            .into_iter()
            .filter_map(|(key, value)| (key == "stun").then_some(value))
            .collect();
        let mut realm = json!({
            "enable": true,
            "server-url": format!("https://{}", url.host),
            "token": token,
            "realm-id": realm_id,
        });
        if !stun_servers.is_empty() {
            realm["stun-servers"] = stun_servers.into();
        }
        node.insert("realm-opts".into(), realm);
        let password = query("auth");
        if !password.is_empty() {
            node.insert("password".into(), password.into_owned().into());
        }
    } else {
        let password = url.escaped_user();
        if !password.is_empty() {
            // mihomo v1.19.35 decodes the user info and skips the link when that fails.
            node.insert("password".into(), go_url::path_unescape(&password)?.into());
        }
    }
    if let Some(ports) = ports {
        node.insert("ports".into(), ports.into());
    }
    node.insert(
        "skip-cert-verify".into(),
        query_bool(&query("insecure")).into(),
    );
    for (parameter, option) in [
        ("obfs", "obfs"),
        ("obfs-password", "obfs-password"),
        ("sni", "sni"),
        ("pinSHA256", "fingerprint"),
        ("up", "up"),
        ("down", "down"),
    ] {
        node.insert(option.into(), query(parameter).into_owned().into());
    }
    let alpn = query("alpn");
    if !alpn.is_empty() {
        node.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
    Some(())
}

fn parse_trojan(url: &Url, node: &mut Map<String, Value>) {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "trojan".into());
    node.insert("password".into(), url.username().into());
    node.insert("udp".into(), true.into());
    node.insert(
        "skip-cert-verify".into(),
        query_bool(&query("allowInsecure")).into(),
    );
    let fingerprint = query("fp");
    node.insert(
        "client-fingerprint".into(),
        if fingerprint.is_empty() {
            "chrome"
        } else {
            &fingerprint
        }
        .into(),
    );
    for (parameter, option) in [("sni", "sni"), ("pcs", "fingerprint")] {
        let value = query(parameter);
        if !value.is_empty() {
            node.insert(option.into(), value.into_owned().into());
        }
    }
    let alpn = query("alpn");
    if !alpn.is_empty() {
        node.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
    let network = query("type").to_ascii_lowercase();
    match network.as_str() {
        "ws" | "httpupgrade" => {
            node.insert("network".into(), "ws".into());
            let mut headers = json!({"User-Agent": disguise::user_agent()});
            // 固定版忽略 `host`，经 CDN 的节点会用错虚拟主机（#3674）。
            let host = query("host");
            if !host.is_empty() {
                headers["Host"] = host.into_owned().into();
            }
            let options =
                websocket_options(&query("path"), headers, network == "httpupgrade", None, "");
            node.insert("ws-opts".into(), options);
        }
        "grpc" => {
            node.insert("network".into(), network.into());
            node.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": query("serviceName")}),
            );
        }
        "" => {}
        _ => {
            node.insert("network".into(), network.into());
        }
    }
}

fn parse_tuic(url: &Url, node: &mut Map<String, Value>) {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "tuic".into());
    match url.password() {
        Some(password) => {
            node.insert("uuid".into(), url.username().into());
            node.insert("password".into(), password.into());
        }
        None => {
            node.insert("token".into(), url.username().into());
        }
    }
    node.insert("udp".into(), true.into());
    if query("disable_sni") == "1" {
        node.insert("disable-sni".into(), true.into());
    }
    for (parameter, option) in [
        ("congestion_control", "congestion-controller"),
        ("sni", "sni"),
        ("udp_relay_mode", "udp-relay-mode"),
    ] {
        let value = query(parameter);
        if !value.is_empty() {
            node.insert(option.into(), value.into_owned().into());
        }
    }
    let alpn = query("alpn");
    if !alpn.is_empty() {
        node.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
}

fn parse_xray_share(scheme: &str, url: &Url, node: &mut Map<String, Value>) -> Option<()> {
    let query = |name| query_value(url, name);
    node.insert("type".into(), scheme.into());
    node.insert("uuid".into(), url.username().into());
    node.insert("udp".into(), true.into());
    let security = query("security").to_ascii_lowercase();
    if security.ends_with("tls") || security == "reality" {
        node.insert("tls".into(), true.into());
        let fingerprint = query("fp");
        node.insert(
            "client-fingerprint".into(),
            if fingerprint.is_empty() {
                "chrome"
            } else {
                &fingerprint
            }
            .into(),
        );
        let alpn = query("alpn");
        if !alpn.is_empty() {
            node.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
        }
        let pin = query("pcs");
        if !pin.is_empty() {
            node.insert("fingerprint".into(), pin.into_owned().into());
        }
    }
    let servername = query("sni");
    if !servername.is_empty() {
        node.insert("servername".into(), servername.into_owned().into());
    }
    let encryption = query("encryption");
    if scheme == "vmess" {
        node.insert("alterId".into(), 0.into());
        let cipher = if encryption.is_empty() {
            Cow::Borrowed("auto")
        } else {
            encryption
        };
        node.insert("cipher".into(), cipher.into_owned().into());
    } else {
        let flow = query("flow");
        if !flow.is_empty() {
            node.insert("flow".into(), flow.to_ascii_lowercase().into());
        }
        if !encryption.is_empty() {
            node.insert("encryption".into(), encryption.into_owned().into());
        }
    }
    let public_key = query("pbk");
    if !public_key.is_empty() {
        node.insert(
            "reality-opts".into(),
            json!({
                "public-key": public_key,
                "short-id": query("sid"),
                "support-x25519mlkem768": query_bool(&query("support-x25519mlkem768")),
            }),
        );
    }
    match query("packetEncoding").as_ref() {
        "none" => {}
        "packet" => {
            node.insert("packet-addr".into(), true.into());
        }
        _ => {
            node.insert("xudp".into(), true.into());
        }
    }
    parse_xray_transport(url, node)
}

// 订阅覆写可以读取表中每个字段。仅在分享链接给出相应参数时才补入可选项。
fn http_options(network: &str, path: &str, host: &str, method: &str) -> Value {
    if network == "http" {
        let mut options = json!({"path": [path], "headers": {}});
        if !host.is_empty() {
            options["headers"]["Host"] = json!([host]);
        }
        if !method.is_empty() {
            options["method"] = method.into();
        }
        options
    } else {
        let mut options = json!({"path": path});
        if !host.is_empty() {
            options["host"] = json!([host]);
        }
        options
    }
}

fn websocket_options(
    path: &str,
    headers: Value,
    upgrade: bool,
    early: Option<i64>,
    header: &str,
) -> Value {
    let mut options = json!({"path": path, "headers": headers});
    if upgrade {
        options["v2ray-http-upgrade"] = true.into();
        if early.is_some() {
            options["v2ray-http-upgrade-fast-open"] = true.into();
        }
    } else if let Some(limit) = early {
        options["max-early-data"] = limit.into();
        if header.is_empty() {
            options["early-data-header-name"] = "Sec-WebSocket-Protocol".into();
        }
    }
    if !header.is_empty() {
        options["early-data-header-name"] = header.into();
    }
    options
}

fn parse_xray_transport(url: &Url, node: &mut Map<String, Value>) -> Option<()> {
    let query = |name| query_value(url, name);
    let network = query("type").to_ascii_lowercase();
    let network = match network.as_str() {
        "" | "tcp" if query("headerType").eq_ignore_ascii_case("http") => "http",
        "" => "tcp",
        "http" => "h2",
        network => network,
    };
    let host = query("host");
    let path = query("path");
    let network = match network {
        "http" | "h2" => {
            let path = if path.is_empty() { "/" } else { path.as_ref() };
            let options = http_options(network, path, &host, &query("method"));
            node.insert(format!("{network}-opts"), options);
            network
        }
        "ws" | "httpupgrade" => {
            let data = query("ed");
            let early = if data.is_empty() {
                None
            } else {
                Some(data.parse::<i64>().ok()?)
            };
            let headers = json!({"Host": host, "User-Agent": disguise::user_agent()});
            let options = websocket_options(
                &path,
                headers,
                network == "httpupgrade",
                early,
                &query("eh"),
            );
            node.insert("ws-opts".into(), options);
            "ws"
        }
        "grpc" => {
            node.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": query("serviceName")}),
            );
            network
        }
        "xhttp" => {
            let mut options = Map::new();
            for (key, value) in [("path", path), ("host", host), ("mode", query("mode"))] {
                if !value.is_empty() {
                    options.insert(key.into(), value.into_owned().into());
                }
            }
            if let Ok(Value::Object(extra)) = serde_json::from_str(&query("extra")) {
                parse_xhttp_extra(&extra, &mut options);
            }
            node.insert("xhttp-opts".into(), options.into());
            network
        }
        network => network,
    };
    node.insert("network".into(), network.into());
    Some(())
}

fn copy_strings(
    input: &Map<String, Value>,
    output: &mut Map<String, Value>,
    pairs: &[(&str, &str)],
) {
    for (source, destination) in pairs {
        if let Some(value) = input
            .get(*source)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            output.insert((*destination).into(), value.into());
        }
    }
}

fn copy_numbers(
    input: &Map<String, Value>,
    output: &mut Map<String, Value>,
    pairs: &[(&str, &str)],
) {
    for (source, destination) in pairs {
        if let Some(value) = input.get(*source).and_then(Value::as_f64) {
            output.insert((*destination).into(), (value as i64).into());
        }
    }
}

fn xhttp_reuse(input: &Map<String, Value>) -> Map<String, Value> {
    let mut reuse = Map::new();
    for (source, destination) in [
        ("maxConnections", "max-connections"),
        ("maxConcurrency", "max-concurrency"),
        ("cMaxReuseTimes", "c-max-reuse-times"),
        ("hMaxRequestTimes", "h-max-request-times"),
        ("hMaxReusableSecs", "h-max-reusable-secs"),
    ] {
        let value = match input.get(source) {
            Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
            Some(Value::Number(value)) => value.as_f64().map(|value| (value as i64).to_string()),
            _ => None,
        };
        if let Some(value) = value {
            reuse.insert(destination.into(), value.into());
        }
    }
    copy_numbers(
        input,
        &mut reuse,
        &[("hKeepAlivePeriod", "h-keep-alive-period")],
    );
    reuse
}

fn copy_reuse(input: &Map<String, Value>, output: &mut Map<String, Value>) {
    if let Some(settings) = input.get("xmux").and_then(Value::as_object) {
        let reuse = xhttp_reuse(settings);
        if !reuse.is_empty() {
            output.insert("reuse-settings".into(), reuse.into());
        }
    }
}

fn parse_xhttp_extra(extra: &Map<String, Value>, options: &mut Map<String, Value>) {
    copy_strings(
        extra,
        options,
        &[
            ("xPaddingBytes", "x-padding-bytes"),
            ("xPaddingKey", "x-padding-key"),
            ("xPaddingHeader", "x-padding-header"),
            ("xPaddingPlacement", "x-padding-placement"),
            ("xPaddingMethod", "x-padding-method"),
            ("uplinkHTTPMethod", "uplink-http-method"),
            ("sessionIDTable", "session-table"),
            ("seqPlacement", "seq-placement"),
            ("seqKey", "seq-key"),
            ("uplinkDataPlacement", "uplink-data-placement"),
            ("uplinkDataKey", "uplink-data-key"),
        ],
    );
    for (source, alternate, destination) in [
        (
            "sessionIDPlacement",
            "sessionPlacement",
            "session-placement",
        ),
        ("sessionIDKey", "sessionKey", "session-key"),
    ] {
        if let Some(value) = [source, alternate]
            .into_iter()
            .filter_map(|key| extra.get(key).and_then(Value::as_str))
            .find(|value| !value.is_empty())
        {
            options.insert(destination.into(), value.into());
        }
    }
    if let Some(length) = extra.get("sessionIDLength") {
        let value = length
            .as_str()
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| length.as_f64().map(|value| (value as i64).to_string()));
        if let Some(value) = value {
            options.insert("session-length".into(), value.into());
        }
    }
    copy_numbers(
        extra,
        options,
        &[
            ("uplinkChunkSize", "uplink-chunk-size"),
            ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
            ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
        ],
    );
    if let Some(obfs) = extra.get("xPaddingObfsMode").and_then(Value::as_bool) {
        options.insert("x-padding-obfs-mode".into(), obfs.into());
    }
    if extra.get("noGRPCHeader").and_then(Value::as_bool) == Some(true) {
        options.insert("no-grpc-header".into(), true.into());
    }
    if let Some(headers) = extra.get("headers").and_then(Value::as_object)
        && !headers.is_empty()
    {
        options.insert("headers".into(), headers.clone().into());
    }
    copy_reuse(extra, options);
    if let Some(settings) = extra.get("downloadSettings").and_then(Value::as_object) {
        let download = xhttp_download(settings);
        if !download.is_empty() {
            options.insert("download-settings".into(), download.into());
        }
    }
}

fn xhttp_download(input: &Map<String, Value>) -> Map<String, Value> {
    let mut output = Map::new();
    copy_strings(input, &mut output, &[("address", "server")]);
    copy_numbers(input, &mut output, &[("port", "port")]);
    let security = input
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(security.as_str(), "tls" | "reality") {
        output.insert("tls".into(), true.into());
        if let Some(tls) = input.get("tlsSettings").and_then(Value::as_object) {
            copy_strings(
                tls,
                &mut output,
                &[
                    ("serverName", "servername"),
                    ("fingerprint", "client-fingerprint"),
                ],
            );
            if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                let alpn: Vec<_> = alpn.iter().filter_map(Value::as_str).collect();
                if !alpn.is_empty() {
                    output.insert("alpn".into(), json!(alpn));
                }
            }
            if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                output.insert("skip-cert-verify".into(), true.into());
            }
        }
        if security == "reality"
            && let Some(reality) = input.get("realitySettings").and_then(Value::as_object)
        {
            let mut settings = Map::new();
            copy_strings(
                reality,
                &mut settings,
                &[("publicKey", "public-key"), ("shortId", "short-id")],
            );
            if !settings.is_empty() {
                output.insert("reality-opts".into(), settings.into());
            }
        }
    }
    if let Some(xhttp) = input.get("xhttpSettings").and_then(Value::as_object) {
        copy_strings(xhttp, &mut output, &[("path", "path"), ("host", "host")]);
        if let Some(headers) = xhttp.get("headers").and_then(Value::as_object)
            && !headers.is_empty()
        {
            output.insert("headers".into(), headers.clone().into());
        }
        if let Some(extra) = xhttp.get("extra").and_then(Value::as_object) {
            copy_reuse(extra, &mut output);
        }
    }
    output
}

fn parse_vmess_json(contents: &[u8]) -> Option<Map<String, Value>> {
    // `json.Decoder.Decode` reads the first value and ignores whatever follows it.
    let values: Map<String, Value> = serde_json::Deserializer::from_slice(contents)
        .into_iter()
        .next()?
        .ok()?;
    let text = |name| values.get(name).and_then(Value::as_str).unwrap_or_default();
    let number = |name: &str, fallback: i64| {
        values.get(name).map_or(Some(fallback), |value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        })
    };
    let mut node = Map::new();
    node.insert("name".into(), values.get("ps")?.as_str()?.into());
    node.insert("type".into(), "vmess".into());
    node.insert("server".into(), text("add").into());
    node.insert("port".into(), number("port", 0)?.into());
    node.insert("uuid".into(), text("id").into());
    node.insert("alterId".into(), number("aid", 0)?.into());
    node.insert("udp".into(), true.into());
    node.insert("xudp".into(), true.into());
    node.insert(
        "cipher".into(),
        if text("scy").is_empty() {
            "auto"
        } else {
            text("scy")
        }
        .into(),
    );
    if !text("sni").is_empty() {
        node.insert("servername".into(), text("sni").into());
    }
    if text("tls").to_ascii_lowercase().ends_with("tls") {
        node.insert("tls".into(), true.into());
    }
    if values.get("tls").is_some_and(Value::is_string)
        && let Some(alpn) = values.get("alpn").and_then(Value::as_str)
    {
        node.insert("alpn".into(), json!(alpn.split(',').collect::<Vec<_>>()));
    }
    let network = text("net").to_ascii_lowercase();
    let network = if text("type") == "http" && values.get("net").is_some_and(Value::is_string) {
        "http"
    } else if network == "http" {
        "h2"
    } else {
        network.as_str()
    };
    let path = if text("path").is_empty() {
        "/"
    } else {
        text("path")
    };
    let host = text("host");
    match network {
        "http" | "h2" => {
            node.insert(
                format!("{network}-opts"),
                http_options(network, path, host, ""),
            );
        }
        "ws" | "httpupgrade" => {
            // The reference rewrites the path with Go `net/url`: an integer `ed` is dropped and
            // the rest of the query re-encoded in key order; `eh` names the early data header.
            let upgrade = network == "httpupgrade";
            let mut path = path.to_owned();
            let mut early = None;
            let mut header_name = String::new();
            if let Some(mut url) = Url::parse(&path) {
                let mut pairs = url.query();
                let get = |pairs: &[(String, String)], key: &str| {
                    pairs
                        .iter()
                        .find(|(name, _)| name == key)
                        .map(|(_, value)| value.clone())
                        .unwrap_or_default()
                };
                if let Ok(value) = get(&pairs, "ed").parse::<i64>() {
                    early = Some(value);
                    pairs.retain(|(name, _)| name != "ed");
                    url.raw_query = go_url::encode_query(&pairs);
                    path = url.to_go_string();
                }
                header_name = get(&pairs, "eh");
            }
            let headers = if host.is_empty() {
                json!({})
            } else {
                json!({"Host": host})
            };
            let options = websocket_options(&path, headers, upgrade, early, &header_name);
            node.insert("ws-opts".into(), options);
        }
        "grpc" => {
            node.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": values.get("path")}),
            );
        }
        _ => {}
    }
    node.insert(
        "network".into(),
        if network == "httpupgrade" {
            "ws"
        } else {
            network
        }
        .into(),
    );
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteria2_preserves_the_hop_range_and_defaults_to_port_443() {
        let nodes = parse(
            "hy2://fixture@127.0.0.1:11000-11005,12000/#Hop\n\
             hysteria2://fixture@[::1]#Default",
        )
        .unwrap();
        assert_eq!(nodes[0]["port"], "11000");
        assert_eq!(nodes[0]["ports"], "11000-11005,12000");
        assert_eq!(nodes[1]["port"], "443");
        assert!(nodes[1].get("ports").is_none());
    }

    fn names(links: &[&str]) -> Vec<String> {
        parse(&links.join("\n"))
            .unwrap()
            .iter()
            .map(|node| node["name"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn generated_names_do_not_collide_with_explicit_ones() {
        let link = |name: &str| format!("socks5://h.test:1080#{name}");
        let (a, first) = (link("A"), link("A-01"));
        assert_eq!(names(&[&a, &a, &a]), ["A", "A-01", "A-02"]);
        assert_eq!(
            names(&[&a, &a, &first, &first]),
            ["A", "A-01", "A-01-01", "A-01-02"]
        );
        assert_eq!(names(&[&first, &a, &a]), ["A-01", "A", "A-02"]);
        // 取名后才发现无效的链接仍占用一次计数，但不占用名称。
        assert_eq!(
            names(&["vmess://id@h.test#A", &a, &first]),
            ["A-01", "A-01-01"]
        );
    }

    #[test]
    fn trojan_websocket_links_keep_the_host() {
        for network in ["ws", "httpupgrade"] {
            let nodes = parse(&format!(
                "trojan://pw@h.test:443?type={network}&host=cdn.test#A\n\
                 trojan://pw@h.test:443?type={network}#B"
            ))
            .unwrap();
            assert_eq!(nodes[0]["ws-opts"]["headers"]["Host"], "cdn.test");
            assert!(nodes[1]["ws-opts"]["headers"].get("Host").is_none());
        }
    }

    #[test]
    fn legacy_shadowsocks_links_accept_padding_and_the_url_safe_alphabet() {
        for encoded in [
            "YWVzLTEyOC1nY206cHdAaC50ZXN0OjgzODg",
            "YWVzLTEyOC1nY206cHdAaC50ZXN0OjgzODg=",
            "YWVzLTEyOC1nY206fnB-QGgudGVzdDo4Mzg4",
        ] {
            let nodes = parse(&format!("ss://{encoded}#A")).unwrap();
            assert_eq!(nodes[0]["cipher"], "aes-128-gcm");
            assert_eq!(nodes[0]["server"], "h.test");
            assert_eq!(nodes[0]["port"], "8388");
        }
        assert!(parse("ss://abc!#A").is_err());
    }
}
