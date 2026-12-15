use std::{borrow::Cow, collections::HashMap, io};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use serde_json::{Map, Value, json};
use url::{Position, Url};

use super::disguise;

const USERINFO_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=');

fn decode(value: &str, url_safe: bool) -> Option<String> {
    let value = value.replace(['\r', '\n'], "");
    let bytes = STANDARD_NO_PAD
        .decode(&value)
        .or_else(|_| STANDARD.decode(&value))
        .or_else(|error| {
            if url_safe {
                URL_SAFE_NO_PAD
                    .decode(&value)
                    .or_else(|_| URL_SAFE.decode(&value))
            } else {
                Err(error)
            }
        })
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn unescape(value: &str) -> String {
    percent_decode_str(value).decode_utf8_lossy().into_owned()
}

pub(super) fn parse(contents: &str) -> io::Result<Vec<Value>> {
    let decoded = decode(contents, false);
    let text = decoded.as_deref().unwrap_or(contents);
    let mut names = HashMap::<String, usize>::new();
    let mut nodes = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches([' ', '\r']);
        let Some((scheme, body)) = line.split_once("://") else {
            continue;
        };
        let scheme = scheme.to_ascii_lowercase();
        let parsed_nodes = if scheme == "mierus" {
            parse_mierus(body)
        } else if let Some(node) = parse_link(&scheme, body) {
            vec![node]
        } else {
            continue;
        };
        for mut node in parsed_nodes {
            let Some(name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            let name = name.to_owned();
            let count = names.entry(name.clone()).or_default();
            let unique = if *count == 0 {
                name
            } else {
                format!("{name}-{count:02}")
            };
            *count += 1;
            node.insert("name".into(), unique.into());
            nodes.push(Value::Object(node));
        }
    }
    if nodes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "subscription contains no supported proxy links",
        ));
    }
    Ok(nodes)
}

fn parse_mierus(body: &str) -> Vec<Map<String, Value>> {
    let Ok(parsed) = Url::parse(&format!("http://{body}")) else {
        return Vec::new();
    };
    let server = match parsed.host() {
        Some(url::Host::Ipv6(address)) => address.to_string(),
        Some(host) => host.to_string(),
        None => return Vec::new(),
    };
    if server.is_empty() {
        return Vec::new();
    }
    let username = unescape(parsed.username());
    let password = parsed.password().map(unescape).unwrap_or_default();
    let fragment = parsed.fragment().map(unescape).unwrap_or_default();

    let mut profile = String::new();
    let mut multiplexing = String::new();
    let mut handshake_mode = String::new();
    let mut traffic_pattern = String::new();
    let mut ports = Vec::new();
    let mut protocols = Vec::new();
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "profile" if profile.is_empty() => profile = value.into_owned(),
            "multiplexing" if multiplexing.is_empty() => multiplexing = value.into_owned(),
            "handshake-mode" if handshake_mode.is_empty() => handshake_mode = value.into_owned(),
            "traffic-pattern" if traffic_pattern.is_empty() => traffic_pattern = value.into_owned(),
            "port" => ports.push(value.into_owned()),
            "protocol" => protocols.push(value.into_owned()),
            _ => {}
        }
    }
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
        let mut node = Map::new();
        node.insert(
            "name".into(),
            format!("{base_name}:{port}/{protocol}").into(),
        );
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
        nodes.push(node);
    }
    nodes
}

fn parse_link(scheme: &str, body: &str) -> Option<Map<String, Value>> {
    if scheme == "ssr" {
        return parse_ssr(body);
    }
    if scheme == "vmess"
        && let Some(decoded) = decode(body, false)
    {
        return parse_vmess_json(&decoded);
    }
    let (authority, fragment) = body.split_once('#').unwrap_or((body, ""));
    let name = unescape(fragment);
    let realm = matches!(scheme, "hysteria2+realm" | "hy2+realm");
    let hysteria2 = realm || matches!(scheme, "hysteria2" | "hy2");
    let (link, ports) = if hysteria2 {
        split_hysteria2_ports(body)
    } else {
        (Cow::Borrowed(body), None)
    };
    let mut parsed = Url::parse(&format!("proxy://{link}")).ok()?;
    if scheme == "ss" && parsed.port().is_none() {
        let encoded = authority.split('/').next()?;
        // The reference decodes the legacy whole-link form with unpadded standard Base64 only.
        let decoded = String::from_utf8(STANDARD_NO_PAD.decode(encoded).ok()?).ok()?;
        parsed = Url::parse(&format!("proxy://{decoded}")).ok()?;
    }
    let decoded_endpoint = if scheme == "vless" && parsed.port().is_none() {
        let decoded = decode(parsed.host_str()?, false)?;
        Some(Url::parse(&format!("proxy://{decoded}")).ok()?)
    } else {
        None
    };
    let endpoint = decoded_endpoint.as_ref().unwrap_or(&parsed);
    let server = match endpoint.host()? {
        url::Host::Ipv6(address) => address.to_string(),
        host => host.to_string(),
    };
    let port = if hysteria2 {
        parsed.port().unwrap_or(443)
    } else {
        endpoint.port()?
    };
    let mut node = Map::new();
    let mut name = name;
    node.insert("server".into(), server.clone().into());
    node.insert("port".into(), port.into());
    match scheme {
        "socks" | "socks5" | "socks5h" | "http" | "https" => {
            if name.is_empty() {
                name = format!("{server}:{port}");
            }
            let auth = match parsed.password() {
                Some(password) => format!("{}:{password}", parsed.username()),
                None => parsed.username().to_owned(),
            };
            let auth = decode(&unescape(&auth), false).unwrap_or(auth);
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
                Some(password) => (unescape(parsed.username()), unescape(password)),
                None => {
                    let decoded = decode(&unescape(parsed.username()), true)?;
                    let (cipher, password) = decoded.split_once(':')?;
                    (cipher.to_owned(), password.to_owned())
                }
            };
            node.insert("type".into(), "ss".into());
            node.insert("cipher".into(), cipher.into());
            node.insert("password".into(), password.into());
            node.insert("udp".into(), true.into());
            for (key, value) in parsed.query_pairs() {
                if key == "uot" && value == "1" || key == "udp-over-tcp" && value == "true" {
                    node.insert("udp-over-tcp".into(), true.into());
                } else if key == "plugin" && value.contains(';') {
                    parse_shadowsocks_plugin(&value, &mut node);
                }
            }
        }
        "anytls" => {
            if name.is_empty() {
                name = format!("{server}:{port}");
            }
            let password = parsed.password().unwrap_or_else(|| parsed.username());
            node.insert("type".into(), "anytls".into());
            node.insert("password".into(), unescape(password).into());
            node.insert("udp".into(), true.into());
            for (key, value) in parsed.query_pairs() {
                match key.as_ref() {
                    "insecure" => {
                        node.insert("skip-cert-verify".into(), (value == "1").into());
                    }
                    "sni" => {
                        node.insert("sni".into(), value.into_owned().into());
                    }
                    "hpkp" => {
                        node.insert("fingerprint".into(), value.into_owned().into());
                    }
                    _ => {}
                }
            }
        }
        "hysteria" => parse_hysteria(&parsed, &mut node),
        "hysteria2" | "hy2" | "hysteria2+realm" | "hy2+realm" => {
            parse_hysteria2(&parsed, body, ports, realm, &mut node);
        }
        "trojan" => parse_trojan(&parsed, &mut node),
        "tuic" => parse_tuic(&parsed, body, &mut node)?,
        "vless" | "vmess" => parse_xray_share(scheme, &parsed, &mut node)?,
        _ => return None,
    }
    node.insert("name".into(), name.into());
    Some(node)
}

fn query_value<'url>(url: &'url Url, name: &str) -> Cow<'url, str> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
        .unwrap_or_default()
}

fn query_bool(value: &str) -> bool {
    matches!(value, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

fn parse_ssr(body: &str) -> Option<Map<String, Value>> {
    let decoded = decode(body, true)?;
    let (authority, query) = decoded.split_once("/?")?;
    let [server, port, protocol, cipher, obfs, password]: [&str; 6] =
        authority.split(':').collect::<Vec<_>>().try_into().ok()?;
    let port = port.parse::<u16>().ok()?;

    fn decode_param(value: &str) -> String {
        let normalized = value
            .replace(['\r', '\n'], "")
            .replace('+', "-")
            .replace('/', "_");
        URL_SAFE_NO_PAD
            .decode(normalized)
            .ok()
            .and_then(|data| String::from_utf8(data).ok())
            .unwrap_or_default()
    }

    let query = query.replace('+', "-").replace('/', "_");
    let params: Vec<_> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let parameter = |name| {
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
    let pairs: Vec<_> = url::form_urlencoded::parse(encoded.as_bytes()).collect();
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_ref())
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
    if let Some((_, ports)) = host.rsplit_once(':')
        && !host.contains(']')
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
        ("auth", "auth-str"),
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
    body: &str,
    ports: Option<&str>,
    realm: bool,
    node: &mut Map<String, Value>,
) {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "hysteria2".into());
    let authority = body.split(['/', '?', '#']).next().unwrap_or_default();
    let userinfo = authority.rsplit_once('@').map(|(userinfo, _)| userinfo);
    if realm {
        let token = userinfo.map(unescape).unwrap_or_default();
        let path = url.path().strip_prefix('/').unwrap_or(url.path());
        let authority = &url[Position::BeforeHost..Position::AfterPort];
        let stun_servers: Vec<_> = url
            .query_pairs()
            .filter_map(|(key, value)| (key == "stun").then_some(value))
            .collect();
        node.insert(
            "realm-opts".into(),
            json!({
                "enable": true,
                "server-url": format!("https://{authority}"),
                "token": token,
                "realm-id": unescape(path),
                "stun-servers": stun_servers,
            }),
        );
        let password = query("auth");
        if !password.is_empty() {
            node.insert("password".into(), password.into_owned().into());
        }
    } else if let Some(userinfo) = userinfo {
        let escape = |part: &str| {
            let decoded = percent_decode_str(part).collect::<Vec<_>>();
            percent_encode(&decoded, USERINFO_ESCAPE).to_string()
        };
        let password = match userinfo.split_once(':') {
            Some((username, password)) => format!("{}:{}", escape(username), escape(password)),
            None => escape(userinfo),
        };
        node.insert("password".into(), password.into());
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

fn parse_trojan(url: &Url, node: &mut Map<String, Value>) {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "trojan".into());
    node.insert("password".into(), unescape(url.username()).into());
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
            node.insert(
                "ws-opts".into(),
                json!({
                    "path": query("path"),
                    "headers": {"User-Agent": disguise::user_agent()},
                    "v2ray-http-upgrade": network == "httpupgrade",
                }),
            );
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

fn parse_tuic(url: &Url, body: &str, node: &mut Map<String, Value>) -> Option<()> {
    let authority = body.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    let query = |name| query_value(url, name);
    node.insert("type".into(), "tuic".into());
    match userinfo.split_once(':') {
        Some((uuid, password)) => {
            node.insert("uuid".into(), unescape(uuid).into());
            node.insert("password".into(), unescape(password).into());
        }
        None => {
            node.insert("token".into(), unescape(userinfo).into());
        }
    }
    node.insert("udp".into(), true.into());
    node.insert("disable-sni".into(), (query("disable_sni") == "1").into());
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
    Some(())
}

fn parse_xray_share(scheme: &str, url: &Url, node: &mut Map<String, Value>) -> Option<()> {
    let query = |name| query_value(url, name);
    node.insert("type".into(), scheme.into());
    node.insert("uuid".into(), unescape(url.username()).into());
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
    parse_xray_transport(scheme, url, node)
}

fn parse_xray_transport(scheme: &str, url: &Url, node: &mut Map<String, Value>) -> Option<()> {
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
            let hosts = if host.is_empty() { vec![] } else { vec![host] };
            let options = if network == "http" {
                json!({"path": [path], "headers": {"Host": hosts}, "method": query("method")})
            } else {
                json!({"path": path, "host": hosts})
            };
            node.insert(format!("{network}-opts"), options);
            network
        }
        "ws" | "httpupgrade" => {
            let data = query("ed");
            let mut early_header = query("eh");
            let mut limit = 0;
            let mut fast_open = false;
            if !data.is_empty() {
                let parsed = data.parse::<i64>().ok()?;
                if network == "ws" {
                    limit = parsed;
                    if early_header.is_empty() {
                        early_header = Cow::Borrowed("Sec-WebSocket-Protocol");
                    }
                } else {
                    fast_open = true;
                }
            }
            node.insert(
                "ws-opts".into(),
                json!({
                    "headers": {"Host": host, "User-Agent": disguise::user_agent()},
                    "path": path,
                    "max-early-data": limit,
                    "early-data-header-name": early_header,
                    "v2ray-http-upgrade": network == "httpupgrade",
                    "v2ray-http-upgrade-fast-open": fast_open,
                }),
            );
            "ws"
        }
        "grpc" => {
            node.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": query("serviceName")}),
            );
            network
        }
        "xhttp" if scheme == "vless" => {
            let mut options = Map::new();
            options.insert("path".into(), path.into_owned().into());
            options.insert("host".into(), host.into_owned().into());
            options.insert("mode".into(), query("mode").into_owned().into());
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

fn parse_vmess_json(contents: &str) -> Option<Map<String, Value>> {
    let values: Map<String, Value> = serde_json::from_str(contents).ok()?;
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
        "http" => {
            let hosts: Vec<_> = (!host.is_empty()).then_some(host).into_iter().collect();
            node.insert(
                "http-opts".into(),
                json!({"path": [path], "headers": {"Host": hosts}}),
            );
        }
        "h2" => {
            let hosts: Vec<_> = (!host.is_empty()).then_some(host).into_iter().collect();
            node.insert("h2-opts".into(), json!({"path": path, "host": hosts}));
        }
        "ws" | "httpupgrade" => {
            let mut path = Url::parse("http://localhost/").ok()?.join(path).ok()?;
            let early = path
                .query_pairs()
                .find(|(key, _)| key == "ed")
                .and_then(|(_, value)| value.parse::<i64>().ok());
            let header = path
                .query_pairs()
                .find(|(key, _)| key == "eh")
                .map(|(_, value)| value.into_owned());
            if early.is_some() {
                let pairs: Vec<_> = path
                    .query_pairs()
                    .filter(|(key, _)| key != "ed")
                    .map(|(key, value)| (key.into_owned(), value.into_owned()))
                    .collect();
                path.set_query(None);
                if !pairs.is_empty() {
                    path.query_pairs_mut().extend_pairs(pairs);
                }
            }
            let path = path[url::Position::BeforePath..].to_owned();
            let upgrade = network == "httpupgrade";
            node.insert(
                "ws-opts".into(),
                json!({
                    "path": path,
                    "headers": {"Host": host},
                    "max-early-data": if upgrade { 0 } else { early.unwrap_or_default() },
                    "early-data-header-name": header.as_deref().unwrap_or(
                        if early.is_some() && !upgrade { "Sec-WebSocket-Protocol" } else { "" },
                    ),
                    "v2ray-http-upgrade": upgrade,
                    "v2ray-http-upgrade-fast-open": upgrade && early.is_some(),
                }),
            );
        }
        "grpc" => {
            node.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": text("path")}),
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
        assert_eq!(nodes[0]["port"], 11000);
        assert_eq!(nodes[0]["ports"], "11000-11005,12000");
        assert_eq!(nodes[1]["port"], 443);
        assert!(nodes[1].get("ports").is_none());
    }
}
