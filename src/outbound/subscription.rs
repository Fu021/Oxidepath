use std::{borrow::Cow, collections::HashMap, io};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use serde_json::{Map, Value, json};
use url::Url;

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
        if matches!(
            scheme.as_str(),
            "hysteria" | "hysteria2+realm" | "hy2+realm" | "tuic" | "ssr" | "mierus"
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported subscription link scheme {scheme:?}"),
            ));
        }
        let Some(mut node) = parse_link(&scheme, body) else {
            continue;
        };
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
    if nodes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "subscription contains no supported proxy links",
        ));
    }
    Ok(nodes)
}

fn parse_link(scheme: &str, body: &str) -> Option<Map<String, Value>> {
    if scheme == "vmess"
        && let Some(decoded) = decode(body, false)
    {
        return parse_vmess_json(&decoded);
    }
    let (authority, fragment) = body.split_once('#').unwrap_or((body, ""));
    let name = unescape(fragment);
    let hysteria2 = matches!(scheme, "hysteria2" | "hy2");
    let (link, ports) = if hysteria2 {
        split_hysteria2_ports(body)
    } else {
        (Cow::Borrowed(body), None)
    };
    let mut parsed = Url::parse(&format!("proxy://{link}")).ok()?;
    if scheme == "ss" && parsed.port().is_none() {
        let encoded = authority.split('/').next()?;
        let decoded = decode(encoded, false)?;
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
                    node.insert("plugin".into(), value.into_owned().into());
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
        "hysteria2" | "hy2" => parse_hysteria2(&parsed, body, ports, &mut node),
        "trojan" => parse_trojan(&parsed, &mut node),
        "vless" => parse_vless(&parsed, &mut node)?,
        "vmess" => {
            parse_vless(&parsed, &mut node)?;
            node.insert("type".into(), "vmess".into());
            node.insert("alterId".into(), 0.into());
            let cipher = node.remove("encryption").unwrap_or_else(|| "auto".into());
            node.insert("cipher".into(), cipher);
        }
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

fn parse_hysteria2(url: &Url, body: &str, ports: Option<&str>, node: &mut Map<String, Value>) {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "hysteria2".into());
    let authority = body.split(['/', '?', '#']).next().unwrap_or_default();
    if let Some((userinfo, _)) = authority.rsplit_once('@') {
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

fn parse_vless(url: &Url, node: &mut Map<String, Value>) -> Option<()> {
    let query = |name| query_value(url, name);
    node.insert("type".into(), "vless".into());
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
    for (parameter, option) in [("sni", "servername"), ("encryption", "encryption")] {
        let value = query(parameter);
        if !value.is_empty() {
            node.insert(option.into(), value.into_owned().into());
        }
    }
    let flow = query("flow");
    if !flow.is_empty() {
        node.insert("flow".into(), flow.to_ascii_lowercase().into());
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
    parse_vless_transport(url, node)
}

fn parse_vless_transport(url: &Url, node: &mut Map<String, Value>) -> Option<()> {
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
                    "headers": {"Host": host},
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
        "xhttp" => {
            if !query("extra").is_empty() {
                return None;
            }
            node.insert(
                "xhttp-opts".into(),
                json!({"path": path, "host": host, "mode": query("mode")}),
            );
            network
        }
        network => network,
    };
    node.insert("network".into(), network.into());
    Some(())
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
    let network = if text("type") == "http" && !network.is_empty() {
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
