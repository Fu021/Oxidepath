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
            "hysteria"
                | "hysteria2+realm"
                | "hy2+realm"
                | "vless"
                | "vmess"
                | "tuic"
                | "ssr"
                | "mierus"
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
    let server = match parsed.host()? {
        url::Host::Ipv6(address) => address.to_string(),
        host => host.to_string(),
    };
    let port = if hysteria2 {
        parsed.port().unwrap_or(443)
    } else {
        parsed.port()?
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
