//! mihomo `component/easytier/toml.go`: structured options rendered as the
//! EasyTier TOML that the core instance loads on first use.

use std::fmt::Write as _;

const DEFAULT_LISTENER: &str = "tcp://0.0.0.0:11010";

#[derive(Default)]
pub(super) struct Config {
    pub network_name: String,
    pub network_secret: String,
    pub hostname: String,
    pub ipv4: String,
    pub dhcp: bool,
    pub peers: Vec<String>,
    pub listeners: Vec<String>,
    pub no_listener: Option<bool>,
    pub mapped_listeners: Vec<String>,
    pub exit_nodes: Vec<String>,
    pub proxy_networks: Vec<String>,
    pub instance_name: String,
    pub accept_dns: Option<bool>,
    pub enable_exit_node: Option<bool>,
    pub enable_encryption: Option<bool>,
    pub encryption_algorithm: String,
    pub private_mode: Option<bool>,
    pub latency_first: Option<bool>,
    pub disable_p2p: Option<bool>,
    pub enable_kcp_proxy: Option<bool>,
    pub disable_kcp_input: Option<bool>,
    pub enable_quic_proxy: Option<bool>,
    pub disable_quic_input: Option<bool>,
    pub mtu: i64,
    pub tld_dns_zone: String,
    pub secure_mode: Option<bool>,
    pub local_private_key: String,
    pub local_public_key: String,
}

struct Peer {
    uri: String,
    peer_public_key: String,
}

impl Config {
    fn listeners(&self) -> Vec<String> {
        match self.no_listener {
            Some(true) => Vec::new(),
            _ if !self.listeners.is_empty() => self.listeners.clone(),
            Some(false) => vec![DEFAULT_LISTENER.to_owned()],
            None => Vec::new(),
        }
    }

    fn validate(&self) -> Result<Vec<Peer>, String> {
        if self.network_name.trim().is_empty() {
            return Err("easytier: network-name is required".into());
        }
        if self.no_listener == Some(true) && !self.listeners.is_empty() {
            return Err("easytier: no-listener cannot be combined with listeners".into());
        }
        if self.peers.is_empty() && self.listeners().is_empty() {
            return Err("easytier: peers is required when listeners are empty; implicit public.easytier.top is disabled".into());
        }
        let peers = self
            .peers
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                parse_peer(raw).map_err(|error| format!("easytier: peers[{index}]: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !self.local_public_key.is_empty() && self.local_private_key.is_empty() {
            return Err("easytier: local-public-key requires local-private-key".into());
        }
        let material = !self.local_private_key.is_empty()
            || !self.local_public_key.is_empty()
            || peers.iter().any(|peer| !peer.peer_public_key.is_empty());
        if self.secure_mode == Some(false) && material {
            return Err("easytier: local keys and peer-public-key require secure-mode".into());
        }
        Ok(peers)
    }

    pub(super) fn render(&self) -> Result<String, String> {
        let peers = self.validate()?;
        let mut out = String::new();
        if !self.instance_name.is_empty() {
            string_field(&mut out, "instance_name", &self.instance_name);
        }
        if !self.hostname.is_empty() {
            string_field(&mut out, "hostname", &self.hostname);
        }
        if !self.ipv4.trim().is_empty() {
            string_field(&mut out, "ipv4", &self.ipv4);
        }
        if self.dhcp || self.ipv4.trim().is_empty() {
            bool_field(&mut out, "dhcp", true);
        }
        array_field(&mut out, "listeners", &self.listeners());
        if !self.mapped_listeners.is_empty() {
            array_field(&mut out, "mapped_listeners", &self.mapped_listeners);
        }
        if !self.exit_nodes.is_empty() {
            array_field(&mut out, "exit_nodes", &self.exit_nodes);
        }
        out.push_str("\n[network_identity]\n");
        string_field(&mut out, "network_name", &self.network_name);
        string_field(&mut out, "network_secret", &self.network_secret);

        let material = !self.local_private_key.is_empty()
            || !self.local_public_key.is_empty()
            || peers.iter().any(|peer| !peer.peer_public_key.is_empty());
        if self.secure_mode.unwrap_or(material) {
            out.push_str("\n[secure_mode]\n");
            bool_field(&mut out, "enabled", true);
            if !self.local_private_key.is_empty() {
                string_field(&mut out, "local_private_key", &self.local_private_key);
            }
            if !self.local_public_key.is_empty() {
                string_field(&mut out, "local_public_key", &self.local_public_key);
            }
        }
        for peer in &peers {
            out.push_str("\n[[peer]]\n");
            string_field(&mut out, "uri", &peer.uri);
            if !peer.peer_public_key.is_empty() {
                string_field(&mut out, "peer_public_key", &peer.peer_public_key);
            }
        }
        for network in &self.proxy_networks {
            out.push_str("\n[[proxy_network]]\n");
            string_field(&mut out, "cidr", network);
        }

        // ApplyRequiredFlags rewrites this generated section to the same text.
        out.push_str("\n[flags]\n");
        bool_field(&mut out, "no_tun", true);
        bool_field(&mut out, "bind_device", false);
        let flags = [
            ("accept_dns", self.accept_dns),
            ("enable_exit_node", self.enable_exit_node),
            ("enable_encryption", self.enable_encryption),
        ];
        for (name, value) in flags {
            if let Some(value) = value {
                bool_field(&mut out, name, value);
            }
        }
        if !self.encryption_algorithm.is_empty() {
            string_field(&mut out, "encryption_algorithm", &self.encryption_algorithm);
        }
        let flags = [
            ("private_mode", self.private_mode),
            ("latency_first", self.latency_first),
            ("disable_p2p", self.disable_p2p),
            ("enable_kcp_proxy", self.enable_kcp_proxy),
            ("disable_kcp_input", self.disable_kcp_input),
            ("enable_quic_proxy", self.enable_quic_proxy),
            ("disable_quic_input", self.disable_quic_input),
        ];
        for (name, value) in flags {
            if let Some(value) = value {
                bool_field(&mut out, name, value);
            }
        }
        if self.mtu > 0 {
            let _ = writeln!(out, "mtu = {}", self.mtu);
        }
        if !self.tld_dns_zone.is_empty() {
            string_field(&mut out, "tld_dns_zone", &self.tld_dns_zone);
        }
        Ok(format!("{}\n", out.trim()))
    }
}

/// easytier-go `bindInstanceIdentity(stripInstanceIdentity(..))`.
pub(super) fn bind_identity(config: &str, id: &str, name: &str) -> String {
    let kept = config
        .split('\n')
        .filter(|line| {
            let trimmed = line.trim();
            let key = trimmed
                .split_once('=')
                .map_or(trimmed, |(key, _)| key)
                .trim();
            !(trimmed.starts_with("instance_id") && key == "instance_id"
                || trimmed.starts_with("instance_name") && key == "instance_name")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = String::new();
    string_field(&mut out, "instance_id", id);
    string_field(&mut out, "instance_name", name);
    out.push('\n');
    out.push_str(kept.trim());
    out
}

fn string_field(out: &mut String, name: &str, value: &str) {
    let _ = writeln!(out, "{name} = {}", quote(value));
}

fn bool_field(out: &mut String, name: &str, value: bool) {
    let _ = writeln!(out, "{name} = {value}");
}

fn array_field(out: &mut String, name: &str, values: &[String]) {
    let values = values
        .iter()
        .map(|value| quote(value))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "{name} = [{values}]");
}

/// Go `json.Marshal` of a string: a valid TOML basic string.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(character));
            }
            character if u32::from(character) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(character));
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

/// mihomo `parsePeerURI`: Go `url.Parse` validation, then the
/// `peer-public-key` query parameter moves into its own TOML key.
fn parse_peer(raw: &str) -> Result<Peer, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("uri is required".into());
    }
    let parsed = go_url::parse(raw).map_err(|error| format!("invalid uri: {error}"))?;
    let Some(query) = parsed.raw_query.filter(|query| !query.is_empty()) else {
        return Ok(Peer {
            uri: raw.to_owned(),
            peer_public_key: String::new(),
        });
    };
    let mut kept = Vec::new();
    let mut key = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name =
            go_url::path_unescape(name).map_err(|error| format!("invalid uri query: {error}"))?;
        if matches!(name.as_str(), "peer-public-key" | "peer_public_key") {
            key = Some(
                go_url::path_unescape(value)
                    .map_err(|error| format!("invalid peer-public-key: {error}"))?,
            );
        } else {
            kept.push(pair);
        }
    }
    let Some(key) = key else {
        return Ok(Peer {
            uri: raw.to_owned(),
            peer_public_key: String::new(),
        });
    };
    let mut uri = parsed.scheme.to_owned();
    if !uri.is_empty() {
        uri.push(':');
    }
    uri.push_str(parsed.rest);
    if !kept.is_empty() {
        uri.push('?');
        uri.push_str(&kept.join("&"));
    }
    if let Some(fragment) = parsed.fragment {
        uri.push('#');
        uri.push_str(fragment);
    }
    Ok(Peer {
        uri,
        peer_public_key: key,
    })
}

/// The subset of Go `net/url.Parse` that decides whether a URI is accepted.
mod go_url {
    pub(super) struct Parsed<'a> {
        /// Lowercased like Go's `URL.Scheme`.
        pub scheme: String,
        /// Everything between the scheme separator and the query.
        pub rest: &'a str,
        pub raw_query: Option<&'a str>,
        pub fragment: Option<&'a str>,
    }

    pub(super) fn parse(raw: &str) -> Result<Parsed<'_>, String> {
        let (url, fragment) = match raw.split_once('#') {
            Some((url, fragment)) => (url, Some(fragment)),
            None => (raw, None),
        };
        if url.bytes().any(|byte| byte < b' ' || byte == 0x7f) {
            return Err(format!(
                "parse {}: net/url: invalid control character in URL",
                go_quote(url)
            ));
        }
        let parsed =
            parse_inner(url).map_err(|error| format!("parse {}: {error}", go_quote(url)))?;
        let fragment = fragment.filter(|fragment| !fragment.is_empty());
        if let Some(fragment) = fragment {
            unescape(fragment, Mode::Other)
                .map_err(|error| format!("parse {}: {error}", go_quote(raw)))?;
        }
        Ok(Parsed { fragment, ..parsed })
    }

    fn parse_inner(url: &str) -> Result<Parsed<'_>, String> {
        if url == "*" {
            return Ok(Parsed {
                scheme: String::new(),
                rest: url,
                raw_query: None,
                fragment: None,
            });
        }
        let (scheme, rest) = scheme(url)?;
        let (mut rest, raw_query) = if rest.ends_with('?') && rest.matches('?').count() == 1 {
            (&rest[..rest.len() - 1], None)
        } else {
            match rest.split_once('?') {
                Some((rest, query)) => (rest, Some(query)),
                None => (rest, None),
            }
        };
        let full_rest = rest;
        if !rest.starts_with('/') {
            if !scheme.is_empty() {
                return Ok(Parsed {
                    scheme: scheme.to_ascii_lowercase(),
                    rest: full_rest,
                    raw_query,
                    fragment: None,
                });
            }
            if rest
                .split('/')
                .next()
                .is_some_and(|segment| segment.contains(':'))
            {
                return Err("first path segment in URL cannot contain colon".into());
            }
        }
        if (!scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
            let authority = &rest[2..];
            let (authority, path) = match authority.find('/') {
                Some(index) => (&authority[..index], &authority[index..]),
                None => (authority, ""),
            };
            parse_authority(authority)?;
            rest = path;
        }
        unescape(rest, Mode::Other)?;
        Ok(Parsed {
            scheme: scheme.to_ascii_lowercase(),
            rest: full_rest,
            raw_query,
            fragment: None,
        })
    }

    fn scheme(url: &str) -> Result<(&str, &str), String> {
        for (index, byte) in url.bytes().enumerate() {
            match byte {
                b'a'..=b'z' | b'A'..=b'Z' => {}
                b'0'..=b'9' | b'+' | b'-' | b'.' if index == 0 => return Ok(("", url)),
                b'0'..=b'9' | b'+' | b'-' | b'.' => {}
                b':' if index == 0 => return Err("missing protocol scheme".into()),
                b':' => return Ok((&url[..index], &url[index + 1..])),
                _ => return Ok(("", url)),
            }
        }
        Ok(("", url))
    }

    fn parse_authority(authority: &str) -> Result<(), String> {
        let (userinfo, host) = match authority.rfind('@') {
            Some(index) => (Some(&authority[..index]), &authority[index + 1..]),
            None => (None, authority),
        };
        parse_host(host)?;
        if let Some(userinfo) = userinfo {
            let valid = userinfo.chars().all(|character| {
                character.is_ascii_alphanumeric() || "-._:~!$&'()*+,;=%@".contains(character)
            });
            if !valid {
                return Err("net/url: invalid userinfo".into());
            }
            for part in userinfo.splitn(2, ':') {
                unescape(part, Mode::Other)?;
            }
        }
        Ok(())
    }

    fn parse_host(host: &str) -> Result<(), String> {
        if host.starts_with('[') {
            let Some(end) = host.rfind(']') else {
                return Err("missing ']' in host".into());
            };
            let port = &host[end + 1..];
            if !valid_optional_port(port) {
                return Err(format!("invalid port {} after host", go_quote(port)));
            }
            // Only an IPv6 literal may sit in brackets; `%25` starts a zone.
            let literal = &host[1..end];
            let address = literal
                .split_once("%25")
                .map_or(literal, |(address, _)| address);
            unescape(address, Mode::Host)?;
            if address.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("invalid host: {}", go_quote(address)));
            }
            return Ok(());
        } else if host.contains(['[', ']']) {
            return Err(format!("invalid host: {}", go_quote(host)));
        } else if let Some(index) = host.rfind(':') {
            let port = &host[index..];
            if !valid_optional_port(port) {
                return Err(format!("invalid port {} after host", go_quote(port)));
            }
        }
        unescape(host, Mode::Host)
    }

    fn valid_optional_port(port: &str) -> bool {
        port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Host,
        Other,
    }

    fn unescape(value: &str, mode: Mode) -> Result<(), String> {
        let bytes = value.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'%' => {
                    if index + 2 >= bytes.len()
                        || !bytes[index + 1].is_ascii_hexdigit()
                        || !bytes[index + 2].is_ascii_hexdigit()
                    {
                        let end = (index + 3).min(bytes.len());
                        return Err(format!(
                            "invalid URL escape {}",
                            go_quote(&value[index..end])
                        ));
                    }
                    if mode == Mode::Host
                        && hex(bytes[index + 1]) < 8
                        && &value[index..index + 3] != "%25"
                    {
                        return Err(format!(
                            "invalid URL escape {}",
                            go_quote(&value[index..index + 3])
                        ));
                    }
                    index += 3;
                }
                byte if mode == Mode::Host && byte < 0x80 && host_escape(byte) => {
                    return Err(format!(
                        "invalid character {} in host name",
                        go_quote(&value[index..index + 1])
                    ));
                }
                _ => index += 1,
            }
        }
        Ok(())
    }

    fn hex(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => byte - b'A' + 10,
        }
    }

    fn host_escape(byte: u8) -> bool {
        !(byte.is_ascii_alphanumeric() || b"!$&'()*+,;=:[]<>\"-_.~".contains(&byte))
    }

    pub(super) fn path_unescape(value: &str) -> Result<String, String> {
        unescape(value, Mode::Other)?;
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' {
                out.push(hex(bytes[index + 1]) << 4 | hex(bytes[index + 2]));
                index += 3;
            } else {
                out.push(bytes[index]);
                index += 1;
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    fn go_quote(value: &str) -> String {
        format!("{value:?}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Config {
        Config {
            network_name: "n1".into(),
            network_secret: "s1".into(),
            instance_name: "et".into(),
            ipv4: "10.144.0.2/24".into(),
            peers: vec!["tcp://127.0.0.1:11010".into()],
            ..Config::default()
        }
    }

    #[test]
    fn renders_reference_layout() {
        let mut config = base();
        config.hostname = "me".into();
        config.proxy_networks = vec!["192.0.2.0/24".into()];
        config.enable_encryption = Some(false);
        config.mtu = 1300;
        assert_eq!(
            config.render().unwrap(),
            "instance_name = \"et\"\nhostname = \"me\"\nipv4 = \"10.144.0.2/24\"\nlisteners = []\n\n\
             [network_identity]\nnetwork_name = \"n1\"\nnetwork_secret = \"s1\"\n\n\
             [[peer]]\nuri = \"tcp://127.0.0.1:11010\"\n\n\
             [[proxy_network]]\ncidr = \"192.0.2.0/24\"\n\n\
             [flags]\nno_tun = true\nbind_device = false\nenable_encryption = false\nmtu = 1300\n"
        );
    }

    #[test]
    fn listeners_follow_no_listener() {
        let mut config = base();
        config.no_listener = Some(false);
        assert_eq!(config.listeners(), [DEFAULT_LISTENER]);
        config.no_listener = Some(true);
        config.listeners = vec!["udp://0.0.0.0:1".into()];
        assert!(config.render().is_err());
        config.no_listener = None;
        config.peers.clear();
        assert!(config.render().is_ok());
        config.listeners.clear();
        assert!(config.render().unwrap_err().contains("peers is required"));
    }

    #[test]
    fn peer_public_key_moves_to_its_own_key() {
        let peer = parse_peer("TCP://h:1?a=b&peer-public-key=k%2B1&c#f").unwrap();
        assert_eq!(peer.uri, "tcp://h:1?a=b&c#f");
        assert_eq!(peer.peer_public_key, "k+1");
        let peer = parse_peer("tcp://h:1?peer_public_key=k").unwrap();
        assert_eq!(peer.uri, "tcp://h:1");
        let mut config = base();
        config.peers = vec!["tcp://h:1?peer-public-key=k".into()];
        config.secure_mode = Some(false);
        assert!(config.render().unwrap_err().contains("require secure-mode"));
        config.secure_mode = None;
        assert!(
            config
                .render()
                .unwrap()
                .contains("[secure_mode]\nenabled = true\n")
        );
    }

    #[test]
    fn go_url_rejections() {
        for raw in [
            ":x",
            "tcp://h:x",
            "tcp://[::1",
            "tcp://a b:1",
            "tcp://h:1/%zz",
            "1.2.3.4:1",
            "tcp://h%41:1",
            "tcp://[1.2.3.4]:1",
            "tcp://[zz]:1",
            "tcp://a[b]:1",
        ] {
            assert!(parse_peer(raw).is_err(), "{raw}");
        }
        for raw in [
            "tcp://h:1",
            "udp://[::1]:1",
            "udp://[fe80::1%25eth0]:1",
            "h",
            "a:b/c",
            "tcp:opaque",
            "tcp://h:1?x=%zz",
        ] {
            assert!(parse_peer(raw).is_ok(), "{raw}");
        }
        assert!(parse_peer("tcp://h:1?peer-public-key=%zz").is_err());
    }

    #[test]
    fn identity_replaces_existing_keys() {
        assert_eq!(
            bind_identity(
                "instance_name = \"x\"\ninstance_idx = 1\nhostname = \"h\"\n",
                "id",
                "n"
            ),
            "instance_id = \"id\"\ninstance_name = \"n\"\n\ninstance_idx = 1\nhostname = \"h\""
        );
    }
}
