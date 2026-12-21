//! Go `net/url` parsing, as the reference uses it for proxy share links.
//!
//! Ported from Go 1.26 `url.Parse`: control characters are rejected, the userinfo must only
//! contain RFC 3986 characters, hosts may only percent-encode non-ASCII bytes, ports are any
//! run of digits (multiple colons split at the last one outside `http`/`https`), and the
//! path and fragment must be validly escaped. `Query` drops pairs with a `;` or a bad escape.

const PATH: u8 = 1;
const PATH_SEGMENT: u8 = 1 << 1;
const HOST: u8 = 1 << 2;
const ZONE: u8 = 1 << 3;
const USER_PASSWORD: u8 = 1 << 4;
const QUERY_COMPONENT: u8 = 1 << 5;
const FRAGMENT: u8 = 1 << 6;

/// `shouldEscape` from `gen_encoding_table.go`.
fn should_escape(byte: u8, mode: u8) -> bool {
    if byte.is_ascii_alphanumeric() {
        return false;
    }
    if (mode == HOST || mode == ZONE)
        && matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        )
    {
        return false;
    }
    match byte {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            PATH => return byte == b'?',
            PATH_SEGMENT => return matches!(byte, b'/' | b';' | b',' | b'?'),
            USER_PASSWORD => return matches!(byte, b'@' | b'/' | b'?' | b':'),
            QUERY_COMPONENT => return true,
            FRAGMENT => return false,
            _ => {}
        },
        _ => {}
    }
    !(mode == FRAGMENT && matches!(byte, b'!' | b'(' | b')' | b'*'))
}

fn unhex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => byte - b'A' + 10,
    }
}

fn unescape(text: &str, mode: u8) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len()
                    || !bytes[index + 1].is_ascii_hexdigit()
                    || !bytes[index + 2].is_ascii_hexdigit()
                {
                    return None;
                }
                let escaped = &bytes[index..index + 3];
                if mode == HOST && unhex(bytes[index + 1]) < 8 && escaped != b"%25" {
                    return None;
                }
                if mode == ZONE {
                    let value = unhex(bytes[index + 1]) << 4 | unhex(bytes[index + 2]);
                    if escaped != b"%25" && value != b' ' && should_escape(value, HOST) {
                        return None;
                    }
                }
                index += 3;
            }
            byte => {
                if (mode == HOST || mode == ZONE) && byte < 0x80 && should_escape(byte, mode) {
                    return None;
                }
                index += 1;
            }
        }
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                out.push(unhex(bytes[index + 1]) << 4 | unhex(bytes[index + 2]));
                index += 3;
                continue;
            }
            b'+' if mode == QUERY_COMPONENT => out.push(b' '),
            byte => out.push(byte),
        }
        index += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn escape(text: &str, mode: u8) -> String {
    let mut out = String::with_capacity(text.len());
    for &byte in text.as_bytes() {
        if byte == b' ' && mode == QUERY_COMPONENT {
            out.push('+');
        } else if should_escape(byte, mode) {
            out.push_str(&format!("%{byte:02X}"));
        } else {
            out.push(char::from(byte));
        }
    }
    out
}

fn valid_optional_port(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
}

fn valid_userinfo(text: &str) -> bool {
    text.chars().all(|ch| {
        ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '-' | '.'
                    | '_'
                    | ':'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | '%'
                    | '@'
            )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UserInfo {
    pub(crate) username: String,
    pub(crate) password: Option<String>,
}

impl UserInfo {
    /// `Userinfo.String`: the escaped `user[:password]` form.
    pub(crate) fn escaped(&self) -> String {
        let mut out = escape(&self.username, USER_PASSWORD);
        if let Some(password) = &self.password {
            out.push(':');
            out.push_str(&escape(password, USER_PASSWORD));
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Url {
    pub(crate) scheme: String,
    opaque: String,
    pub(crate) user: Option<UserInfo>,
    /// Unescaped `host[:port]`, IPv6 literals in brackets.
    pub(crate) host: String,
    pub(crate) path: String,
    raw_path: String,
    omit_host: bool,
    force_query: bool,
    pub(crate) raw_query: String,
    pub(crate) fragment: String,
    raw_fragment: String,
}

fn scheme(raw: &str) -> Option<(&str, &str)> {
    for (index, byte) in raw.bytes().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index == 0 => return None,
            b':' => return Some((&raw[..index], &raw[index + 1..])),
            _ => return Some(("", raw)),
        }
    }
    Some(("", raw))
}

fn parse_host(scheme: &str, host: &str) -> Option<String> {
    match host.rfind('[') {
        Some(open) if open > 0 => return None,
        Some(_) => {
            let close = host.rfind(']')?;
            let colon_port = &host[close + 1..];
            if !valid_optional_port(colon_port) {
                return None;
            }
            let colon_port = unescape(colon_port, HOST)?;
            let hostname = &host[1..close];
            let unescaped = match hostname.find("%25") {
                Some(zone) => {
                    unescape(&hostname[..zone], HOST)? + &unescape(&hostname[zone..], ZONE)?
                }
                None => unescape(hostname, HOST)?,
            };
            // `netip.ParseAddr` takes a non-empty IPv6 zone; IPv4 literals are not allowed here.
            let (address, zone) = unescaped
                .split_once('%')
                .map_or((unescaped.as_str(), None), |(address, zone)| {
                    (address, Some(zone))
                });
            address.parse::<std::net::Ipv6Addr>().ok()?;
            if zone == Some("") {
                return None;
            }
            return Some(format!("[{unescaped}]{colon_port}"));
        }
        None => {
            if let Some(first) = host.find(':') {
                let last = host.rfind(':').unwrap_or(first);
                let colon = if matches!(scheme, "http" | "https") {
                    first
                } else {
                    last
                };
                if !valid_optional_port(&host[colon..]) {
                    return None;
                }
            }
        }
    }
    unescape(host, HOST)
}

fn parse_authority(scheme: &str, authority: &str) -> Option<(Option<UserInfo>, String)> {
    let at = authority.rfind('@');
    let host = parse_host(scheme, at.map_or(authority, |at| &authority[at + 1..]))?;
    let Some(at) = at else {
        return Some((None, host));
    };
    let userinfo = &authority[..at];
    if !valid_userinfo(userinfo) {
        return None;
    }
    let user = match userinfo.split_once(':') {
        Some((username, password)) => UserInfo {
            username: unescape(username, USER_PASSWORD)?,
            password: Some(unescape(password, USER_PASSWORD)?),
        },
        None => UserInfo {
            username: unescape(userinfo, USER_PASSWORD)?,
            password: None,
        },
    };
    Some((Some(user), host))
}

impl Url {
    /// `url.Parse`; `None` wherever Go returns an error.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let (raw, fragment) = match raw.split_once('#') {
            Some((raw, fragment)) => (raw, Some(fragment)),
            None => (raw, None),
        };
        if raw.bytes().any(|byte| byte < b' ' || byte == 0x7F) {
            return None;
        }
        let mut url = Url::default();
        if raw == "*" {
            url.path = "*".into();
        } else {
            let (scheme, rest) = scheme(raw)?;
            url.scheme = scheme.to_ascii_lowercase();
            let rest = if rest.ends_with('?') && rest.matches('?').count() == 1 {
                url.force_query = true;
                &rest[..rest.len() - 1]
            } else {
                let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
                url.raw_query = query.to_owned();
                rest
            };
            let mut rest = rest;
            if !rest.starts_with('/') {
                if !url.scheme.is_empty() {
                    // An opaque URL such as `scheme:text` has no authority or path.
                    url.opaque = rest.to_owned();
                    return url.with_fragment(fragment);
                }
                if rest.split('/').next().unwrap_or_default().contains(':') {
                    return None;
                }
            }
            if (!url.scheme.is_empty() || !rest.starts_with("///")) && rest.starts_with("//") {
                let authority = &rest[2..];
                let (authority, path) = match authority.find('/') {
                    Some(slash) => (&authority[..slash], &authority[slash..]),
                    None => (authority, ""),
                };
                let (user, host) = parse_authority(&url.scheme, authority)?;
                url.user = user;
                url.host = host;
                rest = path;
            } else if !url.scheme.is_empty() && rest.starts_with('/') {
                url.omit_host = true;
            }
            url.path = unescape(rest, PATH)?;
            if escape(&url.path, PATH) != rest {
                url.raw_path = rest.to_owned();
            }
        }
        url.with_fragment(fragment)
    }

    fn with_fragment(mut self, fragment: Option<&str>) -> Option<Self> {
        if let Some(fragment) = fragment.filter(|fragment| !fragment.is_empty()) {
            self.fragment = unescape(fragment, FRAGMENT)?;
            if escape(&self.fragment, FRAGMENT) != fragment {
                self.raw_fragment = fragment.to_owned();
            }
        }
        Some(self)
    }

    /// `URL.String`.
    pub(crate) fn to_go_string(&self) -> String {
        let mut out = String::new();
        if !self.scheme.is_empty() {
            out.push_str(&self.scheme);
            out.push(':');
        }
        if !self.opaque.is_empty() {
            out.push_str(&self.opaque);
        } else {
            let authority = !self.scheme.is_empty() || !self.host.is_empty() || self.user.is_some();
            let omitted = self.omit_host && self.host.is_empty() && self.user.is_none();
            if authority && !omitted {
                if !self.host.is_empty() || !self.path.is_empty() || self.user.is_some() {
                    out.push_str("//");
                }
                if let Some(user) = &self.user {
                    out.push_str(&user.escaped());
                    out.push('@');
                }
                out.push_str(&escape(&self.host, HOST));
            }
            let path = self.escaped_path();
            if !path.is_empty() && !path.starts_with('/') && !self.host.is_empty() {
                out.push('/');
            }
            if out.is_empty() && path.split('/').next().unwrap_or_default().contains(':') {
                out.push_str("./");
            }
            out.push_str(&path);
        }
        if self.force_query || !self.raw_query.is_empty() {
            out.push('?');
            out.push_str(&self.raw_query);
        }
        if !self.fragment.is_empty() {
            out.push('#');
            out.push_str(&self.escaped_fragment());
        }
        out
    }

    /// `EscapedFragment`: the original fragment when it is a valid encoding of the decoded one.
    fn escaped_fragment(&self) -> String {
        if !self.raw_fragment.is_empty()
            && valid_encoded(&self.raw_fragment, FRAGMENT)
            && unescape(&self.raw_fragment, FRAGMENT).as_deref() == Some(self.fragment.as_str())
        {
            return self.raw_fragment.clone();
        }
        escape(&self.fragment, FRAGMENT)
    }

    fn split_host_port(&self) -> (&str, &str) {
        let mut host = self.host.as_str();
        let mut port = "";
        if let Some(colon) = host.rfind(':')
            && valid_optional_port(&host[colon..])
        {
            port = &host[colon + 1..];
            host = &host[..colon];
        }
        if let Some(inner) = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
        {
            host = inner;
        }
        (host, port)
    }

    pub(crate) fn hostname(&self) -> &str {
        self.split_host_port().0
    }

    pub(crate) fn port(&self) -> &str {
        self.split_host_port().1
    }

    pub(crate) fn username(&self) -> &str {
        self.user.as_ref().map_or("", |user| user.username.as_str())
    }

    pub(crate) fn password(&self) -> Option<&str> {
        self.user.as_ref().and_then(|user| user.password.as_deref())
    }

    /// `Userinfo.String` of the parsed user, or empty without one.
    pub(crate) fn escaped_user(&self) -> String {
        self.user
            .as_ref()
            .map(UserInfo::escaped)
            .unwrap_or_default()
    }

    /// `EscapedPath`: the original path when it is a valid encoding of the decoded one.
    pub(crate) fn escaped_path(&self) -> String {
        if !self.raw_path.is_empty()
            && valid_encoded(&self.raw_path, PATH)
            && unescape(&self.raw_path, PATH).as_deref() == Some(self.path.as_str())
        {
            return self.raw_path.clone();
        }
        if self.path == "*" {
            return "*".into();
        }
        escape(&self.path, PATH)
    }

    /// `Query`: the pairs in order; `Values.Get` is the first value of a key.
    pub(crate) fn query(&self) -> Vec<(String, String)> {
        parse_query(&self.raw_query)
    }

    pub(crate) fn query_get(&self, key: &str) -> String {
        self.query()
            .into_iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .unwrap_or_default()
    }
}

fn valid_encoded(text: &str, mode: u8) -> bool {
    text.bytes().all(|byte| {
        matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'['
                | b']'
                | b'%'
        ) || !should_escape(byte, mode)
    })
}

/// `ParseQuery`, keeping the pairs it accepts in order and whether it reported an error.
fn parse_query_checked(query: &str) -> (Vec<(String, String)>, bool) {
    if query.matches('&').count() + 1 > 10_000 {
        return (Vec::new(), false);
    }
    let mut valid = true;
    let mut pairs = Vec::new();
    for pair in query.split('&') {
        if pair.contains(';') {
            valid = false;
            continue;
        }
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match (
            unescape(key, QUERY_COMPONENT),
            unescape(value, QUERY_COMPONENT),
        ) {
            (Some(key), Some(value)) => pairs.push((key, value)),
            _ => valid = false,
        }
    }
    (pairs, valid)
}

/// `ParseQuery` with its error ignored, as `URL.Query` does.
pub(crate) fn parse_query(query: &str) -> Vec<(String, String)> {
    parse_query_checked(query).0
}

/// `ParseQuery`, or `None` where Go returns an error.
pub(crate) fn parse_query_strict(query: &str) -> Option<Vec<(String, String)>> {
    let (pairs, valid) = parse_query_checked(query);
    valid.then_some(pairs)
}

/// `Values.Encode`: keys in byte order, each key's values in their original order.
pub(crate) fn encode_query(pairs: &[(String, String)]) -> String {
    let mut keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    let mut out = String::new();
    for key in keys {
        let escaped = escape(key, QUERY_COMPONENT);
        for (_, value) in pairs.iter().filter(|(name, _)| name == key) {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(&escaped);
            out.push('=');
            out.push_str(&escape(value, QUERY_COMPONENT));
        }
    }
    out
}

/// `EscapedPath` of a URL with only a decoded path, as `http.Request.Write` sends it.
pub(crate) fn escape_path(path: &str) -> String {
    if path == "*" {
        "*".into()
    } else {
        escape(path, PATH)
    }
}

/// `url.PathUnescape`.
pub(crate) fn path_unescape(text: &str) -> Option<String> {
    unescape(text, PATH_SEGMENT)
}

#[cfg(test)]
mod tests {
    use super::{Url, encode_query, parse_query};

    #[test]
    fn parses_like_go() {
        let url =
            Url::parse("socks5://u%20s:p@ex%E4%BE%8B.test:0443/a%2Fb?x=1&y=%zz&z=a;b&x=2#n%20m")
                .unwrap();
        assert_eq!(url.scheme, "socks5");
        assert_eq!(url.username(), "u s");
        assert_eq!(url.password(), Some("p"));
        assert_eq!(url.escaped_user(), "u%20s:p");
        assert_eq!(url.hostname(), "ex例.test");
        assert_eq!(url.port(), "0443");
        assert_eq!(url.path, "/a/b");
        assert_eq!(url.escaped_path(), "/a%2Fb");
        assert_eq!(
            url.query(),
            [("x".into(), "1".into()), ("x".into(), "2".into())]
        );
        assert_eq!(url.fragment, "n m");
        for (raw, host, port) in [
            ("socks5://h:1080:99", "h:1080", "99"),
            ("socks5://::1:1080", "::1", "1080"),
            ("socks5://[fe80::1%25eth0]:1080", "fe80::1%eth0", "1080"),
            ("socks5://h.test:70000", "h.test", "70000"),
            ("socks5://h.test:", "h.test", ""),
        ] {
            let url = Url::parse(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!((url.hostname(), url.port()), (host, port), "{raw}");
        }
        for raw in [
            "socks5://ex%61mple.test:1080",
            "socks5://h.test:12a",
            "socks5://u^p@h.test:1080",
            "socks5://h.test:1080#a%zz",
            "socks5://h\tx.test:1080",
            "socks5://h.test:1080/%zz",
            "http://h:1080:99",
            "socks5://[1.2.3.4]:80",
            "socks5://a[::1]:80",
            "1socks://h",
            "://h",
        ] {
            assert_eq!(Url::parse(raw), None, "{raw}");
        }
        assert_eq!(
            parse_query("a+b=c%20d&&e"),
            [("a b".into(), "c d".into()), ("e".into(), String::new())]
        );
        assert_eq!(
            encode_query(&parse_query("b=2&a=1&b=1&x=a+b%2F")),
            "a=1&b=2&b=1&x=a+b%2F"
        );
        for (raw, string) in [
            ("/p?x=1#a%20b", "/p?x=1#a%20b"),
            ("/a b?", "/a%20b?"),
            ("p", "p"),
            ("ws:x?y", "ws:x?y"),
            ("//h.test/p", "//h.test/p"),
            ("a/b:c", "a/b:c"),
            ("/a:b", "/a:b"),
            ("file:/p", "file:/p"),
            ("/a%2Fb#x%2Fy", "/a%2Fb#x%2Fy"),
        ] {
            assert_eq!(Url::parse(raw).unwrap().to_go_string(), string, "{raw}");
        }
    }
}
