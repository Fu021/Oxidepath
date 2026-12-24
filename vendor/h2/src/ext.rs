//! Extensions specific to the HTTP/2 protocol.

use crate::hpack::BytesStr;

use bytes::Bytes;
use http::uri::{Authority, PathAndQuery};
use http::HeaderValue;
use std::fmt;

/// Marks a request whose header list was longer than advertised. The excess fields are missing.
#[derive(Clone, Copy, Debug)]
pub struct HeaderListTooLong;

/// An `:authority` that is not valid in a URI.
#[derive(Clone, Debug)]
pub struct RawAuthority(pub String);

/// Reads a `content-length` the way Go's server does, which takes anything invalid for zero.
pub(crate) fn content_length(value: &HeaderValue) -> u64 {
    let value = value.as_bytes();
    if value.iter().any(|byte| !byte.is_ascii_digit()) {
        return 0;
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&length| length <= i64::MAX as u64)
        .unwrap_or(0)
}

/// Accepts what Go's `url.ParseRequestURI` accepts and escapes what `http` would reject.
pub fn request_target(value: &[u8]) -> Option<PathAndQuery> {
    if value == b"*" {
        return Some(PathAndQuery::from_static("*"));
    }
    if value.iter().any(u8::is_ascii_control) {
        return None;
    }
    let mut rest = value;
    if !rest.starts_with(b"/") {
        rest = after_scheme(value)?;
        if let Some(remote) = rest.strip_prefix(b"//") {
            let end = remote.iter().position(|&byte| matches!(byte, b'/' | b'?'));
            let (authority, path) = remote.split_at(end.unwrap_or(remote.len()));
            if !authority.is_empty() {
                Authority::try_from(authority).ok()?;
            }
            rest = path;
        } else if !rest.starts_with(b"/") {
            return Some(PathAndQuery::from_static("/"));
        }
    }
    let path = rest.split(|&byte| byte == b'?').next()?;
    let mut escapes = path.iter().enumerate().filter(|(_, byte)| **byte == b'%');
    if !escapes.all(|(index, _)| {
        path.get(index + 1..index + 3)
            .map_or(false, |digits| digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return None;
    }
    let mut encoded = String::with_capacity(rest.len() + 1);
    if !rest.starts_with(b"/") {
        encoded.push('/');
    }
    for &byte in rest {
        let plain = byte.is_ascii_graphic()
            && !matches!(
                byte,
                b'"' | b'#' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            );
        if plain {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{:02X}", byte));
        }
    }
    encoded.parse().ok()
}

fn after_scheme(value: &[u8]) -> Option<&[u8]> {
    let end = value.iter().position(|&byte| byte == b':')?;
    let (scheme, rest) = (&value[..end], &value[end + 1..]);
    let valid = scheme.first()?.is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    valid.then(|| rest)
}

/// Represents the `:protocol` pseudo-header used by
/// the [Extended CONNECT Protocol].
///
/// [Extended CONNECT Protocol]: https://datatracker.ietf.org/doc/html/rfc8441#section-4
#[derive(Clone, Eq, PartialEq)]
pub struct Protocol {
    value: BytesStr,
}

impl Protocol {
    /// Converts a static string to a protocol name.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: BytesStr::from_static(value),
        }
    }

    /// Returns a str representation of the header.
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn try_from(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        Ok(Self {
            value: BytesStr::try_from(bytes)?,
        })
    }
}

impl<'a> From<&'a str> for Protocol {
    fn from(value: &'a str) -> Self {
        Self {
            value: BytesStr::from(value),
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.value.as_ref()
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.value.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_targets_follow_go() {
        for (value, expected) in [
            ("/a?b=c", Some("/a?b=c")),
            ("/a b#c", Some("/a%20b%23c")),
            ("/\u{e9}", Some("/%C3%A9")),
            ("*", Some("*")),
            ("http://other.test/x", Some("/x")),
            ("http://other.test", Some("/")),
            ("index", None),
            (":x", None),
            ("/%zz", None),
            ("/?%zz", Some("/?%zz")),
        ] {
            let target = request_target(value.as_bytes());
            let target = target.as_ref().map(PathAndQuery::as_str);
            assert_eq!(target, expected, "{}", value);
        }
    }
}
