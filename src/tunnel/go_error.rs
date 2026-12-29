//! 节点建连失败时与 Go 相同的错误文本：套接字错误、TLS 告警与 X.509 校验结果。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use chrono::{DateTime, Local, NaiveDateTime, SecondsFormat, Utc};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_rustls::rustls::pki_types::{ServerName, UnixTime};

/// `crypto/tls` 在验证证书链失败时加的前缀。自定义的 `VerifyConnection` 不带。
pub(crate) const VERIFY_FAILED: &str = "tls: failed to verify certificate: ";

/// 把读写与期限错误改写为 Go 的文本，已带说明的错误保持原样。`socket` 是最近连上的本地与对端地址。
pub(crate) fn socket_error(
    error: io::Error,
    socket: Option<(SocketAddr, SocketAddr)>,
) -> io::Error {
    let kind = error.kind();
    let text = if error.raw_os_error().is_some() {
        let action = if kind == io::ErrorKind::BrokenPipe {
            "write"
        } else {
            "read"
        };
        let errno = crate::logging::go_errno(&error);
        match socket {
            Some((local, remote)) => format!("{action} tcp {local}->{remote}: {action}: {errno}"),
            None => format!("{action}: {errno}"),
        }
    } else {
        match (kind, error.get_ref()) {
            (io::ErrorKind::UnexpectedEof, None) => "EOF".to_owned(),
            (io::ErrorKind::UnexpectedEof, Some(inner))
                if inner.to_string() == "tls handshake eof" =>
            {
                "EOF".to_owned()
            }
            (io::ErrorKind::TimedOut, None) => "context deadline exceeded".to_owned(),
            (_, Some(inner)) => {
                if let Some(error) = inner.downcast_ref::<tokio_rustls::rustls::Error>() {
                    tls_error(error)
                } else if let Some(error) = inner.downcast_ref::<quinn::ConnectionError>() {
                    quic_error(error)
                } else {
                    return error;
                }
            }
            _ => return error,
        }
    };
    io::Error::new(kind, text)
}

/// Go 的 `io.ReadFull`：区分一个字节都没读到和读到一半时的结尾。
pub(crate) async fn read_full(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]).await? {
            0 if filled == 0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF",
                ));
            }
            read => filled += read,
        }
    }
    Ok(())
}

/// 两份 rustls 的错误类型结构相同。
macro_rules! tls_error {
    ($name:ident, $($rustls:ident)::+) => {
        pub(crate) fn $name(error: &$($rustls)::+::Error) -> String {
            use $($rustls)::+::{Error, InvalidMessage, OtherError, CertificateError};
            match error {
                Error::General(text) => text.clone(),
                Error::InvalidCertificate(CertificateError::Other(OtherError(error))) => {
                    error.to_string()
                }
                Error::AlertReceived(alert) => match alert_text(u8::from(*alert)) {
                    Some(text) => format!("remote error: tls: {text}"),
                    None => format!("remote error: tls: alert({})", u8::from(*alert)),
                },
                Error::InvalidMessage(
                    InvalidMessage::InvalidContentType | InvalidMessage::UnknownProtocolVersion,
                ) => "tls: first record does not look like a TLS handshake".to_owned(),
                Error::DecryptError => "local error: tls: bad record MAC".to_owned(),
                error => error.to_string(),
            }
        }
    };
}

tls_error!(tls_error, tokio_rustls::rustls);
tls_error!(shaped_tls_error, rustls_shaped);
tls_error!(jls_error, quinn_jls::rustls);

/// quic-go 的连接错误文本。
fn quic_error(error: &quinn::ConnectionError) -> String {
    use quinn::ConnectionError;
    let transport = |code: u64, role: &str, reason: &str| {
        // rustls 的通用错误自带的前缀。
        let reason = reason.strip_prefix("unexpected error: ").unwrap_or(reason);
        let alert = u8::try_from(code.wrapping_sub(0x100)).ok();
        let name = match (QUIC_ERRORS.get(code as usize), alert) {
            (Some(name), _) => (*name).to_owned(),
            (None, Some(_)) => format!("CRYPTO_ERROR {code:#x}"),
            (None, None) => format!("unknown error code: {code:#x}"),
        };
        let reason = match alert.and_then(alert_text) {
            Some(text) if reason.is_empty() => format!("tls: {text}"),
            _ => reason.to_owned(),
        };
        if reason.is_empty() {
            format!("{name} ({role})")
        } else {
            format!("{name} ({role}): {reason}")
        }
    };
    match error {
        ConnectionError::TransportError(error) => {
            transport(u64::from(error.code), "local", &error.reason)
        }
        ConnectionError::ConnectionClosed(close) => transport(
            u64::from(close.error_code),
            "remote",
            &String::from_utf8_lossy(&close.reason),
        ),
        ConnectionError::ApplicationClosed(close) => {
            let code = close.error_code.into_inner();
            let reason = String::from_utf8_lossy(&close.reason);
            let separator = if reason.is_empty() { "" } else { ": " };
            format!("Application error {code:#x} (remote){separator}{reason}")
        }
        ConnectionError::TimedOut => "timeout: no recent network activity".to_owned(),
        error => error.to_string(),
    }
}

/// RFC 9000 第 20.1 节的错误码，按 quic-go 的写法命名。
const QUIC_ERRORS: [&str; 17] = [
    "NO_ERROR",
    "INTERNAL_ERROR",
    "CONNECTION_REFUSED",
    "FLOW_CONTROL_ERROR",
    "STREAM_LIMIT_ERROR",
    "STREAM_STATE_ERROR",
    "FINAL_SIZE_ERROR",
    "FRAME_ENCODING_ERROR",
    "TRANSPORT_PARAMETER_ERROR",
    "CONNECTION_ID_LIMIT_ERROR",
    "PROTOCOL_VIOLATION",
    "INVALID_TOKEN",
    "APPLICATION_ERROR",
    "CRYPTO_BUFFER_EXCEEDED",
    "KEY_UPDATE_ERROR",
    "AEAD_LIMIT_REACHED",
    "NO_VIABLE_PATH",
];

/// `crypto/tls` 的告警说明。
fn alert_text(alert: u8) -> Option<&'static str> {
    Some(match alert {
        0 => "close notify",
        10 => "unexpected message",
        20 => "bad record MAC",
        21 => "decryption failed",
        22 => "record overflow",
        30 => "decompression failure",
        40 => "handshake failure",
        42 => "bad certificate",
        43 => "unsupported certificate",
        44 => "revoked certificate",
        45 => "expired certificate",
        46 => "unknown certificate",
        47 => "illegal parameter",
        48 => "unknown certificate authority",
        49 => "access denied",
        50 => "error decoding message",
        51 => "error decrypting message",
        60 => "export restriction",
        70 => "protocol version not supported",
        71 => "insufficient security level",
        80 => "internal error",
        86 => "inappropriate fallback",
        90 => "user canceled",
        100 => "no renegotiation",
        109 => "missing extension",
        110 => "unsupported extension",
        111 => "certificate unobtainable",
        112 => "unrecognized name",
        113 => "bad certificate status response",
        114 => "bad certificate hash value",
        115 => "unknown PSK identity",
        116 => "certificate required",
        120 => "no application protocol",
        121 => "encrypted client hello required",
        _ => return None,
    })
}

/// 叶证书中 Go 写入错误文本的字段。
#[derive(Default)]
pub(crate) struct Leaf {
    not_before: Option<DateTime<Utc>>,
    not_after: Option<DateTime<Utc>>,
    common_name: String,
    has_names: bool,
    dns: Vec<String>,
    addresses: Vec<IpAddr>,
}

impl Leaf {
    /// 无法解析的字段留空，由随后的 webpki 校验拒绝。
    pub fn parse(certificate: &[u8]) -> Self {
        let mut leaf = Self::default();
        leaf.read(certificate);
        leaf
    }

    fn read(&mut self, certificate: &[u8]) -> Option<()> {
        let mut fields = Der(Der(certificate).expect(0x30)?).expect(0x30).map(Der)?;
        // version 可省略，其后依次为序列号、签名算法与颁发者。
        if fields.next()?.0 == 0xa0 {
            fields.next()?;
        }
        fields.next()?;
        fields.next()?;
        let mut validity = Der(fields.expect(0x30)?);
        self.not_before = time(validity.next()?);
        self.not_after = time(validity.next()?);
        let mut subject = Der(fields.expect(0x30)?);
        while let Some((_, set)) = subject.next() {
            let mut attributes = Der(set);
            while let Some((_, attribute)) = attributes.next() {
                let mut attribute = Der(attribute);
                if attribute.expect(0x06)? == [0x55, 4, 3] {
                    self.common_name = String::from_utf8_lossy(attribute.next()?.1).into_owned();
                }
            }
        }
        while let Some((tag, value)) = fields.next() {
            if tag != 0xa3 {
                continue;
            }
            let mut extensions = Der(Der(value).expect(0x30)?);
            while let Some((_, extension)) = extensions.next() {
                let mut extension = Der(extension);
                if extension.expect(0x06)? != [0x55, 0x1d, 17] {
                    continue;
                }
                self.has_names = true;
                let mut value = extension.next()?;
                // 可选的 critical 标志。
                if value.0 == 0x01 {
                    value = extension.next()?;
                }
                let mut names = Der(Der(value.1).expect(0x30)?);
                while let Some((tag, name)) = names.next() {
                    match tag {
                        0x82 => self.dns.push(String::from_utf8_lossy(name).into_owned()),
                        0x87 => {
                            if let Ok(octets) = <[u8; 4]>::try_from(name) {
                                self.addresses.push(Ipv4Addr::from(octets).into());
                            } else if let Ok(octets) = <[u8; 16]>::try_from(name) {
                                self.addresses.push(Ipv6Addr::from(octets).to_canonical());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Some(())
    }

    /// Go 先检查叶证书的有效期，再核对名称，最后构建证书链。
    pub fn expired(&self, now: UnixTime) -> Option<String> {
        let now = DateTime::<Utc>::from_timestamp(i64::try_from(now.as_secs()).ok()?, 0)?;
        let (order, limit) = match (self.not_before, self.not_after) {
            (Some(limit), _) if now < limit => ("before", limit),
            (_, Some(limit)) if now > limit => ("after", limit),
            _ => return None,
        };
        Some(format!(
            "x509: certificate has expired or is not yet valid: current time {} is {order} {}",
            now.with_timezone(&Local)
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            limit.to_rfc3339_opts(SecondsFormat::Secs, true),
        ))
    }

    /// 证书不含 `name` 时的说明。
    pub fn mismatch(&self, name: &ServerName<'_>) -> String {
        const LISTED: usize = 100;
        let host = name.to_str();
        let host = host.as_ref();
        if !self.has_names && self.common_name.eq_ignore_ascii_case(host) {
            return "x509: certificate relies on legacy Common Name field, use SANs instead"
                .to_owned();
        }
        let valid = if matches!(name, ServerName::IpAddress(_)) {
            match self.addresses.len() {
                0 => {
                    return format!(
                        "x509: cannot validate certificate for {host} because it doesn't contain any IP SANs"
                    );
                }
                count @ LISTED.. => {
                    return format!(
                        "x509: certificate is valid for {count} IP SANs, but none matched {host}"
                    );
                }
                _ => self
                    .addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            }
        } else if self.dns.len() >= LISTED {
            return format!(
                "x509: certificate is valid for {} names, but none matched {host}",
                self.dns.len()
            );
        } else {
            self.dns.join(", ")
        };
        if valid.is_empty() {
            return format!(
                "x509: certificate is not valid for any names, but wanted to match {host}"
            );
        }
        format!("x509: certificate is valid for {valid}, not {host}")
    }
}

/// 证书链校验失败的说明。
pub(crate) fn chain_error(error: &tokio_rustls::rustls::Error) -> String {
    use tokio_rustls::rustls::{CertificateError, Error};
    match error {
        Error::InvalidCertificate(
            CertificateError::UnknownIssuer
            | CertificateError::BadSignature
            | CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => "x509: certificate signed by unknown authority".to_owned(),
        Error::InvalidCertificate(
            CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. },
        ) => "x509: certificate specifies an incompatible key usage".to_owned(),
        // Go lets a CA certificate act as a server, so all that matters is who signed it.
        Error::InvalidCertificate(CertificateError::Other(error))
            if error.0.to_string() == "CaUsedAsEndEntity" =>
        {
            "x509: certificate signed by unknown authority".to_owned()
        }
        error => format!("x509: {error}"),
    }
}

/// 只支持定长编码的 DER 读取器。
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&[tag, first], mut rest) = self.0.split_first_chunk::<2>()?;
        let mut length = usize::from(first);
        if first & 0x80 != 0 {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let (digits, tail) = rest.split_at_checked(count)?;
            length = digits
                .iter()
                .fold(0, |length, &digit| length << 8 | usize::from(digit));
            rest = tail;
        }
        let (value, tail) = rest.split_at_checked(length)?;
        self.0 = tail;
        Some((tag, value))
    }

    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next()
            .filter(|(found, _)| *found == tag)
            .map(|(_, value)| value)
    }
}

/// UTCTime 或 GeneralizedTime。
fn time((tag, value): (u8, &[u8])) -> Option<DateTime<Utc>> {
    let text = std::str::from_utf8(value).ok()?;
    let text = match tag {
        0x17 => {
            let century = if text.get(..2)?.parse::<u8>().ok()? >= 50 {
                "19"
            } else {
                "20"
            };
            format!("{century}{text}")
        }
        _ => text.to_owned(),
    };
    Some(
        NaiveDateTime::parse_from_str(&text, "%Y%m%d%H%M%SZ")
            .ok()?
            .and_utc(),
    )
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair, SanType};
    use tokio_rustls::rustls::pki_types::{ServerName, UnixTime};

    use super::*;

    #[test]
    fn leaf_errors_match_go() {
        let mut params = CertificateParams::new(vec!["a.test".into(), "*.b.test".into()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress([127, 0, 0, 9].into()));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2060, 1, 2);
        let certificate = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        let leaf = Leaf::parse(certificate.der());
        let name = |name: &'static str| ServerName::try_from(name).unwrap();
        assert_eq!(
            leaf.mismatch(&name("c.test")),
            "x509: certificate is valid for a.test, *.b.test, not c.test"
        );
        assert_eq!(
            leaf.mismatch(&name("127.0.0.1")),
            "x509: certificate is valid for 127.0.0.9, not 127.0.0.1"
        );
        let at = |seconds| UnixTime::since_unix_epoch(std::time::Duration::from_secs(seconds));
        assert_eq!(leaf.expired(at(1_800_000_000)), None);
        assert!(
            leaf.expired(at(1_500_000_000))
                .unwrap()
                .ends_with(" is before 2020-01-01T00:00:00Z")
        );
        assert!(
            leaf.expired(at(2_900_000_000))
                .unwrap()
                .ends_with(" is after 2060-01-02T00:00:00Z")
        );
    }

    #[test]
    fn socket_errors_match_go() {
        let text = |error, socket| socket_error(error, socket).to_string();
        let socket = Some((
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ));
        assert_eq!(text(io::ErrorKind::UnexpectedEof.into(), None), "EOF");
        assert_eq!(
            text(io::ErrorKind::TimedOut.into(), None),
            "context deadline exceeded"
        );
        #[cfg(unix)]
        let reset = io::Error::from_raw_os_error(libc::ECONNRESET);
        #[cfg(windows)]
        let reset =
            io::Error::from_raw_os_error(windows_sys::Win32::Networking::WinSock::WSAECONNRESET);
        assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
        // Windows 返回当前系统语言的错误说明。
        #[cfg(windows)]
        let message = reset
            .to_string()
            .split(" (os error ")
            .next()
            .unwrap()
            .to_owned();
        #[cfg(unix)]
        let message = "connection reset by peer";
        assert_eq!(
            text(reset, socket),
            format!("read tcp 127.0.0.1:1->127.0.0.1:2: read: {message}")
        );
        assert_eq!(text(io::Error::other("kept"), socket), "kept");
    }
}
