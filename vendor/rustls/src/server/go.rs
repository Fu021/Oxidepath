//! Behaviour of Go's `crypto/tls` server, used when `ServerConfig::go_tickets` is set.
//!
//! Everything here is visible to an observer of the connection: the negotiated parameters, how
//! handshake messages are split into records, session tickets, record sizes and alerts.

use alloc::vec::Vec;

use crate::crypto::SupportedKxGroup;
use crate::enums::{CipherSuite, ProtocolVersion, SignatureScheme};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::NamedGroup;
use crate::msgs::persist::ServerSessionValue;
use crate::server::ProducesTickets;
use crate::sign::{Signer, SigningKey};
use crate::suites::SupportedCipherSuite;

/// Seconds a ticket is advertised to be valid for in TLS1.3.
pub(super) const TICKET_LIFETIME: u32 = 7 * 24 * 60 * 60;

const FALLBACK_SCSV: u16 = 0x5600;

/// Whether the client marks this as a retry with a version below its highest.
pub(super) fn is_fallback(client_suites: &[CipherSuite]) -> bool {
    client_suites
        .iter()
        .any(|suite| u16::from(*suite) == FALLBACK_SCSV)
}

/// Ranks suites as Go does: AES-GCM before ChaCha20 if this machine accelerates it and the first
/// suite of the client which Go implements uses it, with AES-128 always before AES-256.
pub(super) fn choose_suite(
    suitable: &[SupportedCipherSuite],
    client_suites: &[CipherSuite],
) -> Option<SupportedCipherSuite> {
    let prefer_aes = aes_gcm_accelerated()
        && client_suites
            .iter()
            .find_map(|suite| implemented_aes_gcm(u16::from(*suite)))
            .unwrap_or(false);
    let rank = |suite: &SupportedCipherSuite| match u16::from(suite.suite()) {
        0x1303 | 0xcca8 | 0xcca9 if prefer_aes => 2,
        0x1303 | 0xcca8 | 0xcca9 => 0,
        0x1301 | 0xc02b | 0xc02f => 1,
        0x1302 | 0xc02c | 0xc030 if prefer_aes => 1,
        0x1302 | 0xc02c | 0xc030 => 2,
        0xc009 | 0xc013 => 3,
        0xc00a | 0xc014 => 4,
        _ => 5,
    };
    suitable
        .iter()
        .filter(|suite| client_suites.contains(&suite.suite()))
        // A stable minimum: equal ranks only occur for AES-GCM, where AES-128 is listed first.
        .min_by_key(|suite| {
            (
                rank(suite),
                matches!(u16::from(suite.suite()), 0x1302 | 0xc02c | 0xc030),
            )
        })
        .copied()
}

/// `None` for suites unknown to Go, which does not count AES-GCM with RSA key exchange.
fn implemented_aes_gcm(suite: u16) -> Option<bool> {
    match suite {
        0x1301 | 0x1302 | 0xc02b | 0xc02c | 0xc02f | 0xc030 => Some(true),
        0x1303 | 0xcca8 | 0xcca9 | 0x0005 | 0x000a | 0x002f | 0x0035 | 0x003c | 0x009c | 0x009d | 0xc007 | 0xc009
        | 0xc00a | 0xc011 | 0xc012 | 0xc013 | 0xc014 | 0xc023 | 0xc027 => Some(false),
        _ => None,
    }
}

pub(crate) fn aes_gcm_accelerated() -> bool {
    #[cfg(all(feature = "std", any(target_arch = "x86", target_arch = "x86_64")))]
    {
        std::is_x86_feature_detected!("aes")
            && std::is_x86_feature_detected!("pclmulqdq")
            && std::is_x86_feature_detected!("sse4.1")
            && std::is_x86_feature_detected!("ssse3")
    }
    #[cfg(all(feature = "std", target_arch = "aarch64"))]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(all(
        feature = "std",
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        false
    }
}

/// The TLS1.3 group: hybrids first, then groups with a key share, then our own order.
pub(super) fn choose_group(
    ours: &[&'static dyn SupportedKxGroup],
    offered: &[NamedGroup],
    shares: impl Fn(NamedGroup) -> bool,
) -> Option<&'static dyn SupportedKxGroup> {
    ours.iter()
        .filter(|group| {
            group.usable_for_version(ProtocolVersion::TLSv1_3) && offered.contains(&group.name())
        })
        .min_by_key(|group| {
            let hybrid = matches!(u16::from(group.name()), 4587..=4589);
            (!hybrid, !shares(group.name()))
        })
        .copied()
}

/// The first scheme in the client's order that `key` supports.
pub(super) fn choose_scheme(
    key: &dyn SigningKey,
    offered: &[SignatureScheme],
) -> Option<alloc::boxed::Box<dyn Signer>> {
    offered
        .iter()
        .find_map(|scheme| key.choose_scheme(&[*scheme]))
}

/// Encrypts a session into a ticket as long as the one Go would send.
pub(super) fn ticket(
    ticketer: &dyn ProducesTickets,
    mut session: ServerSessionValue,
) -> Option<Vec<u8>> {
    // Go resumes sessions regardless of the server name.
    session.sni = None;
    let secret = session.master_secret.0.len();
    let curve = match session.version {
        ProtocolVersion::TLSv1_3 => 0,
        _ => 2,
    };
    // An IV and a MAC around the serialized `SessionState`.
    let size = 16 + 32 + 25 + secret + curve;
    ticketer.encrypt_sized(&session.get_encoding(), size)
}

/// Decodes the content of a ticket, which padding may follow.
pub(super) fn session(plain: &[u8]) -> Option<ServerSessionValue> {
    ServerSessionValue::read(&mut Reader::init(plain)).ok()
}

/// `crypto/tls` dynamic record sizing: payloads grow by one TCP segment at a time until 128 KiB
/// have been sent, then use the maximum.
#[derive(Debug, Default)]
pub(crate) struct Records {
    overhead: usize,
    /// `(block, trailer)` of CBC suites.
    cbc: Option<(usize, usize)>,
    records: usize,
    sent: usize,
}

impl Records {
    const SEGMENT: usize = 1208;
    const BOOST_THRESHOLD: usize = 128 * 1024;
    const MAX_PAYLOAD: usize = 16 * 1024;

    pub(crate) fn set_suite(&mut self, suite: CipherSuite) {
        const HEADER: usize = 5;
        const TAG: usize = 16;
        self.cbc = None;
        self.overhead = match u16::from(suite) {
            // The inner content type.
            0x1301..=0x1303 => HEADER + TAG + 1,
            0xcca8 | 0xcca9 => HEADER + TAG,
            0xc009 | 0xc00a | 0xc013 | 0xc014 => {
                self.cbc = Some((16, 20));
                HEADER + 16
            }
            // The explicit nonce.
            _ => HEADER + 8 + TAG,
        };
    }

    pub(crate) fn next(&mut self) -> usize {
        if self.sent >= Self::BOOST_THRESHOLD {
            return Self::MAX_PAYLOAD;
        }
        self.records += 1;
        let mut payload = Self::SEGMENT - self.overhead;
        if let Some((block, mac)) = self.cbc {
            payload = (payload & !(block - 1)) - 1 - mac;
        }
        (payload * self.records).min(Self::MAX_PAYLOAD)
    }

    pub(crate) fn wrote(&mut self, bytes: usize) {
        self.sent = self.sent.saturating_add(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_grow_by_segments() {
        let mut records = Records::default();
        records.set_suite(CipherSuite::TLS13_AES_128_GCM_SHA256);
        assert_eq!(records.next(), 1186);
        assert_eq!(records.next(), 2372);
        records.wrote(Records::BOOST_THRESHOLD);
        assert_eq!(records.next(), Records::MAX_PAYLOAD);

        let mut records = Records::default();
        records.set_suite(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA);
        assert_eq!(records.next(), 1163);
    }
}
