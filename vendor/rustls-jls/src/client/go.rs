//! The ClientHello of Go's `crypto/tls`, which QUIC clients send as quic-go does.
//!
//! An Initial packet is readable by anyone on the path, so the hello should not set this client
//! apart. Algorithms that only Go implements are advertised all the same.

use alloc::vec::Vec;

use crate::crypto::SupportedKxGroup;
use crate::enums::CipherSuite;
use crate::msgs::enums::{ExtensionType, NamedGroup};

/// Every extension that Go sends, in its order. ECH and pre-shared keys follow the same rules.
pub(crate) const EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::ServerName,
    ExtensionType::ECPointFormats,
    ExtensionType::SessionTicket,
    ExtensionType::RenegotiationInfo,
    ExtensionType::ExtendedMasterSecret,
    ExtensionType::SCT,
    ExtensionType::EarlyData,
    ExtensionType::TransportParameters,
    ExtensionType::EncryptedClientHello,
    ExtensionType::StatusRequest,
    ExtensionType::EllipticCurves,
    ExtensionType::SignatureAlgorithms,
    ExtensionType::SignatureAlgorithmsCert,
    ExtensionType::ALProtocolNegotiation,
    ExtensionType::SupportedVersions,
    ExtensionType::Cookie,
    ExtensionType::KeyShare,
    ExtensionType::PSKKeyExchangeModes,
    ExtensionType::EncryptedClientHelloOuterExtensions,
    ExtensionType::PreSharedKey,
];

/// Whether the content is the same in every hello.
pub(crate) fn is_constant(extension: ExtensionType) -> bool {
    constant(extension).is_some()
}

fn constant(extension: ExtensionType) -> Option<&'static [u8]> {
    Some(match extension {
        ExtensionType::RenegotiationInfo => &[0],
        ExtensionType::EllipticCurves => {
            b"\x00\x0e\x11\xec\x11\xeb\x11\xed\x00\x1d\x00\x17\x00\x18\x00\x19"
        }
        ExtensionType::SignatureAlgorithms => {
            b"\x00\x0e\x08\x04\x04\x03\x08\x07\x08\x05\x08\x06\x05\x03\x06\x03"
        }
        ExtensionType::SCT => &[],
        ExtensionType::SignatureAlgorithmsCert => {
            b"\x00\x18\x08\x04\x04\x03\x08\x07\x08\x05\x08\x06\x04\x01\x05\x01\x06\x01\x05\x03\x06\x03\x02\x01\x02\x03"
        }
        _ => return None,
    })
}

/// Writes an extension with constant content, or returns `false`.
pub(crate) fn encode(extension: ExtensionType, output: &mut Vec<u8>) -> bool {
    let Some(content) = constant(extension) else {
        return false;
    };
    output.extend_from_slice(&u16::from(extension).to_be_bytes());
    output.extend_from_slice(&(content.len() as u16).to_be_bytes());
    output.extend_from_slice(content);
    true
}

/// ChaCha20 comes last if this machine accelerates AES-GCM and first otherwise.
pub(crate) fn sort_suites(suites: &mut [CipherSuite]) {
    let aes = aes_gcm_accelerated();
    suites.sort_by_key(|suite| match u16::from(*suite) {
        0x1301 => 1,
        0x1302 => 2,
        0x1303 if !aes => 0,
        _ => 3,
    });
}

fn aes_gcm_accelerated() -> bool {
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

/// Go sends key shares for its first group, a hybrid, and that group's classical half.
pub(crate) fn first_group(
    groups: &[&'static dyn SupportedKxGroup],
) -> Option<&'static dyn SupportedKxGroup> {
    groups
        .iter()
        .copied()
        .find(|group| group.name() == NamedGroup::X25519MLKEM768)
}
