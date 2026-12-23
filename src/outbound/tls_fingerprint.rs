use std::{
    io,
    path::Path,
    sync::{Arc, OnceLock},
};

use aws_lc_rs::{
    agreement::{EphemeralPrivateKey, X25519},
    rand::SystemRandom,
};
use rand::{Rng, seq::SliceRandom};
use rustls_shaped::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, Error, NamedGroup, ProtocolVersion,
    SignatureScheme,
    client::{
        ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
        ClientHelloAdvertisedSupportedVersions, ClientHelloContext, ClientHelloCustomizer,
        ClientHelloExactExtension, ClientHelloExactExtensions, ClientHelloExtensionOrder,
        ClientHelloExtensionPlan, ClientHelloForcedExtensions, ClientHelloGreaseExtension,
        ClientHelloGreasePlan, ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan,
        ClientHelloRawExtension, ClientHelloRawExtensions, ClientHelloRawKeyShare,
        ClientHelloRawKeyShares, ClientHelloSessionId, ClientHelloSignatureAlgorithms,
        ClientHelloSupportedGroups,
    },
    compress::{BROTLI_DECOMPRESSOR, CertDecompressor, DecompressionFailed, ZLIB_DECOMPRESSOR},
    pki_types::ServerName,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{shadowtls, shaped_tls},
};

use super::tls;

const CHROME_CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const ANDROID_CIPHERS: &[u16] = &[
    0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const ANDROID_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const CHROME_SIGNATURES: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const FIREFOX_CIPHERS: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const FIREFOX_SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
const SAFARI_CIPHERS: &[u16] = &[
    0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
];
const SAFARI16_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
];
const IOS_CIPHERS: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023, 0xc00a,
    0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0xc008,
    0xc012, 0x000a,
];
const SAFARI_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const SAFARI16_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const BROWSER360_CIPHERS: &[u16] = &[
    0xc00a, 0xc014, 0x0039, 0x006b, 0x0035, 0x003d, 0xc007, 0xc009, 0xc023, 0xc011, 0xc013, 0xc027,
    0x0033, 0x0067, 0x0032, 0x0005, 0x0004, 0x002f, 0x003c, 0x000a,
];
const BROWSER360_SIGNATURES: &[u16] = &[
    0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0402, 0x0202,
];
const NEXT_PROTOCOL: u16 = 13172;
const CHANNEL_ID: u16 = 30031;
/// Go `crypto/tls` defaults, in the order used when the CPU accelerates AES-GCM.
const GO_CIPHERS: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1301, 0x1302,
    0x1303,
];
const GO_CIPHERS_NO_AES: &[u16] = &[
    0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1303, 0x1301,
    0x1302,
];
const GO_TLS12_CIPHERS: usize = 10;
const GO_SIGNATURES: &[u16] = &[
    0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603,
];
const GO_CERTIFICATE_SIGNATURES: &[u16] = &[
    0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201, 0x0203,
];
/// Follows X25519MLKEM768 with SecP256r1MLKEM768 and SecP384r1MLKEM1024.
const GO_GROUPS: &[u16] = &[4587, 4589, 29, 23, 24, 25];
const NIST_GROUPS: &[u16] = &[29, 23, 24];
const P_GROUPS: &[u16] = &[23, 24, 25];
const CHROME_PQ_GROUPS: &[u16] = &[25497, 29, 23, 24];
const APPLE_GROUPS: &[u16] = &[29, 23, 24, 25];
const FIREFOX_GROUPS: &[u16] = &[29, 23, 24, 25, 256, 257];
const HYBRID: u16 = 4588;
const KYBER768_DRAFT00: u16 = 0x6399;
const ECH: u16 = 0xfe0d;
const TLS12_AND_13: &[u16] = &[0x0304, 0x0303];
const LEGACY_VERSIONS: &[u16] = &[0x0304, 0x0303, 0x0302, 0x0301];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Profile {
    Chrome,
    Chrome120,
    ChromePskShuffle,
    ChromePq,
    Firefox,
    Firefox120,
    Safari,
    Safari16,
    Ios,
    Android,
    Edge,
    Qq,
    Browser360,
    Randomized,
    UnsupportedPsk,
    /// The Go `crypto/tls` hello that mihomo sends without a client fingerprint.
    Go,
    /// The same with TLS 1.2 as the maximum version, used by ShadowTLS v1.
    GoTls12,
}

/// What mihomo logs about `client-fingerprint` each time a node dials.
#[derive(Clone, Default)]
pub(super) enum Notice {
    #[default]
    Silent,
    Specified(&'static str),
    Random(&'static str),
    Unknown(Box<str>),
}

impl Notice {
    pub(super) fn new(name: &str) -> Self {
        match (name, Profile::parse(name)) {
            ("" | "none", _) => Self::Silent,
            ("random", Ok(Some(profile))) => Self::Random(profile.client()),
            (_, Ok(Some(profile))) => Self::Specified(profile.client()),
            _ => Self::Unknown(name.into()),
        }
    }

    pub(super) fn log(&self) {
        use crate::{config::LogLevel, logging::log};

        static PICKED: std::sync::Once = std::sync::Once::new();
        match self {
            Self::Silent => {}
            Self::Specified(client) => {
                log(LogLevel::Debug, || {
                    format!("use specified fingerprint:{client}")
                });
            }
            Self::Random(client) => {
                PICKED.call_once(|| {
                    log(LogLevel::Debug, || {
                        format!("initial random HelloID:{}", client.to_ascii_lowercase())
                    });
                });
                log(LogLevel::Debug, || {
                    format!("use initial random HelloID:{client}")
                });
            }
            Self::Unknown(name) => {
                log(LogLevel::Warning, || {
                    format!("wrong clientFingerprint:{name}")
                });
            }
        }
    }
}

impl Profile {
    /// The client name in uTLS.
    pub(super) fn client(self) -> &'static str {
        match self {
            Self::Chrome
            | Self::Chrome120
            | Self::ChromePskShuffle
            | Self::ChromePq
            | Self::UnsupportedPsk => "Chrome",
            Self::Firefox | Self::Firefox120 => "Firefox",
            Self::Safari | Self::Safari16 => "Safari",
            Self::Ios => "iOS",
            Self::Android => "Android",
            Self::Edge => "Edge",
            Self::Qq => "QQBrowser",
            Self::Browser360 => "360Browser",
            Self::Randomized => "Randomized",
            Self::Go | Self::GoTls12 => "Golang",
        }
    }

    pub(super) fn parse(value: &str) -> io::Result<Option<Self>> {
        match value {
            "chrome" => Ok(Some(Self::Chrome)),
            "chrome120" => Ok(Some(Self::Chrome120)),
            "chrome_psk_shuffle" => Ok(Some(Self::ChromePskShuffle)),
            "chrome_pq" => Ok(Some(Self::ChromePq)),
            "firefox" => Ok(Some(Self::Firefox)),
            "firefox120" => Ok(Some(Self::Firefox120)),
            "safari" => Ok(Some(Self::Safari)),
            "safari16" => Ok(Some(Self::Safari16)),
            "ios" => Ok(Some(Self::Ios)),
            "android" => Ok(Some(Self::Android)),
            "edge" => Ok(Some(Self::Edge)),
            "qq" => Ok(Some(Self::Qq)),
            "360" => Ok(Some(Self::Browser360)),
            "randomized" => Ok(Some(Self::Randomized)),
            "chrome_psk" | "chrome_padding_psk_shuffle" | "chrome_pq_psk" => {
                Ok(Some(Self::UnsupportedPsk))
            }
            "random" => {
                static PROFILE: OnceLock<Profile> = OnceLock::new();
                Ok(Some(*PROFILE.get_or_init(|| {
                    // mihomo v1.19.35 no longer picks `ios`.
                    match rand::random_range(0..10) {
                        0..=5 => Self::Chrome,
                        6..=8 => Self::Safari,
                        _ => Self::Firefox,
                    }
                })))
            }
            _ => Ok(None),
        }
    }

    /// Whether the hello offers TLS 1.2 at most and has no `supported_versions` extension.
    pub(super) fn tls12_only(self) -> bool {
        self.definition().tls12_only
    }

    fn definition(self) -> Definition<'static> {
        match self {
            Self::Chrome | Self::Chrome120 | Self::ChromePskShuffle | Self::ChromePq => {
                Definition {
                    ciphers: &CHROME_CIPHERS,
                    signatures: &CHROME_SIGNATURES,
                    groups: if matches!(self, Self::ChromePq) {
                        CHROME_PQ_GROUPS
                    } else {
                        NIST_GROUPS
                    },
                    order: match self {
                        Self::Chrome => &[
                            0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, ECH, 0xff01,
                        ],
                        Self::Chrome120 => &[
                            0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17513, ECH, 0xff01,
                        ],
                        _ => &[
                            0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17513, 0xff01,
                        ],
                    },
                    decompressors: &[BROTLI_DECOMPRESSOR],
                    hybrid_share: matches!(self, Self::Chrome),
                    p256_share: false,
                    raw_key_share: matches!(self, Self::ChromePq)
                        .then_some((KYBER768_DRAFT00, 1216)),
                    shuffle: true,
                    grease: true,
                    padding: matches!(self, Self::Chrome120 | Self::ChromePskShuffle),
                    tls12_only: false,
                    alpn: true,
                    versions: TLS12_AND_13,
                }
            }
            Self::Android => Definition {
                ciphers: ANDROID_CIPHERS,
                signatures: ANDROID_SIGNATURES,
                groups: NIST_GROUPS,
                order: &[0, 23, 0xff01, 10, 11, 5, 13],
                decompressors: &[],
                hybrid_share: false,
                p256_share: false,
                raw_key_share: None,
                shuffle: false,
                grease: false,
                padding: false,
                tls12_only: true,
                alpn: false,
                versions: &[],
            },
            Self::Browser360 => Definition {
                ciphers: BROWSER360_CIPHERS,
                signatures: BROWSER360_SIGNATURES,
                groups: P_GROUPS,
                order: &[0, 0xff01, 10, 11, 35, NEXT_PROTOCOL, 16, CHANNEL_ID, 5, 13],
                decompressors: &[],
                hybrid_share: false,
                p256_share: false,
                raw_key_share: None,
                shuffle: false,
                grease: false,
                padding: false,
                tls12_only: true,
                alpn: true,
                versions: &[],
            },
            Self::Go | Self::GoTls12 => {
                let ciphers = if aes_gcm_accelerated() {
                    GO_CIPHERS
                } else {
                    GO_CIPHERS_NO_AES
                };
                let tls12_only = matches!(self, Self::GoTls12);
                Definition {
                    ciphers: if tls12_only {
                        &ciphers[..GO_TLS12_CIPHERS]
                    } else {
                        ciphers
                    },
                    signatures: GO_SIGNATURES,
                    groups: if tls12_only { APPLE_GROUPS } else { GO_GROUPS },
                    order: &[0, 11, 0xff01, 23, 18, 5, 10, 13, 50, 16, 43, 51],
                    decompressors: &[],
                    hybrid_share: !tls12_only,
                    p256_share: false,
                    raw_key_share: None,
                    shuffle: false,
                    grease: false,
                    padding: false,
                    tls12_only,
                    alpn: false,
                    versions: TLS12_AND_13,
                }
            }
            Self::Randomized => randomized_definition(),
            Self::UnsupportedPsk => Definition {
                ciphers: &CHROME_CIPHERS,
                signatures: &CHROME_SIGNATURES,
                groups: NIST_GROUPS,
                order: &[
                    0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17513, 0xff01,
                ],
                decompressors: &[BROTLI_DECOMPRESSOR],
                hybrid_share: false,
                p256_share: false,
                raw_key_share: None,
                shuffle: false,
                grease: true,
                padding: false,
                tls12_only: false,
                alpn: true,
                versions: TLS12_AND_13,
            },
            Self::Firefox | Self::Firefox120 => Definition {
                ciphers: FIREFOX_CIPHERS,
                signatures: FIREFOX_SIGNATURES,
                groups: FIREFOX_GROUPS,
                order: if matches!(self, Self::Firefox) {
                    &[
                        0, 23, 0xff01, 10, 11, 16, 5, 34, 18, 51, 43, 13, 28, 27, ECH,
                    ]
                } else {
                    &[
                        0, 23, 0xff01, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, ECH,
                    ]
                },
                decompressors: if matches!(self, Self::Firefox) {
                    &[ZLIB_DECOMPRESSOR, BROTLI_DECOMPRESSOR, &ZstdDecompressor]
                } else {
                    &[]
                },
                hybrid_share: matches!(self, Self::Firefox),
                p256_share: true,
                raw_key_share: None,
                shuffle: false,
                grease: false,
                padding: false,
                tls12_only: false,
                alpn: true,
                versions: TLS12_AND_13,
            },
            Self::Safari | Self::Safari16 | Self::Ios => Definition {
                ciphers: match self {
                    Self::Safari => SAFARI_CIPHERS,
                    Self::Safari16 => SAFARI16_CIPHERS,
                    _ => IOS_CIPHERS,
                },
                signatures: if matches!(self, Self::Safari) {
                    SAFARI_SIGNATURES
                } else {
                    SAFARI16_SIGNATURES
                },
                groups: APPLE_GROUPS,
                order: if matches!(self, Self::Ios) {
                    &[0, 23, 0xff01, 10, 11, 16, 5, 13, 18, 51, 45, 43]
                } else {
                    &[0, 23, 0xff01, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27]
                },
                decompressors: if matches!(self, Self::Ios) {
                    &[]
                } else {
                    &[ZLIB_DECOMPRESSOR]
                },
                hybrid_share: matches!(self, Self::Safari),
                p256_share: false,
                raw_key_share: None,
                shuffle: false,
                grease: true,
                padding: !matches!(self, Self::Safari),
                tls12_only: false,
                alpn: true,
                versions: if matches!(self, Self::Safari) {
                    TLS12_AND_13
                } else {
                    LEGACY_VERSIONS
                },
            },
            Self::Edge | Self::Qq => Definition {
                ciphers: &CHROME_CIPHERS,
                signatures: &CHROME_SIGNATURES,
                groups: NIST_GROUPS,
                order: if matches!(self, Self::Edge) {
                    &[0, 23, 0xff01, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27]
                } else {
                    &[
                        0, 23, 0xff01, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17513,
                    ]
                },
                decompressors: &[BROTLI_DECOMPRESSOR],
                hybrid_share: false,
                p256_share: false,
                raw_key_share: None,
                shuffle: false,
                grease: true,
                padding: true,
                tls12_only: false,
                alpn: true,
                versions: LEGACY_VERSIONS,
            },
        }
    }
}

/// Go's `hasAESGCMHardwareSupport`, which decides whether AES-GCM precedes ChaCha20.
fn aes_gcm_accelerated() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3");
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    false
}

struct RandomizedSpec {
    ciphers: Vec<u16>,
    signatures: Vec<u16>,
    order: Vec<u16>,
    hybrid_share: bool,
    p256_share: bool,
    padding: bool,
    versions: &'static [u16],
}

fn randomized_definition() -> Definition<'static> {
    static SPEC: OnceLock<RandomizedSpec> = OnceLock::new();
    let spec = SPEC.get_or_init(|| {
        let mut rng = rand::rng();
        let mut tls12 = vec![
            0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f,
            0x0035, 0xc009, 0xc00a, 0xc023, 0xc024, 0x003c, 0x003d,
        ];
        tls12.shuffle(&mut rng);
        let keep = rng.random_range(12..=tls12.len());
        tls12.truncate(keep);
        let mut ciphers = vec![0x1301, 0x1302, 0x1303];
        ciphers.extend(tls12);

        let mut signatures = FIREFOX_SIGNATURES.to_vec();
        signatures.shuffle(&mut rng);

        let mut order = vec![0, 5, 10, 11, 13, 16, 23, 35, 43, 45, 51, 0xff01];
        if rng.random_bool(0.5) {
            order.push(18);
        }
        if rng.random_bool(0.5) {
            order.push(17513);
        }
        order.shuffle(&mut rng);

        // mihomo v1.19.35 sets `CurveIDs_Append_X25519` and `KeyShare_Append_RandomGroups`
        // to 1: X25519MLKEM768, X25519 and P-256 key shares in every randomized hello.
        let hybrid_share = true;
        let p256_share = true;
        let padding = rng.random_bool(0.5);
        let versions = if rng.random_bool(0.5) {
            TLS12_AND_13
        } else {
            LEGACY_VERSIONS
        };
        RandomizedSpec {
            ciphers,
            signatures,
            order,
            hybrid_share,
            p256_share,
            padding,
            versions,
        }
    });
    Definition {
        ciphers: &spec.ciphers,
        signatures: &spec.signatures,
        groups: NIST_GROUPS,
        order: &spec.order,
        decompressors: &[],
        hybrid_share: spec.hybrid_share,
        p256_share: spec.p256_share,
        raw_key_share: None,
        shuffle: false,
        grease: false,
        padding: spec.padding,
        tls12_only: false,
        alpn: true,
        versions: spec.versions,
    }
}

struct Definition<'a> {
    ciphers: &'static [u16],
    signatures: &'static [u16],
    groups: &'static [u16],
    order: &'a [u16],
    decompressors: &'static [&'static dyn CertDecompressor],
    hybrid_share: bool,
    p256_share: bool,
    raw_key_share: Option<(u16, usize)>,
    shuffle: bool,
    grease: bool,
    padding: bool,
    tls12_only: bool,
    alpn: bool,
    versions: &'static [u16],
}

#[derive(Debug)]
pub(super) struct ClientHello {
    pub profile: Profile,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Mode {
    Tls,
    Ech,
    ShadowTlsV2,
    ShadowTlsV3,
    Reality {
        hybrid: bool,
    },
    /// 与 `Tls` 相同，另按自定义的 ALPN 去掉 ALPS。
    Jls,
}

impl ClientHelloCustomizer for ClientHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        if self.profile == Profile::UnsupportedPsk {
            return Err(Error::General(
                "tls: empty psk detected; remove the psk extension for this connection or set OmitEmptyPsk to true to conceal it in utls".into(),
            ));
        }
        let mut definition: Definition<'_> = self.profile.definition();
        let order;
        if self.mode == Mode::Jls {
            let offers = |name: &[u8]| context.alpn_protocols.iter().any(|item| item == name);
            order = definition
                .order
                .iter()
                .copied()
                .filter(|extension| match extension {
                    16 => !context.alpn_protocols.is_empty(),
                    17513 | 17613 => offers(b"h2"),
                    _ => true,
                })
                .collect::<Vec<_>>();
            definition.order = &order;
        }
        let ech = self.mode == Mode::Ech;
        let shadow_v3 = self.mode == Mode::ShadowTlsV3;
        // Since mihomo v1.19.35 ShadowTLS v2 keeps X25519MLKEM768.
        let allow_pq = self.mode != (Mode::Reality { hybrid: false });
        let hybrid = definition.hybrid_share && allow_pq;
        let raw_key_share = definition.raw_key_share.filter(|_| !ech && allow_pq);

        let mut rng = rand::rng();
        let ciphers = definition
            .ciphers
            .iter()
            .copied()
            .map(CipherSuite::from)
            .collect::<Vec<_>>();
        let group_marker = grease(rng.random());
        let groups = (definition.grease && !ech)
            .then_some(group_marker)
            .into_iter()
            .chain(hybrid.then_some(HYBRID))
            .chain(definition.groups.iter().copied())
            .map(NamedGroup::from)
            .collect::<Vec<_>>();
        let mut forced = ClientHelloForcedExtensions::new().with_renegotiation_info_empty();
        if definition.order.contains(&35) {
            forced = forced.with_session_ticket_request();
        }
        if shadow_v3 || definition.order.contains(&18) {
            forced = forced.with_signed_certificate_timestamp_empty();
        }
        let raw = definition
            .order
            .iter()
            .filter(|_| !shadow_v3)
            .filter_map(|extension| {
                let data: &[u8] = match extension {
                    28 => b"\x40\x01",
                    &NEXT_PROTOCOL | &CHANNEL_ID => b"",
                    34 => b"\x00\x08\x04\x03\x05\x03\x06\x03\x02\x03",
                    17513 | 17613 => b"\x00\x03\x02h2",
                    _ => return None,
                };
                Some(ClientHelloRawExtension::new(*extension, data.to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut plan = ClientHelloPlan::new()
            .with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(ciphers)?)
            .with_forced_extensions(forced);
        if definition.tls12_only {
            let mut session_id = vec![0u8; 32];
            rng.fill(session_id.as_mut_slice());
            plan = plan.with_session_id(ClientHelloSessionId::try_from(session_id)?);
        } else {
            let mut shares = vec![NamedGroup::X25519];
            if hybrid {
                shares.insert(0, NamedGroup::X25519MLKEM768);
            }
            if definition.p256_share {
                shares.push(NamedGroup::secp256r1);
            }
            plan = plan.with_key_share_plan(ClientHelloKeySharePlan::try_from(shares)?);
            if let Some((group, length)) = raw_key_share {
                let mut payload = vec![0u8; length];
                rng.fill(payload.as_mut_slice());
                let raw_share =
                    ClientHelloRawKeyShare::new_at(0, NamedGroup::from(group), payload)?;
                plan =
                    plan.with_raw_key_shares(ClientHelloRawKeyShares::try_from(vec![raw_share])?);
            }
        }
        if ech {
            let selectable = &context.crypto_provider.kx_groups;
            let groups = groups
                .into_iter()
                .filter(|group| {
                    selectable
                        .iter()
                        .any(|candidate| candidate.name() == *group)
                })
                .collect::<Vec<_>>();
            let verifiable = context
                .crypto_provider
                .signature_verification_algorithms
                .supported_schemes();
            let signatures = definition
                .signatures
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .filter(|scheme| verifiable.contains(scheme))
                .collect::<Vec<_>>();
            plan = plan
                .with_supported_groups(ClientHelloSupportedGroups::try_from(groups)?)
                .with_signature_algorithms(ClientHelloSignatureAlgorithms::try_from(signatures)?);
        } else {
            let mut exact = vec![signature_extension(13, definition.signatures)?];
            if shadow_v3 {
                exact.push(signature_extension(
                    50,
                    &[
                        0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503,
                        0x0603, 0x0201, 0x0203,
                    ],
                )?);
            } else if definition.order.contains(&50) {
                exact.push(signature_extension(50, GO_CERTIFICATE_SIGNATURES)?);
            } else if definition.order.contains(&ECH) {
                let (aead, length) = if definition.shuffle {
                    (1, 144 + 32 * rng.random_range(0..4))
                } else {
                    ([1, 3][rng.random_range(0..2)], 239)
                };
                exact.push(ClientHelloExactExtension::new(
                    ECH,
                    grease_ech(&mut rng, aead, length)?,
                )?);
            }
            if !definition.tls12_only {
                let versions = definition
                    .grease
                    .then(|| grease(rng.random()))
                    .into_iter()
                    .chain(definition.versions.iter().copied())
                    .map(ProtocolVersion::from)
                    .collect::<Vec<_>>();
                plan = plan.with_advertised_supported_versions(
                    ClientHelloAdvertisedSupportedVersions::try_from(versions)?,
                );
            }
            plan = plan
                .with_advertised_supported_groups(ClientHelloAdvertisedSupportedGroups::try_from(
                    groups,
                )?)
                .with_exact_extensions(ClientHelloExactExtensions::try_from(exact)?);
        }
        if !raw.is_empty() {
            plan = plan.with_raw_extensions(ClientHelloRawExtensions::try_from(raw)?);
        }
        let omitted = [
            (45, !definition.tls12_only),
            // Go names TLS 1.2 in `supported_versions`, unlike the browsers that predate TLS 1.3.
            (
                43,
                definition.tls12_only && !matches!(self.mode, Mode::Reality { .. }),
            ),
            (23, true),
        ]
        .into_iter()
        .filter(|(extension, applies)| *applies && !definition.order.contains(extension))
        .map(|(extension, _)| extension)
        .collect::<Vec<u16>>();
        if !omitted.is_empty() {
            plan = plan.with_extensions(ClientHelloExtensionPlan::try_from(omitted)?);
        }
        let mut order = if shadow_v3 {
            let mut order = vec![0, 11, 35, 0xff01, 23, 18, 5, 10, 13, 50, 16, 43, 51, 45];
            order.retain(|extension| {
                !matches!(extension, 35 | 45) || definition.order.contains(extension)
            });
            order
        } else {
            definition.order.to_vec()
        };
        if definition.shuffle && !shadow_v3 {
            order.shuffle(&mut rng);
        }
        order.push(44);
        if definition.grease {
            let mut grease_plan = ClientHelloGreasePlan::new(group_marker)?
                .with_cipher_suite_position(0)
                .with_key_share_position(0);
            if !shadow_v3 {
                let first_extension = grease(rng.random());
                let mut last_extension = grease(rng.random());
                if last_extension == first_extension {
                    last_extension ^= 0x1010;
                }
                grease_plan = grease_plan
                    .with_extension(ClientHelloGreaseExtension::new(first_extension, 0, vec![])?)?
                    .with_extension(ClientHelloGreaseExtension::new(
                        last_extension,
                        order.len(),
                        vec![0],
                    )?)?;
            }
            if ech {
                grease_plan = grease_plan
                    .with_supported_group_position(0)
                    .with_supported_version_position(0);
            }
            plan = plan.with_grease(grease_plan);
        }
        if definition.padding
            && matches!(
                self.mode,
                Mode::Tls | Mode::ShadowTlsV2 | Mode::Reality { .. } | Mode::Jls
            )
        {
            order.push(21);
            plan = plan.with_padding(ClientHelloPaddingPlan::boringssl(0)?);
        }
        Ok(Some(plan.with_extension_order(
            ClientHelloExtensionOrder::try_from(order)?,
        )))
    }
}

fn signature_extension(
    extension: u16,
    signatures: &[u16],
) -> Result<ClientHelloExactExtension, Error> {
    let length = (signatures.len() * 2) as u16;
    let data = length
        .to_be_bytes()
        .into_iter()
        .chain(signatures.iter().flat_map(|code| code.to_be_bytes()))
        .collect();
    ClientHelloExactExtension::new(extension, data)
}

fn grease_ech(rng: &mut impl Rng, aead: u8, payload_length: u16) -> Result<Vec<u8>, Error> {
    let encapsulated_key = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .and_then(|key| key.compute_public_key())
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    let mut ech = vec![0, 0, 1, 0, aead, rng.random(), 0, 32];
    ech.extend_from_slice(encapsulated_key.as_ref());
    ech.extend_from_slice(&payload_length.to_be_bytes());
    let payload_start = ech.len();
    ech.resize(payload_start + usize::from(payload_length), 0);
    rng.fill(&mut ech[payload_start..]);
    Ok(ech)
}

fn grease(seed: u8) -> u16 {
    let byte = (seed & 0xf0) | 0x0a;
    u16::from_be_bytes([byte; 2])
}

#[derive(Debug)]
struct ZstdDecompressor;

impl CertDecompressor for ZstdDecompressor {
    fn decompress(&self, input: &[u8], output: &mut [u8]) -> Result<(), DecompressionFailed> {
        let length = zstd::bulk::decompress_to_buffer(input, &mut *output)
            .map_err(|_| DecompressionFailed)?;
        if length == output.len() {
            Ok(())
        } else {
            Err(DecompressionFailed)
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

pub(super) struct Client {
    transport: Transport,
    /// An invalid DNS name loads, as in the reference, and fails each dial.
    name: Result<ServerName<'static>, String>,
    pin: tls::PinGate,
}

enum Transport {
    Tls(Arc<ClientConfig>),
    Ech {
        settings: shaped_tls::ClientSettings,
        profile: Profile,
        source: tls::EchSource,
        http1_only: bool,
    },
}

impl Client {
    pub(super) fn with_pin(mut self, pin: tls::PinGate) -> Self {
        self.pin = pin;
        self
    }

    pub(super) fn new(
        name: &str,
        directory: &Path,
        options: tls::Options<'_>,
        profile: Profile,
        ech: Option<tls::EchSource>,
        http1_only: bool,
    ) -> io::Result<Self> {
        let name = ServerName::try_from(name.to_owned()).map_err(|error| error.to_string());
        let pin = tls::PinGate::new(options.fingerprint);
        let settings = client_settings(directory, &options)?;
        let transport = match ech {
            Some(source) => Transport::Ech {
                settings,
                profile,
                source,
                http1_only,
            },
            None => Transport::Tls(Self::config(&settings, profile, None, http1_only)?),
        };
        Ok(Self {
            transport,
            name,
            pin,
        })
    }

    fn config(
        settings: &shaped_tls::ClientSettings,
        profile: Profile,
        ech: Option<&[u8]>,
        http1_only: bool,
    ) -> io::Result<Arc<ClientConfig>> {
        let mut config = if profile.tls12_only() && ech.is_none() {
            settings.config_tls12()?
        } else {
            settings.config(ech)?
        };
        let mode = if ech.is_some() { Mode::Ech } else { Mode::Tls };
        configure(&mut config, profile, mode);
        if http1_only {
            if ech.is_some() {
                config.ech_outer_alpn_protocols = std::mem::take(&mut config.alpn_protocols);
            }
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        Ok(Arc::new(config))
    }

    pub(super) async fn connect_stream<Io>(
        &self,
        socket: Io,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<shaped_tls::Stream<Io>>
    where
        Io: AsyncRead + AsyncWrite + Unpin,
    {
        self.pin.check()?;
        let name = self
            .name
            .clone()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let tls = match &self.transport {
            Transport::Tls(config) => Arc::clone(config),
            Transport::Ech {
                settings,
                profile,
                source,
                http1_only,
            } => {
                let bytes = source.config_bytes(config, resolver).await?;
                if !profile.definition().order.contains(&ECH) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "TLS client fingerprint cannot negotiate ECH",
                    ));
                }
                Self::config(settings, *profile, Some(&bytes), *http1_only)?
            }
        };
        shaped_tls::Stream::connect(socket, tls, name).await
    }
}

/// The configuration mihomo uses for a connection without a client fingerprint.
pub(super) fn go_config(
    directory: &Path,
    options: &tls::Options<'_>,
    profile: Profile,
) -> io::Result<Arc<ClientConfig>> {
    let mut settings = client_settings(directory, options)?;
    settings.accept_secp256r1_mlkem768();
    let mut config = if profile == Profile::GoTls12 {
        settings.config_tls12()?
    } else {
        settings.config(None)?
    };
    configure(&mut config, profile, Mode::Tls);
    config.alpn_protocols = options
        .alpn
        .unwrap_or_default()
        .iter()
        .map(|protocol| protocol.as_bytes().to_vec())
        .collect();
    Ok(Arc::new(config))
}

/// JLS 客户端的配置。证书校验由 JLS 替换，这里只决定 ClientHello。
pub(super) fn jls_config(
    profile: Option<Profile>,
    alpn: Option<&[String]>,
) -> io::Result<ClientConfig> {
    let check = tls::CertificateCheck::new(false, "", "")?;
    let mut settings = shaped_tls::ClientSettings::new(check, None);
    if profile.is_none() {
        settings.accept_secp256r1_mlkem768();
    }
    let mut config = settings.config(None)?;
    configure(&mut config, profile.unwrap_or(Profile::Go), Mode::Jls);
    let protocols = |list: &[String]| list.iter().map(|name| name.as_bytes().to_vec()).collect();
    match alpn {
        Some(alpn) => config.alpn_protocols = protocols(alpn),
        None if profile.is_none() => {
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        None => {}
    }
    Ok(config)
}

pub(super) struct ShadowV2Client {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    pin: tls::PinGate,
}

impl ShadowV2Client {
    pub(super) fn with_pin(mut self, pin: tls::PinGate) -> Self {
        self.pin = pin;
        self
    }

    pub(super) fn new(
        name: &str,
        directory: &Path,
        options: tls::Options<'_>,
        profile: Profile,
    ) -> io::Result<Self> {
        let name = ServerName::try_from(name.to_owned())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let settings = client_settings(directory, &options)?;
        let mut config = if profile.tls12_only() {
            settings.config_tls12()?
        } else {
            settings.config(None)?
        };
        configure(&mut config, profile, Mode::ShadowTlsV2);
        if let Some([protocol]) = options.alpn
            && protocol == "http/1.1"
        {
            config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
        }
        Ok(Self {
            config: Arc::new(config),
            name,
            pin: tls::PinGate::new(options.fingerprint),
        })
    }

    pub(super) async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: shadowtls::V2Handshake<Io>,
    ) -> io::Result<shadowtls::V2Stream<Io>> {
        self.pin.check()?;
        let stream =
            shaped_tls::Stream::connect(stream, Arc::clone(&self.config), self.name.clone())
                .await?;
        let (handshake, tls) = stream.into_inner();
        handshake.into_stream(tls)
    }
}

fn client_settings(
    directory: &Path,
    options: &tls::Options<'_>,
) -> io::Result<shaped_tls::ClientSettings> {
    let check = tls::CertificateCheck::new(
        options.skip_cert_verify,
        options.name_cert_verify,
        options.fingerprint,
    )?;
    let credentials = tls::client_credentials(directory, options.certificate, options.private_key)?;
    Ok(shaped_tls::ClientSettings::new(check, credentials))
}

pub(super) fn configure(config: &mut ClientConfig, profile: Profile, mode: Mode) {
    let definition = profile.definition();
    config.alpn_protocols = if profile == Profile::Browser360 {
        [&b"spdy/2"[..], b"spdy/3", b"spdy/3.1", b"http/1.1"]
            .map(<[u8]>::to_vec)
            .into()
    } else if definition.alpn {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        Vec::new()
    };
    if mode != Mode::ShadowTlsV3 {
        config.cert_decompressors = definition.decompressors.to_vec();
    }
    config.client_hello_customizer = Some(Arc::new(ClientHello { profile, mode }));
}
