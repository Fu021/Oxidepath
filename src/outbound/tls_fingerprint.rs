use std::{io, path::Path, sync::Arc};

use aws_lc_rs::{
    agreement::{EphemeralPrivateKey, X25519},
    rand::SystemRandom,
};
use rand::{Rng, seq::SliceRandom};
use rustls_shaped::{
    CertificateCompressionAlgorithm, CipherSuite, ClientConfig, Error, NamedGroup, ProtocolVersion,
    SignatureScheme,
    client::{
        ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedVersions,
        ClientHelloCertificateCompressionAlgorithms, ClientHelloContext, ClientHelloCustomizer,
        ClientHelloExactExtension, ClientHelloExactExtensions, ClientHelloExtensionOrder,
        ClientHelloForcedExtensions, ClientHelloGreaseExtension, ClientHelloGreasePlan,
        ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan, ClientHelloRawExtension,
        ClientHelloRawExtensions, ClientHelloSignatureAlgorithms, ClientHelloSupportedGroups,
    },
    pki_types::ServerName,
};
use tokio::net::TcpStream;

use crate::tunnel::shaped_tls;

use super::tls;

const CHROME_CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
const CHROME_SIGNATURES: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const ECH: u16 = 0xfe0d;

#[derive(Clone, Copy, Debug)]
pub(super) enum Profile {
    Chrome,
    Chrome120,
}

impl Profile {
    pub(super) fn parse(value: &str) -> io::Result<Option<Self>> {
        match value {
            "chrome" => Ok(Some(Self::Chrome)),
            "chrome120" => Ok(Some(Self::Chrome120)),
            "firefox"
            | "firefox120"
            | "safari"
            | "safari16"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
            | "chrome_psk"
            | "chrome_psk_shuffle"
            | "chrome_padding_psk_shuffle"
            | "chrome_pq"
            | "chrome_pq_psk" => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("TLS client fingerprint {value} is not supported"),
            )),
            _ => Ok(None),
        }
    }
}

impl ClientHelloCustomizer for Profile {
    fn build_client_hello_plan(
        &self,
        _context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let alps = match self {
            Self::Chrome => 17613,
            Self::Chrome120 => 17513,
        };
        let mut shares = vec![NamedGroup::X25519];
        if matches!(self, Self::Chrome) {
            shares.insert(0, NamedGroup::X25519MLKEM768);
        }
        let mut groups = shares.clone();
        groups.extend([NamedGroup::secp256r1, NamedGroup::secp384r1]);

        let mut rng = rand::rng();
        let grease_group = grease(rng.random());
        let first_extension = grease(rng.random());
        let mut last_extension = grease(rng.random());
        if last_extension == first_extension {
            last_extension ^= 0x1010;
        }
        let mut order = [
            0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, alps, ECH, 0xff01,
        ];
        order.shuffle(&mut rng);
        let mut order = order.into_iter().chain([44]).collect::<Vec<_>>();
        let grease_plan = ClientHelloGreasePlan::new(grease_group)?
            .with_cipher_suite_position(0)
            .with_supported_group_position(0)
            .with_key_share_position(0)
            .with_extension(ClientHelloGreaseExtension::new(first_extension, 0, vec![])?)?
            .with_extension(ClientHelloGreaseExtension::new(
                last_extension,
                order.len(),
                vec![0],
            )?)?;
        if matches!(self, Self::Chrome120) {
            order.push(21);
        }

        let ciphers = CHROME_CIPHERS
            .into_iter()
            .map(CipherSuite::from)
            .collect::<Vec<_>>();
        let versions = vec![
            ProtocolVersion::from(grease(rng.random())),
            ProtocolVersion::TLSv1_3,
            ProtocolVersion::TLSv1_2,
        ];
        let signatures = CHROME_SIGNATURES
            .into_iter()
            .map(SignatureScheme::from)
            .collect::<Vec<_>>();
        let mut ech = vec![0, 0, 1, 0, 1, rng.random(), 0, 32];
        let payload_length = 144 + 32 * rng.random_range(0..4);
        let encapsulated_key = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
            .and_then(|key| key.compute_public_key())
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        ech.extend_from_slice(encapsulated_key.as_ref());
        ech.extend_from_slice(&u16::to_be_bytes(payload_length));
        let payload_start = ech.len();
        ech.resize(payload_start + usize::from(payload_length), 0);
        rng.fill(&mut ech[payload_start..]);

        let plan = ClientHelloPlan::new()
            .with_advertised_cipher_suites(ClientHelloAdvertisedCipherSuites::try_from(ciphers)?)
            .with_advertised_supported_versions(ClientHelloAdvertisedSupportedVersions::try_from(
                versions,
            )?)
            .with_supported_groups(ClientHelloSupportedGroups::try_from(groups)?)
            .with_key_share_plan(ClientHelloKeySharePlan::try_from(shares)?)
            .with_signature_algorithms(ClientHelloSignatureAlgorithms::try_from(signatures)?)
            .with_certificate_compression_algorithms(
                ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                    CertificateCompressionAlgorithm::Brotli,
                ])?,
            )
            .with_forced_extensions(
                ClientHelloForcedExtensions::new()
                    .with_renegotiation_info_empty()
                    .with_session_ticket_request()
                    .with_signed_certificate_timestamp_empty(),
            )
            .with_raw_extensions(ClientHelloRawExtensions::try_from(vec![
                ClientHelloRawExtension::new(alps, b"\x00\x03\x02h2".to_vec())?,
            ])?)
            .with_exact_extensions(ClientHelloExactExtensions::try_from(vec![
                ClientHelloExactExtension::new(ECH, ech)?,
            ])?)
            .with_grease(grease_plan)
            .with_extension_order(ClientHelloExtensionOrder::try_from(order)?);
        Ok(Some(match self {
            Self::Chrome => plan,
            Self::Chrome120 => plan.with_padding(ClientHelloPaddingPlan::boringssl(0)?),
        }))
    }
}

fn grease(seed: u8) -> u16 {
    let byte = (seed & 0xf0) | 0x0a;
    u16::from_be_bytes([byte; 2])
}

pub(super) struct Client {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl Client {
    pub(super) fn new(
        name: &str,
        directory: &Path,
        options: tls::Options<'_>,
        profile: Profile,
    ) -> io::Result<Self> {
        let name = ServerName::try_from(name.to_owned())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let check = tls::CertificateCheck::new(
            options.skip_cert_verify,
            options.name_cert_verify,
            options.fingerprint,
        )?;
        let credentials =
            tls::client_credentials(directory, options.certificate, options.private_key)?;
        let mut config = shaped_tls::client_config(check, credentials)?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.client_hello_customizer = Some(Arc::new(profile));
        Ok(Self {
            config: Arc::new(config),
            name,
        })
    }

    pub(super) async fn connect(&self, socket: TcpStream) -> io::Result<shaped_tls::Stream> {
        shaped_tls::Stream::connect(socket, Arc::clone(&self.config), self.name.clone()).await
    }
}
