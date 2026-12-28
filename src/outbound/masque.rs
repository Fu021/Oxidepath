//! MASQUE HTTP/3 L4 proxying and CONNECT-IP over HTTP/2 or HTTP/3.
mod ip;

use super::ip_session::Association;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::future::BoxFuture;
use quinn::{Connection, Endpoint, TokioRuntime, crypto::rustls::QuicClientConfig};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use serde::Deserialize;
use tokio::{sync::Mutex, time::timeout};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
    },
    pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, ServerName, UnixTime},
    server::ParsedCertificate,
    version::{TLS12, TLS13},
};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, check_dialer_cycle, quic, statistics::make_id, tuic},
};

use super::{
    Dialing, HealthHistory,
    datagram::quic_socket,
    group::invalid,
    http3_connect as h3,
    ip_dns::{RemoteDns, Stack, Tunnel, dial_order, query_families},
    scalar::Scalar,
    wireguard::StackOptions,
};

const L4_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
const CONNECT_IP_SNI: &str = "consumer-masque.cloudflareclient.com";

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct MasqueOptions {
    name: String,
    server: String,
    port: Option<Scalar>,
    private_key: String,
    public_key: String,
    sni: String,
    network: String,
    ip: String,
    ipv6: String,
    uri: String,
    mtu: i64,
    udp: bool,
    remote_dns_resolve: bool,
    dns: Vec<String>,
    skip_cert_verify: bool,
    handshake_timeout: i64,
    congestion_controller: String,
    cwnd: i64,
    bbr_profile: String,
    #[serde(deserialize_with = "super::scalar::default_on_null")]
    ip_stack: StackOptions,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Masque {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    pub udp: bool,
    server_name: String,
    transport: Transport,
}

enum Transport {
    L4(L4),
    ConnectIp(Box<ip::Client>),
}

struct L4 {
    quic_config: quinn::ClientConfig,
    session: Mutex<Option<Arc<Session>>>,
    remote_dns: Option<Arc<RemoteDns>>,
}

/// mihomo sends L4 tunnel DNS through the node itself, so TCP-based
/// nameservers are reached with CONNECT streams.
struct L4Dns(Arc<Session>);

impl Tunnel for L4Dns {
    fn dns_stack(&self, _address: IpAddr) -> Option<&Stack> {
        None
    }

    fn reaches(&self, _address: IpAddr) -> bool {
        true
    }

    fn dns_stream(
        &self,
        address: SocketAddr,
    ) -> Option<BoxFuture<'_, io::Result<BoxedProxyStream>>> {
        Some(Box::pin(async move {
            Ok(Box::new(open_l4(&self.0, address).await?) as BoxedProxyStream)
        }))
    }
}

async fn open_l4(session: &Arc<Session>, target: SocketAddr) -> io::Result<h3::Tunnel> {
    let (send, mut receive) = h3::connect(
        &session.connection,
        &target.to_string(),
        &[
            ("accept-encoding", b"gzip"),
            ("user-agent", b"quic-go HTTP/3"),
        ],
    )
    .await?;
    let status = h3::read_response(&mut receive).await?;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "CONNECT rejected with status {status}"
        )));
    }
    let session: Arc<dyn Send + Sync> = session.clone();
    Ok(h3::Tunnel::new(send, receive, true, Some(session)))
}

struct Session {
    _endpoint: Endpoint,
    connection: Connection,
    _control: quinn::SendStream,
    driver: tokio::task::JoinHandle<()>,
    remote: IpAddr,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(0u32.into(), b"client closed");
    }
}

impl Masque {
    pub fn new(mut options: MasqueOptions) -> io::Result<Self> {
        if options.handshake_timeout < 0 {
            return Err(invalid("masque handshake timeout must be non-negative"));
        }
        if !options.ip_stack.valid_mode() || !options.ip_stack.valid_congestion() {
            return Err(invalid("invalid MASQUE IP stack configuration"));
        }
        let h2 = options.network == "h2";
        let l4 = options.network == "h3-l4proxy";
        let port = options
            .port
            .take()
            .and_then(Scalar::integer)
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| invalid("invalid or missing port"))?;
        let mut tls = tls_config(
            &options.private_key,
            &options.public_key,
            options.skip_cert_verify,
            h2,
        )?;
        tls.alpn_protocols = vec![if h2 { b"h2".to_vec() } else { b"h3".to_vec() }];
        let transport = if l4 {
            Transport::L4(L4 {
                quic_config: quic_config(tls, &options)?,
                session: Mutex::default(),
                remote_dns: (options.remote_dns_resolve && !options.dns.is_empty())
                    .then(|| RemoteDns::new(&options.dns).map(Arc::new))
                    .transpose()?,
            })
        } else {
            Transport::ConnectIp(Box::new(ip::Client::new(&options, tls, h2)?))
        };

        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port,
            },
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            udp: options.udp && !l4,
            server_name: if options.sni.is_empty() {
                if l4 {
                    L4_SNI.into()
                } else {
                    CONNECT_IP_SNI.into()
                }
            } else {
                options.sni
            },
            transport,
        })
    }

    async fn dial_l4(
        &self,
        l4: &L4,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Arc<Session>> {
        let mut shared = l4.session.lock().await;
        if let Some(session) = &*shared
            && session.connection.close_reason().is_none()
        {
            return Ok(Arc::clone(session));
        }
        let (endpoint, connection, remote) =
            self.dial_quic(&l4.quic_config, config, resolver).await?;
        let (control, driver) = h3::start(&connection).await?;
        let session = Arc::new(Session {
            _endpoint: endpoint,
            connection,
            _control: control,
            driver,
            remote,
        });
        *shared = Some(Arc::clone(&session));
        Ok(session)
    }

    async fn dial_quic(
        &self,
        quic: &quinn::ClientConfig,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Endpoint, Connection, IpAddr)> {
        let mut addresses = config
            .lookup_proxy(
                &self.server.host,
                self.server.port,
                resolver.map(Arc::as_ref),
            )
            .await?;
        self.dialing.order_addresses(&mut addresses);
        let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for address in addresses {
            let attempt = async {
                let mut endpoint_config = quic::endpoint_config(self.dialing.socket_options());
                endpoint_config
                    .cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(20)));
                let runtime = Arc::new(TokioRuntime);
                let endpoint = if let Some(socket) =
                    quic_socket(address, &self.id, &self.dialer_proxy, config, resolver).await?
                {
                    Endpoint::new_with_abstract_socket(endpoint_config, None, socket, runtime)?
                } else {
                    let socket = quic::udp_socket_with(address, self.dialing.socket_options())?;
                    Endpoint::new(endpoint_config, None, socket, runtime)?
                };
                let (endpoint, connection) =
                    quic::connect_endpoint(endpoint, quic, address, &self.server_name).await?;
                Ok::<_, io::Error>((endpoint, connection, address.ip().to_canonical()))
            };
            match attempt.await {
                Ok(connection) => return Ok(connection),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let connect = async {
            match &self.transport {
                Transport::L4(l4) => self.connect_l4(l4, target, config, resolver).await,
                Transport::ConnectIp(ip) => ip.connect(self, target, config, resolver).await,
            }
        };
        timeout(Duration::from_secs(10), connect).await?
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        check_dialer_cycle(&self.id)?;
        match &self.transport {
            Transport::ConnectIp(ip) => ip.associate(self, config, resolver).await,
            Transport::L4(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    async fn connect_l4(
        &self,
        l4: &L4,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (session, mut targets) = match &l4.remote_dns {
            Some(dns) => {
                let session = self.dial_l4(l4, config, resolver).await?;
                let tunnel = Arc::new(L4Dns(Arc::clone(&session)));
                let families = query_families(&self.dialing, config);
                let targets = dns
                    .resolve(target, &tunnel, families, config, resolver)
                    .await?;
                (session, targets)
            }
            None => {
                let targets = config
                    .lookup(&target.host, target.port, resolver.map(Arc::as_ref))
                    .await?;
                (self.dial_l4(l4, config, resolver).await?, targets)
            }
        };
        dial_order(
            &mut targets,
            target,
            &self.dialing,
            config,
            l4.remote_dns.is_some(),
        );
        let remote = session.remote;
        let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
        for target in targets {
            match open_l4(&session, target).await {
                Ok(stream) => return Ok((Box::new(stream), remote)),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }
}

fn quic_config(tls: ClientConfig, options: &MasqueOptions) -> io::Result<quinn::ClientConfig> {
    let mut transport = quic::datagram_transport();
    transport
        .initial_mtu(1242)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .congestion_controller_factory(tuic::congestion_controller(
            &options.congestion_controller,
            options.cwnd,
            &options.bbr_profile,
        ));
    let mut config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(invalid)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn tls_config(private: &str, public: &str, insecure: bool, h2: bool) -> io::Result<ClientConfig> {
    let private = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
        crate::go_base64::STD.decode(private).map_err(invalid)?,
    ));
    let key = [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P521_SHA512,
    ]
    .into_iter()
    .find_map(|algorithm| KeyPair::from_der_and_sign_algo(&private, algorithm).ok())
    .ok_or_else(|| invalid("failed to parse MASQUE EC private key"))?;
    let public = crate::go_base64::STD.decode(public).map_err(invalid)?;
    let spki = spki::SubjectPublicKeyInfoRef::try_from(public.as_slice()).map_err(invalid)?;
    if spki.algorithm.oid != spki::ObjectIdentifier::new_unwrap("1.2.840.10045.2.1") {
        return Err(invalid("expected MASQUE ECDSA public key"));
    }

    let mut params = CertificateParams::default();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(1);
    params.serial_number = Some(0u64.into());
    params.distinguished_name = DistinguishedName::new();
    let certificate = params.self_signed(&key).map_err(invalid)?;

    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PublicKeyPin {
        public: (!insecure).then_some(public),
        signatures: provider.signature_verification_algorithms,
    });
    let versions = if h2 {
        &[&TLS13, &TLS12][..]
    } else {
        &[&TLS13][..]
    };
    ClientConfig::builder_with_details(provider, crate::ntp::time_provider())
        .with_protocol_versions(versions)
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![certificate.der().clone()], private)
        .map_err(invalid)
}

#[derive(Debug)]
struct PublicKeyPin {
    public: Option<Vec<u8>>,
    signatures: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PublicKeyPin {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if let Some(public) = &self.public {
            for certificate in std::iter::once(certificate).chain(intermediates) {
                let parsed = ParsedCertificate::try_from(certificate)?;
                if parsed.subject_public_key_info().as_ref() != public.as_slice() {
                    return Err(Error::General("MASQUE server public key mismatch".into()));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signature, &self.signatures)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signature, &self.signatures)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
    }
}
