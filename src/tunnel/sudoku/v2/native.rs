//! 原生 UDP 上的 QUIC。只在 tsudoku 握手确认会话后接受对应的 Ed25519
//! 证书，同时由 rustls 校验 TLS 1.3 的握手签名。不同会话不能共用证书。
use super::{
    codec::Key,
    handshake::{Client, Server},
    socket::{Public, Socket},
};
use ::aws_lc_rs::signature::Ed25519KeyPair;
use quinn::{
    AsyncUdpSocket, Endpoint, Runtime, TokioRuntime,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rcgen::{CertificateParams, KeyPair};
use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};
use tokio_rustls::rustls::{
    self, DigitallySignedStruct, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature, verify_tls13_signature,
    },
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{ParsedCertificate, ResolvesServerCertUsingSni},
    version::TLS13,
};

const ALPN: &[u8] = b"tsudoku";
const IDLE: Duration = Duration::from_secs(30);

fn transport() -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    cfg.max_idle_timeout(Some(IDLE.try_into().unwrap()))
        .initial_mtu(1452)
        .mtu_discovery_config(None)
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(4096))
        .congestion_controller_factory(crate::tunnel::tuic::congestion_controller(
            "bbr", 0, "standard",
        ));
    Arc::new(cfg)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    Arc::new(provider)
}

#[derive(Debug)]
struct Pin {
    public: Public,
    signatures: WebPkiSupportedAlgorithms,
}
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let parsed = ParsedCertificate::try_from(cert)?;
        let key = parsed.subject_public_key_info();
        if !chain.is_empty() || self.public.get().map(Vec::as_slice) != Some(key.as_ref()) {
            return Err(Error::General(
                "sudoku v2: QUIC certificate does not match the session".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, signature, &self.signatures)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, signature, &self.signatures)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn server_config(secret: Option<&Key>) -> io::Result<quinn::ServerConfig> {
    let base = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth();
    let mut tls = if let Some(secret) = secret {
        let key = Ed25519KeyPair::from_seed_unchecked(secret).map_err(io::Error::other)?;
        let pkcs8 = key.to_pkcs8v1().map_err(io::Error::other)?;
        let der = PrivatePkcs8KeyDer::from(pkcs8.as_ref());
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ED25519)
            .map_err(io::Error::other)?;
        let mut params = CertificateParams::default();
        params.serial_number = Some(1u64.into());
        params.distinguished_name = rcgen::DistinguishedName::new();
        let cert = params.self_signed(&key).map_err(io::Error::other)?;
        base.with_single_cert(vec![cert.der().clone()], der.clone_key().into())
            .map_err(io::Error::other)?
    } else {
        // 默认端点不提供证书。accept_with 必须换成经过认证的会话配置。
        base.with_cert_resolver(Arc::new(ResolvesServerCertUsingSni::new()))
    };
    tls.send_tls13_tickets = 0;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let cfg = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(cfg));
    cfg.transport_config(transport());
    Ok(cfg)
}

pub(crate) struct Listener {
    pub endpoint: Endpoint,
    socket: Arc<Socket>,
}
impl Listener {
    pub(super) fn new(socket: UdpSocket, server: Arc<Server>) -> io::Result<Self> {
        let socket = Socket::server(wrap(socket)?, server);
        let endpoint = Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(server_config(None)?),
            socket.clone(),
            Arc::new(TokioRuntime),
        )?;
        Ok(Self { endpoint, socket })
    }
    pub(crate) fn accept(
        &self,
        incoming: quinn::Incoming,
    ) -> io::Result<(quinn::Connecting, Arc<str>)> {
        let (name, key) = self
            .socket
            .peer(incoming.remote_address())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let cfg = server_config(Some(&key))?;
        let connecting = incoming
            .accept_with(Arc::new(cfg))
            .map_err(io::Error::other)?;
        Ok((connecting, name))
    }
}

pub(crate) fn wrap(socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let sock = socket2::SockRef::from(&socket);
    let _ = sock.set_send_buffer_size(8 << 20);
    let _ = sock.set_recv_buffer_size(8 << 20);
    socket.set_nonblocking(true)?;
    TokioRuntime.wrap_udp_socket(socket)
}

pub(crate) struct Session {
    _endpoint: Endpoint,
    pub connection: quinn::Connection,
}
impl Session {
    pub(crate) async fn dial(
        socket: Arc<dyn AsyncUdpSocket>,
        remote: SocketAddr,
        client: Arc<Client>,
    ) -> io::Result<Arc<Self>> {
        let provider = provider();
        let pin = Arc::new(Pin {
            public: Public::default(),
            signatures: provider.signature_verification_algorithms,
        });
        let socket = Socket::client(socket, remote, client, pin.public.clone())?;
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(pin)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.enable_sni = false;
        let cfg = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(cfg));
        cfg.transport_config(transport());
        let endpoint = Endpoint::new_with_abstract_socket(
            Default::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )?;
        let connecting = endpoint
            .connect_with(cfg, remote, "localhost")
            .map_err(io::Error::other)?;
        let connection = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await?
            .map_err(io::Error::other)?;
        let session = Arc::new(Self {
            _endpoint: endpoint,
            connection,
        });
        let weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            loop {
                let delay = 10_000 + u64::from(rand::random::<u16>()) % 10_000;
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let Some(session) = weak.upgrade() else {
                    break;
                };
                if session.connection.close_reason().is_some() {
                    break;
                }
                // 会话池和这里各有一个引用。没有活跃流时允许 QUIC 自行超时。
                if Arc::strong_count(&session) > 2 {
                    let _ = session.connection.send_datagram(Default::default());
                }
            }
        });
        Ok(session)
    }
}
