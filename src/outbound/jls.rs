//! TCP JLS 客户端。JLS 把认证信息放进 ClientHello 的随机数，其余内容与普通 TLS 客户端相同：默认是 Go 的 ClientHello，设了
//! `client-fingerprint` 则为对应浏览器的 ClientHello。

use std::{
    fmt, io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use hyper::{Request, body::Bytes};
use quinn_jls::rustls::jls::JlsUser;
use rand::Rng;
use rustls_shaped::{
    ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        WebPkiSupportedAlgorithms, aws_lc_rs::default_provider, verify_tls12_signature,
        verify_tls13_signature,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::{Deserialize, Deserializer, de};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::{
    CertificateCheck,
    group::invalid,
    scalar::Scalar,
    tls_fingerprint::{self, Notice, Profile},
};
use crate::tunnel::{go_error, http::read_header, shaped_tls};

#[derive(Deserialize)]
struct Options {
    host: Scalar,
    username: Scalar,
    password: Scalar,
    alpn: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(super) struct Credentials {
    #[serde(deserialize_with = "text")]
    username: String,
    #[serde(deserialize_with = "text")]
    password: String,
}

fn text<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Scalar::deserialize(input)?
        .text()
        .map_err(<D::Error as de::Error>::custom)
}

pub(super) fn client(
    credentials: Option<&Credentials>,
    host: &str,
    alpn: Option<&[String]>,
    fingerprint: &str,
    tls_enabled: bool,
) -> io::Result<Option<Client>> {
    let Some(c) = credentials else {
        return Ok(None);
    };
    if c.username.is_empty() && c.password.is_empty() {
        return Ok(None);
    }
    if !tls_enabled {
        return Err(invalid("JLS requires TLS"));
    }
    Client::new(
        host.to_owned(),
        c.username.clone(),
        c.password.clone(),
        alpn.map(<[_]>::to_vec),
        fingerprint,
    )
    .map(Some)
}

pub(super) type Stream<Io> = shaped_tls::Stream<Io>;

pub(super) struct Client {
    name: ServerName<'static>,
    user: JlsUser,
    config: Arc<ClientConfig>,
    profile: Option<Profile>,
    notice: Notice,
    check: Arc<CertificateCheck>,
}

impl Client {
    pub(super) fn parse(raw: serde_json::Value, fingerprint: &str) -> io::Result<Self> {
        let opts: Options = serde_json::from_value(raw).map_err(invalid)?;
        Self::new(
            opts.host.text().map_err(invalid)?,
            opts.username.text().map_err(invalid)?,
            opts.password.text().map_err(invalid)?,
            opts.alpn,
            fingerprint,
        )
    }

    pub(super) fn new(
        host: String,
        username: String,
        password: String,
        alpn: Option<Vec<String>>,
        fingerprint: &str,
    ) -> io::Result<Self> {
        if host.is_empty() || username.is_empty() || password.is_empty() {
            return Err(invalid("JLS requires host, username and password"));
        }
        let profile = Profile::parse(fingerprint)?;
        let config = tls_fingerprint::jls_config(profile, alpn.as_deref())?;
        // uTLS 在 `VerifyConnection` 中校验伪装证书，错误文本不带 `crypto/tls` 的前缀。
        let verify_name = if profile.is_some() { host.as_str() } else { "" };
        Ok(Self {
            check: Arc::new(CertificateCheck::new(false, verify_name, "")?),
            name: ServerName::try_from(host).map_err(invalid)?,
            user: JlsUser::new(&password, &username),
            config: Arc::new(config),
            profile,
            notice: Notice::new(fingerprint),
        })
    }

    pub(super) async fn connect<Io: AsyncRead + AsyncWrite + Unpin>(
        &self,
        socket: Io,
    ) -> io::Result<Box<Stream<Io>>> {
        self.notice.log();
        if self.profile.is_some_and(Profile::tls12_only) {
            return Err(invalid("jls: uTLS fingerprint does not support TLS 1.3"));
        }
        let session = Arc::new(Session {
            user: self.user.clone(),
            check: Arc::clone(&self.check),
            offered: AtomicBool::new(false),
            retried: AtomicBool::new(false),
            authenticated: AtomicBool::new(false),
            signatures: default_provider().signature_verification_algorithms,
        });
        let mut config = (*self.config).clone();
        config.client_hello_customizer = Some(Arc::new(Hello {
            shape: config.client_hello_customizer.take(),
            session: Arc::clone(&session),
        }));
        config
            .dangerous()
            .set_certificate_verifier(Arc::clone(&session) as Arc<dyn ServerCertVerifier>);
        let mut stream =
            Box::new(Stream::connect(socket, Arc::new(config), self.name.clone()).await?);
        if session.authenticated.load(Ordering::Relaxed) {
            return Ok(stream);
        }
        if let Some(profile) = self.profile {
            // 对端是证书有效的普通网站：像浏览器那样访问一次首页再断开。
            let _ = visit(&mut stream, &self.name.to_str(), profile.client()).await;
            let _ = stream.shutdown().await;
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "tls: jls authentication failed",
        ))
    }
}

/// mihomo 认证失败后用 Go 的 HTTP 客户端发出的请求。
async fn visit<Io: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut Stream<Io>,
    host: &str,
    agent: &str,
) -> io::Result<()> {
    let padding = "0".repeat(rand::rng().random_range(30..62));
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nCookie: padding={padding}\r\nAccept-Encoding: gzip\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        read_header(&mut tokio::io::BufReader::new(stream), 1 << 20).await?;
        return Ok(());
    }
    let (mut sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(4 << 20)
        .max_frame_size(16 << 10)
        .max_header_list_size(10 << 20)
        .initial_connection_window_size((1 << 30) + 65535)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(io::Error::other)?;
    let request = Request::get(format!("https://{host}/"))
        .header("cookie", format!("padding={padding}"))
        .header("accept-encoding", "gzip")
        .header("user-agent", agent)
        .body(())
        .map_err(io::Error::other)?;
    let (response, _) = sender
        .send_request(request, true)
        .map_err(io::Error::other)?;
    tokio::select! {
        result = response => result.map(drop).map_err(io::Error::other),
        result = connection => result.map_err(io::Error::other),
    }
}

struct Session {
    user: JlsUser,
    check: Arc<CertificateCheck>,
    offered: AtomicBool,
    /// JLS 不允许 HelloRetryRequest，出现后按未认证处理。
    retried: AtomicBool,
    authenticated: AtomicBool,
    signatures: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Session").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Hello {
    shape: Option<Arc<dyn ClientHelloCustomizer>>,
    session: Arc<Session>,
}

impl ClientHelloCustomizer for Hello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let plan = match &self.shape {
            Some(shape) => shape.build_client_hello_plan(context)?,
            None => None,
        };
        Ok(Some(
            plan.unwrap_or_default()
                .with_finalizer(self.session.clone()),
        ))
    }
}

/// 随机数在 ClientHello 和 ServerHello 消息中的位置，计算认证信息时按全零处理。
const RANDOM: std::ops::Range<usize> = 6..38;

impl FinalizesClientHello for Session {
    fn finalize_client_hello(&self, hello: &mut Vec<u8>) -> Result<(), Error> {
        if self.offered.swap(true, Ordering::Relaxed) {
            self.retried.store(true, Ordering::Relaxed);
            return Ok(());
        }
        let invalid = || Error::General("tls: jls client hello random is invalid".into());
        hello.get_mut(RANDOM).ok_or_else(invalid)?.fill(0);
        let fake = loop {
            let fake = self.user.build_fake_random(&rand::random(), hello);
            if !reserved(&fake) {
                break fake;
            }
        };
        hello[RANDOM].copy_from_slice(&fake);
        Ok(())
    }

    fn observe_server_hello(&self, hello: &[u8]) {
        if self.retried.load(Ordering::Relaxed) {
            return;
        }
        let mut hello = hello.to_vec();
        let Some(random) = hello.get_mut(RANDOM) else {
            return;
        };
        let mut fake = [0; 32];
        fake.copy_from_slice(random);
        random.fill(0);
        let authenticated = self.user.check_fake_random(&fake, &hello);
        self.authenticated.store(authenticated, Ordering::Relaxed);
    }
}

/// TLS 降级标记与 HelloRetryRequest 的随机数结尾，JLS 不使用。
fn reserved(random: &[u8; 32]) -> bool {
    matches!(
        &random[24..],
        b"DOWNGRD\x01" | b"DOWNGRD\x00" | b"\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"
    )
}

impl ServerCertVerifier for Session {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !self.authenticated.load(Ordering::Relaxed) {
            self.check
                .verify(
                    end_entity,
                    intermediates,
                    name,
                    now,
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                        .signature_verification_algorithms,
                )
                .map_err(|error| Error::General(go_error::tls_error(&error)))?;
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
