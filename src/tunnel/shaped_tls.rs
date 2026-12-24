use std::{
    future::poll_fn,
    io::{self, Read, Write},
    mem::ManuallyDrop,
    pin::Pin,
    ptr,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
};

use rustls_shaped::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        EchConfig, ResolvesClientCert, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms,
        aws_lc_rs::{default_provider, hpke::ALL_SUPPORTED_SUITES, kx_group},
        verify_tls12_signature, verify_tls13_signature,
    },
    pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime},
    sign::CertifiedKey,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use super::{go_error, tls_cbc};
use crate::outbound::{CertificateCheck, ClientCredentials};

#[cfg(target_os = "linux")]
use std::io::BufRead;

pub(crate) struct ClientSettings {
    provider: Arc<CryptoProvider>,
    verifier: Arc<Verifier>,
    credentials: Option<ClientCredentials>,
}

/// Presents the current client certificate in each handshake, like the main TLS client.
#[derive(Debug)]
struct WatchedClientCertificate {
    credentials: ClientCredentials,
    provider: Arc<CryptoProvider>,
    key: Mutex<(u64, Option<Arc<CertifiedKey>>)>,
}

impl ResolvesClientCert for WatchedClientCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let mut key = self.key.lock().unwrap_or_else(|error| error.into_inner());
        if let Some((generation, certificates, private_key)) = self.credentials.changed_since(key.0)
            && let Ok(loaded) = CertifiedKey::from_der(certificates, private_key, &self.provider)
        {
            *key = (generation, Some(Arc::new(loaded)));
        }
        key.1.clone()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl ClientSettings {
    fn client_certificate(&self, credentials: &ClientCredentials) -> Arc<dyn ResolvesClientCert> {
        Arc::new(WatchedClientCertificate {
            credentials: credentials.clone(),
            provider: self.provider.clone(),
            key: Mutex::new((0, None)),
        })
    }

    pub(crate) fn new(check: CertificateCheck, credentials: Option<ClientCredentials>) -> Self {
        let mut provider = default_provider();
        tls_cbc::shaped::enable(&mut provider, tls_cbc::ALL);
        let verifier = Verifier {
            check,
            certificate_algorithms: tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
            signatures: provider.signature_verification_algorithms,
        };
        Self {
            provider: Arc::new(provider),
            verifier: Arc::new(verifier),
            credentials,
        }
    }

    /// Accepts SecP256r1MLKEM768 when the server asks for it with a HelloRetryRequest. The
    /// client hello plan decides which groups are offered.
    pub(crate) fn accept_secp256r1_mlkem768(&mut self) {
        Arc::make_mut(&mut self.provider)
            .kx_groups
            .push(kx_group::SECP256R1MLKEM768);
    }

    pub(crate) fn tls12(
        &self,
        groups: &[&'static dyn rustls_shaped::crypto::SupportedKxGroup],
    ) -> io::Result<ClientConfig> {
        let mut provider = (*self.provider).clone();
        provider.kx_groups = groups.to_vec();
        let mut config =
            ClientConfig::builder_with_details(Arc::new(provider), crate::ntp::time_provider())
                .with_protocol_versions(&[&rustls_shaped::version::TLS12])
                .map_err(invalid)?
                .dangerous()
                .with_custom_certificate_verifier(self.verifier.clone())
                .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(config)
    }

    pub(crate) fn config_tls12(&self) -> io::Result<ClientConfig> {
        let builder = ClientConfig::builder_with_details(
            Arc::clone(&self.provider),
            crate::ntp::time_provider(),
        )
        .with_protocol_versions(&[&rustls_shaped::version::TLS12])
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(self.verifier.clone());
        let mut config = match &self.credentials {
            Some(credentials) => {
                builder.with_client_cert_resolver(self.client_certificate(credentials))
            }
            None => builder.with_no_client_auth(),
        };
        config.resumption = Resumption::disabled();
        Ok(config)
    }

    pub(crate) fn config(&self, ech: Option<&[u8]>) -> io::Result<ClientConfig> {
        let builder = ClientConfig::builder_with_details(
            Arc::clone(&self.provider),
            crate::ntp::time_provider(),
        );
        let builder = match ech {
            Some(bytes) => {
                let config = EchConfig::new(EchConfigListBytes::from(bytes), ALL_SUPPORTED_SUITES)
                    .map_err(invalid)?;
                builder.with_ech(config.into())
            }
            None => builder.with_safe_default_protocol_versions(),
        }
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(self.verifier.clone());
        let mut config = match &self.credentials {
            Some(credentials) => {
                builder.with_client_cert_resolver(self.client_certificate(credentials))
            }
            None => builder.with_no_client_auth(),
        };
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

// The fingerprint and JLS forks expose the same record I/O through distinct types.
// Keep backpressure, EOF and close_notify handling shared between them.
pub(crate) trait Session: Unpin {
    fn handshaking(&self) -> bool;
    fn pending_write(&self) -> bool;
    fn receive(&mut self, io: &mut dyn Read) -> io::Result<usize>;
    fn process(&mut self) -> io::Result<()>;
    fn send(&mut self, io: &mut dyn Write) -> io::Result<usize>;
    /// Fails with `WouldBlock` without plaintext, and is empty at the end of the stream.
    fn plaintext(&mut self) -> io::Result<&[u8]>;
    fn consume(&mut self, length: usize);
    fn write_plain(&mut self, buf: &[u8]) -> io::Result<usize>;
    fn close(&mut self);
    /// The bytes that TLS adds to each application data record.
    fn record_overhead(&self) -> usize;
}

macro_rules! session {
    ($ty:ty, $describe:path) => {
        impl Session for $ty {
            fn handshaking(&self) -> bool {
                self.is_handshaking()
            }
            fn pending_write(&self) -> bool {
                self.wants_write()
            }
            fn receive(&mut self, io: &mut dyn Read) -> io::Result<usize> {
                self.read_tls(io)
            }
            fn process(&mut self) -> io::Result<()> {
                self.process_new_packets()
                    .map(|_| ())
                    .map_err(|error| invalid($describe(&error)))
            }
            fn send(&mut self, io: &mut dyn Write) -> io::Result<usize> {
                self.write_tls(io)
            }
            fn plaintext(&mut self) -> io::Result<&[u8]> {
                self.reader().into_first_chunk()
            }
            fn consume(&mut self, length: usize) {
                self.reader().consume(length);
            }
            fn write_plain(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writer().write(buf)
            }
            fn close(&mut self) {
                self.send_close_notify()
            }
            fn record_overhead(&self) -> usize {
                let Some(suite) = self.negotiated_cipher_suite() else {
                    return 0;
                };
                let nonce_or_type = if suite.tls13().is_some() {
                    1
                } else if format!("{:?}", suite.suite()).contains("CHACHA20") {
                    0
                } else {
                    8
                };
                RECORD_HEADER + AEAD_TAG + nonce_or_type
            }
        }
    };
}

const RECORD_HEADER: usize = 5;
const AEAD_TAG: usize = 16;
const MAX_RECORD_PAYLOAD: usize = 16 * 1024;
/// The plaintext encrypted per write, below the 64 KiB that rustls buffers.
const MAX_WRITE: usize = 3 * MAX_RECORD_PAYLOAD;

/// Go `crypto/tls` dynamic record sizing: record payloads grow by one TCP segment at a time
/// until 128 KiB have been sent, then use the maximum.
#[derive(Default)]
struct RecordSizes {
    overhead: usize,
    records: usize,
    sent: usize,
}

impl RecordSizes {
    const SEGMENT: usize = 1208;
    const BOOST_THRESHOLD: usize = 128 * 1024;

    fn next(&mut self) -> usize {
        if self.sent >= Self::BOOST_THRESHOLD {
            return MAX_RECORD_PAYLOAD;
        }
        self.records += 1;
        ((Self::SEGMENT - self.overhead) * self.records).min(MAX_RECORD_PAYLOAD)
    }

    fn wrote(&mut self, payload: usize) {
        if self.sent < Self::BOOST_THRESHOLD {
            self.sent += payload + self.overhead;
        }
    }
}

session!(ClientConnection, go_error::shaped_tls_error);
session!(quinn_jls::rustls::Connection, go_error::jls_error);

pub(crate) struct Stream<Io = TcpStream, T = ClientConnection> {
    socket: Io,
    tls: T,
    records: RecordSizes,
    shutdown: bool,
    /// 直接丢弃时要做的事。
    farewell: Option<fn(&mut Self)>,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Stream<Io> {
    pub(crate) async fn connect(
        socket: Io,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
    ) -> io::Result<Self> {
        let tls = ClientConnection::new(config, name).map_err(invalid)?;
        Self::handshake(socket, tls).await
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin, T: Session> Stream<Io, T> {
    pub(crate) async fn handshake(socket: Io, tls: T) -> io::Result<Self> {
        let mut stream = Self {
            socket,
            tls,
            records: RecordSizes::default(),
            shutdown: false,
            farewell: Some(Self::say_farewell),
        };
        poll_fn(|context| {
            while stream.tls.handshaking() {
                ready!(stream.flush_tls(context))?;
                if ready!(stream.read_tls(context))? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
            stream.flush_tls(context)
        })
        .await?;
        stream.records.overhead = stream.tls.record_overhead();
        Ok(stream)
    }

    /// Go 的 `Conn.Close` 在关闭连接前发送 `close_notify`，这里只在能立即写出时照做。
    fn say_farewell(&mut self) {
        if self.tls.handshaking() {
            return;
        }
        self.tls.close();
        let context = &mut Context::from_waker(Waker::noop());
        if matches!(self.flush_tls(context), Poll::Ready(Ok(()))) {
            let _ = Pin::new(&mut self.socket).poll_flush(context);
        }
    }

    pub(crate) fn into_inner(self) -> (Io, T) {
        let stream = ManuallyDrop::new(self);
        // SAFETY: `stream` 不再使用也不会析构，其余字段不持有资源。
        unsafe { (ptr::read(&stream.socket), ptr::read(&stream.tls)) }
    }

    /// 丢弃时不发送 `close_notify`，用于在同一连接上改为直接传输的协议。
    pub(crate) fn drop_silently(&mut self) {
        self.farewell = None;
    }

    pub(crate) fn get_ref(&self) -> (&Io, &T) {
        (&self.socket, &self.tls)
    }

    pub(crate) fn get_mut(&mut self) -> (&mut Io, &mut T) {
        (&mut self.socket, &mut self.tls)
    }

    fn read_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut socket = SocketIo {
            socket: &mut self.socket,
            context,
        };
        match self.tls.receive(&mut socket) {
            Ok(length) => {
                if let Err(error) = self.tls.process() {
                    let _ = self.flush_tls(context);
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(length))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn flush_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut socket = SocketIo {
            socket: &mut self.socket,
            context,
        };
        while self.tls.pending_write() {
            match self.tls.send(&mut socket) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                // Application records are counted when they are encrypted.
                Ok(length) if self.records.overhead == 0 => self.records.sent += length,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(target_os = "linux")]
impl Stream {
    pub(crate) fn poll_plaintext(&mut self, context: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        while self.tls.wants_read() {
            if ready!(self.read_tls(context))? == 0 {
                break;
            }
        }
        Poll::Ready(self.tls.reader().into_first_chunk())
    }

    pub(crate) fn consume_plaintext(&mut self, length: usize) {
        self.tls.reader().consume(length);
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin, T: Session> AsyncRead for Stream<Io, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let filled = buffer.filled().len();
        loop {
            while buffer.remaining() > 0 {
                match self.tls.plaintext() {
                    Ok([]) => return Poll::Ready(Ok(())),
                    Ok(plaintext) => {
                        let length = plaintext.len().min(buffer.remaining());
                        buffer.put_slice(&plaintext[..length]);
                        self.tls.consume(length);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    // Data read before the failure is delivered first.
                    Err(_) if buffer.filled().len() > filled => break,
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
            if buffer.filled().len() > filled {
                return Poll::Ready(Ok(()));
            }
            ready!(self.read_tls(context))?;
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin, T: Session> AsyncWrite for Stream<Io, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.flush_tls(context))?;
        let stream = &mut *self;
        let mut length = 0;
        while length < buffer.len() && length < MAX_WRITE {
            let end = buffer.len().min(length + stream.records.next());
            let count = stream.tls.write_plain(&buffer[length..end])?;
            stream.records.wrote(count);
            length += count;
            if length < end {
                break;
            }
        }
        match self.flush_tls(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(length)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_tls(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown {
            self.tls.close();
            self.shutdown = true;
        }
        ready!(self.flush_tls(context))?;
        // 与 Go 的 `CloseWrite` 相同，只发送 `close_notify`，连接在丢弃时才结束。
        Pin::new(&mut self.socket).poll_flush(context)
    }
}

impl<Io, T> Drop for Stream<Io, T> {
    fn drop(&mut self) {
        if let Some(farewell) = self.farewell {
            farewell(self);
        }
    }
}

struct SocketIo<'socket, 'context, 'waker, Io> {
    socket: &'socket mut Io,
    context: &'context mut Context<'waker>,
}

impl<Io: AsyncRead + Unpin> Read for SocketIo<'_, '_, '_, Io> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(bytes);
        match Pin::new(&mut self.socket).poll_read(self.context, &mut buffer) {
            Poll::Ready(result) => result.map(|()| buffer.filled().len()),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<Io: AsyncWrite + Unpin> Write for SocketIo<'_, '_, '_, Io> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut self.socket).poll_write(self.context, bytes) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn write_vectored(&mut self, bytes: &[io::IoSlice<'_>]) -> io::Result<usize> {
        match Pin::new(&mut self.socket).poll_write_vectored(self.context, bytes) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[derive(Debug)]
struct Verifier {
    check: CertificateCheck,
    certificate_algorithms: tokio_rustls::rustls::crypto::WebPkiSupportedAlgorithms,
    signatures: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check
            .verify(
                end_entity,
                intermediates,
                name,
                now,
                self.certificate_algorithms,
            )
            .map_err(|error| Error::General(go_error::tls_error(&error)))?;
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

#[cfg(test)]
mod tests {
    use super::{MAX_RECORD_PAYLOAD, RecordSizes};

    #[test]
    fn records_grow_like_go_until_the_boost_threshold() {
        let mut sizes = RecordSizes {
            overhead: 22,
            ..RecordSizes::default()
        };
        assert_eq!(
            [sizes.next(), sizes.next(), sizes.next()],
            [1186, 2372, 3558]
        );
        for _ in 3..13 {
            sizes.next();
        }
        assert_eq!(sizes.next(), MAX_RECORD_PAYLOAD);
        sizes.records = 0;
        sizes.wrote(RecordSizes::BOOST_THRESHOLD);
        assert_eq!(sizes.next(), MAX_RECORD_PAYLOAD);
    }
}
