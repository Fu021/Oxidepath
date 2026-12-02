use std::{
    future::poll_fn,
    io::{self, Read, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use rustls_shaped::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        EchConfig, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms,
        aws_lc_rs::{default_provider, hpke::ALL_SUPPORTED_SUITES},
        verify_tls12_signature, verify_tls13_signature,
    },
    pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use crate::outbound::{CertificateCheck, ClientCredentials};

pub(crate) struct ClientSettings {
    provider: Arc<CryptoProvider>,
    verifier: Arc<Verifier>,
    credentials: Option<ClientCredentials>,
}

impl ClientSettings {
    pub(crate) fn new(check: CertificateCheck, credentials: Option<ClientCredentials>) -> Self {
        let provider = default_provider();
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

    pub(crate) fn config(&self, ech: Option<&[u8]>) -> io::Result<ClientConfig> {
        let builder = ClientConfig::builder_with_provider(Arc::clone(&self.provider));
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
            Some(credentials) => builder
                .with_client_auth_cert(
                    credentials.certificates.clone(),
                    credentials.private_key.clone_key(),
                )
                .map_err(invalid)?,
            None => builder.with_no_client_auth(),
        };
        config.resumption = Resumption::disabled();
        Ok(config)
    }
}

pub(crate) struct Stream<Io = TcpStream> {
    socket: Io,
    tls: ClientConnection,
    shutdown: bool,
    read_batch: Option<SocketReadBatch>,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Stream<Io> {
    pub(crate) async fn connect(
        socket: Io,
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
    ) -> io::Result<Self> {
        let tls = ClientConnection::new(config, name).map_err(invalid)?;
        let mut stream = Self {
            socket,
            tls,
            shutdown: false,
            read_batch: None,
        };
        poll_fn(|context| {
            while stream.tls.is_handshaking() {
                ready!(stream.flush_tls(context))?;
                if ready!(stream.read_tls(context))? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
            }
            stream.flush_tls(context)
        })
        .await?;
        Ok(stream)
    }

    pub(crate) fn into_inner(self) -> (Io, ClientConnection) {
        (self.socket, self.tls)
    }

    pub(crate) fn get_ref(&self) -> (&Io, &ClientConnection) {
        (&self.socket, &self.tls)
    }

    pub(crate) fn get_mut(&mut self) -> (&mut Io, &mut ClientConnection) {
        (&mut self.socket, &mut self.tls)
    }

    pub(crate) fn batch_socket_reads(&mut self) {
        self.read_batch = Some(SocketReadBatch::default());
    }

    fn read_tls(&mut self, context: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut socket = SocketIo {
            socket: &mut self.socket,
            context,
            read_batch: self.read_batch.as_mut(),
        };
        match self.tls.read_tls(&mut socket) {
            Ok(length) => {
                if let Err(error) = self.tls.process_new_packets() {
                    let _ = self.flush_tls(context);
                    return Poll::Ready(Err(invalid(error)));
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
            read_batch: None,
        };
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut socket) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.tls.reader().read(buffer.initialize_unfilled()) {
                Ok(length) => {
                    buffer.advance(length);
                    return Poll::Ready(Ok(()));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
            ready!(self.read_tls(context))?;
        }
    }
}

impl<Io: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.flush_tls(context))?;
        let length = self.tls.writer().write(buffer)?;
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
            self.tls.send_close_notify();
            self.shutdown = true;
        }
        ready!(self.flush_tls(context))?;
        Pin::new(&mut self.socket).poll_shutdown(context)
    }
}

#[derive(Default)]
struct SocketReadBatch {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
    unbuffered: usize,
}

struct SocketIo<'socket, 'context, 'waker, Io> {
    socket: &'socket mut Io,
    context: &'context mut Context<'waker>,
    read_batch: Option<&'socket mut SocketReadBatch>,
}

impl<Io: AsyncRead + Unpin> SocketIo<'_, '_, '_, Io> {
    fn read_socket(
        socket: &mut Io,
        context: &mut Context<'_>,
        bytes: &mut [u8],
    ) -> io::Result<usize> {
        let mut buffer = ReadBuf::new(bytes);
        match Pin::new(socket).poll_read(context, &mut buffer) {
            Poll::Ready(result) => result.map(|()| buffer.filled().len()),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<Io: AsyncRead + Unpin> Read for SocketIo<'_, '_, '_, Io> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        const BATCH_AFTER_BYTES: usize = 64 * 1024;
        const BATCH_SIZE: usize = 32 * 1024;

        if bytes.is_empty() {
            return Ok(0);
        }
        let Some(batch) = &mut self.read_batch else {
            return Self::read_socket(self.socket, self.context, bytes);
        };
        if batch.bytes.is_empty() {
            let count = Self::read_socket(self.socket, self.context, bytes)?;
            batch.unbuffered += count;
            if batch.unbuffered >= BATCH_AFTER_BYTES {
                batch.bytes.resize(BATCH_SIZE, 0);
            }
            return Ok(count);
        }
        if batch.start == batch.end {
            batch.end = Self::read_socket(self.socket, self.context, &mut batch.bytes)?;
            batch.start = 0;
        }
        let count = (&batch.bytes[batch.start..batch.end]).read(bytes)?;
        batch.start += count;
        Ok(count)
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
            .map_err(|error| Error::General(error.to_string()))?;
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
