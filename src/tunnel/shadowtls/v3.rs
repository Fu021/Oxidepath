use std::{
    io::{self, Cursor},
    sync::Arc,
};

use aws_lc_rs::{
    digest::{Context, Digest, SHA256},
    hmac, rand,
};
use rustls_shaped::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, ClientHelloSessionId,
        FinalizesClientHello, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        WebPkiSupportedAlgorithms, aws_lc_rs::default_provider, verify_tls12_signature,
        verify_tls13_signature,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::{
    bytes::{Buf, BufMut, Bytes, BytesMut},
    codec::{Decoder, Encoder, Framed},
};

use crate::outbound::{CertificateCheck, ClientCredentials};

use super::{APPLICATION_DATA, MAX_PAYLOAD, RECORD_HEADER, RecordCodec, RecordStream, take_record};

const SESSION_START: usize = 39;
const AUTH_START: usize = SESSION_START + 28;
const SESSION_END: usize = SESSION_START + 32;
const AUTH_LENGTH: usize = 4;
const SERVER_RANDOM_START: usize = 11;
const SERVER_RANDOM_END: usize = SERVER_RANDOM_START + 32;
const TLS_HANDSHAKE: u8 = 22;
const SERVER_HELLO: u8 = 2;

pub(crate) type Stream = RecordStream<Records>;

pub(crate) struct Client {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    password: Vec<u8>,
    key: Arc<hmac::Key>,
}

pub(crate) struct Options<'a> {
    pub name: &'a str,
    pub check: CertificateCheck,
    pub credentials: Option<ClientCredentials>,
    pub alpn: &'a [String],
    pub password: &'a str,
}

impl Client {
    pub fn new(options: Options<'_>) -> io::Result<Self> {
        let name = parse_name(options.name)?;
        let provider = default_provider();
        let verifier = Verifier {
            check: options.check,
            certificate_algorithms: tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
            signatures: provider.signature_verification_algorithms,
        };
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(invalid)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut config = match options.credentials {
            Some(credentials) => builder
                .with_client_auth_cert(credentials.certificates, credentials.private_key)
                .map_err(invalid)?,
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = options
            .alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect();
        config.resumption = Resumption::disabled();
        let key = Arc::new(hmac::Key::new(
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            options.password.as_bytes(),
        ));
        config.client_hello_customizer = Some(Arc::new(ClientHelloAuth {
            key: Arc::clone(&key),
        }));
        Ok(Self {
            config: Arc::new(config),
            name,
            password: options.password.as_bytes().to_vec(),
            key,
        })
    }

    pub async fn connect(&self, mut socket: TcpStream) -> io::Result<Stream> {
        let mut tls =
            ClientConnection::new(Arc::clone(&self.config), self.name.clone()).map_err(invalid)?;
        let mut handshake = None;
        let mut outgoing = Vec::new();
        while tls.is_handshaking() || tls.wants_write() {
            while tls.wants_write() {
                outgoing.clear();
                tls.write_tls(&mut outgoing)?;
                if outgoing.is_empty() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                socket.write_all(&outgoing).await?;
            }
            if !tls.is_handshaking() {
                break;
            }
            let mut header = [0; RECORD_HEADER];
            socket.read_exact(&mut header).await?;
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut record = Vec::with_capacity(RECORD_HEADER + length);
            record.extend_from_slice(&header);
            record.resize(RECORD_HEADER + length, 0);
            socket.read_exact(&mut record[RECORD_HEADER..]).await?;
            if record.first() == Some(&TLS_HANDSHAKE)
                && record.get(RECORD_HEADER) == Some(&SERVER_HELLO)
                && handshake.is_none()
            {
                let bytes = record
                    .get(SERVER_RANDOM_START..SERVER_RANDOM_END)
                    .ok_or_else(|| invalid("invalid ShadowTLS v3 ServerHello"))?;
                let random: [u8; 32] = bytes.try_into().unwrap();
                let mut mask = Context::new(&SHA256);
                mask.update(&self.password);
                mask.update(&random);
                handshake = Some(Handshake {
                    random,
                    authentication: chain(&self.key, &random, b""),
                    mask: mask.finish(),
                    authorized: false,
                });
            } else if record.first() == Some(&APPLICATION_DATA) {
                let handshake = handshake
                    .as_mut()
                    .ok_or_else(|| invalid("ShadowTLS v3 received data before ServerHello"))?;
                handshake.unwrap_record(&mut record)?;
            }
            let mut input = Cursor::new(record);
            while input.position() < input.get_ref().len() as u64 {
                if tls.read_tls(&mut input)? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                tls.process_new_packets().map_err(invalid)?;
            }
        }
        let handshake = handshake.ok_or_else(|| invalid("ShadowTLS v3 missing ServerHello"))?;
        if tls.protocol_version() == Some(rustls_shaped::ProtocolVersion::TLSv1_3)
            && !handshake.authorized
        {
            return Err(invalid("ShadowTLS v3 server did not authenticate"));
        }
        let records = Records {
            send: Box::new(chain(&self.key, &handshake.random, b"C")),
            receive: Box::new(chain(&self.key, &handshake.random, b"S")),
            handshake: Some(Box::new(handshake.authentication)),
        };
        Ok(RecordStream {
            framed: Framed::new(socket, records),
            received: Bytes::new(),
        })
    }
}

struct Handshake {
    random: [u8; 32],
    authentication: hmac::Context,
    mask: Digest,
    authorized: bool,
}

impl Handshake {
    fn unwrap_record(&mut self, record: &mut Vec<u8>) -> io::Result<()> {
        let payload = record
            .get(RECORD_HEADER + AUTH_LENGTH..)
            .ok_or_else(|| invalid("short ShadowTLS v3 handshake record"))?;
        self.authentication.update(payload);
        if !matches_tag(
            &record[RECORD_HEADER..RECORD_HEADER + AUTH_LENGTH],
            &self.authentication,
        ) {
            return Err(invalid("ShadowTLS v3 handshake authentication failed"));
        }
        record.drain(RECORD_HEADER..RECORD_HEADER + AUTH_LENGTH);
        let length = (record.len() - RECORD_HEADER) as u16;
        record[3..RECORD_HEADER].copy_from_slice(&length.to_be_bytes());
        for (byte, key) in record[RECORD_HEADER..]
            .iter_mut()
            .zip(self.mask.as_ref().iter().cycle())
        {
            *byte ^= key;
        }
        self.authorized = true;
        Ok(())
    }
}

struct ClientHelloAuth {
    key: Arc<hmac::Key>,
}

impl std::fmt::Debug for ClientHelloAuth {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("ShadowTLS v3 ClientHello authentication")
    }
}

impl ClientHelloCustomizer for ClientHelloAuth {
    fn build_client_hello_plan(
        &self,
        _context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        Ok(Some(
            ClientHelloPlan::new()
                .with_session_id(ClientHelloSessionId::try_from(vec![0; 32])?)
                .with_finalizer(Arc::new(Self {
                    key: Arc::clone(&self.key),
                })),
        ))
    }
}

impl FinalizesClientHello for ClientHelloAuth {
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        if bytes.len() < SESSION_END || bytes[SESSION_START - 1] != 32 {
            return Err(Error::General("invalid ShadowTLS v3 ClientHello".into()));
        }
        if bytes[SESSION_START..SESSION_END] != [0; 32] {
            return Ok(());
        }
        rand::fill(&mut bytes[SESSION_START..AUTH_START])
            .map_err(|_| Error::General("ShadowTLS v3 randomness unavailable".into()))?;
        bytes[AUTH_START..SESSION_END].fill(0);
        let proof = hmac::sign(&self.key, bytes);
        bytes[AUTH_START..SESSION_END].copy_from_slice(&proof.as_ref()[..AUTH_LENGTH]);
        Ok(())
    }
}

pub(crate) struct Records {
    send: Box<hmac::Context>,
    receive: Box<hmac::Context>,
    handshake: Option<Box<hmac::Context>>,
}

impl RecordCodec for Records {
    fn max_payload(&self) -> usize {
        MAX_PAYLOAD
    }
}

impl Decoder for Records {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
        while let Some(mut record) = take_record(buffer) {
            if record.len() < RECORD_HEADER + AUTH_LENGTH || record[..3] != [23, 3, 3] {
                return Err(invalid("invalid ShadowTLS v3 record"));
            }
            let proof = &record[RECORD_HEADER..RECORD_HEADER + AUTH_LENGTH];
            let payload = &record[RECORD_HEADER + AUTH_LENGTH..];
            if let Some(handshake) = self.handshake.as_mut() {
                handshake.update(payload);
                if matches_tag(proof, handshake) {
                    continue;
                }
                self.handshake = None;
            }
            self.receive.update(payload);
            if !matches_tag(proof, &self.receive) {
                return Err(invalid("ShadowTLS v3 response authentication failed"));
            }
            self.receive.update(proof);
            record.advance(RECORD_HEADER + AUTH_LENGTH);
            return Ok(Some(record));
        }
        Ok(None)
    }
}

impl Encoder<&[u8]> for Records {
    type Error = io::Error;

    fn encode(&mut self, payload: &[u8], buffer: &mut BytesMut) -> io::Result<()> {
        self.send.update(payload);
        let proof = tag(&self.send);
        self.send.update(&proof);
        buffer.reserve(RECORD_HEADER + AUTH_LENGTH + payload.len());
        buffer.extend_from_slice(&[APPLICATION_DATA, 3, 3]);
        buffer.put_u16((AUTH_LENGTH + payload.len()) as u16);
        buffer.extend_from_slice(&proof);
        buffer.extend_from_slice(payload);
        Ok(())
    }
}

fn chain(key: &hmac::Key, random: &[u8], side: &[u8]) -> hmac::Context {
    let mut context = hmac::Context::with_key(key);
    context.update(random);
    context.update(side);
    context
}

fn tag(context: &hmac::Context) -> [u8; AUTH_LENGTH] {
    context.clone().sign().as_ref()[..AUTH_LENGTH]
        .try_into()
        .unwrap()
}

fn matches_tag(expected: &[u8], context: &hmac::Context) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(expected.ct_eq(&tag(context)))
}

fn parse_name(value: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(value.to_owned()).map_err(invalid)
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
