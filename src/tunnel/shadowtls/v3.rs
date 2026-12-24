use std::{
    io::{self, Cursor},
    sync::Arc,
};

use aws_lc_rs::{
    digest::{Context, Digest, SHA256},
    hmac, rand,
};
use rustls_shaped::{
    ClientConfig, ClientConnection, Error,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, ClientHelloSessionId,
        FinalizesClientHello,
    },
    pki_types::ServerName,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::{
    bytes::{Buf, BufMut, Bytes, BytesMut},
    codec::{Decoder, Encoder, Framed},
};

use super::{
    ALERT, ALERT_LEN, APPLICATION_DATA, MAX_PAYLOAD, RECORD_HEADER, RecordCodec, RecordStream,
    take_record,
};

const SESSION_START: usize = 39;
const AUTH_START: usize = SESSION_START + 28;
const SESSION_END: usize = SESSION_START + 32;
const AUTH_LENGTH: usize = 4;
const SERVER_RANDOM_START: usize = 11;
const SERVER_RANDOM_END: usize = SERVER_RANDOM_START + 32;
const TLS_HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
pub(crate) const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub(crate) type Stream<Io = TcpStream> = RecordStream<Records, Io>;

pub(crate) struct Client {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    password: Vec<u8>,
    key: Arc<hmac::Key>,
    fingerprinted: bool,
}

pub(crate) struct Options<'a> {
    pub name: &'a str,
    pub config: ClientConfig,
    pub password: &'a str,
}

impl Client {
    pub fn new(options: Options<'_>) -> io::Result<Self> {
        let name = parse_name(options.name)?;
        let mut config = options.config;
        let key = Arc::new(hmac::Key::new(
            hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            options.password.as_bytes(),
        ));
        let customizer = config.client_hello_customizer.take();
        let fingerprinted = customizer.is_some();
        config.client_hello_customizer = Some(Arc::new(ClientHelloAuth {
            finalizer: Arc::new(SessionProof(Arc::clone(&key))),
            customizer,
        }));
        Ok(Self {
            config: Arc::new(config),
            name,
            password: options.password.as_bytes().to_vec(),
            key,
            fingerprinted,
        })
    }

    pub async fn connect<Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        mut socket: Io,
    ) -> io::Result<Stream<Io>> {
        let mut tls =
            ClientConnection::new(Arc::clone(&self.config), self.name.clone()).map_err(invalid)?;
        let mut handshake = None;
        let mut outgoing = Vec::new();
        let mut fingerprint_retry = false;
        while tls.is_handshaking() || tls.wants_write() {
            while tls.wants_write() {
                outgoing.clear();
                tls.write_tls(&mut outgoing)?;
                if outgoing.is_empty() {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                if std::mem::take(&mut fingerprint_retry) {
                    write_legacy_retry_session_id(&mut outgoing)?;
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
                fingerprint_retry = self.fingerprinted && random == HELLO_RETRY_RANDOM;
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
        crate::logging::print(
            crate::config::LogLevel::Debug,
            "[ShadowTLS] handshake success",
        );
        if tls.protocol_version() == Some(rustls_shaped::ProtocolVersion::TLSv1_3)
            && !handshake.authorized
        {
            return Err(invalid("ShadowTLS v3 server did not authenticate"));
        }
        crate::logging::log(crate::config::LogLevel::Debug, || {
            let random: String = handshake
                .random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("[ShadowTLS] authorized, server random extracted: {random}")
        });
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

fn write_legacy_retry_session_id(mut records: &mut [u8]) -> io::Result<()> {
    while let Some(header) = records.first_chunk::<RECORD_HEADER>() {
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let (record, remaining) = records
            .split_at_mut_checked(RECORD_HEADER + length)
            .ok_or_else(|| invalid("incomplete ShadowTLS v3 retry record"))?;
        let handshake = record[0] == TLS_HANDSHAKE;
        let payload = &mut record[RECORD_HEADER..];
        if handshake && payload.first() == Some(&CLIENT_HELLO) {
            if payload.get(SESSION_START - 1) != Some(&32) {
                return Err(invalid("invalid ShadowTLS v3 retry session ID length"));
            }
            let session_id = payload
                .get_mut(SESSION_START..SESSION_END)
                .ok_or_else(|| invalid("incomplete ShadowTLS v3 retry session ID"))?;
            return rand::fill(session_id).map_err(invalid);
        }
        records = remaining;
    }
    Err(invalid("missing ShadowTLS v3 retry ClientHello"))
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

#[derive(Debug)]
struct ClientHelloAuth {
    finalizer: Arc<SessionProof>,
    customizer: Option<Arc<dyn ClientHelloCustomizer>>,
}

impl ClientHelloCustomizer for ClientHelloAuth {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let plan = match &self.customizer {
            Some(customizer) => customizer
                .build_client_hello_plan(context)?
                .unwrap_or_default(),
            None => ClientHelloPlan::new(),
        };
        Ok(Some(
            plan.with_session_id(ClientHelloSessionId::try_from(vec![0; 32])?)
                .with_finalizer(self.finalizer.clone()),
        ))
    }
}

struct SessionProof(Arc<hmac::Key>);

impl std::fmt::Debug for SessionProof {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str("ShadowTLS v3 session proof")
    }
}

impl FinalizesClientHello for SessionProof {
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
        let proof = hmac::sign(&self.0, bytes);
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

    /// 对端先发来告警时不再回应，其余情况都以随机内容的告警结束，形似加密后的告警。
    fn alert(&self, end: Option<&io::Error>) -> Option<[u8; ALERT_LEN]> {
        if end.is_some_and(|error| error.kind() == io::ErrorKind::ConnectionAborted) {
            return None;
        }
        let mut record = [0; ALERT_LEN];
        rand::fill(&mut record[RECORD_HEADER..]).ok()?;
        record[..RECORD_HEADER].copy_from_slice(&[
            ALERT,
            3,
            3,
            0,
            (ALERT_LEN - RECORD_HEADER) as u8,
        ]);
        Some(record)
    }
}

impl Decoder for Records {
    type Item = Bytes;
    type Error = io::Error;

    fn decode(&mut self, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
        while let Some(mut record) = take_record(buffer) {
            if record[0] == ALERT {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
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

pub(super) fn verify_hello(frame: &[u8], password: &[u8]) -> bool {
    let Some(hello) = frame.get(RECORD_HEADER..) else {
        return false;
    };
    if frame[0] != TLS_HANDSHAKE
        || hello.len() < SESSION_END
        || hello[0] != CLIENT_HELLO
        || hello[SESSION_START - 1] != 32
    {
        return false;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
    let mut proof = hmac::Context::with_key(&key);
    proof.update(&hello[..AUTH_START]);
    proof.update(&[0; AUTH_LENGTH]);
    proof.update(&hello[SESSION_END..]);
    matches_tag(&hello[AUTH_START..SESSION_END], &proof)
}

pub(super) struct ServerHandshake {
    mask: Digest,
    handshake: hmac::Context,
    records: Records,
}

impl ServerHandshake {
    pub(super) fn new(password: &[u8], random: &[u8]) -> Self {
        let mut mask = Context::new(&SHA256);
        mask.update(password);
        mask.update(random);
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
        Self {
            mask: mask.finish(),
            handshake: chain(&key, random, b""),
            records: Records {
                send: Box::new(chain(&key, random, b"S")),
                receive: Box::new(chain(&key, random, b"C")),
                handshake: None,
            },
        }
    }

    pub(super) fn wrap(&mut self, record: &mut Vec<u8>) -> io::Result<()> {
        if record[0] == APPLICATION_DATA {
            let len = u16::try_from(record.len() - RECORD_HEADER + AUTH_LENGTH)
                .map_err(|_| invalid("oversized ShadowTLS handshake record"))?;
            for (byte, key) in record[RECORD_HEADER..]
                .iter_mut()
                .zip(self.mask.as_ref().iter().cycle())
            {
                *byte ^= key;
            }
            self.handshake.update(&record[RECORD_HEADER..]);
            record[3..RECORD_HEADER].copy_from_slice(&len.to_be_bytes());
            record.splice(RECORD_HEADER..RECORD_HEADER, tag(&self.handshake));
        }
        Ok(())
    }

    pub(super) fn accept(&mut self, frame: &[u8]) -> Option<Bytes> {
        if frame[0] != APPLICATION_DATA || frame.len() <= RECORD_HEADER + AUTH_LENGTH {
            return None;
        }
        let mut trial = (*self.records.receive).clone();
        let payload = &frame[RECORD_HEADER + AUTH_LENGTH..];
        let proof = &frame[RECORD_HEADER..RECORD_HEADER + AUTH_LENGTH];
        trial.update(payload);
        if !matches_tag(proof, &trial) {
            return None;
        }
        trial.update(proof);
        *self.records.receive = trial;
        Some(Bytes::copy_from_slice(payload))
    }

    pub(super) fn finish(self, socket: TcpStream, received: Bytes) -> Stream {
        RecordStream {
            framed: Framed::new(socket, self.records),
            received,
        }
    }
}
