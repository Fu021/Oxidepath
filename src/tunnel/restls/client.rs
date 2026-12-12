use std::{cell::RefCell, io, sync::Arc};

use super::{BAD, Config, DENIED, Hello, Key, Negotiated, records};
use crate::tunnel::ProxyIo;
use rustls_shaped::{
    ClientConfig, ClientConnection, Error, NamedGroup,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, ClientHelloSessionId,
        FinalizesClientHello,
    },
    crypto::{ActiveKeyExchange, SupportedKxGroup, aws_lc_rs::kx_group},
    pki_types::ServerName,
};
use tokio::io::{AsyncWriteExt, DuplexStream};

// TLS 1.2 authenticates the client's ephemeral public key in ClientHello,
// before the server chooses the curve. Limit pre-generated keys to this
// handshake, even when two handshakes share a runtime thread.
tokio::task_local! {
    static EPHEMERAL:RefCell<Vec<Box<dyn ActiveKeyExchange>>>;
}

#[derive(Debug)]
struct Prepared(&'static dyn SupportedKxGroup);
impl SupportedKxGroup for Prepared {
    fn name(&self) -> NamedGroup {
        self.0.name()
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        EPHEMERAL
            .try_with(|keys| {
                let mut keys = keys.borrow_mut();
                let index = keys
                    .iter()
                    .position(|k| k.group() == self.name())
                    .ok_or_else(|| Error::General("missing ResTLS ephemeral key".into()))?;
                Ok(keys.swap_remove(index))
            })
            .map_err(|_| Error::General("missing ResTLS handshake".into()))?
    }
}

pub(crate) static GROUPS: [&dyn SupportedKxGroup; 3] = [
    &Prepared(kx_group::X25519),
    &Prepared(kx_group::SECP256R1),
    &Prepared(kx_group::SECP384R1),
];

struct Auth {
    key: Key,
    session: Option<Key>,
    profile: Option<Arc<dyn ClientHelloCustomizer>>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResTLS authentication")
    }
}

impl ClientHelloCustomizer for Auth {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        let plan = match &self.profile {
            Some(profile) => profile
                .build_client_hello_plan(context)?
                .unwrap_or_default(),
            None => ClientHelloPlan::new(),
        };
        let session = ClientHelloSessionId::try_from(self.session.unwrap_or_default().to_vec())?;
        let plan = plan.with_session_id(session);
        Ok(Some(if self.session.is_none() {
            plan.with_finalizer(Arc::new(Self {
                key: self.key,
                profile: None,
                session: None,
            }))
        } else {
            plan
        }))
    }
}

impl FinalizesClientHello for Auth {
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        let tag = Hello::parse(bytes)
            .filter(|h| h.session.len() == 32)
            .and_then(|h| h.proof(&self.key))
            .ok_or_else(|| Error::General("invalid ResTLS ClientHello".into()))?;
        bytes[39..55].copy_from_slice(&tag.as_bytes()[..16]);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes[55..71]);
        Ok(())
    }
}

pub(crate) struct Client {
    pub config: Arc<Config>,
    pub tls: Arc<ClientConfig>,
    pub name: String,
    pub tls12: bool,
}

impl Client {
    pub(crate) async fn connect<T: ProxyIo + 'static>(
        &self,
        socket: T,
    ) -> io::Result<DuplexStream> {
        let mut tls = (*self.tls).clone();
        let mut keys = Vec::new();
        let session = if self.tls12 {
            let mut session = [0; 32];
            for (slot, group) in session.chunks_mut(11).zip([
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ]) {
                let kx = group.start().map_err(io::Error::other)?;
                let tag = blake3::keyed_hash(&self.config.key, kx.pub_key());
                slot.copy_from_slice(&tag.as_bytes()[..slot.len()]);
                keys.push(kx);
            }
            Some(session)
        } else {
            None
        };
        tls.client_hello_customizer = Some(Arc::new(Auth {
            key: self.config.key,
            session,
            profile: tls.client_hello_customizer.take(),
        }));
        let name = ServerName::try_from(self.name.clone()).map_err(io::Error::other)?;
        let tls = ClientConnection::new(Arc::new(tls), name).map_err(io::Error::other)?;
        EPHEMERAL
            .scope(RefCell::new(keys), self.handshake(socket, tls))
            .await
    }

    async fn handshake<T: ProxyIo + 'static>(
        &self,
        mut socket: T,
        mut tls: ClientConnection,
    ) -> io::Result<DuplexStream> {
        let mut negotiated: Option<Negotiated> = None;
        let mut masked = false;
        let mut ccs = false;
        let mut flight = Vec::new();
        loop {
            flight.clear();
            while tls.wants_write() {
                if tls.write_tls(&mut flight)? == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            if !flight.is_empty() {
                socket.write_all(&flight).await?;
                socket.flush().await?;
                if let Some(hs) = &mut negotiated
                    && hs.tls13
                {
                    let mut frames = &flight[..];
                    while frames.len() >= 5 {
                        let n = 5 + usize::from(u16::from_be_bytes([frames[3], frames[4]]));
                        let (record, tail) = frames.split_at_checked(n).ok_or(BAD)?;
                        if record[0] == 23 {
                            hs.finished = record.to_vec();
                        }
                        frames = tail;
                    }
                }
            }
            if !tls.is_handshaking() {
                break;
            }
            let mut frame = crate::tunnel::shadowtls::server::read_frame(&mut socket).await?;
            if let Some(hs) = &mut negotiated {
                if frame[0] == 20 {
                    ccs = true
                } else if !masked
                    && ((hs.tls13 && frame[0] == 23) || (!hs.tls13 && ccs && frame[0] == 22))
                {
                    hs.mask(&self.config.key, &mut frame)?;
                    masked = true;
                }
            } else {
                let hs = Negotiated::parse(&frame).ok_or(BAD)?;
                if hs.tls13 == self.tls12 {
                    return Err(DENIED.into());
                }
                negotiated = Some(hs);
            }
            let mut input = frame.as_slice();
            while !input.is_empty() {
                if tls.read_tls(&mut input)? == 0 {
                    return Err(BAD.into());
                }
                tls.process_new_packets().map_err(io::Error::other)?;
            }
        }
        let hs = negotiated.ok_or(BAD)?;
        if !masked || (hs.tls13 && hs.finished.is_empty()) {
            return Err(DENIED.into());
        }
        Ok(records::start(
            records::wire(socket),
            &self.config,
            hs,
            records::Peer::Client(Box::new(tls)),
        ))
    }
}
