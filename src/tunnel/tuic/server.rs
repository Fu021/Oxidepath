use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use hyper::body::Bytes;
use quinn::{
    Connection, Endpoint, RecvStream, SendStream, TokioRuntime, VarInt, congestion,
    crypto::rustls::QuicServerConfig,
};
use subtle::ConstantTimeEq;
use tokio::{io::AsyncReadExt, task::JoinSet, time::timeout};
use tokio_rustls::rustls::ServerConfig;

use super::{
    AUTHENTICATE, CONNECT, DISSOCIATE, MAX_DATAGRAM, MAX_NATIVE_FRAGMENT, MAX_UDP_PAYLOAD, PACKET,
    PACKET_HEADER_V5, PACKET_OVERHEAD, Protocol, RESPONSE, RelayMode, VERSION_V4, VERSION_V5,
    encode_v4_packet, encode_v5_packet, parse_v4, parse_v5, send_native_v5, send_stream,
};
use crate::tunnel::{
    Target,
    quic::datagram_transport,
    udp_fragments::{Fragment, Reassembly},
    vless::{decode_packet_address, encode_packet_address, parse_standard_uuid},
};

const UDP_BUFFER: usize = PACKET_HEADER_V5 + 259 + MAX_UDP_PAYLOAD;
const USER_TIMEOUT: u64 = 1000;
/// The number of streams that mihomo allows a client to open.
const MAX_STREAMS: VarInt = VarInt::from_u32(u32::MAX);
const MAX_INCOMING_STREAMS: usize = 32;
const STREAM_WINDOW: u32 = 15 * 1024 * 1024;
const CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;

struct User {
    name: Arc<str>,
    password: String,
}

pub(crate) struct Server {
    quic: quinn::ServerConfig,
    tokens: Vec<[u8; 32]>,
    users: HashMap<[u8; 16], User>,
    auth_timeout: Duration,
    max_fragment: usize,
}

#[derive(Hash)]
pub(crate) struct Options {
    pub tokens: Vec<String>,
    pub users: BTreeMap<String, String>,
    pub congestion: String,
    pub profile: String,
    pub cwnd: i64,
    pub idle: u64,
    pub auth_timeout: u64,
    pub max_fragment: usize,
}

impl Server {
    pub(crate) fn new(mut tls: ServerConfig, options: Options) -> io::Result<Self> {
        tls.max_early_data_size = u32::MAX;
        let mut transport = datagram_transport();
        transport
            .max_idle_timeout(Some(
                Duration::from_millis(if options.idle == 0 {
                    15000
                } else {
                    options.idle
                })
                .try_into()
                .map_err(io::Error::other)?,
            ))
            .max_concurrent_bidi_streams(MAX_STREAMS)
            .max_concurrent_uni_streams(MAX_STREAMS)
            .stream_receive_window((STREAM_WINDOW / 10).into())
            .receive_window((CONNECTION_WINDOW / 10).into())
            .receive_window_limits(
                STREAM_WINDOW.into(),
                CONNECTION_WINDOW.into(),
                std::time::Instant::now,
            );
        let datagram = match options.max_fragment {
            0 => MAX_DATAGRAM,
            size => size.saturating_add(PACKET_OVERHEAD).min(MAX_DATAGRAM),
        };
        transport.max_datagram_frame_size(datagram as u16);
        match options.congestion.as_str() {
            "new_reno" | "new-reno" => {
                transport
                    .congestion_controller_factory(Arc::new(congestion::NewRenoConfig::default()));
            }
            "bbr" | "bbr_meta_v1" | "bbr_meta_v2" => {
                let profile = match options.profile.as_str() {
                    "conservative" => congestion::BbrProfile::Conservative,
                    "aggressive" => congestion::BbrProfile::Aggressive,
                    _ => congestion::BbrProfile::Standard,
                };
                let mut config = congestion::BbrConfig::default();
                config.profile(profile);
                let cwnd = if options.cwnd == 0 {
                    32
                } else {
                    options.cwnd.max(4)
                };
                let initial = (cwnd as u64)
                    .saturating_mul(1280)
                    .min(u64::MAX / 1_000_000_000);
                config.initial_window(initial);
                transport.congestion_controller_factory(Arc::new(config));
            }
            _ => {}
        }
        let tls = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let mut quic = quinn::ServerConfig::with_crypto(Arc::new(tls));
        quic.transport_config(Arc::new(transport));
        let tokens = options
            .tokens
            .into_iter()
            .map(|token| *blake3::hash(token.as_bytes()).as_bytes())
            .collect();
        let users = options
            .users
            .into_iter()
            .map(|(name, password)| {
                let uuid = parse_standard_uuid(&name).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid TUIC listener UUID {name:?}"),
                    )
                })?;
                let id = format!("{:032x}", u128::from_be_bytes(uuid));
                let name = format!(
                    "{}-{}-{}-{}-{}",
                    &id[..8],
                    &id[8..12],
                    &id[12..16],
                    &id[16..20],
                    &id[20..]
                );
                Ok::<_, io::Error>((
                    uuid,
                    User {
                        name: name.into(),
                        password,
                    },
                ))
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            quic,
            tokens,
            users,
            auth_timeout: Duration::from_millis(if options.auth_timeout == 0 {
                USER_TIMEOUT
            } else {
                options.auth_timeout
            }),
            max_fragment: if options.max_fragment == 0 {
                MAX_NATIVE_FRAGMENT
            } else {
                options.max_fragment.min(MAX_NATIVE_FRAGMENT)
            },
        })
    }

    pub(crate) fn endpoint(&self, socket: UdpSocket) -> io::Result<Endpoint> {
        Endpoint::new(
            crate::tunnel::quic::endpoint_config(crate::egress::SocketOptions::default()),
            Some(self.quic.clone()),
            socket,
            Arc::new(TokioRuntime),
        )
    }

    pub(crate) async fn authenticate(
        &self,
        connection: &Connection,
        zero_rtt: Option<quinn::ZeroRttAccepted>,
    ) -> io::Result<(Session, Commands)> {
        let mut commands = Commands::default();
        let mut queued = VecDeque::new();
        let mut zero_rtt = zero_rtt;
        let authorize = async {
            loop {
                let message = commands.next(connection).await?;
                if message.get(1) == Some(&AUTHENTICATE) {
                    if message.first() == Some(&VERSION_V5)
                        && let Some(accepted) = zero_rtt.take()
                    {
                        let _ = accepted.await;
                    }
                    return self.verify_user(connection, &message);
                }
                if queued.len() < MAX_INCOMING_STREAMS && message.get(1) == Some(&PACKET) {
                    queued.push_back(message);
                }
            }
        };
        match timeout(self.auth_timeout, authorize).await {
            Ok(Ok((protocol, user))) => {
                commands.queued = queued;
                Ok((
                    Session {
                        protocol,
                        user,
                        max_fragment: self.max_fragment,
                    },
                    commands,
                ))
            }
            Ok(Err(error)) => {
                connection.close(0xfffffff1_u32.into(), b"AuthenticationFailed");
                Err(error)
            }
            Err(error) => {
                connection.close(0xfffffff2_u32.into(), b"AuthenticationTimeout");
                Err(error.into())
            }
        }
    }

    fn verify_user(
        &self,
        connection: &Connection,
        message: &[u8],
    ) -> io::Result<(Protocol, Arc<str>)> {
        match message.first() {
            Some(&VERSION_V4) if message.len() == 34 => {
                if !self
                    .tokens
                    .iter()
                    .any(|expected| bool::from(expected.as_slice().ct_eq(&message[2..])))
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                Ok((Protocol::V4, Arc::from("")))
            }
            Some(&VERSION_V5) if message.len() == 50 => {
                let uuid: [u8; 16] = message[2..18].try_into().unwrap();
                let user = self
                    .users
                    .get(&uuid)
                    .ok_or(io::ErrorKind::PermissionDenied)?;
                let mut expected = [0u8; 32];
                connection
                    .export_keying_material(&mut expected, &uuid, user.password.as_bytes())
                    .map_err(|_| io::Error::other("failed to derive TUIC session token"))?;
                if !bool::from(expected.as_slice().ct_eq(&message[18..])) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                Ok((Protocol::V5, user.name.clone()))
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[derive(Default)]
pub(crate) struct Commands {
    queued: VecDeque<Bytes>,
    streams: JoinSet<io::Result<Bytes>>,
}

impl Commands {
    pub(crate) async fn next(&mut self, connection: &Connection) -> io::Result<Bytes> {
        if let Some(packet) = self.queued.pop_front() {
            return Ok(packet);
        }
        loop {
            tokio::select! {
                stream = connection.accept_uni(), if self.streams.len() < MAX_INCOMING_STREAMS => {
                    let mut stream = stream.map_err(io::Error::other)?;
                    self.streams.spawn(async move {
                        stream.read_to_end(UDP_BUFFER).await.map(Bytes::from).map_err(io::Error::other)
                    });
                }
                Some(result) = self.streams.join_next(), if !self.streams.is_empty() => {
                    if let Ok(Ok(command)) = result {
                        return Ok(command);
                    }
                }
            }
        }
    }
}

pub(crate) struct Session {
    protocol: Protocol,
    pub user: Arc<str>,
    max_fragment: usize,
}

impl Session {
    pub(crate) async fn request(&self, receive: &mut RecvStream) -> io::Result<Target> {
        let mut header = [0u8; 2];
        AsyncReadExt::read_exact(receive, &mut header).await?;
        if header != [self.protocol.version(), CONNECT] {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let address_type = receive.read_u8().await?;
        let length = match address_type {
            0 => usize::from(receive.read_u8().await?),
            1 => 4,
            2 => 16,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let mut address = vec![address_type];
        if address_type == 0 {
            address.push(length as u8);
        }
        let start = address.len();
        address.resize(start + length + 2, 0);
        AsyncReadExt::read_exact(receive, &mut address[start..]).await?;
        Ok(decode_target(&address)?.0)
    }

    pub(crate) async fn respond(&self, send: &mut SendStream, success: bool) -> io::Result<()> {
        if self.protocol == Protocol::V4 {
            send.write_all(&[VERSION_V4, RESPONSE, if success { 0 } else { 0xff }])
                .await?;
        }
        Ok(())
    }

    pub(crate) fn event(&self, packet: Bytes) -> Option<Event> {
        if *packet.first()? != self.protocol.version() {
            return None;
        }
        match *packet.get(1)? {
            PACKET => match self.protocol {
                Protocol::V4 => parse_v4(packet, decode_target),
                Protocol::V5 => {
                    parse_v5(packet, decode_target).map(|(id, fragment)| (u32::from(id), fragment))
                }
            }
            .map(|(id, fragment)| Event::Packet(id, fragment)),
            DISSOCIATE => match self.protocol {
                Protocol::V4 => Some(u32::from_be_bytes(packet.get(2..6)?.try_into().ok()?)),
                Protocol::V5 => Some(u32::from(u16::from_be_bytes(
                    packet.get(2..4)?.try_into().ok()?,
                ))),
            }
            .map(Event::Dissociate),
            _ => None,
        }
    }

    pub(crate) fn association(
        &self,
        connection: Connection,
        id: u32,
        mode: RelayMode,
    ) -> Association {
        Association {
            connection,
            protocol: self.protocol,
            id,
            mode,
            max_fragment: self.max_fragment,
            packet: 0,
        }
    }
}

pub(crate) enum Event {
    Packet(u32, Fragment<Target>),
    Dissociate(u32),
}

pub(crate) fn reassembly() -> Reassembly<Target> {
    Reassembly::new(MAX_UDP_PAYLOAD)
}

pub(crate) struct Association {
    connection: Connection,
    protocol: Protocol,
    mode: RelayMode,
    id: u32,
    packet: u16,
    max_fragment: usize,
}

impl Association {
    pub(crate) async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut destination = Vec::new();
        encode_packet_address(address, &mut destination);
        if self.protocol == Protocol::V4 {
            let frame = encode_v4_packet(self.id, &destination, payload);
            return if self.mode == RelayMode::Stream {
                send_stream(&self.connection, &frame).await
            } else {
                self.connection
                    .send_datagram_wait(frame.into())
                    .await
                    .map_err(io::Error::other)
            };
        }
        let id = self.id as u16;
        let sequence = self.packet;
        self.packet = self.packet.wrapping_add(1);
        if self.mode == RelayMode::Stream {
            let frame = encode_v5_packet(id, sequence, 1, 0, &destination, payload);
            return send_stream(&self.connection, &frame).await;
        }
        send_native_v5(
            &self.connection,
            id,
            sequence,
            &destination,
            payload,
            self.max_fragment,
        )
        .await
    }
}

fn decode_target(address: &[u8]) -> io::Result<(Target, usize)> {
    if address.first() == Some(&0) {
        let length = usize::from(*address.get(1).ok_or(io::ErrorKind::UnexpectedEof)?);
        let end = 2 + length;
        let host = std::str::from_utf8(address.get(2..end).ok_or(io::ErrorKind::UnexpectedEof)?)
            .map_err(io::Error::other)?
            .to_owned();
        let port = u16::from_be_bytes(
            address
                .get(end..end + 2)
                .ok_or(io::ErrorKind::UnexpectedEof)?
                .try_into()
                .unwrap(),
        );
        return Ok((Target { host, port }, end + 2));
    }
    let (endpoint, length) = decode_packet_address(address)?;
    Ok((
        Target {
            host: endpoint.ip().to_string(),
            port: endpoint.port(),
        },
        length,
    ))
}
