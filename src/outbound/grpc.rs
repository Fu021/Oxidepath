use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::http::{HeaderValue, Request, Uri};
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        ProxyIo, Target, dial_server,
        grpc::{
            self,
            client::{Connection, Lease},
        },
    },
};

use super::{Stream, scalar::Scalar, tls};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    #[serde(deserialize_with = "text")]
    grpc_service_name: String,
    #[serde(deserialize_with = "text")]
    grpc_user_agent: String,
    #[serde(deserialize_with = "integer")]
    ping_interval: i64,
    #[serde(deserialize_with = "integer")]
    max_connections: i64,
    #[serde(deserialize_with = "integer")]
    min_streams: i64,
    #[serde(deserialize_with = "integer")]
    max_streams: i64,
}

pub(super) fn options<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<Options, Input::Error> {
    Option::<Options>::deserialize(input).map(Option::unwrap_or_default)
}

fn text<'de, Input: Deserializer<'de>>(input: Input) -> Result<String, Input::Error> {
    Option::<Scalar>::deserialize(input)?
        .map(Scalar::text)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(Input::Error::custom)
}

fn integer<'de, Input: Deserializer<'de>>(input: Input) -> Result<i64, Input::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .integer()
            .ok_or_else(|| Input::Error::custom("invalid gRPC integer")),
    }
}

pub(super) struct Client {
    request: Request<()>,
    ping_interval: Duration,
    max_connections: usize,
    min_streams: usize,
    max_streams: usize,
    slots: Mutex<Vec<Arc<Slot>>>,
}

#[derive(Default)]
struct Slot {
    active: Arc<AtomicUsize>,
    connections: AsyncMutex<Vec<Connection>>,
}

impl Client {
    pub fn new(server: &str, port: u16, servername: &str, options: Options) -> io::Result<Self> {
        let service = if options.grpc_service_name.is_empty() {
            "GunService"
        } else {
            &options.grpc_service_name
        };
        let authority = if !servername.is_empty() {
            servername.to_owned()
        } else if server.parse::<Ipv6Addr>().is_ok() {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(grpc::service_path(service))
            .build()
            .map_err(io::Error::other)?;
        let user_agent = if options.grpc_user_agent.is_empty() {
            HeaderValue::from_static("grpc-go/1.36.0")
        } else {
            HeaderValue::from_str(&options.grpc_user_agent).map_err(io::Error::other)?
        };
        let default_pool =
            options.max_connections == 0 && options.min_streams == 0 && options.max_streams == 0;
        let max_connections = if default_pool {
            1
        } else {
            usize::try_from(options.max_connections).unwrap_or_default()
        };
        Ok(Self {
            request: grpc::client::request(uri, user_agent)?,
            ping_interval: Duration::from_nanos(
                options.ping_interval.wrapping_mul(1_000_000_000).max(0) as u64,
            ),
            max_connections,
            min_streams: usize::try_from(options.min_streams).unwrap_or_default(),
            max_streams: usize::try_from(options.max_streams).unwrap_or_default(),
            slots: Mutex::default(),
        })
    }

    pub async fn connect(
        &self,
        endpoint: &Target,
        tls: Option<&tls::TransportClient>,
        config: &Config,
        resolver: Option<&Resolver>,
        dialing: Option<&super::Dialing>,
    ) -> io::Result<(grpc::Stream, IpAddr)> {
        self.connect_with(|| async {
            let (socket, remote) = dial_server(endpoint, config, resolver, dialing).await?;
            Ok((secure_stream(socket, tls, config, resolver).await?, remote))
        })
        .await
    }

    pub(super) async fn connect_with<Io, Dial>(
        &self,
        dial: impl Fn() -> Dial,
    ) -> io::Result<(grpc::Stream, IpAddr)>
    where
        Io: ProxyIo + 'static,
        Dial: Future<Output = io::Result<(Io, IpAddr)>>,
    {
        let (slot, slot_lease) = self.acquire();
        let (connection, lease) = match self.connection(&slot, &dial).await {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                self.connection(&slot, &dial).await?
            }
            result => result?,
        };
        match connection.open(self.request.clone()).await {
            Ok(stream) => Ok((stream.with_leases(slot_lease, lease), connection.remote)),
            Err(error) if error.is_go_away() || error.is_io() || connection.is_closed() => {
                connection.retire();
                let (fresh, lease) = self.connection(&slot, &dial).await?;
                let stream = fresh
                    .open(self.request.clone())
                    .await
                    .map_err(io::Error::other)?;
                Ok((stream.with_leases(slot_lease, lease), fresh.remote))
            }
            Err(error) => Err(io::Error::other(error)),
        }
    }

    fn acquire(&self) -> (Arc<Slot>, Lease) {
        let mut slots = self.slots.lock().unwrap();
        if let Some((slot, active)) = slots
            .iter()
            .map(|slot| (slot, slot.active.load(Ordering::Relaxed)))
            .min_by_key(|(_, active)| *active)
        {
            let reuse = if self.max_connections > 0 {
                slots.len() >= self.max_connections || active < self.min_streams
            } else {
                active < self.max_streams
            };
            if active == 0 || reuse {
                return (Arc::clone(slot), Lease::new(&slot.active));
            }
        }
        let slot = Arc::new(Slot::default());
        let lease = Lease::new(&slot.active);
        slots.push(Arc::clone(&slot));
        (slot, lease)
    }

    async fn connection<Io, Dial>(
        &self,
        slot: &Slot,
        dial: &impl Fn() -> Dial,
    ) -> io::Result<(Connection, Lease)>
    where
        Io: ProxyIo + 'static,
        Dial: Future<Output = io::Result<(Io, IpAddr)>>,
    {
        let mut connections = slot.connections.lock().await;
        loop {
            connections.retain(|connection| !connection.is_closed());
            if let Some(connection) = connections
                .iter()
                .find(|connection| connection.is_established() && connection.has_capacity())
            {
                return Ok((connection.clone(), connection.reserve()));
            }
            let Some(pending) = connections
                .iter()
                .find(|connection| !connection.is_established())
            else {
                break;
            };
            if !pending.established().await {
                pending.retire();
            }
        }
        let (stream, remote) = dial().await?;
        let connection = Connection::start(stream, remote, self.ping_interval).await?;
        let lease = connection.reserve();
        connections.push(connection.clone());
        Ok((connection, lease))
    }
}

pub(super) async fn secure_stream<Io: ProxyIo + 'static>(
    socket: Io,
    tls: Option<&tls::TransportClient>,
    config: &Config,
    resolver: Option<&Resolver>,
) -> io::Result<Stream<Io>> {
    let stream = match tls {
        Some(tls) => tls.connect(socket, config, resolver).await?,
        None => Stream::Left(socket),
    };
    let negotiated_h2 = match &stream {
        Either::Left(_) => true,
        Either::Right(secure) => match secure.as_ref() {
            Either::Left(Either::Left(ech)) => ech.get_ref().1.alpn_protocol() == Some(b"h2"),
            Either::Left(Either::Right(standard))
                if matches!(tls, Some(tls::TransportClient::Standard(_))) =>
            {
                standard.get_ref().1.alpn_protocol() == Some(b"h2")
            }
            Either::Right(Either::Right(Either::Left(jls))) => {
                matches!(
                    tls,
                    Some(tls::TransportClient::Tcp(tls::TcpSecurity::Jls {
                        exposes_alpn: true,
                        ..
                    }))
                ) && jls.get_ref().1.alpn_protocol() == Some(b"h2")
            }
            _ => true,
        },
    };
    if !negotiated_h2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "gRPC upstream did not negotiate HTTP/2",
        ));
    }
    Ok(stream)
}
