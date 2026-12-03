use std::{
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
        Target, dial_endpoint,
        grpc::{
            self,
            client::{Connection, Lease},
        },
    },
};

use super::{Stream, tls};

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

#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    Text(String),
    Integer(i64),
    Unsigned(u64),
    Float(f64),
}

pub(super) fn options<'de, Input: Deserializer<'de>>(
    input: Input,
) -> Result<Options, Input::Error> {
    Option::<Options>::deserialize(input).map(Option::unwrap_or_default)
}

fn text<'de, Input: Deserializer<'de>>(input: Input) -> Result<String, Input::Error> {
    Ok(match Option::<Scalar>::deserialize(input)? {
        None => String::new(),
        Some(Scalar::Text(value)) => value,
        Some(Scalar::Integer(value)) => value.to_string(),
        Some(Scalar::Unsigned(value)) => value.to_string(),
        Some(Scalar::Float(value)) => {
            let value = format!("{value:E}");
            match value.split_once('E') {
                Some((mantissa, exponent)) => {
                    let exponent = exponent.parse::<i32>().map_err(Input::Error::custom)?;
                    format!("{mantissa}E{exponent:+03}")
                }
                None => value,
            }
        }
    })
}

fn integer<'de, Input: Deserializer<'de>>(input: Input) -> Result<i64, Input::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(Scalar::Integer(value)) => Ok(value),
        Some(Scalar::Unsigned(value)) => Ok(value as i64),
        Some(Scalar::Float(value)) => Ok(value as i64),
        Some(Scalar::Text(value)) => {
            parse_integer(&value).ok_or_else(|| Input::Error::custom("invalid gRPC integer"))
        }
    }
}

fn parse_integer(value: &str) -> Option<i64> {
    let negative = value.starts_with('-');
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    let (radix, digits) = match unsigned.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &unsigned[2..]),
        [b'0', b'o' | b'O', ..] => (8, &unsigned[2..]),
        [b'0', b'b' | b'B', ..] => (2, &unsigned[2..]),
        [b'0', ..] if unsigned.len() > 1 => (8, &unsigned[1..]),
        _ => (10, unsigned),
    };
    let digits = if radix != 10 {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits.split('_').any(str::is_empty) || digits.starts_with(['+', '-']) {
        return None;
    }
    let magnitude = i128::from(u64::from_str_radix(&digits.replace('_', ""), radix).ok()?);
    i64::try_from(if negative { -magnitude } else { magnitude }).ok()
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
    ) -> io::Result<(grpc::Stream, IpAddr)> {
        let (slot, slot_lease) = self.acquire();
        let (connection, lease) = match self
            .connection(&slot, endpoint, tls, config, resolver)
            .await
        {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                self.connection(&slot, endpoint, tls, config, resolver)
                    .await?
            }
            result => result?,
        };
        match connection.open(self.request.clone()).await {
            Ok(stream) => Ok((stream.with_leases(slot_lease, lease), connection.remote)),
            Err(error) if error.is_go_away() || error.is_io() || connection.is_closed() => {
                connection.retire();
                let (fresh, lease) = self
                    .connection(&slot, endpoint, tls, config, resolver)
                    .await?;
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

    async fn connection(
        &self,
        slot: &Slot,
        endpoint: &Target,
        tls: Option<&tls::TransportClient>,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(Connection, Lease)> {
        let mut connections = slot.connections.lock().await;
        connections.retain(|connection| !connection.is_closed());
        if let Some(connection) = connections
            .iter()
            .find(|connection| connection.has_capacity())
        {
            return Ok((connection.clone(), connection.reserve()));
        }
        let socket = dial_endpoint(endpoint, config, resolver).await?;
        let remote = socket.peer_addr()?.ip().to_canonical();
        let stream = match tls {
            Some(tls) => tls.connect(socket, config, resolver).await?,
            None => Stream::Left(socket),
        };
        if let Either::Right(tls) = &stream
            && let Either::Left(tls) = tls.as_ref()
            && tls.get_ref().1.alpn_protocol() != Some(b"h2")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gRPC upstream did not negotiate HTTP/2",
            ));
        }
        let connection = Connection::start(stream, remote, self.ping_interval).await?;
        let lease = connection.reserve();
        connections.push(connection.clone());
        Ok((connection, lease))
    }
}
