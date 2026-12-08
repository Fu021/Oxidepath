use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use hyper::{Method, Response, StatusCode, body::Bytes};
use quinn::{
    Connection, Endpoint, EndpointConfig, RecvStream, Runtime, SendStream, TokioRuntime,
    TransportConfig, VarInt, congestion::BbrProfile, crypto::rustls::QuicServerConfig,
};
use tokio_rustls::rustls::ServerConfig;

use super::{
    DEFAULT_UDP_MTU, MAX_ADDRESS, MAX_DATAGRAM, MAX_PADDING, Obfuscation, ReceiveWindows, brutal,
    padding, parse_datagram, read_string, read_varint, send_datagram, write_string,
};
use crate::tunnel::{Target, udp_fragments::Fragment, udp_fragments::Reassembly};

pub(crate) struct Server {
    quic: quinn::ServerConfig,
    users: BTreeMap<String, Arc<str>>,
    obfuscation: Option<Obfuscation>,
    receive_rate: u64,
    send_rate: u64,
    ignore_client_bandwidth: bool,
    udp_mtu: usize,
}

pub(crate) struct Options {
    pub users: BTreeMap<String, String>,
    pub obfuscation: Option<Obfuscation>,
    pub receive_rate: u64,
    pub send_rate: u64,
    pub ignore_client_bandwidth: bool,
    pub udp_mtu: usize,
    pub windows: ReceiveWindows,
    pub cwnd: i64,
    pub profile: BbrProfile,
}

type H3 = h3::server::Connection<h3_quinn::Connection, Bytes>;

impl Server {
    pub(crate) fn new(tls: ServerConfig, options: Options) -> io::Result<Self> {
        let tls = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let mut quic = quinn::ServerConfig::with_crypto(Arc::new(tls));
        let mut transport = TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(1024_u32.into())
            .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .stream_receive_window(options.windows.stream)
            .receive_window(options.windows.connection)
            .receive_window_limits(
                options.windows.max_stream,
                options.windows.max_connection,
                std::time::Instant::now,
            )
            .congestion_controller_factory(Arc::new(brutal::ServerFactory(
                options.cwnd,
                options.profile,
            )));
        quic.transport_config(Arc::new(transport));
        Ok(Self {
            quic,
            users: options
                .users
                .into_iter()
                .map(|(user, password)| (password, Arc::from(user)))
                .collect(),
            obfuscation: options.obfuscation,
            receive_rate: options.receive_rate,
            send_rate: options.send_rate,
            ignore_client_bandwidth: options.ignore_client_bandwidth,
            udp_mtu: if options.udp_mtu == 0 {
                DEFAULT_UDP_MTU
            } else {
                options.udp_mtu
            },
        })
    }

    pub(crate) fn endpoint(&self, socket: UdpSocket) -> io::Result<Endpoint> {
        let mut socket = TokioRuntime.wrap_udp_socket(socket)?;
        if let Some(obfuscation) = &self.obfuscation {
            socket = obfuscation.wrap(socket, None);
        }
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(self.quic.clone()),
            socket,
            Arc::new(TokioRuntime),
        )
    }

    pub(crate) async fn authenticate(&self, connection: &Connection) -> io::Result<(Arc<str>, H3)> {
        let mut h3 = H3::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(io::Error::other)?;
        while let Some(request) = h3.accept().await.map_err(io::Error::other)? {
            let (request, mut stream) =
                request.resolve_request().await.map_err(io::Error::other)?;
            let uri = request.uri();
            if request.method() == Method::POST
                && uri.path() == "/auth"
                && uri
                    .authority()
                    .is_some_and(|authority| authority.as_str() == "hysteria")
                && let Some(password) = request
                    .headers()
                    .get("hysteria-auth")
                    .and_then(|password| password.to_str().ok())
                && let Some(user) = self.users.get(password)
            {
                let client_rate = request
                    .headers()
                    .get("hysteria-cc-rx")
                    .and_then(|rate| rate.to_str().ok()?.parse::<u64>().ok())
                    .unwrap_or(0);
                if !(self.receive_rate > 0 && self.ignore_client_bandwidth && client_rate == 0) {
                    let rate = match (self.receive_rate, self.ignore_client_bandwidth, client_rate)
                    {
                        (0, true, _) | (_, _, 0) => 0,
                        (_, _, client) if self.send_rate == 0 => client,
                        (_, _, client) => client.min(self.send_rate),
                    };
                    brutal::authorize(connection, rate);
                    let response = Response::builder()
                        .status(233)
                        .header("hysteria-udp", "true")
                        .header(
                            "hysteria-cc-rx",
                            if rate == 0 {
                                "auto".to_owned()
                            } else {
                                self.receive_rate.to_string()
                            },
                        )
                        .header("hysteria-padding", padding(256..2048))
                        .body(())
                        .map_err(io::Error::other)?;
                    stream
                        .send_response(response)
                        .await
                        .map_err(io::Error::other)?;
                    stream.finish().await.map_err(io::Error::other)?;
                    return Ok((user.clone(), h3));
                }
            }
            let rejected = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("content-type", "text/plain; charset=utf-8")
                .header("x-content-type-options", "nosniff")
                .body(())
                .unwrap();
            stream
                .send_response(rejected)
                .await
                .map_err(io::Error::other)?;
            stream
                .send_data(Bytes::from_static(b"404 page not found\n"))
                .await
                .map_err(io::Error::other)?;
            stream.finish().await.map_err(io::Error::other)?;
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }

    pub(crate) fn association(&self, connection: Connection, id: u32) -> Association {
        Association {
            connection,
            id,
            packet: 0,
            mtu: self.udp_mtu,
        }
    }
}

pub(crate) async fn read_tcp(reader: &mut RecvStream) -> io::Result<Target> {
    if read_varint(reader).await? != 0x401 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let address = read_string(reader, MAX_ADDRESS).await?;
    read_string(reader, MAX_PADDING).await?;
    std::str::from_utf8(&address)
        .ok()
        .and_then(target)
        .ok_or(io::ErrorKind::InvalidData.into())
}

pub(crate) async fn respond(sender: &mut SendStream, error: Option<&str>) -> io::Result<()> {
    let mut output = vec![u8::from(error.is_some())];
    let error = error.unwrap_or_default().as_bytes();
    write_string(&mut output, &error[..error.len().min(super::MAX_MESSAGE)]);
    write_string(&mut output, padding(128..1024).as_bytes());
    sender.write_all(&output).await?;
    Ok(())
}

pub(crate) fn datagram_id(packet: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(packet.get(..4)?.try_into().ok()?))
}

pub(crate) fn datagram(frame: Bytes) -> Option<Fragment<Target>> {
    parse_datagram(frame, target)
}

pub(crate) fn reassembly() -> Reassembly<Target> {
    Reassembly::new(MAX_DATAGRAM)
}

pub(crate) struct Association {
    connection: Connection,
    id: u32,
    packet: u16,
    mtu: usize,
}

impl Association {
    pub(crate) async fn send(&mut self, source: SocketAddr, payload: &[u8]) -> io::Result<()> {
        self.packet = self.packet.wrapping_add(1);
        send_datagram(
            &self.connection,
            self.id,
            self.packet,
            self.mtu,
            &source.to_string(),
            payload,
        )
        .await
    }
}

fn target(address: &str) -> Option<Target> {
    let (host, port) = address.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(Target {
        host: host.to_owned(),
        port: port.parse().ok()?,
    })
}

pub(crate) fn close(connection: &Connection) {
    connection.close(VarInt::from_u32(0), b"");
}
