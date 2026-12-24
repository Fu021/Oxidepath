use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use hyper::{Method, Request, Response, body::Bytes};
use quinn::{Connection, Endpoint, Runtime, TokioRuntime, crypto::rustls::QuicServerConfig};
use tokio::io::AsyncRead;
use tokio_rustls::rustls::ServerConfig;

use super::{
    DEFAULT_UDP_MTU, MAX_ADDRESS, MAX_DATAGRAM, MAX_PADDING, Obfuscation, ReceiveWindows, brutal,
    padding, parse_datagram, read_string, read_varint, send_datagram, write_string,
};
use crate::tunnel::{
    Target, bbr,
    http3::Head,
    quic::{UNLIMITED_STREAMS, datagram_transport},
    udp_fragments::Fragment,
    udp_fragments::Reassembly,
};

/// 转发请求的帧类型。
pub(crate) const TCP_REQUEST: u64 = 0x401;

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
    pub profile: bbr::Profile,
}

impl Server {
    pub(crate) fn new(tls: ServerConfig, options: Options) -> io::Result<Self> {
        let tls = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let mut quic = quinn::ServerConfig::with_crypto(Arc::new(tls));
        let mut transport = datagram_transport();
        transport
            .max_concurrent_bidi_streams(UNLIMITED_STREAMS)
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
        self.endpoint_over(TokioRuntime.wrap_udp_socket(socket)?)
    }

    pub(crate) fn endpoint_over(
        &self,
        mut socket: Arc<dyn quinn::AsyncUdpSocket>,
    ) -> io::Result<Endpoint> {
        if let Some(obfuscation) = &self.obfuscation {
            socket = obfuscation.wrap(socket, None);
        }
        Endpoint::new_with_abstract_socket(
            crate::tunnel::quic::endpoint_config(crate::egress::SocketOptions::default()),
            Some(self.quic.clone()),
            socket,
            Arc::new(TokioRuntime),
        )
    }

    /// 返回认证通过的用户与应答；要求对端声明带宽而对端没有声明时，连接虽已认证，仍以伪装页面答复。
    pub(crate) fn authenticate(
        &self,
        connection: &Connection,
        request: &Request<()>,
    ) -> Option<(Arc<str>, Option<Response<()>>)> {
        let password =
            std::str::from_utf8(request.headers().get("hysteria-auth")?.as_bytes()).ok()?;
        let user = Arc::clone(self.users.get(password)?);
        let client_rate = request
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|rate| rate.to_str().ok()?.parse::<u64>().ok())
            .unwrap_or(0);
        if self.receive_rate > 0 && self.ignore_client_bandwidth && client_rate == 0 {
            return Some((user, None));
        }
        let rate = match (self.receive_rate, self.ignore_client_bandwidth, client_rate) {
            (0, true, _) | (_, _, 0) => 0,
            (_, _, client) if self.send_rate == 0 => client,
            (_, _, client) => client.min(self.send_rate),
        };
        brutal::authorize(connection, rate);
        Some((user, Some(self.auth_response(rate == 0))))
    }

    /// 对已认证连接上的重复认证的应答。
    pub(crate) fn repeat_auth(&self) -> Response<()> {
        self.auth_response(self.receive_rate == 0 && self.ignore_client_bandwidth)
    }

    fn auth_response(&self, automatic: bool) -> Response<()> {
        Response::builder()
            .status(233)
            .header("hysteria-udp", "true")
            .header(
                "hysteria-cc-rx",
                if automatic {
                    "auto".to_owned()
                } else {
                    self.receive_rate.to_string()
                },
            )
            .header("hysteria-padding", padding(256..2048))
            .body(())
            .expect("valid Hysteria2 response")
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

pub(crate) fn is_auth(head: &Head) -> bool {
    head.request.method() == Method::POST
        && head.request.uri().path() == "/auth"
        && head.host == "hysteria"
}

pub(crate) async fn read_tcp(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Target> {
    if read_varint(reader).await? != TCP_REQUEST {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let address = read_string(reader, MAX_ADDRESS).await?;
    read_string(reader, MAX_PADDING).await?;
    std::str::from_utf8(&address)
        .ok()
        .and_then(target)
        .ok_or(io::ErrorKind::InvalidData.into())
}

/// 接受转发请求的应答。固定版从不告知失败，只是关闭流。
pub(crate) fn accepted() -> Vec<u8> {
    let mut output = vec![0];
    write_string(&mut output, &[]);
    write_string(&mut output, padding(128..1024).as_bytes());
    output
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
