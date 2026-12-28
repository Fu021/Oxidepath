//! 尾网域名的解析：MagicDNS 由本机回答，其余转给控制面下发的解析器。解析器在尾网内或子网路由后时
//! 经尾网访问，否则与控制面连接一样使用节点的拨号选项。
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use futures_util::{FutureExt, future::select_ok};
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use tokio::time::timeout;

use super::{
    super::ip_session::Session,
    control::Dial,
    dns::{self, Outcome},
    node::Netmap,
};
use crate::{
    dns::{DohServer, exchange_frame, first_response, parse_datagram},
    egress,
    tunnel::{BoxedProxyStream, Target},
};

const UDP_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Forwarder {
    pub(super) session: Arc<Session>,
    pub(super) netmap: Arc<Netmap>,
    pub(super) dial: Dial,
}

impl Forwarder {
    /// `LocalClient.QueryDNS`。没有可用的解析器，或解析器都答复失败时返回 SERVFAIL。
    pub(super) async fn query(&self, request: &Message) -> io::Result<Message> {
        let servers = match self.netmap.dns.respond(request) {
            Outcome::Reply(reply) => return Ok(reply),
            Outcome::Forward(servers) => servers,
        };
        if servers.is_empty() {
            return Ok(dns::servfail(request));
        }
        let reply = first_response(&servers, request, |server, packet, request| async move {
            self.exchange(&server, &packet, &request).await
        })
        .await;
        match reply {
            Ok(mut reply) => {
                reply.metadata.id = request.metadata.id;
                Ok(reply)
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(error),
            Err(_) => Ok(dns::servfail(request)),
        }
    }

    async fn exchange(
        &self,
        server: &str,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        if server.starts_with("https://") || server.starts_with("http://") {
            let server = DohServer::parse(server)?;
            let stream = self.connect(&server.target()?).await?;
            return Box::pin(server.exchange_on(stream, request)).await;
        }
        let address = resolver_address(server)
            .ok_or_else(|| io::Error::other(format!("unrecognized resolver type {server:?}")))?;
        let target = Target {
            host: address.ip().to_string(),
            port: address.port(),
        };
        // 与固定版一样同时经 UDP 和 TCP 查询，截断的 UDP 应答作废。
        let datagram = async {
            let reply = timeout(UDP_TIMEOUT, self.datagram(address, packet, request)).await??;
            if reply.metadata.truncation {
                return Err(io::Error::other("truncated DNS response"));
            }
            Ok(reply)
        };
        let stream = async {
            let stream = self.connect(&target).await?;
            exchange_frame(stream, packet, request).await
        };
        let (reply, _) = select_ok([datagram.boxed(), stream.boxed()]).await?;
        Ok(reply)
    }

    async fn connect(&self, target: &Target) -> io::Result<BoxedProxyStream> {
        let dial = &self.dial;
        match target.host.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(ip) if self.netmap.route(ip).is_some() => {
                let target = Target {
                    host: ip.to_string(),
                    port: target.port,
                };
                let session = Arc::clone(&self.session);
                let (stream, _) = Box::pin(session.connect(
                    &dial.dialing,
                    None,
                    &target,
                    &dial.config,
                    dial.resolver.as_ref(),
                ))
                .await?;
                Ok(stream)
            }
            _ => dial.tcp(&target.host, target.port).await,
        }
    }

    async fn datagram(
        &self,
        server: SocketAddr,
        packet: &[u8],
        request: &Message,
    ) -> io::Result<Message> {
        if self.netmap.route(server.ip()).is_some() {
            let session = Arc::clone(&self.session);
            let association = session.associate(&self.dial.dialing, None).await?;
            association.send(server, packet).await?;
            loop {
                let (source, data) = association.receive().await?;
                if source == server
                    && let Some(reply) = parse_datagram(&data, request)?
                {
                    return Ok(reply);
                }
            }
        }
        if !self.dial.dialer_proxy.is_empty() {
            // 前置代理不一定支持 UDP，只经 TCP 查询。
            return Err(io::ErrorKind::Unsupported.into());
        }
        let socket = egress::udp_with(server, self.dial.dialing.socket_options()).await?;
        socket.connect(server).await?;
        socket.send(packet).await?;
        let mut buffer = vec![0; usize::from(u16::MAX)];
        loop {
            let size = socket.recv(&mut buffer).await?;
            if let Some(reply) = parse_datagram(&buffer[..size], request)? {
                return Ok(reply);
            }
        }
    }

    /// Resolves a host name through the tailnet's DNS for dials.
    pub(super) async fn lookup(
        &self,
        host: &str,
        families: (bool, bool),
    ) -> io::Result<Vec<IpAddr>> {
        let mut name = Name::from_ascii(host).map_err(|_| {
            io::Error::new(io::ErrorKind::NotFound, format!("can't resolve ip: {host}"))
        })?;
        name.set_fqdn(true);
        let mut found = Vec::new();
        let mut missing = false;
        for (wanted, kind) in [(families.0, RecordType::A), (families.1, RecordType::AAAA)] {
            if !wanted {
                continue;
            }
            let mut request = Message::query();
            request.metadata.recursion_desired = true;
            request.add_query(Query::query(name.clone(), kind));
            let reply = self.query(&request).await?;
            match reply.metadata.response_code {
                ResponseCode::NoError => {}
                ResponseCode::NXDomain => missing = true,
                code => {
                    return Err(io::Error::other(format!(
                        "can't resolve ip: {host}: {code}"
                    )));
                }
            }
            found.extend(
                reply
                    .answers
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                        _ => None,
                    }),
            );
        }
        if found.is_empty() {
            let reason = if missing {
                "no such host"
            } else {
                "no address"
            };
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("can't resolve ip: {host}: {reason}"),
            ));
        }
        Ok(found)
    }
}

fn resolver_address(text: &str) -> Option<SocketAddr> {
    if let Ok(address) = text.parse::<SocketAddr>() {
        return Some(address);
    }
    text.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 53))
}
