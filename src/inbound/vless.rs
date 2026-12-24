pub(super) mod xhttp;

use std::{
    collections::HashMap,
    io,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use axum::body::Bytes;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf},
    net::TcpStream,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target, buffer, go_http2, grpc,
        replay::Replay,
        statistics::Manager,
        vision,
        vless::{PACKET_ADDR_HOST, parse_uuid, read_target},
        vless_encryption,
    },
};

use super::{Peer, reality, tls, v2ray_mux, vless_udp, websocket};

pub(super) struct Server {
    users: Arc<HashMap<[u8; 16], User>>,
    has_vision: bool,
    tls: Option<TlsAcceptor>,
    reality: Option<reality::Server>,
    decryption: Option<Arc<vless_encryption::ServerInstance>>,
    websocket_path: String,
    grpc_path: Option<Arc<str>>,
    xhttp: Option<Arc<xhttp::Server>>,
    started: bool,
    unprotected: bool,
    reality_error: Option<String>,
}

pub(super) struct TransportOptions {
    pub decryption: String,
    pub websocket_path: String,
    pub grpc_service: String,
    pub xhttp: xhttp::Options,
    pub reality: reality::Options,
}

struct User {
    name: String,
    vision: bool,
}

impl Server {
    pub fn new(
        users: Vec<(String, String, String)>,
        directory: &Path,
        tls_options: tls::Options<'_>,
        allow_insecure: bool,
        transport: TransportOptions,
    ) -> io::Result<Self> {
        let TransportOptions {
            decryption,
            websocket_path,
            grpc_service,
            xhttp,
            reality,
        } = transport;
        if !websocket_path.is_empty() && !websocket_path.starts_with('/') {
            return Err(invalid("VLESS ws-path must start with a slash"));
        }
        let grpc_path =
            (!grpc_service.is_empty()).then(|| Arc::from(grpc::service_path(&grpc_service)));
        let decryption = vless_encryption::ServerInstance::parse(&decryption);
        let decryption_ok = decryption.is_ok();
        let decryption = decryption.ok().flatten();
        let xhttp = xhttp::Server::new(
            xhttp,
            &websocket_path,
            grpc_path.as_ref(),
            decryption.clone(),
        );
        let wants_reality = reality.enabled();
        let reality = reality::Server::new(reality);
        let configured_tls =
            !tls_options.certificate.is_empty() && !tls_options.private_key.is_empty();
        let started =
            xhttp.is_ok() && reality.is_ok() && decryption_ok && !(wants_reality && configured_tls);
        let xhttp = xhttp.ok().flatten().map(Arc::new);
        let reality_error = reality.as_ref().err().map(ToString::to_string);
        let reality = reality.ok().flatten();
        let mut alpn = Vec::new();
        if grpc_path.is_some() || xhttp.is_some() {
            alpn.push(b"h2".to_vec());
        }
        if !websocket_path.is_empty() || xhttp.is_some() {
            alpn.push(b"http/1.1".to_vec());
        }
        let tls = tls_options.acceptor(directory, alpn)?;
        // mihomo accepts this configuration in -t but skips binding an unprotected listener.
        let unprotected =
            !(tls.is_some() || allow_insecure || wants_reality || decryption.is_some());
        let started = started && !unprotected;
        let flows: HashMap<_, _> = users
            .iter()
            .map(|(_, name, flow)| (name.as_str(), flow.as_bytes() == vision::FLOW))
            .collect();
        let users: HashMap<_, _> = users
            .iter()
            .map(|(uuid, name, _)| {
                (
                    parse_uuid(uuid),
                    User {
                        name: name.clone(),
                        vision: flows[name.as_str()],
                    },
                )
            })
            .collect();
        let has_vision = users.values().any(|user| user.vision);
        Ok(Self {
            users: Arc::new(users),
            has_vision,
            tls,
            reality,
            decryption,
            websocket_path,
            grpc_path,
            xhttp,
            started,
            unprotected,
            reality_error,
        })
    }

    pub fn enabled(&self) -> bool {
        self.started
    }

    /// Whether mihomo refuses to start this listener for lacking TLS or another protection.
    pub fn unprotected(&self) -> bool {
        self.unprotected
    }

    /// mihomo's start error for a REALITY configuration that does not build.
    pub fn reality_error(&self) -> Option<&str> {
        self.reality_error.as_deref()
    }

    pub async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let vision = self.has_vision
            && self.decryption.is_none()
            && self.grpc_path.is_none()
            && self.websocket_path.is_empty()
            && self.xhttp.is_none();
        if let Some(reality) = &self.reality {
            let Some(mut stream) = Box::pin(reality.accept(stream, snapshot)).await? else {
                return Ok(());
            };
            if vision {
                return Box::pin(self.serve_vision(stream.0, true, peer, snapshot, manager)).await;
            }
            stream.0.get_mut().0.allow_buffering();
            let negotiated = tls::is_http2(&stream.0);
            return Box::pin(self.serve_transport(stream, negotiated, peer, snapshot, manager))
                .await;
        }
        if vision && let Some(tls) = &self.tls {
            let stream = tls.accept(vision::RecordStream::new(stream)).await?;
            return Box::pin(self.serve_vision(stream, false, peer, snapshot, manager)).await;
        }
        let mut negotiated = false;
        let stream = match &self.tls {
            Some(tls) => {
                let stream = tls.accept(stream).await?;
                negotiated = tls::is_http2(&stream);
                Either::Right(Box::new(stream))
            }
            None => Either::Left(stream),
        };
        Box::pin(self.serve_transport(stream, negotiated, peer, snapshot, manager)).await
    }

    /// `negotiated` 表示外层 TLS 已协商出 HTTP/2。
    pub(super) async fn serve_transport(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        negotiated: bool,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        if let Some(xhttp) = &self.xhttp {
            return Box::pin(xhttp.serve(stream, negotiated, &self.users, peer, snapshot, manager))
                .await;
        }
        let mut prefix = Bytes::new();
        if let Some(path) = &self.grpc_path {
            let http2 = negotiated || {
                let (read, http2) = go_http2::preface(&mut stream).await?;
                prefix = read.into();
                http2
            };
            if http2 {
                return Box::pin(self.serve_grpc(
                    Replay { prefix, stream },
                    path,
                    peer,
                    snapshot,
                    manager,
                ))
                .await;
            }
            if self.websocket_path.is_empty() {
                return Ok(());
            }
        }
        let stream = Replay { prefix, stream };
        let (stream, early_data) = if self.websocket_path.is_empty() {
            (Either::Left(stream), Bytes::new())
        } else {
            let Some((transport, early_data)) =
                websocket::accept(BufReader::new(stream), &self.websocket_path).await?
            else {
                return Ok(());
            };
            (Either::Right(transport), early_data)
        };
        Box::pin(serve_request(
            stream,
            early_data,
            self.decryption.as_ref(),
            &self.users,
            peer,
            snapshot,
            manager,
        ))
        .await
    }

    async fn serve_vision(
        &self,
        mut stream: tokio_rustls::server::TlsStream<
            vision::RecordStream<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>,
        >,
        reality: bool,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let header = read_request(&mut stream, &self.users).await?;
        let stream = if header.vision {
            Either::Right(Box::new(vision::Stream::server(
                stream,
                header.uuid,
                reality,
            )))
        } else {
            stream.get_mut().0.allow_buffering();
            Either::Left(Response {
                stream: if reality {
                    Either::Left(buffer::Whole(stream))
                } else {
                    Either::Right(stream)
                },
                early_data: Bytes::new(),
                header_sent: false,
                merged: Vec::new(),
                merged_sent: 0,
            })
        };
        relay_request(
            BufReader::new(stream),
            header.request,
            peer,
            snapshot,
            manager,
            &header.user.name,
        )
        .await
    }

    async fn serve_grpc(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        path: &Arc<str>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut connection = go_http2::accept(stream).await.map_err(io::Error::other)?;
        while let Some(accepted) = connection.accept().await {
            let (request, response) = accepted.map_err(io::Error::other)?;
            let path = Arc::clone(path);
            let websocket_path = self.websocket_path.clone();
            let peer = peer.clone();
            let manager = Arc::clone(manager);
            let users = Arc::clone(&self.users);
            let decryption = self.decryption.clone();
            let snapshot = Arc::clone(snapshot);
            tokio::spawn(async move {
                let result = async {
                    let Some(stream) = grpc::accept(request, response, &path, &websocket_path)?
                    else {
                        return Ok(());
                    };
                    serve_request(
                        stream,
                        Bytes::new(),
                        decryption.as_ref(),
                        &users,
                        &peer,
                        &snapshot,
                        &manager,
                    )
                    .await
                }
                .await;
                if let Err(error) = result
                    && snapshot.config.log_level() == crate::config::LogLevel::Debug
                {
                    eprintln!("oxidepath: VLESS gRPC stream {error}");
                }
            });
        }
        Ok(())
    }
}

async fn serve_request(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    early_data: Bytes,
    decryption: Option<&Arc<vless_encryption::ServerInstance>>,
    users: &HashMap<[u8; 16], User>,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    if let Some(decryption) = decryption {
        let stream = Replay {
            prefix: early_data,
            stream,
        };
        let mut encrypted = decryption.handshake(stream).await?;
        let header = read_request(&mut encrypted, users).await?;
        if header.vision {
            let stream = BufReader::new(vision::Stream::server_encrypted(encrypted, header.uuid));
            return relay_request(
                stream,
                header.request,
                peer,
                snapshot,
                manager,
                &header.user.name,
            )
            .await;
        }
        let stream = BufReader::new(Response {
            stream: encrypted,
            early_data: Bytes::new(),
            header_sent: false,
            merged: Vec::new(),
            merged_sent: 0,
        });
        return relay_request(
            stream,
            header.request,
            peer,
            snapshot,
            manager,
            &header.user.name,
        )
        .await;
    }
    let mut stream = BufReader::new(Response {
        stream,
        early_data,
        header_sent: false,
        merged: Vec::new(),
        merged_sent: 0,
    });
    let header = read_request(&mut stream, users).await?;
    if header.vision {
        return Err(invalid("VLESS Vision requires a raw TLS connection"));
    }
    relay_request(
        stream,
        header.request,
        peer,
        snapshot,
        manager,
        &header.user.name,
    )
    .await
}

struct Header<'a> {
    uuid: [u8; 16],
    user: &'a User,
    vision: bool,
    request: Request,
}

async fn read_request<'a>(
    stream: &mut (impl AsyncRead + Unpin),
    users: &'a HashMap<[u8; 16], User>,
) -> io::Result<Header<'a>> {
    // 版本不符时立即断开，不等其余字节，与 mihomo 相同。
    if stream.read_u8().await? != 0 {
        return Err(invalid("unsupported VLESS version"));
    }
    let mut header = [0; 18];
    stream.read_exact(&mut header).await?;
    let uuid: [u8; 16] = header[..16].try_into().unwrap();
    let user = users
        .get(&uuid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown VLESS user"))?;
    let (command, vision) = if header[16] == 0 {
        (header[17], false)
    } else {
        let mut buffer = [0; 255];
        let addons = &mut buffer[..usize::from(header[16])];
        addons[0] = header[17];
        stream.read_exact(&mut addons[1..]).await?;
        let flow = read_addon_flow(addons)?;
        let vision = flow.as_bytes() == vision::FLOW;
        if !(flow.is_empty() || vision && user.vision) {
            return Err(invalid("VLESS flow mismatch"));
        }
        (stream.read_u8().await?, vision)
    };
    let request = match command {
        1 => Request::Tcp(read_target(stream).await?),
        2 if !vision => {
            let target = read_target(stream).await?;
            Request::Udp(if target.host == PACKET_ADDR_HOST {
                vless_udp::Request::PacketAddr
            } else {
                vless_udp::Request::Fixed(target)
            })
        }
        3 => Request::Mux,
        _ => return Err(invalid("unsupported VLESS command")),
    };
    Ok(Header {
        uuid,
        user,
        vision,
        request,
    })
}

async fn relay_request(
    client: BufReader<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>,
    request: Request,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let target = match request {
        Request::Tcp(target) => target,
        Request::Udp(request) => {
            return vless_udp::relay(client, request, peer, snapshot, manager, ("Vless", user))
                .await;
        }
        Request::Mux => {
            return v2ray_mux::relay(client, peer, snapshot, manager, ("Vless", user)).await;
        }
    };
    peer.relay_framed(client, target, snapshot, manager, ("Vless", user))
        .await
}

fn read_addon_flow(mut input: &[u8]) -> io::Result<&str> {
    let mut flow = "";
    skip_fields(&mut input, None, &mut flow)?;
    Ok(flow)
}

fn skip_fields<'a>(input: &mut &'a [u8], group: Option<u64>, flow: &mut &'a str) -> io::Result<()> {
    while !input.is_empty() {
        let key = read_varint(input)?;
        let number = key >> 3;
        if number == 0 || number > 0x1fff_ffff {
            return Err(invalid("invalid VLESS add-on field"));
        }
        match key & 7 {
            0 => {
                read_varint(input)?;
            }
            1 => {
                read_bytes(input, 8)?;
            }
            2 => {
                let length = usize::try_from(read_varint(input)?)
                    .map_err(|_| invalid("invalid VLESS add-on length"))?;
                let bytes = read_bytes(input, length)?;
                if number == 1 && group.is_none() {
                    *flow =
                        std::str::from_utf8(bytes).map_err(|_| invalid("invalid VLESS flow"))?;
                }
            }
            3 => skip_fields(input, Some(number), flow)?,
            4 if group == Some(number) => return Ok(()),
            5 => {
                read_bytes(input, 4)?;
            }
            _ => return Err(invalid("invalid VLESS add-on wire type")),
        }
    }
    if group.is_some() {
        return Err(invalid("unterminated VLESS add-on group"));
    }
    Ok(())
}

fn read_varint(input: &mut &[u8]) -> io::Result<u64> {
    let mut value = 0_u64;
    for shift in (0..=63).step_by(7) {
        let byte = read_bytes(input, 1)?[0];
        if shift == 63 && byte > 1 {
            return Err(invalid("invalid VLESS add-on varint"));
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid("invalid VLESS add-on varint"))
}

fn read_bytes<'a>(input: &mut &'a [u8], length: usize) -> io::Result<&'a [u8]> {
    let (value, rest) = input
        .split_at_checked(length)
        .ok_or_else(|| invalid("truncated VLESS add-on"))?;
    *input = rest;
    Ok(value)
}

enum Request {
    Tcp(Target),
    Udp(vless_udp::Request),
    Mux,
}

/// 应答头与首段数据合为一次写出，没有数据时不发送。
struct Response<Stream> {
    stream: Stream,
    early_data: Bytes,
    header_sent: bool,
    merged: Vec<u8>,
    merged_sent: usize,
}

impl<Stream: AsyncWrite + Unpin> Response<Stream> {
    fn poll_merged(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.merged_sent < self.merged.len() {
            let left = &self.merged[self.merged_sent..];
            let count = ready!(Pin::new(&mut self.stream).poll_write(context, left))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.merged_sent += count;
        }
        if self.merged_sent > 0 {
            self.merged_sent = 0;
            buffer::put(&mut self.merged);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Response<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.early_data.is_empty() {
            let count = output.remaining().min(self.early_data.len());
            output.put_slice(&self.early_data.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Response<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        const HEADER: [u8; 2] = [0, 0];
        ready!(self.poll_merged(context))?;
        if self.header_sent {
            return Pin::new(&mut self.stream).poll_write(context, input);
        }
        buffer::reserve(HEADER.len());
        let input = &input[..input.len().min(buffer::LARGE)];
        self.merged = buffer::take(HEADER.len() + input.len());
        self.merged.extend_from_slice(&HEADER);
        self.merged.extend_from_slice(input);
        self.header_sent = true;
        // 内容已经取走，发送受阻时由之后的写入或刷新继续。
        if let Poll::Ready(Err(error)) = self.poll_merged(context) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_merged(context))?;
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_merged(context))?;
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
