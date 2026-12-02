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
    io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::either::Either;

use crate::{
    runtime::Snapshot,
    tunnel::{
        Target, grpc,
        statistics::Manager,
        vless::{PACKET_ADDR_HOST, parse_uuid, read_target},
    },
};

use super::{HANDSHAKE_TIMEOUT, Peer, tls, vless_udp, websocket};

pub(super) struct Server {
    users: Arc<HashMap<[u8; 16], String>>,
    tls: Option<TlsAcceptor>,
    websocket_path: String,
    grpc_path: Option<Arc<str>>,
}

impl Server {
    pub fn new(
        users: Vec<(String, String)>,
        directory: &Path,
        tls_options: tls::Options<'_>,
        allow_insecure: bool,
        websocket_path: String,
        grpc_service: String,
    ) -> io::Result<Self> {
        if !websocket_path.is_empty() && !websocket_path.starts_with('/') {
            return Err(invalid("VLESS ws-path must start with a slash"));
        }
        let mut alpn = Vec::new();
        if !websocket_path.is_empty() {
            alpn.push(b"http/1.1".to_vec());
        }
        let grpc_path =
            (!grpc_service.is_empty()).then(|| Arc::from(grpc::service_path(&grpc_service)));
        if grpc_path.is_some() {
            alpn.insert(0, b"h2".to_vec());
        }
        let tls = tls_options.acceptor(directory, alpn)?;
        if tls.is_none() && !allow_insecure {
            return Err(invalid("VLESS listener requires TLS or allow-insecure"));
        }
        let users = users
            .into_iter()
            .map(|(uuid, name)| (parse_uuid(&uuid), name))
            .collect();
        Ok(Self {
            users: Arc::new(users),
            tls,
            websocket_path,
            grpc_path,
        })
    }

    pub async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut stream = match &self.tls {
            Some(tls) => Either::Right(Box::new(
                timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await??,
            )),
            None => Either::Left(stream),
        };
        let mut prefix = Bytes::new();
        if let Some(path) = &self.grpc_path {
            if self.websocket_path.is_empty() {
                return self.serve_grpc(stream, path, peer, snapshot, manager).await;
            }
            let mut first = [0; 4];
            timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut first)).await??;
            prefix = Bytes::copy_from_slice(&first);
            if &first == b"PRI " {
                return self
                    .serve_grpc(Replay { prefix, stream }, path, peer, snapshot, manager)
                    .await;
            }
        }
        let stream = Replay { prefix, stream };
        let (stream, early_data) = if self.websocket_path.is_empty() {
            (Either::Left(stream), Bytes::new())
        } else {
            let (transport, early_data) = timeout(
                HANDSHAKE_TIMEOUT,
                websocket::accept(BufReader::new(stream), &self.websocket_path),
            )
            .await??;
            (Either::Right(transport), early_data)
        };
        serve_request(stream, early_data, &self.users, peer, snapshot, manager).await
    }

    async fn serve_grpc(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        path: &Arc<str>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut connection = timeout(HANDSHAKE_TIMEOUT, h2::server::handshake(stream))
            .await?
            .map_err(io::Error::other)?;
        while let Some(accepted) = connection.accept().await {
            let (request, response) = accepted.map_err(io::Error::other)?;
            let path = Arc::clone(path);
            let peer = peer.clone();
            let manager = Arc::clone(manager);
            let users = Arc::clone(&self.users);
            let snapshot = Arc::clone(snapshot);
            tokio::spawn(async move {
                let result = async {
                    let Some(stream) = grpc::accept(request, response, &path)? else {
                        return Ok(());
                    };
                    serve_request(stream, Bytes::new(), &users, &peer, &snapshot, &manager).await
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
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    early_data: Bytes,
    users: &HashMap<[u8; 16], String>,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let stream = Response {
        stream,
        early_data,
        header_written: 0,
    };
    let (client, user, request) = timeout(HANDSHAKE_TIMEOUT, read_request(stream, users)).await??;
    relay_request(client, request, peer, snapshot, manager, user).await
}

async fn read_request(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    users: &HashMap<[u8; 16], String>,
) -> io::Result<(
    BufReader<impl AsyncRead + AsyncWrite + Unpin + Send>,
    &String,
    Request,
)> {
    let mut stream = BufReader::new(stream);
    let mut header = [0; 19];
    stream.read_exact(&mut header).await?;
    if header[0] != 0 {
        return Err(invalid("unsupported VLESS version"));
    }
    let uuid: [u8; 16] = header[1..17].try_into().unwrap();
    let user = users
        .get(&uuid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown VLESS user"))?;
    let command = if header[17] == 0 {
        header[18]
    } else {
        let mut buffer = [0; 255];
        let addons = &mut buffer[..usize::from(header[17])];
        addons[0] = header[18];
        stream.read_exact(&mut addons[1..]).await?;
        validate_addons(addons)?;
        stream.read_u8().await?
    };
    let request = match command {
        1 => Request::Tcp(read_target(&mut stream).await?),
        2 => {
            let target = read_target(&mut stream).await?;
            Request::Udp(if target.host == PACKET_ADDR_HOST {
                vless_udp::Request::PacketAddr
            } else {
                vless_udp::Request::Fixed(target)
            })
        }
        3 => Request::Udp(vless_udp::Request::Xudp),
        _ => return Err(invalid("unsupported VLESS command")),
    };
    Ok((stream, user, request))
}

async fn relay_request(
    mut client: BufReader<impl AsyncRead + AsyncWrite + Unpin + Send>,
    request: Request,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: &str,
) -> io::Result<()> {
    let target = match request {
        Request::Tcp(target) => target,
        Request::Udp(request) => {
            return vless_udp::relay(client, request, peer, snapshot, manager, user).await;
        }
    };
    let mut origin = peer.open(target, snapshot, manager, "Vless", user).await?;
    let mut cancelled = origin.guard.cancelled.clone();
    tokio::select! {
        result = copy_bidirectional(&mut client, &mut origin) => {
            result?;
        }
        _ = cancelled.changed() => {}
    }
    Ok(())
}

struct Replay<Stream> {
    prefix: Bytes,
    stream: Stream,
}

impl<Stream: AsyncRead + Unpin> AsyncRead for Replay<Stream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = output.remaining().min(self.prefix.len());
            output.put_slice(&self.prefix.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Stream: AsyncWrite + Unpin> AsyncWrite for Replay<Stream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

fn validate_addons(mut input: &[u8]) -> io::Result<()> {
    let mut flow = "";
    skip_fields(&mut input, None, &mut flow)?;
    if flow.is_empty() {
        Ok(())
    } else {
        Err(invalid("VLESS flow is not yet supported"))
    }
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
}

struct Response<Stream> {
    stream: Stream,
    early_data: Bytes,
    header_written: usize,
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
        while self.header_written < HEADER.len() {
            let remaining = &HEADER[self.header_written..];
            let written = ready!(Pin::new(&mut self.stream).poll_write(context, remaining))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.header_written += written;
        }
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
