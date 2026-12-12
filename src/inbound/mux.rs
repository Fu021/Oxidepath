use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use axum::{body::Bytes, http::Response};
use futures_util::{StreamExt, stream::FuturesUnordered};
use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, copy, sink, split},
    sync::mpsc,
    time::timeout,
};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::{
    outbound::{H2Stream, encode_socks_address, mux},
    runtime::Snapshot,
    tunnel::{BoxedProxyStream, Target, statistics::Manager},
};

use super::{
    HANDSHAKE_TIMEOUT, Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tcp::read_socks_target,
};

pub(super) fn parse_padding(options: Option<Value>) -> Result<bool, String> {
    let Some(options) = options else {
        return Ok(false);
    };
    let options = options.as_object().ok_or("mux-option must be a mapping")?;
    match options.get("padding") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(Value::Number(value)) if value.is_i64() || value.is_u64() => {
            Ok(value.as_i64() != Some(0))
        }
        _ => Err("mux-option.padding must be a boolean or integer".into()),
    }
}

pub(super) async fn serve(
    transport: BoxedProxyStream,
    require_padding: bool,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    identity: (&'static str, &str),
) -> io::Result<()> {
    let mut session =
        timeout(HANDSHAKE_TIMEOUT, Session::open(transport, require_padding)).await??;
    let mut streams = FuturesUnordered::new();
    loop {
        tokio::select! {
            result = session.accept() => {
                let Some(stream) = result? else { return Ok(()) };
                streams.push(relay_stream(stream, peer, snapshot, manager, identity));
            }
            Some(_) = streams.next() => {}
        }
    }
}

enum Session {
    H2(Box<h2::server::Connection<BoxedProxyStream, Bytes>>),
    Yamux(Box<yamux::Connection<Compat<BoxedProxyStream>>>),
    Smux(Box<tokio_smux::Session>),
}

impl Session {
    async fn open(mut transport: BoxedProxyStream, require_padding: bool) -> io::Result<Self> {
        let version = transport.read_u8().await?;
        let protocol = transport.read_u8().await?;
        let padding = match version {
            0 => false,
            1 => transport.read_u8().await? != 0,
            _ => return Err(invalid("unsupported sing-mux version")),
        };
        if padding {
            let length = u64::from(transport.read_u16().await?);
            if copy(&mut (&mut transport).take(length), &mut sink()).await? != length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            transport = Box::new(mux::padding::Padding::new(transport));
        } else if require_padding {
            return Err(invalid("sing-mux inbound requires padding"));
        }
        Ok(match protocol {
            0 => {
                let config = tokio_smux::SmuxConfig {
                    keep_alive_disable: true,
                    ..Default::default()
                };
                let session = tokio_smux::Session::server(mux::smux::Transport(transport), config)
                    .map_err(io::Error::other)?;
                Self::Smux(Box::new(session))
            }
            1 => Self::Yamux(Box::new(yamux::Connection::new(
                transport.compat(),
                yamux::Config::default(),
                yamux::Mode::Server,
            ))),
            2 => Self::H2(Box::new(
                h2::server::handshake(transport)
                    .await
                    .map_err(io::Error::other)?,
            )),
            _ => return Err(invalid("unsupported sing-mux protocol")),
        })
    }

    async fn accept(&mut self) -> io::Result<Option<BoxedProxyStream>> {
        Ok(match self {
            Self::H2(session) => {
                let Some(result) = session.accept().await else {
                    return Ok(None);
                };
                let (request, mut response) = result.map_err(io::Error::other)?;
                let send = response
                    .send_response(Response::new(()), false)
                    .map_err(io::Error::other)?;
                Some(Box::new(H2Stream::from_streams(request.into_body(), send)))
            }
            Self::Yamux(session) => poll_fn(|context| session.poll_next_inbound(context))
                .await
                .transpose()
                .map_err(io::Error::other)?
                .map(|stream| Box::new(stream.compat()) as BoxedProxyStream),
            Self::Smux(session) => {
                let stream = session.accept_stream().await.map_err(io::Error::other)?;
                Some(Box::new(mux::smux::bridge(stream)))
            }
        })
    }
}

async fn relay_stream(
    mut stream: BoxedProxyStream,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    identity: (&'static str, &str),
) -> io::Result<()> {
    let (flags, target) = timeout(HANDSHAKE_TIMEOUT, async {
        let flags = stream.read_u16().await?;
        let family = stream.read_u8().await?;
        Ok::<_, io::Error>((flags, read_socks_target(&mut stream, family).await?))
    })
    .await??;
    let stream = ResponseStream {
        stream,
        started: false,
    };
    if flags & 1 == 0 {
        return peer
            .forward_framed(stream, target, snapshot, manager, identity)
            .await;
    }

    let fixed = (flags & 2 == 0).then_some(target);
    let (mut reader, writer) = split(stream);
    let (sender, receiver) = mpsc::channel(16);
    let read = async {
        loop {
            let target = match &fixed {
                Some(target) => target.clone(),
                None => {
                    let family = reader.read_u8().await?;
                    read_socks_target(&mut reader, family).await?
                }
            };
            let mut payload = vec![0; usize::from(reader.read_u16().await?)];
            reader.read_exact(&mut payload).await?;
            if sender.send(Packet { target, payload }).await.is_err() {
                return Ok(());
            }
        }
    };
    let reply = Reply {
        writer,
        packet_address: fixed.is_none(),
    };
    tokio::select! {
        result = read => result,
        () = run_session(receiver, reply, snapshot, peer, manager, identity) => Ok(()),
    }
}

struct Reply<Writer> {
    writer: Writer,
    packet_address: bool,
}

impl<Writer: AsyncWrite + Unpin + Send> DatagramReply for Reply<Writer> {
    async fn send(&mut self, frame: &mut Vec<u8>, source: SocketAddr, data: &[u8]) {
        let Ok(length) = u16::try_from(data.len()) else {
            return;
        };
        frame.clear();
        if self.packet_address {
            let target = Target {
                host: source.ip().to_string(),
                port: source.port(),
            };
            if encode_socks_address(&target, frame).is_err() {
                return;
            }
        }
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(data);
        if self.writer.write_all(frame).await.is_ok() {
            let _ = self.writer.flush().await;
        }
    }
}

struct ResponseStream {
    stream: BoxedProxyStream,
    started: bool,
}

impl AsyncRead for ResponseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl AsyncWrite for ResponseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !input.is_empty() && !self.started {
            let count = ready!(Pin::new(&mut self.stream).poll_write(context, &[0]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.started = true;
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

fn invalid(error: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
