use std::{
    hash::{DefaultHasher, Hash, Hasher},
    pin::Pin,
    task::{Context, Poll, ready},
};

use super::*;
use crate::{
    inbound::tcp::read_socks_target,
    tunnel::{
        BoxedProxyStream, Target,
        prefixed::Prefixed,
        quic,
        sudoku::v2::{self, Mode},
    },
};
use tokio::{
    io::{BufReader, ReadBuf},
    time::Sleep,
};

pub(crate) struct Modern {
    pub inner: Arc<v2::Server>,
    pub tcp: bool,
    pub udp: bool,
    pub revision: u64,
    fallback: Option<Fallback>,
    web: Option<http::Server>,
}

impl Modern {
    pub(crate) fn new(
        key: &str,
        users: &[(String, String)],
        rate: f64,
        mode: &str,
        mask: bool,
        fallback: &str,
    ) -> io::Result<Self> {
        let mode = Mode::parse(mode)?;
        sudoku::padding(rate)?;
        if mode == Mode::Force && mask {
            return Err(invalid("sudoku v2: httpmask requires a TCP listener"));
        }
        let mut revision = DefaultHasher::new();
        (key, users, rate.to_bits(), mode, mask, fallback).hash(&mut revision);
        let fallback =
            if fallback.is_empty() || mode == Mode::Force {
                None
            } else {
                Some(Fallback::parse(fallback).ok_or_else(|| {
                    invalid("sudoku: fallback must be host:port or an http(s) URL")
                })?)
            };
        let inner = Arc::new(v2::Server::new(key, users, rate)?);
        Ok(Self {
            web: mask.then(|| http::Server::new(&inner.public_key())),
            inner,
            tcp: mode != Mode::Force,
            udp: mode != Mode::Off,
            revision: revision.finish(),
            fallback,
        })
    }

    pub(crate) async fn serve(
        &self,
        stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut reader = BufReader::new(Probe::new(stream));
        let auth = self.inner.authenticate(&mut reader).await;
        let prefix = reader.buffer().to_vec();
        let Probe {
            mut stream,
            recorded,
            ..
        } = reader.into_inner();
        let auth = match auth {
            Ok(auth) => auth,
            Err(e) => {
                if let Some(web) = &self.web
                    && is_http(&recorded)
                {
                    let io = Box::new(Prefixed::new(recorded, stream));
                    return web
                        .listen(io, snapshot, self.fallback.as_ref(), |pipe| {
                            let inner = self.inner.clone();
                            let (peer, snapshot, manager) =
                                (peer.clone(), snapshot.clone(), manager.clone());
                            async move {
                                let mut stream = BufReader::new(pipe);
                                let Ok(Ok(auth)) = tokio::time::timeout(
                                    Duration::from_secs(30),
                                    inner.authenticate(&mut stream),
                                )
                                .await
                                else {
                                    return;
                                };
                                let io = Box::new(Prefixed::from(stream));
                                Self::session(&inner, io, auth, &peer, &snapshot, &manager).await;
                            }
                        })
                        .await;
                }
                let Some(fallback) = &self.fallback else {
                    return Err(e);
                };
                let mut upstream = inner::connect(snapshot, "", fallback.target.clone()).await?;
                upstream.write_all(&recorded).await?;
                copy_bidirectional(&mut stream, &mut upstream).await?;
                return Ok(());
            }
        };
        drop(recorded);
        let stream = Prefixed::new(prefix, stream);
        Self::session(&self.inner, Box::new(stream), auth, peer, snapshot, manager).await;
        Ok(())
    }

    async fn session(
        inner: &v2::Server,
        stream: BoxedProxyStream,
        auth: v2::Authenticated,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) {
        let (_session, name, mut incoming) = inner.start(stream, auth);
        while let Some(request) = incoming.recv().await {
            let ctx = Identity::new(peer, snapshot, manager, &name);
            tokio::spawn(async move {
                match request.kind {
                    0 => {
                        if let Some((target, n)) = sudoku::decode_address(&request.address)
                            && n == request.address.len()
                        {
                            ctx.stream(Box::new(request.channel), target).await;
                        }
                    }
                    1 => {
                        ctx.datagrams(v2::Datagrams::multiplexed(request.channel))
                            .await
                    }
                    _ => {}
                }
            });
        }
    }

    pub(crate) async fn serve_quic(
        &self,
        connection: &quinn::Connection,
        name: Arc<str>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) {
        while let Ok((send, mut receive)) = connection.accept_bi().await {
            let ctx = Identity::new(peer, snapshot, manager, &name);
            let owner = Arc::new(connection.clone());
            tokio::spawn(async move {
                match receive.read_u8().await {
                    Ok(0) => {
                        let Ok(kind) = receive.read_u8().await else {
                            return;
                        };
                        let Ok(target) = read_socks_target(&mut receive, kind).await else {
                            return;
                        };
                        ctx.stream(
                            Box::new(quic::Stream::new(send, receive, owner).with_half_close()),
                            target,
                        )
                        .await;
                    }
                    Ok(1) => {
                        ctx.datagrams(v2::Datagrams::native(send, receive, None))
                            .await
                    }
                    _ => {}
                }
            });
        }
    }
}

struct Identity {
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
    name: Arc<str>,
}
impl Identity {
    fn new(peer: &Peer, snapshot: &Arc<Snapshot>, manager: &Arc<Manager>, name: &Arc<str>) -> Self {
        Self {
            peer: peer.clone(),
            snapshot: Arc::clone(snapshot),
            manager: Arc::clone(manager),
            name: Arc::clone(name),
        }
    }
    async fn stream(&self, io: BoxedProxyStream, target: Target) {
        let _ = uot::dispatch(
            io,
            target,
            &self.peer,
            &self.snapshot,
            &self.manager,
            (INBOUND_TYPE, &self.name),
        )
        .await;
    }
    async fn datagrams(&self, association: v2::Datagrams) {
        let v2::Datagrams { mut reader, writer } = association;
        let (packets, queued) = mpsc::channel(128);
        let read = async move {
            while let Ok((target, payload)) = reader.receive().await {
                if packets.send(Packet { target, payload }).await.is_err() {
                    break;
                }
            }
        };
        let forward = run_session(
            queued,
            writer,
            &self.snapshot,
            &self.peer,
            &self.manager,
            (INBOUND_TYPE, &self.name),
        );
        tokio::select! {
            () = read => (),
            () = forward => (),
        }
    }
}

impl DatagramReply for v2::Writer {
    async fn send(&mut self, _: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let _ = v2::Writer::send(self, source, payload);
    }
}

pub(super) struct Fallback {
    pub(super) url: url::Url,
    pub(super) target: Target,
}
impl Fallback {
    fn parse(value: &str) -> Option<Self> {
        let url = if value.contains("://") {
            url::Url::parse(value).ok()?
        } else {
            let target = parse_target(value)?;
            let scheme = if target.port == 443 { "https" } else { "http" };
            url::Url::parse(&format!("{scheme}://{value}")).ok()?
        };
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        let target = Target {
            host: url.host_str()?.trim_matches(['[', ']']).to_owned(),
            port: url.port_or_known_default()?,
        };
        Some(Self { url, target })
    }
}
fn is_http(bytes: &[u8]) -> bool {
    [
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ",
    ]
    .iter()
    .any(|s| bytes.starts_with(s.as_bytes()))
}

// 仅在认证阶段保留首包，用于失败后的 fallback。限制累计字节、首包等待、
// 分片间隔和整个握手时长，避免未完成握手使连接一直占用资源。
struct Probe {
    stream: TcpStream,
    recorded: Vec<u8>,
    timeout: Pin<Box<Sleep>>,
    end: Instant,
}
impl Probe {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            recorded: Vec::new(),
            timeout: Box::pin(tokio::time::sleep(Duration::from_secs(1))),
            end: Instant::now() + Duration::from_secs(30),
        }
    }
}
impl AsyncRead for Probe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let room = (16 << 10) - this.recorded.len();
        if room == 0 {
            return Poll::Ready(Err(invalid("sudoku: handshake too long")));
        }
        if this.timeout.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        let len = room.min(output.remaining());
        let mut limited = ReadBuf::new(output.initialize_unfilled_to(len));
        ready!(Pin::new(&mut this.stream).poll_read(cx, &mut limited))?;
        this.recorded.extend_from_slice(limited.filled());
        let n = limited.filled().len();
        output.advance(n);
        this.timeout
            .as_mut()
            .reset(this.end.min(Instant::now() + Duration::from_secs(3)));
        Poll::Ready(Ok(()))
    }
}
