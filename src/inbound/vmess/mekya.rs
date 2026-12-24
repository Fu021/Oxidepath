use std::{
    collections::{HashMap, VecDeque},
    convert::Infallible,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, to_bytes},
    http::{Request, Response, StatusCode, Version},
};
use futures_util::stream;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex as AsyncMutex, mpsc},
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::{Manager, Peer, Replay, Snapshot, serve_request, vmess};
use crate::tunnel::{
    ProxyIo, go_http2,
    mekya::{self, Options},
    mkcp,
};

struct Slot {
    incoming: mpsc::Sender<Vec<u8>>,
    outgoing: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    writers: Mutex<VecDeque<CancellationToken>>,
}

pub(super) struct Server {
    kcp: Arc<mkcp::Config>,
    slots: Mutex<HashMap<Vec<u8>, Arc<Slot>>>,
    buffer: usize,
    duration: Duration,
    max_size: usize,
    simultaneous: usize,
}

#[derive(Clone)]
struct Handler {
    server: Arc<Server>,
    users: Arc<vmess::Server>,
    peer: Peer,
    snapshot: Arc<Snapshot>,
    manager: Arc<Manager>,
}

impl Server {
    pub(super) fn new(opts: Options) -> Self {
        Self {
            kcp: Arc::new(opts.kcp),
            slots: Mutex::new(HashMap::new()),
            buffer: opts.packet_writing_buffer.max(1) as usize,
            duration: Duration::from_millis(opts.max_write_duration_ms.max(0) as u64),
            max_size: opts.max_write_size.max(0) as usize,
            simultaneous: opts.max_simultaneous_write_connection.max(0) as usize,
        }
    }

    pub(super) async fn serve(
        self: &Arc<Self>,
        mut stream: impl ProxyIo + 'static,
        users: &Arc<vmess::Server>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let mut first = [0; 4];
        stream.read_exact(&mut first).await?;
        let io = TokioIo::new(Replay {
            prefix: Bytes::copy_from_slice(&first),
            stream,
        });
        let handler = Handler {
            server: self.clone(),
            users: users.clone(),
            peer: peer.clone(),
            snapshot: snapshot.clone(),
            manager: manager.clone(),
        };
        let service = service_fn(move |request| {
            let handler = handler.clone();
            async move { Ok::<_, Infallible>(handler.request(request).await) }
        });
        if &first == b"PRI " {
            go_http2::server().serve_connection(io, service).await
        } else {
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(240))
                .serve_connection(io, service)
                .await
        }
        .map_err(io::Error::other)
    }
}

impl Handler {
    fn session(&self, id: Vec<u8>) -> io::Result<Arc<Slot>> {
        let mut slots = self.server.slots.lock().unwrap();
        if let Some(slot) = slots.get(&id) {
            return Ok(slot.clone());
        }
        if slots.len() >= 4096 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let bridge = mkcp::over_packets(self.server.kcp.clone(), true, self.server.buffer)?;
        let slot = Arc::new(Slot {
            incoming: bridge.incoming,
            outgoing: AsyncMutex::new(bridge.outgoing),
            writers: Mutex::new(VecDeque::new()),
        });
        slots.insert(id.clone(), slot.clone());
        let handler = self.clone();
        tokio::spawn(async move {
            let _ = Box::pin(serve_request(
                bridge.app,
                &handler.users,
                &handler.peer,
                &handler.snapshot,
                &handler.manager,
            ))
            .await;
            handler.server.slots.lock().unwrap().remove(&id);
        });
        Ok(slot)
    }

    async fn request(self, request: Request<Incoming>) -> Response<Body> {
        if request.version() == Version::HTTP_2
            && let Some(answer) = go_http2::refusal(&request)
        {
            return answer
                .without_body(request.method().as_str())
                .into_response();
        }
        let raw = request
            .headers()
            .get("x-session-id")
            .map_or(&[][..], |v| v.as_bytes());
        let Ok(id) = crate::go_base64::RAW_URL.decode(raw) else {
            return error("invalid session id\n");
        };
        let Ok(bytes) = to_bytes(Body::new(request.into_body()), 16 * 1024 * 1024).await else {
            return error("failed reading request body\n");
        };
        let Ok(slot) = self.session(id) else {
            return Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(Body::empty())
                .unwrap();
        };
        let mut rest = bytes.as_ref();
        while !rest.is_empty() {
            let Some((packet, tail)) = mekya::split(rest) else {
                return error(if rest.len() == 2 {
                    "EOF\n"
                } else {
                    "unexpected EOF\n"
                });
            };
            if slot.incoming.send(packet.to_vec()).await.is_err() {
                return error("context canceled\n");
            }
            rest = tail;
        }
        let stop = CancellationToken::new();
        if self.server.simultaneous > 0 {
            let mut writers = slot.writers.lock().unwrap();
            writers.retain(|token| !token.is_cancelled());
            while writers.len() >= self.server.simultaneous {
                if let Some(older) = writers.pop_front() {
                    older.cancel();
                }
            }
            writers.push_back(stop.clone());
        }
        let deadline = Instant::now() + self.server.duration;
        let limit = self.server.max_size;
        let state = (slot, 0usize, stop.clone().drop_guard());
        let frames = stream::unfold(state, move |(slot, sent, guard)| {
            let stop = stop.clone();
            async move {
                if limit != 0 && sent >= limit {
                    return None;
                }
                let packet = tokio::select! {
                    () = stop.cancelled() => return None,
                    data = timeout_at(deadline, async {slot.outgoing.lock().await.recv().await}) => data.ok()??,
                };
                let mut bytes = Vec::with_capacity(packet.len() + 2);
                mekya::append(&mut bytes, &packet).ok()?;
                let size = bytes.len();
                Some((
                    Ok::<_, io::Error>(Bytes::from(bytes)),
                    (slot, sent + size, guard),
                ))
            }
        });
        Response::new(Body::from_stream(frames))
    }
}

fn error(message: &'static str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .header("content-type", "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(message))
        .unwrap()
}
