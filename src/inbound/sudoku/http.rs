//! 把 httpht 上行 POST 按序合并，配对同一连接的流式下行 POST。直到内层
//! tsudoku 握手成功，HTTP 请求都不能建立任何目标连接。
use axum::body::Body;
use http_body_util::{BodyExt, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex as SyncMutex},
    time::Duration,
};
use tokio::{
    io::{self as aio, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::Mutex,
    time::{Instant, sleep_until},
};
use tokio_util::sync::CancellationToken;

use super::{invalid, modern::Fallback};
use crate::{
    runtime::Snapshot,
    tunnel::{
        BoxedProxyStream, inner,
        sudoku::v2::http::{Id, PUSH, Paths, Token, WINDOW},
    },
};

const IDLE: Duration = Duration::from_secs(60);

struct Upload {
    next: u32,
    queue: HashMap<u32, Bytes>,
    writer: WriteHalf<DuplexStream>,
}
struct Connection {
    upload: Mutex<Upload>,
    download: Mutex<ReadHalf<DuplexStream>>,
    pull: SyncMutex<(u32, CancellationToken)>,
    active: SyncMutex<Instant>,
    closed: CancellationToken,
}

impl Connection {
    fn pair() -> (Arc<Self>, DuplexStream) {
        // 双向管道满时暂停 HTTP 读取，避免下载较慢时在内存中继续累积。
        let (a, b) = aio::duplex(1 << 20);
        let (reader, writer) = aio::split(a);
        let conn = Self {
            upload: Mutex::new(Upload {
                next: 0,
                queue: HashMap::new(),
                writer,
            }),
            download: Mutex::new(reader),
            pull: SyncMutex::new((0, CancellationToken::new())),
            active: SyncMutex::new(Instant::now()),
            closed: CancellationToken::new(),
        };
        (Arc::new(conn), b)
    }

    fn touch(&self) {
        *self.active.lock().unwrap() = Instant::now();
    }

    async fn expired(&self) {
        loop {
            let deadline = *self.active.lock().unwrap() + IDLE;
            if deadline <= Instant::now() {
                return;
            }
            tokio::select! {
                () = self.closed.cancelled() => return,
                () = sleep_until(deadline) => {}
            }
        }
    }

    async fn push(&self, seq: u32, body: Bytes) -> bool {
        let mut up = self.upload.lock().await;
        if seq.wrapping_sub(up.next) >= WINDOW || self.closed.is_cancelled() {
            return false;
        }
        up.queue.insert(seq, body);
        let guard = self.closed.clone().drop_guard();
        loop {
            let next = up.next;
            let Some(chunk) = up.queue.remove(&next) else {
                break;
            };
            if up.writer.write_all(&chunk).await.is_err() {
                return false;
            }
            up.next = next.wrapping_add(1);
        }
        guard.disarm();
        self.touch();
        true
    }
    fn pull(self: &Arc<Self>, seq: u32) -> Option<Body> {
        let new = CancellationToken::new();
        {
            let mut pull = self.pull.lock().unwrap();
            if seq < pull.0 {
                return None;
            }
            pull.1.cancel();
            *pull = (seq.wrapping_add(1), new.clone());
        }
        let duration = Duration::from_millis(20_000 + u64::from(rand::random::<u16>()) % 20_000);
        let deadline = Instant::now() + duration;
        let chunks =
            futures_util::stream::unfold((self.clone(), new), move |(conn, stop)| async move {
                let mut buf = Vec::with_capacity(16 << 10);
                let n = tokio::select! {
                    biased;
                    () = stop.cancelled() => return None,
                    () = conn.closed.cancelled() => return None,
                    () = sleep_until(deadline) => {
                        conn.touch();
                        return None;
                    }
                    n = async { conn.download.lock().await.read_buf(&mut buf).await } => n,
                };
                if !matches!(n, Ok(n) if n > 0) {
                    return None;
                }
                Some((Ok::<_, io::Error>(Bytes::from(buf)), (conn, stop)))
            });
        Some(Body::from_stream(chunks))
    }
}

type Connections = Arc<SyncMutex<HashMap<Id, Arc<Connection>>>>;
pub(super) struct Server {
    paths: Paths,
    active: Connections,
}
impl Server {
    pub(super) fn new(public: &str) -> Self {
        Self {
            paths: Paths::new(public),
            active: Default::default(),
        }
    }
    fn get<F, Fut>(&self, token: Token, serve: F) -> Option<Arc<Connection>>
    where
        F: FnOnce(DuplexStream) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut active = self.active.lock().unwrap();
        if let Some(session) = active.get(&token.id) {
            return Some(session.clone());
        }
        if token.seq != 0 && (token.pull || token.seq >= WINDOW) {
            return None;
        }
        let (conn, stream) = Connection::pair();
        active.insert(token.id, conn.clone());
        let list = Arc::downgrade(&self.active);
        let handle = serve(stream);
        let driver = conn.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = driver.expired() => (),
                () = handle => (),
            }
            driver.closed.cancel();
            if let Some(list) = list.upgrade() {
                list.lock().unwrap().remove(&token.id);
            }
        });
        Some(conn)
    }

    pub(super) async fn listen<F, Fut>(
        &self,
        io: BoxedProxyStream,
        snapshot: &Snapshot,
        fallback: Option<&Fallback>,
        serve: F,
    ) -> io::Result<()>
    where
        F: Fn(DuplexStream) -> Fut + Send + Sync,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let service = service_fn(|req| self.handle(req, snapshot, fallback, &serve));
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(120))
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(io::Error::other)
    }
    async fn handle<F, Fut>(
        &self,
        req: Request<Incoming>,
        snapshot: &Snapshot,
        fallback: Option<&Fallback>,
        serve: F,
    ) -> io::Result<Response<Body>>
    where
        F: FnOnce(DuplexStream) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let token = self
            .paths
            .decode(req.uri().path())
            .filter(|_| req.method() == Method::POST);
        let Some(token) = token else {
            if let Some(fallback) = fallback {
                return Ok(forward(req, snapshot, fallback)
                    .await
                    .unwrap_or_else(|_| response(StatusCode::BAD_GATEWAY, Body::empty())));
            }
            return Ok(missing());
        };
        let Some(session) = self.get(token, serve) else {
            return Ok(missing());
        };
        session.touch();
        if token.pull {
            return Ok(match session.pull(token.seq) {
                Some(body) => response(StatusCode::OK, body),
                None => missing(),
            });
        }
        let body = Limited::new(req.into_body(), PUSH).collect().await;
        let valid = if let Ok(body) = body {
            session.push(token.seq, body.to_bytes()).await
        } else {
            false
        };
        let status = if valid {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        Ok(response(status, Body::empty()))
    }
}

fn response(status: StatusCode, body: Body) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .unwrap()
}
fn missing() -> Response<Body> {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from("404 page not found\n"))
        .unwrap()
}

fn strip_hop_headers(headers: &mut hyper::HeaderMap) {
    let listed: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for key in listed {
        headers.remove(key);
    }
    for key in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ] {
        headers.remove(key);
    }
}

async fn forward(
    mut req: Request<Incoming>,
    snapshot: &Snapshot,
    fallback: &Fallback,
) -> io::Result<Response<Body>> {
    let stream = inner::connect(snapshot, "", fallback.target.clone()).await?;
    let io: BoxedProxyStream = if fallback.url.scheme() == "https" {
        Box::new(crate::outbound::connect_origin(stream, &fallback.target.host).await?)
    } else {
        Box::new(stream)
    };
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = driver.await;
    });
    let mut path = format!(
        "{}{}",
        fallback.url.path().trim_end_matches('/'),
        req.uri().path()
    );
    for (index, query) in [fallback.url.query(), req.uri().query()]
        .into_iter()
        .flatten()
        .filter(|query| !query.is_empty())
        .enumerate()
    {
        path.push(if index == 0 { '?' } else { '&' });
        path.push_str(query);
    }
    *req.uri_mut() = path.parse().map_err(invalid)?;
    strip_hop_headers(req.headers_mut());
    req.headers_mut().insert(
        header::HOST,
        fallback.url[url::Position::BeforeHost..url::Position::AfterPort]
            .parse()
            .map_err(invalid)?,
    );
    let mut response = sender.send_request(req).await.map_err(io::Error::other)?;
    strip_hop_headers(response.headers_mut());
    Ok(response.map(Body::new))
}
