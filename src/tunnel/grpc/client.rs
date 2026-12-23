use std::{
    future::poll_fn,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::http::{HeaderValue, Method, Request, Uri, header};
use h2::{Ping, PingPong, client::SendRequest};
use hyper::body::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    time::{Instant, sleep_until, timeout},
};

use super::{CONTENT_TYPE, DEFAULT_FRAME, Incoming, Outgoing, Stream};
use crate::tunnel::go_http2;

const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct Lease(Arc<AtomicUsize>);

impl Lease {
    pub(crate) fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(count))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct Connection {
    sender: SendRequest<Bytes>,
    established: watch::Receiver<bool>,
    closed: Arc<AtomicBool>,
    active: Arc<AtomicUsize>,
    pub(crate) remote: IpAddr,
}

impl Connection {
    pub(crate) async fn start(
        socket: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        remote: IpAddr,
        ping_interval: Duration,
    ) -> io::Result<Self> {
        let last_read = (!ping_interval.is_zero()).then(|| Arc::new(Mutex::new(Instant::now())));
        let received_frame = Arc::new(AtomicBool::new(false));
        let (sender, mut connection) = go_http2::connect(ReadActivity {
            socket,
            last_read: last_read.clone(),
            first_frame: Some(FirstFrame::default()),
            received_frame: Arc::clone(&received_frame),
        })
        .await
        .map_err(io::Error::other)?;
        let closed = Arc::new(AtomicBool::new(false));
        let finished = Arc::clone(&closed);
        let (ready, established) = watch::channel(false);
        tokio::spawn(async move {
            let ping = last_read.as_ref().and_then(|_| connection.ping_pong());
            let driver = poll_fn(|context| {
                let result = Pin::new(&mut connection).poll(context);
                if result.is_pending() && received_frame.load(Ordering::Relaxed) && !*ready.borrow()
                {
                    let _ = ready.send(true);
                }
                result
            });
            if let Some((ping, last_read)) = ping.zip(last_read) {
                tokio::select! {
                    biased;
                    _ = driver => {}
                    _ = keep_alive(ping, last_read, ping_interval) => {}
                }
            } else {
                let _ = driver.await;
            }
            finished.store(true, Ordering::Relaxed);
        });
        Ok(Self {
            sender,
            established,
            closed,
            active: Arc::default(),
            remote,
        })
    }

    /// 等待对端的 SETTINGS，其中的并发流上限决定连接能否继续承载新流。
    ///
    /// 新连接上的首个请求不必等待，与 Go 的客户端相同。
    pub(crate) async fn established(&self) -> bool {
        let mut established = self.established.clone();
        let result = timeout(PREFACE_TIMEOUT, established.wait_for(|ready| *ready)).await;
        matches!(result, Ok(Ok(_)))
    }

    pub(crate) fn is_established(&self) -> bool {
        *self.established.borrow()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub(crate) fn retire(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    pub(crate) fn reserve(&self) -> Lease {
        Lease::new(&self.active)
    }

    pub(crate) fn has_capacity(&self) -> bool {
        self.active.load(Ordering::Relaxed) < self.sender.current_max_send_streams()
    }

    pub(crate) async fn open(&self, request: Request<()>) -> Result<Stream, h2::Error> {
        let established = self.is_established();
        let (response, send) = self
            .sender
            .clone()
            .ready()
            .await?
            .send_request(request, false)?;
        let mut stream = Stream::new(Incoming::Waiting(response), Outgoing::Open(send));
        if !established {
            stream.frame = DEFAULT_FRAME;
        }
        Ok(stream)
    }
}

pub(crate) fn request(uri: Uri, user_agent: HeaderValue) -> io::Result<Request<()>> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .header(header::USER_AGENT, user_agent)
        .body(())
        .map_err(io::Error::other)
}

impl Stream {
    pub(crate) fn with_leases(mut self, slot: Lease, connection: Lease) -> Self {
        self.leases = Some((slot, connection));
        self
    }
}

async fn keep_alive(mut ping: PingPong, last_read: Arc<Mutex<Instant>>, interval: Duration) {
    loop {
        let deadline = *last_read.lock().unwrap() + interval;
        sleep_until(deadline).await;
        if last_read.lock().unwrap().elapsed() < interval {
            continue;
        }
        if !matches!(
            timeout(Duration::from_secs(15), ping.ping(Ping::opaque())).await,
            Ok(Ok(_))
        ) {
            return;
        }
    }
}

struct ReadActivity<Socket> {
    socket: Socket,
    last_read: Option<Arc<Mutex<Instant>>>,
    first_frame: Option<FirstFrame>,
    received_frame: Arc<AtomicBool>,
}

#[derive(Default)]
struct FirstFrame {
    header: [u8; 9],
    read: usize,
}

impl FirstFrame {
    fn consume(&mut self, bytes: &[u8]) -> bool {
        if self.read < self.header.len() {
            let length = bytes.len().min(self.header.len() - self.read);
            self.header[self.read..self.read + length].copy_from_slice(&bytes[..length]);
        }
        self.read += bytes.len();
        let length = u32::from_be_bytes([0, self.header[0], self.header[1], self.header[2]]);
        self.read >= self.header.len() + length as usize
    }
}

impl<Socket: AsyncRead + Unpin> AsyncRead for ReadActivity<Socket> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let result = Pin::new(&mut self.socket).poll_read(context, output);
        let read = &output.filled()[before..];
        if !read.is_empty() {
            if let Some(last_read) = &self.last_read {
                *last_read.lock().unwrap() = Instant::now();
            }
            if let Some(frame) = &mut self.first_frame
                && frame.consume(read)
            {
                self.first_frame = None;
                self.received_frame.store(true, Ordering::Relaxed);
            }
        }
        result
    }
}

impl<Socket: AsyncWrite + Unpin> AsyncWrite for ReadActivity<Socket> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(context)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write_vectored(context, input)
    }
}
