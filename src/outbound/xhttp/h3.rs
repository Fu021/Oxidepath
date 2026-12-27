use std::{
    io,
    net::IpAddr,
    ops::RangeInclusive,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use axum::http::{Request, StatusCode};
use futures_util::future::Either;
use http_body_util::BodyExt;
use hyper::body::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use rand::Rng;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until, timeout_at},
};
use tokio_rustls::rustls::{ClientConfig, version::TLS13};

use crate::tunnel::{Target, buffer, statistics::SessionEnd};

use super::{
    BUFFER_SIZE, Client, Dialer, Mode, RequestBody, RequestKind, Requests, http1_upload, invalid,
    reuse, tls,
};

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Bidi = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Receive = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

enum Tls {
    Disabled,
    Standard(Box<ClientConfig>),
    Ech(Box<tls::EchClient>),
}

pub(in crate::outbound) struct H3Endpoint {
    target: Target,
    servername: String,
    tls: Tls,
}

impl H3Endpoint {
    pub fn new(
        target: Target,
        servername: &str,
        enabled: bool,
        directory: &Path,
        options: tls::Options<'_>,
        ech: Option<tls::EchSource>,
    ) -> io::Result<Self> {
        let tls = if !enabled {
            Tls::Disabled
        } else if let Some(source) = ech {
            Tls::Ech(Box::new(tls::EchClient::new(
                servername, directory, options, source,
            )?))
        } else {
            Tls::Standard(Box::new(tls::client_config(directory, options, &[&TLS13])?))
        };
        Ok(Self {
            target,
            servername: servername.into(),
            tls,
        })
    }

    pub(super) async fn connect(
        &self,
        dialer: &Dialer,
        keep_alive: i64,
    ) -> io::Result<(Arc<Session>, IpAddr)> {
        let tls = match &self.tls {
            Tls::Disabled => return Err(invalid("XHTTP HTTP/3 requires TLS without Reality")),
            Tls::Standard(tls) => quic_config(tls.as_ref().clone(), keep_alive)?,
            Tls::Ech(client) => quic_config(
                client
                    .config(&dialer.config, dialer.resolver.as_deref())
                    .await?,
                keep_alive,
            )?,
        };
        let mut addresses = dialer
            .config
            .lookup_proxy(
                &self.target.host,
                self.target.port,
                dialer.resolver.as_deref(),
            )
            .await?;
        if dialer.proxy.is_none() {
            dialer.dialing.order_addresses(&mut addresses);
        }
        let mut error = None;
        for address in addresses {
            match dialer.quic(address, &tls, &self.servername).await {
                Ok((endpoint, connection, records)) => {
                    let (mut driver, sender) =
                        h3::client::new(h3_quinn::Connection::new(connection.clone()))
                            .await
                            .map_err(io::Error::other)?;
                    let driver = tokio::spawn(async move {
                        driver.wait_idle().await;
                    });
                    let session = Session {
                        sender,
                        connection,
                        driver,
                        _endpoint: endpoint,
                        _records: records,
                    };
                    return Ok((Arc::new(session), address.ip().to_canonical()));
                }
                Err(failure) => error = Some(failure),
            }
        }
        Err(error.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()))
    }
}

pub(super) struct Session {
    sender: Sender,
    connection: quinn::Connection,
    driver: JoinHandle<()>,
    _endpoint: quinn::Endpoint,
    // 复用时所有请求共用这一组登记。最后一个使用者结束后 QUIC 仍可排空关闭帧。
    _records: Box<[SessionEnd]>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // 先于 `h3` 关闭，免得它附上自己的原因文字。
        self.connection.close(0u32.into(), b"");
        self.driver.abort();
    }
}

impl Session {
    pub(super) fn is_open(&self) -> bool {
        !self.driver.is_finished()
    }
}

pub(super) enum Link {
    Http1Upload(Box<http1_upload::Upload>),
    Tcp(super::Connection),
    Quic(Arc<Session>),
}

impl Link {
    fn session(&self) -> Option<Arc<Session>> {
        match self {
            Self::Http1Upload(_) | Self::Tcp(_) => None,
            Self::Quic(session) => Some(Arc::clone(session)),
        }
    }
}

fn quic_config(tls: ClientConfig, keep_alive: i64) -> io::Result<quinn::ClientConfig> {
    let tls = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(0_u32.into())
        .keep_alive_interval((keep_alive >= 0).then(|| {
            Duration::from_secs(if keep_alive == 0 {
                10
            } else {
                keep_alive as u64
            })
        }))
        .max_idle_timeout(Some(
            Duration::from_secs(300)
                .try_into()
                .map_err(io::Error::other)?,
        ));
    let mut config = quinn::ClientConfig::new(Arc::new(tls));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

pub(in crate::outbound) struct Stream {
    inner: DuplexStream,
    drained: super::Drained,
    tasks: JoinSet<io::Result<()>>,
    _sessions: [Option<Arc<Session>>; 2],
    _leases: [Option<reuse::Lease>; 2],
}

impl Stream {
    pub(super) async fn connect(
        upload: Link,
        download: Option<(Link, &Requests)>,
        client: &Client,
    ) -> io::Result<Self> {
        let sessions = [
            upload.session(),
            download.as_ref().and_then(|(link, _)| link.session()),
        ];
        let mut tasks = JoinSet::new();
        let (inner, bridge) = duplex(BUFFER_SIZE);
        let (input, output) = tokio::io::split(bridge);
        let (input, drained) = super::Input::new(input);
        let requests = &client.requests;
        match client.mode {
            Mode::StreamOne => match upload {
                Link::Quic(upload) => {
                    let request =
                        requests.make("", RequestKind::Stream(super::full_body(Bytes::new())))?;
                    let stream = start(&mut upload.sender.clone(), request).await?;
                    let (send, receive) = stream.split();
                    tasks.spawn(send_stream(send, input));
                    tasks.spawn(receive_stream(receive, output, false));
                }
                Link::Tcp(mut upload) => {
                    let request =
                        requests.make("", RequestKind::Stream(super::stream_body(input)))?;
                    let response = super::send(&mut upload, request, false).await?;
                    tasks.spawn(receive_http(response, output));
                }
                Link::Http1Upload(_) => unreachable!(),
            },
            mode => {
                let session = requests.layout.session_id()?;
                let (download, download_requests) = match download {
                    Some(download) => download,
                    None => match &upload {
                        Link::Quic(upload) => (Link::Quic(Arc::clone(upload)), requests.as_ref()),
                        Link::Tcp(super::Connection::Right(upload)) => (
                            Link::Tcp(super::Connection::Right(upload.clone())),
                            requests.as_ref(),
                        ),
                        Link::Http1Upload(_) | Link::Tcp(super::Connection::Left(_)) => {
                            return Err(invalid("XHTTP HTTP/1.1 cannot multiplex"));
                        }
                    },
                };
                let request = download_requests.make(&session, RequestKind::Download)?;
                let receive = match download {
                    Link::Tcp(mut download) => {
                        let response = super::send(&mut download, request, true).await?;
                        Either::Left(receive_http(response, output))
                    }
                    Link::Quic(download) => {
                        let mut stream = start(&mut download.sender.clone(), request).await?;
                        stream.finish().await.map_err(io::Error::other)?;
                        let (_, receive) = stream.split();
                        Either::Right(receive_stream(receive, output, true))
                    }
                    Link::Http1Upload(_) => unreachable!(),
                };
                let close_download = matches!(upload, Link::Http1Upload(_));
                let send = run_upload(
                    upload,
                    mode,
                    Arc::clone(requests),
                    input,
                    session,
                    client.max_post_bytes.clone(),
                    client.post_interval_ms.clone(),
                );
                if close_download {
                    tasks.spawn(async move {
                        tokio::select! {
                            result = send => result,
                            result = receive => result,
                        }
                    });
                } else {
                    tasks.spawn(send);
                    tasks.spawn(receive);
                }
            }
        }
        Ok(Self {
            inner,
            drained,
            tasks,
            _sessions: sessions,
            _leases: [None, None],
        })
    }

    pub(super) fn set_leases(&mut self, leases: [Option<reuse::Lease>; 2]) {
        self._leases = leases;
    }
}

async fn run_upload(
    upload: Link,
    mode: Mode,
    requests: Arc<Requests>,
    input: impl AsyncRead + Send + Unpin + 'static,
    session: String,
    max_post_bytes: RangeInclusive<usize>,
    post_interval_ms: RangeInclusive<usize>,
) -> io::Result<()> {
    match mode {
        Mode::StreamUp => match upload {
            Link::Tcp(mut upload) => {
                let request =
                    requests.make(&session, RequestKind::Stream(super::stream_body(input)))?;
                let body = super::send(&mut upload, request, false).await?.await?;
                super::discard(body).await
            }
            Link::Quic(upload) => {
                let request = requests.make(
                    &session,
                    RequestKind::Stream(super::full_body(Bytes::new())),
                )?;
                let stream = start(&mut upload.sender.clone(), request).await?;
                let (send, receive) = stream.split();
                tokio::try_join!(send_stream(send, input), discard_stream(receive, false))?;
                Ok(())
            }
            Link::Http1Upload(_) => unreachable!(),
        },
        Mode::PacketUp => {
            let limit = rand::rng().random_range(max_post_bytes).max(1);
            match upload {
                Link::Http1Upload(upload) => {
                    super::packet_upload(
                        super::PacketUpload::PooledHttp1(upload),
                        requests,
                        input,
                        session,
                        limit,
                        post_interval_ms,
                    )
                    .await
                }
                Link::Tcp(upload) => {
                    super::packet_upload(
                        super::PacketUpload::Connection(upload),
                        requests,
                        input,
                        session,
                        limit,
                        post_interval_ms,
                    )
                    .await
                }
                Link::Quic(upload) => {
                    packet_upload(
                        upload.sender.clone(),
                        requests,
                        input,
                        session,
                        limit,
                        post_interval_ms,
                    )
                    .await
                }
            }
        }
        Mode::StreamOne => unreachable!(),
    }
}

async fn receive_http(
    response: super::Response,
    mut output: tokio::io::WriteHalf<DuplexStream>,
) -> io::Result<()> {
    let mut body = response.await?;
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
            output.write_all(&data).await?;
        }
    }
    output.shutdown().await
}

async fn start(sender: &mut Sender, request: Request<RequestBody>) -> io::Result<Bidi> {
    let (mut parts, _) = request.into_parts();
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    sender
        .send_request(Request::from_parts(parts, ()))
        .await
        .map_err(io::Error::other)
}

async fn send_stream(
    mut sender: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut input: impl AsyncRead + Send + Unpin + 'static,
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER_SIZE];
    loop {
        let length = input.read(&mut buffer).await?;
        if length == 0 {
            break;
        }
        sender
            .send_data(Bytes::copy_from_slice(&buffer[..length]))
            .await
            .map_err(io::Error::other)?;
    }
    sender.finish().await.map_err(io::Error::other)
}

async fn receive_stream(
    mut receive: Receive,
    mut output: tokio::io::WriteHalf<DuplexStream>,
    require_ok: bool,
) -> io::Result<()> {
    check_status(
        receive
            .recv_response()
            .await
            .map_err(io::Error::other)?
            .status(),
        require_ok,
    )?;
    while let Some(mut data) = receive.recv_data().await.map_err(io::Error::other)? {
        let bytes = data.copy_to_bytes(data.remaining());
        output.write_all(&bytes).await?;
    }
    output.shutdown().await
}

async fn discard_stream(mut receive: Receive, require_ok: bool) -> io::Result<()> {
    check_status(
        receive
            .recv_response()
            .await
            .map_err(io::Error::other)?
            .status(),
        require_ok,
    )?;
    while receive
        .recv_data()
        .await
        .map_err(io::Error::other)?
        .is_some()
    {}
    Ok(())
}

async fn packet_upload(
    mut sender: Sender,
    requests: Arc<Requests>,
    mut input: impl AsyncRead + Send + Unpin + 'static,
    session: String,
    limit: usize,
    interval: RangeInclusive<usize>,
) -> io::Result<()> {
    let mut sequence = 0;
    let mut buffer = vec![0; limit.min(BUFFER_SIZE)];
    loop {
        let first = input.read(&mut buffer).await?;
        if first == 0 {
            return Ok(());
        }
        let mut payload = Vec::from(&buffer[..first]);
        let deadline = Instant::now()
            + Duration::from_millis(rand::rng().random_range(interval.clone()) as u64);
        while payload.len() < limit {
            let available = (limit - payload.len()).min(buffer.len());
            match timeout_at(deadline, input.read(&mut buffer[..available])).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(count)) => payload.extend_from_slice(&buffer[..count]),
                Ok(Err(error)) => return Err(error),
            }
        }
        sleep_until(deadline).await;
        let request = requests.make(
            &session,
            RequestKind::Packet {
                sequence,
                data: Bytes::from(payload),
            },
        )?;
        let (parts, mut body) = request.into_parts();
        let mut stream = sender
            .send_request(Request::from_parts(parts, ()))
            .await
            .map_err(io::Error::other)?;
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame?.into_data() {
                stream.send_data(data).await.map_err(io::Error::other)?;
            }
        }
        stream.finish().await.map_err(io::Error::other)?;
        let (_, receive) = stream.split();
        discard_stream(receive, true).await?;
        sequence += 1;
    }
}

fn check_status(status: StatusCode, require_ok: bool) -> io::Result<()> {
    if if require_ok {
        status != StatusCode::OK
    } else {
        !status.is_success()
    } {
        return Err(io::Error::other(format!("XHTTP status {status}")));
    }
    Ok(())
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        while let Poll::Ready(Some(result)) = stream.tasks.poll_join_next(context) {
            result.map_err(io::Error::other)??;
        }
        Pin::new(&mut stream.inner).poll_read(context, output)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(context, input)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(Pin::new(&mut stream.inner).poll_shutdown(context))?;
        ready!(stream.drained.poll(context));
        buffer::close_whole();
        Poll::Ready(Ok(()))
    }
}
