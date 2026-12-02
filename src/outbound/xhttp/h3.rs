use std::{
    io,
    net::IpAddr,
    ops::RangeInclusive,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use rand::Rng;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    task::JoinSet,
    time::{Instant, sleep_until, timeout_at},
};
use tokio_rustls::rustls::{ClientConfig, version::TLS13};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{Target, quic},
};

use super::{BUFFER_SIZE, Mode, RequestBody, RequestKind, Requests, invalid, tls};

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Bidi = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Receive = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

enum Tls {
    Disabled,
    Standard(quinn::ClientConfig),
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
            Tls::Standard(quic_config(tls::client_config(
                directory,
                options,
                &[&TLS13],
            )?)?)
        };
        Ok(Self {
            target,
            servername: servername.into(),
            tls,
        })
    }

    async fn connect(
        &self,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(quinn::Endpoint, quinn::Connection, IpAddr)> {
        let tls = match &self.tls {
            Tls::Disabled => return Err(invalid("XHTTP HTTP/3 requires TLS without Reality")),
            Tls::Standard(tls) => tls.clone(),
            Tls::Ech(client) => quic_config(client.config(config, resolver).await?)?,
        };
        let addresses = config
            .lookup_proxy(&self.target.host, self.target.port, resolver)
            .await?;
        let mut error = None;
        for address in addresses
            .into_iter()
            .filter(|address| !config.listens_on(*address, true))
        {
            match quic::connect(&tls, address, &self.servername).await {
                Ok((endpoint, connection)) => {
                    return Ok((endpoint, connection, address.ip().to_canonical()));
                }
                Err(failure) => error = Some(failure),
            }
        }
        Err(error.unwrap_or_else(|| io::ErrorKind::AddrNotAvailable.into()))
    }
}

fn quic_config(tls: ClientConfig) -> io::Result<quinn::ClientConfig> {
    let tls = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
    let mut transport = quinn::TransportConfig::default();
    transport
        .keep_alive_interval(Some(Duration::from_secs(10)))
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
    tasks: JoinSet<io::Result<()>>,
    _sender: Sender,
    _endpoint: quinn::Endpoint,
}

impl Stream {
    pub(super) async fn connect(
        endpoint: &H3Endpoint,
        mode: Mode,
        requests: Arc<Requests>,
        max_post_bytes: RangeInclusive<usize>,
        post_interval_ms: RangeInclusive<usize>,
        config: &Config,
        resolver: Option<&Resolver>,
    ) -> io::Result<(Self, IpAddr)> {
        let (endpoint, connection, remote) = endpoint.connect(config, resolver).await?;
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .map_err(io::Error::other)?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move { Err(io::Error::other(driver.wait_idle().await)) });
        let (inner, bridge) = duplex(BUFFER_SIZE);
        let (input, output) = tokio::io::split(bridge);
        match mode {
            Mode::StreamOne => {
                let (mut request, body) = requests
                    .make("", RequestKind::Stream(super::full_body(Bytes::new())))?
                    .into_parts();
                request.headers.remove(axum::http::header::CONTENT_LENGTH);
                drop(body);
                let stream = sender
                    .send_request(Request::from_parts(request, ()))
                    .await
                    .map_err(io::Error::other)?;
                let (send, receive) = stream.split();
                tasks.spawn(send_stream(send, input));
                tasks.spawn(receive_stream(receive, output, false));
            }
            mode => {
                let session = requests.layout.session_id()?;
                let download =
                    start(&mut sender, requests.make(&session, RequestKind::Download)?).await?;
                let (mut download_send, download_receive) = download.split();
                download_send.finish().await.map_err(io::Error::other)?;
                tasks.spawn(receive_stream(download_receive, output, true));
                match mode {
                    Mode::StreamUp => {
                        let request = requests.make(
                            &session,
                            RequestKind::Stream(super::full_body(Bytes::new())),
                        )?;
                        let upload = start(&mut sender, request).await?;
                        let (send, receive) = upload.split();
                        tasks.spawn(send_stream(send, input));
                        tasks.spawn(discard_stream(receive, false));
                    }
                    Mode::PacketUp => {
                        let limit = rand::rng().random_range(max_post_bytes).max(1);
                        tasks.spawn(packet_upload(
                            sender.clone(),
                            requests,
                            input,
                            session,
                            limit,
                            post_interval_ms,
                        ));
                    }
                    Mode::StreamOne => unreachable!(),
                }
            }
        }
        Ok((
            Self {
                inner,
                tasks,
                _sender: sender,
                _endpoint: endpoint,
            },
            remote,
        ))
    }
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
    mut input: tokio::io::ReadHalf<DuplexStream>,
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
    mut input: tokio::io::ReadHalf<DuplexStream>,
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
        Pin::new(&mut self.get_mut().inner).poll_shutdown(context)
    }
}
