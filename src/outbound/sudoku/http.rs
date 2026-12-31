//! Sudoku v2 的 HTTP 传输。每条逻辑会话有一个流式下载请求与至多四个在途
//! 上传请求。URL 只提供 Host 和 SNI，实际目的地址和前置代理来自节点。

use super::{HttpMaskOptions, Sudoku, SudokuOptions, invalid, modern::Modern};
use crate::{
    config::Config,
    dns::Resolver,
    outbound::tls,
    tunnel::{
        BoxedProxyStream, quic,
        sudoku::v2::http::{Id, PUSH, Paths, Token},
    },
};
use futures_util::{StreamExt, stream::FuturesOrdered};
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, StatusCode,
    body::Bytes,
    client::conn::{http1, http2},
    header,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicClientConfig;
use std::{
    future::poll_fn,
    io,
    net::IpAddr,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex, split},
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, crypto::aws_lc_rs::default_provider, pki_types::ServerName},
};

type H1 = http1::SendRequest<Full<Bytes>>;
type H2 = http2::SendRequest<Full<Bytes>>;
type H3 = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

const PUSHERS: usize = 4;
const DEADLINE: Duration = Duration::from_secs(30);

pub(super) struct Http {
    paths: Paths,
    host: String,
    tls: bool,
    http3: bool,
}

enum Transport {
    Http1 {
        idle: Mutex<Vec<H1>>,
        dial: Dial,
    },
    Http2(H2),
    Http3 {
        sender: H3,
        _endpoint: quinn::Endpoint,
    },
}

struct Dial {
    node: Weak<Sudoku>,
    config: Weak<Config>,
    resolver: Option<Weak<Resolver>>,
    name: Option<String>,
}
impl Dial {
    async fn connect(&self) -> io::Result<H1> {
        let node = self.node.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        let config = self.config.upgrade().ok_or(io::ErrorKind::NotConnected)?;
        let resolver = self.resolver.as_ref().and_then(Weak::upgrade);
        let (io, _) = node
            .dial(
                &config,
                resolver.as_ref(),
                &node.server,
                self.name.as_deref(),
            )
            .await?;
        http1_sender(io).await
    }
}

async fn http1_sender(io: BoxedProxyStream) -> io::Result<H1> {
    let (sender, driver) = http1::handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(async move {
        let _ = driver.await;
    });
    Ok(sender)
}

impl Http {
    pub(super) fn new(node: &SudokuOptions, mask: &HttpMaskOptions, http3: bool) -> Self {
        let host = if !mask.host.is_empty() {
            mask.host.clone()
        } else if node.server.contains(':') {
            format!("[{}]:{}", node.server, node.port)
        } else {
            format!("{}:{}", node.server, node.port)
        };
        Self {
            paths: Paths::new(&node.server_key),
            host,
            tls: mask.tls,
            http3,
        }
    }

    fn tls_config(&self) -> io::Result<ClientConfig> {
        let builder = ClientConfig::builder_with_details(
            Arc::new(default_provider()),
            crate::ntp::time_provider(),
        );
        let mut tls = builder
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(tls::active_roots())
            .with_no_client_auth();
        tls.alpn_protocols = if self.http3 {
            vec![b"h3".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        Ok(tls)
    }

    async fn transport(
        &self,
        node: &Arc<Sudoku>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Transport, IpAddr)> {
        let authority = self
            .host
            .parse::<hyper::http::uri::Authority>()
            .map_err(invalid)?;
        let name = authority.host().trim_matches(['[', ']']).to_owned();
        if self.http3 {
            let (socket, remote) = Modern::socket(node, config, resolver).await?;
            let endpoint = quic::relayed_endpoint(socket)?;
            let crypto =
                QuicClientConfig::try_from(self.tls_config()?).map_err(io::Error::other)?;
            let client = quinn::ClientConfig::new(Arc::new(crypto));
            let (endpoint, connection) =
                quic::connect_endpoint(endpoint, &client, remote, &name).await?;
            let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(connection))
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(async move {
                let _ = poll_fn(|cx| driver.poll_close(cx)).await;
            });
            return Ok((
                Transport::Http3 {
                    sender,
                    _endpoint: endpoint,
                },
                remote.ip(),
            ));
        }
        let (mut io, remote) = node.dial(config, resolver, &node.server, None).await?;
        if self.tls {
            let connector = TlsConnector::from(Arc::new(self.tls_config()?));
            let stream = connector
                .connect(ServerName::try_from(name.clone()).map_err(invalid)?, io)
                .await?;
            if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                let (sender, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .map_err(io::Error::other)?;
                tokio::spawn(async move {
                    let _ = driver.await;
                });
                return Ok((Transport::Http2(sender), remote));
            }
            io = Box::new(stream);
        }
        let dial = Dial {
            node: Arc::downgrade(node),
            config: Arc::downgrade(config),
            resolver: resolver.map(Arc::downgrade),
            name: self.tls.then_some(name),
        };
        let idle = Mutex::new(vec![http1_sender(io).await?]);
        Ok((Transport::Http1 { idle, dial }, remote))
    }

    pub(super) async fn open(
        self: &Arc<Self>,
        node: &Arc<Sudoku>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (transport, remote) =
            timeout(DEADLINE, self.transport(node, config, resolver)).await??;
        let session = Session {
            transport,
            id: rand::random(),
            http: Arc::clone(self),
        };
        let (driver, pipe) = duplex(1 << 20);
        tokio::spawn(async move {
            let (read, write) = split(driver);
            tokio::select! {
                _ = session.uploads(read) => (),
                _ = session.downloads(write) => (),
            }
        });
        Ok((Box::new(pipe), remote))
    }
}

struct Session {
    transport: Transport,
    id: Id,
    http: Arc<Http>,
}
impl Session {
    async fn uploads(&self, mut upstream: ReadHalf<DuplexStream>) -> io::Result<()> {
        let mut seq = 0u32;
        let mut in_flight = FuturesOrdered::new();
        // 小流量会话从 16 KiB 开始，只有连续写满时才扩大单个 POST。
        // 交给 hyper 后直接转移所有权，不在通道中保留另一份载荷。
        let mut size = 16 << 10;
        let mut buf = Vec::with_capacity(size);
        loop {
            tokio::select! {
                Some(result) = in_flight.next(), if !in_flight.is_empty() => {
                    result??;
                }
                n = upstream.read_buf(&mut buf), if in_flight.len() < PUSHERS => {
                    let n = n?;
                    if n == 0 {
                        while let Some(result) = in_flight.next().await {
                            result??;
                        }
                        return Ok(());
                    }
                    size = if n == size { (size * 2).min(PUSH) } else { 16 << 10 };
                    in_flight.push_back(timeout(DEADLINE, self.post(seq, Bytes::from(buf), None)));
                    buf = Vec::with_capacity(size);
                    seq = seq.wrapping_add(1);
                }
            }
        }
    }

    async fn downloads(&self, mut downstream: WriteHalf<DuplexStream>) -> io::Result<()> {
        let mut seq = 0u32;
        loop {
            self.post(seq, Bytes::new(), Some(&mut downstream)).await?;
            seq = seq.wrapping_add(1);
        }
    }
    async fn post(
        &self,
        seq: u32,
        body: Bytes,
        mut output: Option<&mut WriteHalf<DuplexStream>>,
    ) -> io::Result<()> {
        let path = self.http.paths.encode(Token {
            id: self.id,
            pull: output.is_some(),
            seq,
        });
        let uri = if matches!(self.transport, Transport::Http1 { .. }) {
            path
        } else {
            format!("https://{}{path}", self.http.host)
        };
        let builder = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, body.len());
        let mut reusable = None;
        let response = match &self.transport {
            Transport::Http1 { idle, dial } => {
                let req = builder
                    .header(header::HOST, &self.http.host)
                    .body(Full::new(body))
                    .map_err(invalid)?;
                let sender = idle.lock().await.pop();
                let mut sender = match sender {
                    Some(mut sender) if !sender.is_closed() => {
                        if sender.ready().await.is_ok() {
                            sender
                        } else {
                            dial.connect().await?
                        }
                    }
                    _ => dial.connect().await?,
                };
                let response = timeout(DEADLINE, sender.send_request(req))
                    .await?
                    .map_err(io::Error::other)?;
                reusable = Some((idle, sender));
                response
            }
            Transport::Http2(sender) => {
                let req = builder.body(Full::new(body)).map_err(invalid)?;
                let mut sender = sender.clone();
                let response = async {
                    sender.ready().await?;
                    sender.send_request(req).await
                };
                timeout(DEADLINE, response)
                    .await?
                    .map_err(io::Error::other)?
            }
            Transport::Http3 { sender, .. } => {
                let req = builder.body(()).map_err(invalid)?;
                let mut sender = sender.clone();
                let mut exchange = timeout(DEADLINE, async {
                    let mut stream = sender.send_request(req).await.map_err(io::Error::other)?;
                    if !body.is_empty() {
                        stream.send_data(body).await.map_err(io::Error::other)?;
                    }
                    stream.finish().await.map_err(io::Error::other)?;
                    let response = stream.recv_response().await.map_err(io::Error::other)?;
                    check(response.status())?;
                    Ok::<_, io::Error>(stream)
                })
                .await??;
                while let Some(mut chunk) = exchange.recv_data().await.map_err(io::Error::other)? {
                    if let Some(writer) = &mut output {
                        writer.write_all_buf(&mut chunk).await?;
                    }
                }
                return Ok(());
            }
        };
        check(response.status())?;
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(io::Error::other)?;
            if let Some(writer) = &mut output
                && let Some(chunk) = frame.data_ref()
            {
                writer.write_all(chunk).await?;
            }
        }
        if let Some((idle, sender)) = reusable
            && !sender.is_closed()
        {
            idle.lock().await.push(sender);
        }
        Ok(())
    }
}
fn check(status: StatusCode) -> io::Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(invalid(format!(
            "sudoku v2: unexpected HTTP status {status}"
        )))
    }
}
