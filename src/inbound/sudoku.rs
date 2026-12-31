mod http;
mod modern;
pub(super) use modern::Modern;

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional, split},
    net::TcpStream,
    sync::mpsc,
    time::{Instant, timeout_at},
};

use crate::{
    config::LogLevel,
    logging::log,
    runtime::Snapshot,
    tunnel::{
        inner,
        statistics::Manager,
        sudoku::{
            self, Aead, KIP_OPEN_TCP, KIP_START_MUX, KIP_START_UOT, Settings, http_mask,
            server_seed, table,
        },
    },
};

use super::{
    Peer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tunnel::parse_target,
    uot,
};

const INBOUND_TYPE: &str = "Sudoku";

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct HttpMaskOptions {
    pub(super) disable: bool,
    pub(super) mode: String,
    pub(super) path_root: String,
}

/// The Sudoku-specific fields of a named listener.
#[derive(Default)]
pub(crate) struct Options {
    pub key: String,
    pub aead_method: String,
    pub padding_rate: f64,
    pub table_type: String,
    pub handshake_timeout: Option<i64>,
    pub enable_pure_downlink: Option<bool>,
    pub custom_table: String,
    pub custom_tables: Vec<String>,
    pub disable_http_mask: bool,
    pub http_mask_mode: String,
    pub path_root: String,
    pub fallback: String,
    pub httpmask: Option<HttpMaskOptions>,
}

pub(crate) struct Server {
    inner: sudoku::Server,
    timeout: Duration,
    /// Skips a leading HTTP/1.x request header written by legacy clients.
    mask: bool,
    tunnels: Option<sudoku::split::Tunnels>,
    fallback: String,
    /// mihomo validates the remaining options per connection and drops every one.
    rejected: Option<String>,
}

impl Server {
    /// Fails like mihomo's listener startup: only table construction is checked here.
    pub fn new(mut options: Options) -> io::Result<Self> {
        if let Some(nested) = options.httpmask.take() {
            options.disable_http_mask = nested.disable;
            if !nested.mode.is_empty() {
                options.http_mask_mode = nested.mode;
            }
            if !nested.path_root.trim().is_empty() {
                options.path_root = nested.path_root;
            }
        }
        table::normalize_table_type(&options.table_type)?;
        let seed = server_seed(&options.key);
        let tables = table::server_tables(
            &seed,
            &options.table_type,
            &options.custom_table,
            &options.custom_tables,
        )?;
        let timeout = options.handshake_timeout.unwrap_or(5);
        let mode = options.http_mask_mode.trim().to_ascii_lowercase();
        let validated = (|| {
            let aead = Aead::parse(&options.aead_method)?;
            let padding = sudoku::padding(options.padding_rate)?;
            if timeout < 0 {
                return Err(invalid(format!(
                    "handshake-timeout must be >= 0, got {timeout}"
                )));
            }
            if !matches!(
                mode.as_str(),
                "" | "legacy" | "stream" | "poll" | "auto" | "ws"
            ) {
                return Err(invalid(format!(
                    "invalid http-mask-mode: {}, must be one of: legacy, stream, poll, auto, ws",
                    options.http_mask_mode
                )));
            }
            http_mask::validate_path_root(options.path_root.trim())?;
            Ok((aead, padding))
        })();
        let (settings, rejected) = match validated {
            Ok((aead, padding)) => (
                Settings {
                    aead,
                    padding,
                    pure_downlink: options.enable_pure_downlink.unwrap_or(true),
                },
                None,
            ),
            Err(error) => (
                Settings {
                    aead: Aead::None,
                    padding: (0, 0),
                    pure_downlink: true,
                },
                Some(error.to_string()),
            ),
        };
        Ok(Self {
            inner: sudoku::Server::new(seed, tables, settings),
            timeout: Duration::from_secs(if timeout <= 0 { 5 } else { timeout as u64 }),
            tunnels: (!options.disable_http_mask
                && matches!(mode.as_str(), "ws" | "stream" | "poll" | "auto"))
            .then(|| {
                sudoku::split::Tunnels::new(
                    mode.clone(),
                    &options.path_root,
                    !options.fallback.trim().is_empty(),
                )
            }),
            mask: !options.disable_http_mask && matches!(mode.as_str(), "" | "legacy"),
            fallback: options.fallback.trim().to_owned(),
            rejected,
        })
    }

    pub async fn serve(
        &self,
        mut stream: TcpStream,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let client = peer.source;
        log(LogLevel::Debug, || format!("[Sudoku] accepted {client}"));
        if let Some(error) = &self.rejected {
            log(LogLevel::Debug, || {
                format!("[Sudoku] handshake failed from {client}: invalid config: {error}")
            });
            return Err(invalid(format!("invalid config: {error}")));
        }
        let deadline = Instant::now() + self.timeout;
        let mut prefix = Vec::new();
        let mut buffered = Vec::new();
        if self.mask || self.tunnels.is_some() {
            // bufio's Peek(4): wait for four bytes, but tolerate errors here.
            let mut chunk = [0; 4096];
            while buffered.len() < 4 {
                match timeout_at(deadline, stream.read(&mut chunk)).await {
                    Ok(Ok(read)) if read > 0 => buffered.extend_from_slice(&chunk[..read]),
                    _ => break,
                }
            }
            if http_mask::looks_like_request(&buffered) {
                let consumed = timeout_at(deadline, http_mask::consume(&mut stream, buffered))
                    .await
                    .unwrap_or_else(|_| Err((Vec::new(), io::ErrorKind::TimedOut.into())));
                match consumed {
                    Ok((mut header, rest)) => {
                        if let Some(tunnels) = &self.tunnels {
                            let prepared = match tunnels
                                .prepare(&self.inner, &header, deadline)
                                .await
                            {
                                Ok(prepared) => prepared,
                                Err(rejection) => {
                                    if !self.fallback.is_empty() {
                                        header.extend_from_slice(&rest);
                                        return self.fall_back(stream, header, snapshot).await;
                                    }
                                    return stream.write_all(rejection.response().as_bytes()).await;
                                }
                            };
                            let deadline =
                                Instant::now() + self.timeout.max(Duration::from_secs(15));
                            if let Some(session) = tunnels
                                .accept(&self.inner, prepared, stream, rest, deadline)
                                .await?
                            {
                                return Self::dispatch(session, peer, snapshot, manager).await;
                            }
                            return Ok(());
                        }
                        prefix = header;
                        buffered = rest;
                    }
                    Err((recorded, error)) => {
                        suspicious(&stream, client, "invalid http header: ", &error);
                        return self.fall_back(stream, recorded, snapshot).await;
                    }
                }
            }
        }
        let session = match self
            .inner
            .handshake(stream, prefix, buffered, deadline)
            .await
        {
            Ok(session) => session,
            Err(rejected) => {
                suspicious(&rejected.io, client, rejected.stage, &rejected.error);
                return self
                    .fall_back(rejected.io, rejected.recorded, snapshot)
                    .await;
            }
        };
        Self::dispatch(session, peer, snapshot, manager).await
    }

    async fn dispatch(
        mut session: sudoku::Stream<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let (kind, payload) = session.read_session().await.inspect_err(|error| {
            log(LogLevel::Warning, || {
                format!(
                    "[Sudoku] read session failed from {}: {}",
                    peer.source,
                    describe(None, error)
                )
            });
        })?;
        match kind {
            KIP_OPEN_TCP => {
                let (target, _) = sudoku::decode_address(&payload)
                    .ok_or_else(|| invalid("decode target address failed"))?;
                uot::dispatch(session, target, peer, snapshot, manager, (INBOUND_TYPE, "")).await
            }
            KIP_START_MUX => {
                let (accept, mut incoming) = mpsc::channel(256);
                let _session = sudoku::mux::Session::new(session, Some(accept));
                while let Some((target, channel)) = incoming.recv().await {
                    let peer = peer.clone();
                    let snapshot = Arc::clone(snapshot);
                    let manager = Arc::clone(manager);
                    tokio::spawn(async move {
                        let _ = uot::dispatch(
                            channel,
                            target,
                            &peer,
                            &snapshot,
                            &manager,
                            (INBOUND_TYPE, ""),
                        )
                        .await;
                    });
                }
                Ok(())
            }
            KIP_START_UOT => datagrams(session, peer, snapshot, manager).await,
            _ => Err(invalid(format!("unknown kip message: {kind}"))),
        }
    }

    /// Replays a rejected handshake to `fallback`, or drops the connection.
    async fn fall_back(
        &self,
        mut stream: TcpStream,
        recorded: Vec<u8>,
        snapshot: &Snapshot,
    ) -> io::Result<()> {
        if self.fallback.is_empty() {
            return Ok(());
        }
        let target = parse_target(&self.fallback)
            .ok_or_else(|| invalid(format!("invalid fallback address {:?}", self.fallback)))?;
        let mut upstream = inner::connect(snapshot, "", target).await?;
        if !recorded.is_empty() {
            tokio::time::timeout(Duration::from_secs(3), upstream.write_all(&recorded))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        }
        copy_bidirectional(&mut stream, &mut upstream).await?;
        Ok(())
    }
}

/// A UoT session: every datagram frame shares one UDP session.
async fn datagrams(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
) -> io::Result<()> {
    let (mut reader, writer) = split(stream);
    let (packets, queued) = mpsc::channel(128);
    let read = async move {
        let mut received = Vec::new();
        loop {
            while let Some((target, payload)) = sudoku::take_datagram(&mut received)? {
                if packets.send(Packet { target, payload }).await.is_err() {
                    return Ok(());
                }
            }
            if reader.read_buf(&mut received).await? == 0 {
                return Ok::<_, io::Error>(());
            }
        }
    };
    tokio::select! {
        result = read => result,
        _ = run_session(queued, Reply(writer), snapshot, peer, manager, (INBOUND_TYPE, "")) => Ok(()),
    }
}

struct Reply<W>(W);

impl<W: AsyncWrite + Unpin + Send> DatagramReply for Reply<W> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let Ok(frame) = sudoku::datagram(source, payload) else {
            return;
        };
        *buffer = frame;
        if self.0.write_all(buffer).await.is_ok() {
            let _ = self.0.flush().await;
        }
    }
}

fn suspicious(stream: &TcpStream, client: SocketAddr, stage: &str, error: &io::Error) {
    log(LogLevel::Warning, || {
        format!(
            "[Sudoku] suspicious handshake from {client}: {stage}{}",
            describe(stream.local_addr().ok().zip(Some(client)), error)
        )
    });
}

/// `error` as Go words it for a read between the local and the client address.
fn describe(addresses: Option<(SocketAddr, SocketAddr)>, error: &io::Error) -> String {
    match (error.kind(), addresses) {
        (io::ErrorKind::UnexpectedEof, _) => "EOF".to_owned(),
        (io::ErrorKind::TimedOut, Some((local, client))) => {
            format!("read tcp {local}->{client}: i/o timeout")
        }
        _ => error.to_string(),
    }
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}
