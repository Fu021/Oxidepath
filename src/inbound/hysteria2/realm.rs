use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use futures_util::TryStreamExt;
use http_body_util::BodyExt;
use hyper::Method;
use quinn::AsyncUdpSocket;
use serde::Deserialize;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    sync::Mutex,
    task::JoinSet,
    time::{self, Instant},
};
use tokio_util::{io::StreamReader, sync::CancellationToken};

use crate::{
    config::LogLevel,
    outbound::hysteria2::realm::{Client, Reply, Route},
    runtime::{Runtime, Snapshot},
    tunnel::hysteria2::realm::{ConnectionInfo, ServerSocket},
};

const STUN_CACHE: Duration = Duration::from_secs(10);
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_EVENT_BYTES: usize = 64 * 1024;
const MAX_ATTEMPTS: usize = 16;

#[derive(Deserialize)]
struct Registration {
    session_id: String,
    ttl: u32,
}

#[derive(Default)]
struct Addresses {
    servers: Vec<SocketAddr>,
    mapped: Vec<SocketAddr>,
    refreshed: Option<Instant>,
}

pub(in crate::inbound) struct Listener {
    control: Arc<Client>,
    socket: Arc<ServerSocket>,
    snapshot: Arc<Snapshot>,
    name: Arc<str>,
    addresses: Mutex<Addresses>,
}

impl Listener {
    pub fn new(
        control: Arc<Client>,
        socket: Arc<ServerSocket>,
        snapshot: Arc<Snapshot>,
        name: Arc<str>,
    ) -> Self {
        Self {
            control,
            socket,
            snapshot,
            name,
            addresses: Mutex::default(),
        }
    }

    fn route(&self) -> Route<'_> {
        Route {
            owner: &self.name,
            dialer: &self.control.proxy,
            config: &self.snapshot.config,
            resolver: self.snapshot.resolver.as_ref(),
        }
    }

    pub async fn run(self: Arc<Self>, stop: CancellationToken, runtime: Weak<Runtime>) {
        loop {
            let registered = tokio::select! {
                () = stop.cancelled() => return,
                result = self.register() => result,
            };
            match registered {
                Ok((registration, addresses)) => {
                    let result = tokio::select! {
                        () = stop.cancelled() => {
                            // On process exit the registration expires at its TTL.
                            // Only removing the listener on reload unregisters it.
                            if runtime.upgrade().is_some_and(|rt| !rt.exiting()) {
                                let _ = time::timeout(REQUEST_TIMEOUT, self.control.request(
                                    self.route(), Method::DELETE, &[], &registration.session_id, None,
                                )).await;
                            }
                            return;
                        },
                        result = self.heartbeat(&registration, addresses) => result,
                        result = self.events(&registration) => result,
                    };
                    if let Err(error) = result {
                        self.log(error);
                    }
                }
                Err(error) => self.log(error),
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = time::sleep(RECONNECT_DELAY) => {},
            }
        }
    }

    async fn register(&self) -> io::Result<(Registration, Vec<SocketAddr>)> {
        let addresses = self.discover().await?;
        let payload = serde_json::to_vec(&json!({"addresses": addresses}))?;
        let response = time::timeout(REQUEST_TIMEOUT, async {
            self.control
                .request(
                    self.route(),
                    Method::POST,
                    &[],
                    &self.control.token,
                    Some(payload),
                )
                .await?
                .json()
                .await
        })
        .await??;
        Ok((response, addresses))
    }

    async fn discover(&self) -> io::Result<Vec<SocketAddr>> {
        let mut addresses = self.addresses.lock().await;
        if addresses
            .refreshed
            .is_some_and(|last| last.elapsed() < STUN_CACHE)
        {
            return Ok(addresses.mapped.clone());
        }
        if addresses.servers.is_empty() {
            let ipv4 = self.socket.local_addr()?.is_ipv4();
            addresses.servers = self
                .control
                .stun_servers(self.route())
                .await?
                .into_iter()
                .filter(|address| address.is_ipv4() == ipv4)
                .collect();
        }
        match self.socket.discover(&addresses.servers).await {
            Ok(fresh) => {
                addresses.mapped = fresh;
                addresses.refreshed = Some(Instant::now());
            }
            Err(error) if !addresses.mapped.is_empty() => self.log(error),
            Err(error) => return Err(error),
        }
        Ok(addresses.mapped.clone())
    }

    async fn heartbeat(
        &self,
        registration: &Registration,
        mut published: Vec<SocketAddr>,
    ) -> io::Result<()> {
        let mut ttl = registration.ttl;
        let mut delay = RECONNECT_DELAY;
        loop {
            time::sleep(delay).await;
            let addresses = self.addresses.lock().await.mapped.clone();
            let payload = if addresses == published {
                None
            } else {
                Some(serde_json::to_vec(&json!({"addresses": addresses}))?)
            };
            let response = time::timeout(REQUEST_TIMEOUT, async {
                self.control
                    .request(
                        self.route(),
                        Method::POST,
                        &["heartbeat"],
                        &registration.session_id,
                        payload,
                    )
                    .await?
                    .json::<Heartbeat>()
                    .await
            })
            .await;
            match response {
                Ok(Ok(heartbeat)) => {
                    ttl = heartbeat.ttl;
                    published = addresses;
                }
                Ok(Err(error)) if invalid_session(&error) => return Err(error),
                Ok(Err(error)) => self.log(error),
                Err(error) => self.log(error),
            }
            delay = Duration::from_secs(u64::from((ttl / 2).max(1)));
        }
    }

    async fn events(self: &Arc<Self>, registration: &Registration) -> io::Result<()> {
        let mut delay = RECONNECT_DELAY;
        loop {
            let stream = time::timeout(
                REQUEST_TIMEOUT,
                self.control.request(
                    self.route(),
                    Method::GET,
                    &["events"],
                    &registration.session_id,
                    None,
                ),
            )
            .await;
            match stream {
                Ok(Ok(reply)) => {
                    delay = RECONNECT_DELAY;
                    if let Err(error) = self.read_events(reply, &registration.session_id).await {
                        self.log(error);
                    }
                }
                Ok(Err(error)) if invalid_session(&error) => return Err(error),
                Ok(Err(error)) => self.log(error),
                Err(error) => self.log(error),
            }
            time::sleep(delay).await;
            delay = (delay * 2).min(MAX_RECONNECT_DELAY);
        }
    }

    async fn read_events(self: &Arc<Self>, response: Reply, session: &str) -> io::Result<()> {
        let Reply {
            body,
            driver: _driver,
        } = response;
        let mut input = BufReader::new(StreamReader::new(
            body.into_data_stream().map_err(io::Error::other),
        ));
        let mut line = String::new();
        let mut event = String::new();
        let mut data = String::new();
        let mut attempts = JoinSet::new();
        loop {
            line.clear();
            if (&mut input)
                .take(MAX_EVENT_BYTES as u64)
                .read_line(&mut line)
                .await?
                == 0
            {
                return Ok(());
            }
            if line.len() >= MAX_EVENT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Realm event line is too large",
                ));
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if let Some(kind) = line.strip_prefix("event:") {
                event = kind.trim().to_owned();
            } else if let Some(value) = line.strip_prefix("data:") {
                if data.len() + value.len() >= MAX_EVENT_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Realm event data is too large",
                    ));
                }
                data.push_str(value.trim_start());
                data.push('\n');
            } else if line.is_empty() {
                while attempts.try_join_next().is_some() {}
                if event == "punch"
                    && attempts.len() < MAX_ATTEMPTS
                    && let Ok(punch) = serde_json::from_str(&data)
                {
                    let listener = Arc::clone(self);
                    let session = session.to_owned();
                    attempts.spawn(async move {
                        if let Err(error) = listener.respond(&session, punch).await {
                            listener.log(error);
                        }
                    });
                }
                event.clear();
                data.clear();
            }
        }
    }

    async fn respond(&self, session: &str, connection: ConnectionInfo) -> io::Result<()> {
        let metadata = connection.metadata()?;
        if let Ok(addresses) = self.discover().await {
            let payload = serde_json::to_vec(&json!({"addresses": addresses}))?;
            let _ = time::timeout(
                REQUEST_TIMEOUT,
                self.control.request(
                    self.route(),
                    Method::POST,
                    &["connects", &connection.nonce],
                    session,
                    Some(payload),
                ),
            )
            .await;
        }
        self.socket.respond(connection.addresses, metadata).await?;
        Ok(())
    }

    fn log(&self, error: impl std::fmt::Display) {
        if self.snapshot.config.log_level() >= LogLevel::Warning {
            eprintln!("oxidepath: Hysteria2 Realm {:?}: {error}", self.name);
        }
    }
}

#[derive(Deserialize)]
struct Heartbeat {
    ttl: u32,
}

fn invalid_session(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
    )
}
