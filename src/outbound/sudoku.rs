mod http;
mod modern;

use std::{
    io,
    net::IpAddr,
    net::SocketAddr,
    sync::{Arc, Once},
    time::Duration,
};

use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, MutexGuard},
};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, check_dialer_cycle, dial_server, dial_via_proxy,
        statistics::make_id,
        sudoku::{
            self, Aead, Client, KIP_OPEN_TCP, KIP_START_MUX, KIP_START_UOT, Settings, Stream,
            http_mask, table,
        },
    },
};

use super::{Dialing, HealthHistory, group::invalid};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct HttpMaskOptions {
    disable: bool,
    mode: String,
    tls: bool,
    host: String,
    path_root: String,
    multiplex: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct SudokuOptions {
    name: String,
    server: String,
    #[serde(deserialize_with = "super::scalar::port_or_zero")]
    port: i64,
    key: String,
    aead_method: String,
    padding_rate: f64,
    server_key: String,
    udp_mode: String,
    conns: i64,
    table_type: String,
    enable_pure_downlink: Option<bool>,
    http_mask: Option<bool>,
    http_mask_mode: String,
    #[serde(rename = "http-mask-tls")]
    http_mask_tls: bool,
    #[serde(rename = "http-mask-host")]
    http_mask_host: String,
    path_root: String,
    multiplex: String,
    http_mask_multiplex: String,
    httpmask: Option<HttpMaskOptions>,
    custom_table: String,
    custom_tables: Vec<String>,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

/// `NormalizeMultiplexMode`.
fn multiplex_mode(mode: &str) -> io::Result<&'static str> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "" | "off" => Ok("off"),
        "auto" => Ok("auto"),
        "on" => Ok("on"),
        _ => Err(invalid(format!(
            "invalid multiplex: {mode:?}, must be one of: off, auto, on"
        ))),
    }
}

struct Pool {
    session: Mutex<Option<(sudoku::mux::Session, IpAddr)>>,
    maintain: Once,
}

enum Mask {
    None,
    Legacy {
        host: String,
        root: String,
    },
    Tunnel {
        mode: String,
        early: bool,
        host: String,
        root: String,
        tls: bool,
    },
}

pub(crate) struct Sudoku {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    version: Version,
}

enum Version {
    V1(Box<Legacy>),
    V2(Box<modern::Modern>),
}

struct Legacy {
    client: Client,
    mask: Mask,
    pool: Option<Pool>,
}

impl Sudoku {
    pub fn new(options: SudokuOptions) -> io::Result<Self> {
        if options.server.is_empty() {
            return Err(invalid("server is required"));
        }
        let port = u16::try_from(options.port)
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid(format!("invalid port: {}", options.port)))?;
        if options.key.is_empty() {
            return Err(invalid("key is required"));
        }
        if !options.server_key.is_empty() {
            let version = Version::V2(Box::new(modern::Modern::new(&options)?));
            return Ok(Self {
                name: options.name,
                id: make_id(),
                health: HealthHistory::default(),
                server: Target {
                    host: options.server,
                    port,
                },
                dialer_proxy: options.dialer_proxy,
                dialing: options.dialing,
                version,
            });
        }
        if !options.udp_mode.is_empty() || options.conns != 0 {
            return Err(invalid(
                "udp-mode and conns are for sudoku v2, which takes server-key",
            ));
        }
        table::normalize_table_type(&options.table_type)?;
        let padding = sudoku::padding(options.padding_rate)?;
        let mut mask_enabled = options.http_mask.unwrap_or(true);
        let mut mode = if options.http_mask_mode.is_empty() {
            "legacy".to_owned()
        } else {
            options.http_mask_mode
        };
        let mut tls = options.http_mask_tls;
        let mut host = options.http_mask_host;
        let mut path_root = options.path_root.trim().to_owned();
        let mut multiplex = "off".to_owned();
        for value in [&options.multiplex, &options.http_mask_multiplex] {
            if !value.trim().is_empty() {
                multiplex = value.trim().to_owned();
            }
        }
        if let Some(nested) = options.httpmask {
            mask_enabled = !nested.disable;
            if !nested.mode.is_empty() {
                mode = nested.mode;
            }
            tls = nested.tls;
            host = nested.host;
            if !nested.path_root.trim().is_empty() {
                path_root = nested.path_root.trim().to_owned();
            }
            if !nested.multiplex.trim().is_empty() {
                multiplex = nested.multiplex.trim().to_owned();
            }
        }
        let seed = sudoku::client_seed(&options.key);
        let tables = table::tables(
            &seed,
            &options.table_type,
            &options.custom_table,
            &options.custom_tables,
        )
        .map_err(|error| invalid(format!("build table(s) failed: {error}")))?;
        let aead = Aead::parse(&options.aead_method)?;
        let tunnel = match mode.trim().to_ascii_lowercase().as_str() {
            "" | "legacy" => false,
            "stream" | "poll" | "auto" | "ws" => true,
            _ => {
                return Err(invalid(format!(
                    "invalid http-mask-mode: {mode}, must be one of: legacy, stream, poll, auto, ws"
                )));
            }
        };
        http_mask::validate_path_root(&path_root).map_err(|error| invalid(error.to_string()))?;
        let multiplex = multiplex_mode(&multiplex)?;
        let server = Target {
            host: options.server,
            port,
        };
        let address = match server.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
            _ => format!("{}:{port}", server.host),
        };
        let mask = if !mask_enabled {
            Mask::None
        } else if !tunnel {
            Mask::Legacy {
                host: address,
                root: path_root,
            }
        } else {
            Mask::Tunnel {
                mode: mode.trim().to_ascii_lowercase(),
                early: multiplex != "auto",
                host,
                root: path_root,
                tls,
            }
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            version: Version::V1(Box::new(Legacy {
                client: Client {
                    key: options.key,
                    seed,
                    tables,
                    settings: Settings {
                        aead,
                        padding,
                        pure_downlink: options.enable_pure_downlink.unwrap_or(true),
                    },
                },
                mask,
                pool: (multiplex == "on").then(|| Pool {
                    session: Mutex::new(None),
                    maintain: Once::new(),
                }),
            })),
        })
    }

    async fn dial(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
        endpoint: &Target,
        tls_name: Option<&str>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let (mut socket, remote): (BoxedProxyStream, IpAddr) = if self.dialer_proxy.is_empty() {
            let (socket, remote) = dial_server(
                endpoint,
                config,
                resolver.map(Arc::as_ref),
                Some(&self.dialing),
            )
            .await?;
            (Box::new(socket), remote)
        } else {
            dial_via_proxy(&self.id, &self.dialer_proxy, endpoint, config, resolver).await?
        };
        if let Some(name) = tls_name {
            socket = Box::new(super::tls::connect_origin(socket, name).await?);
        }
        Ok((socket, remote))
    }

    async fn open(
        self: &Arc<Self>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Stream<BoxedProxyStream>, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let Version::V1(legacy) = &self.version else {
            return Err(invalid("sudoku v1 session required"));
        };
        if let Mask::Tunnel {
            host,
            root,
            tls,
            mode,
            early,
        } = &legacy.mask
        {
            let mut endpoint = self.server.clone();
            let override_host = (!host.is_empty())
                .then(|| host.parse::<axum::http::uri::Authority>())
                .transpose()
                .map_err(io::Error::other)?;
            if let Some(port) = override_host
                .as_ref()
                .and_then(|authority| authority.port_u16())
            {
                endpoint.port = port;
            }
            let name = override_host
                .as_ref()
                .map(|authority| authority.host())
                .unwrap_or(&self.server.host)
                .trim_matches(['[', ']']);
            let mut host = if name.contains(':') {
                format!("[{name}]")
            } else {
                name.to_owned()
            };
            if endpoint.port != if *tls { 443 } else { 80 } {
                host.push_str(&format!(":{}", endpoint.port));
            }
            let tls_name = tls.then(|| name.to_owned());
            if mode == "ws" {
                let (socket, remote) = self
                    .dial(config, resolver, &endpoint, tls_name.as_deref())
                    .await?;
                let stream =
                    sudoku::websocket::connect(&legacy.client, socket, &host, root).await?;
                return Ok((stream, remote));
            }
            // Each new HTTP connection must follow the original node's dialer
            // chain. A pooled session must never own the configuration itself.
            let owner = Arc::downgrade(self);
            let config = Arc::downgrade(config);
            let resolver = resolver.map(Arc::downgrade);
            let dial = Arc::new(move || -> futures_util::future::BoxFuture<'static, _> {
                let owner = owner.upgrade();
                let config = config.upgrade();
                let resolver = resolver.as_ref().and_then(std::sync::Weak::upgrade);
                let endpoint = endpoint.clone();
                let tls_name = tls_name.clone();
                Box::pin(async move {
                    let (Some(node), Some(config)) = (owner, config) else {
                        return Err(io::ErrorKind::NotConnected.into());
                    };
                    node.dial(&config, resolver.as_ref(), &endpoint, tls_name.as_deref())
                        .await
                })
            });
            return sudoku::split::connect(&legacy.client, dial, host, root, mode, *early).await;
        }
        let (mut socket, remote) = self.dial(config, resolver, &self.server, None).await?;
        if let Mask::Legacy { host, root } = &legacy.mask {
            socket
                .write_all(&http_mask::request_header(host, root))
                .await?;
        }
        Ok((legacy.client.handshake(socket).await?, remote))
    }

    async fn mux_session<'a>(
        self: &Arc<Self>,
        pool: &'a Pool,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<MutexGuard<'a, Option<(sudoku::mux::Session, IpAddr)>>> {
        check_dialer_cycle(&self.id)?;
        let mut session = pool.session.lock().await;
        if session
            .as_ref()
            .is_none_or(|(mux, _)| mux.done().is_cancelled())
        {
            let (mut stream, remote) = self.open(config, resolver).await?;
            stream.write_message(KIP_START_MUX, &[]).await?;
            *session = Some((sudoku::mux::Session::new(stream, None), remote));
        }
        Ok(session)
    }

    /// Start only after the first successful OPEN. Waiting for a disconnect
    /// must not keep a retired configuration or its session alive.
    fn maintain(
        self: &Arc<Self>,
        pool: &Pool,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) {
        pool.maintain.call_once(|| {
            let owner = Arc::downgrade(self);
            let config = Arc::downgrade(config);
            let resolver = resolver.map(Arc::downgrade);
            tokio::spawn(async move {
                const MIN: Duration = Duration::from_millis(250);
                let mut delay = MIN;
                loop {
                    let done = {
                        let (Some(node), Some(config)) = (owner.upgrade(), config.upgrade()) else {
                            return;
                        };
                        let resolver = resolver.as_ref().and_then(std::sync::Weak::upgrade);
                        let Version::V1(legacy) = &node.version else {
                            return;
                        };
                        let Some(pool) = legacy.pool.as_ref() else {
                            return;
                        };
                        node.mux_session(pool, &config, resolver.as_ref())
                            .await
                            .ok()
                            .map(|session| session.as_ref().expect("active mux session").0.done())
                    };
                    if let Some(done) = done {
                        done.cancelled().await;
                        delay = MIN;
                        tokio::time::sleep(delay).await;
                    } else {
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(5));
                    }
                }
            });
        });
    }

    pub async fn connect(
        self: &Arc<Self>,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        let mut address = Vec::new();
        sudoku::encode_address(target, &mut address)?;
        let legacy = match &self.version {
            Version::V1(legacy) => legacy,
            Version::V2(modern) => {
                return Box::pin(modern.connect(self, &address, config, resolver)).await;
            }
        };
        if let Some(pool) = &legacy.pool {
            for attempt in 0..2 {
                let mut session = self.mux_session(pool, config, resolver).await?;
                let (mux, remote) = session.as_mut().expect("active mux session");
                match mux.open(&address).await {
                    Ok(channel) => {
                        self.maintain(pool, config, resolver);
                        return Ok((Box::new(channel), *remote));
                    }
                    Err(_) if attempt == 0 && mux.done().is_cancelled() => continue,
                    Err(error) => return Err(error),
                }
            }
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let (mut stream, remote) = self.open(config, resolver).await?;
        stream.write_message(KIP_OPEN_TCP, &address).await?;
        Ok((Box::new(stream), remote))
    }

    pub async fn associate(
        self: &Arc<Self>,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        if let Version::V2(modern) = &self.version {
            return Box::pin(modern.associate(self, config, resolver))
                .await
                .map(Association::V2);
        }
        let (mut stream, _) = self.open(config, resolver).await?;
        stream.write_message(KIP_START_UOT, &[]).await?;
        Ok(Association::V1 {
            stream: Box::new(stream),
            received: Vec::new(),
        })
    }
}

pub(crate) enum Association {
    V1 {
        stream: Box<Stream<BoxedProxyStream>>,
        received: Vec<u8>,
    },
    V2(sudoku::v2::Datagrams),
}

impl Association {
    pub async fn send(&mut self, address: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::V1 { stream, .. } => {
                stream
                    .write_all(&sudoku::datagram(address, payload)?)
                    .await?;
                stream.flush().await
            }
            Self::V2(association) => association.writer.send(address, payload),
        }
    }

    pub async fn receive(&mut self) -> io::Result<(SocketAddr, Vec<u8>)> {
        loop {
            let (source, payload) = match self {
                Self::V1 { stream, received } => loop {
                    if let Some(packet) = sudoku::take_datagram(received)? {
                        break packet;
                    }
                    if stream.read_buf(received).await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                },
                Self::V2(association) => association.reader.receive().await?,
            };
            if let Ok(ip) = source.host.parse::<IpAddr>() {
                return Ok((SocketAddr::new(ip.to_canonical(), source.port), payload));
            }
        }
    }
}
