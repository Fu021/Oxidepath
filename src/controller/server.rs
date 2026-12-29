use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{Router, middleware, serve::Listener};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, lookup_host},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, LogLevel},
    inbound::tcp_options::TcpOptions,
    logging,
    runtime::{Runtime, bind_tcp_listener},
    tunnel::{go_http2, statistics::Manager},
};

#[derive(Default)]
pub(crate) struct Servers {
    tasks: JoinSet<()>,
    drain: CancellationToken,
    #[cfg(unix)]
    unix_path: Option<super::unix::BoundPath>,
}

impl Servers {
    pub(crate) async fn bind_tcp(config: &Config, tcp_options: TcpOptions) -> Option<TcpListener> {
        let address = config.controller.as_deref()?;
        match bind_address(address, config.controller_routing_mark, tcp_options).await {
            Ok(listener) => {
                if let Ok(local) = listener.local_addr() {
                    logging::print(
                        LogLevel::Info,
                        &format!("RESTful API listening at: {local}"),
                    );
                }
                Some(listener)
            }
            Err(error) => {
                logging::print(
                    LogLevel::Error,
                    &format!(
                        "External controller listen error: {}",
                        logging::go_listen_error("tcp", address, &error)
                    ),
                );
                None
            }
        }
    }

    pub(crate) async fn start(
        &mut self,
        config: Arc<Config>,
        tcp: Option<TcpListener>,
        tcp_options: TcpOptions,
        runtime: &Arc<Runtime>,
        manager: &Arc<Manager>,
    ) {
        if tcp.is_none()
            && config.controller_tls.is_none()
            && config.controller_unix.is_none()
            && config.controller_pipe.is_empty()
        {
            return;
        }
        let router = super::router(Arc::clone(runtime), Arc::clone(manager));
        if let Some(listener) = tcp {
            let service = super::endpoint(router.clone(), Arc::clone(&config), true);
            self.spawn(listener, service, None);
        }
        if let Some(endpoint) = &config.controller_tls {
            match endpoint
                .bind(config.controller_routing_mark, tcp_options)
                .await
            {
                Ok(bound) => {
                    if let Ok(local) = bound.listener.local_addr() {
                        logging::print(
                            LogLevel::Info,
                            &format!("RESTful API tls listening at: {local}"),
                        );
                    }
                    let service = super::endpoint(router.clone(), Arc::clone(&config), true);
                    if let Some(watcher) = bound.watcher {
                        let drain = self.drain.clone();
                        self.tasks.spawn(async move {
                            tokio::select! {
                                _ = drain.cancelled() => {}
                                _ = watcher.run() => {}
                            }
                        });
                    }
                    self.spawn(bound.listener, service, Some(bound.acceptor));
                }
                Err(error) => {
                    logging::print(
                        LogLevel::Error,
                        &format!(
                            "External controller tls listen error: {}",
                            logging::go_listen_error("tcp", &endpoint.address, &error)
                        ),
                    );
                }
            }
        }
        #[cfg(windows)]
        if !config.controller_pipe.is_empty() {
            let path = &config.controller_pipe;
            // Go strings compare exactly, so the prefix is case-sensitive.
            let bound = if path.starts_with(r"\\.\pipe\") {
                super::pipe::bind(path).map_err(|error| error.to_string())
            } else {
                Err(r#"windows namedpipe must start with "\\.\pipe\""#.to_owned())
            };
            match bound {
                Ok(listener) => {
                    logging::print(
                        LogLevel::Info,
                        &format!("RESTful API pipe listening at: {path}"),
                    );
                    let service = super::endpoint(router.clone(), Arc::clone(&config), false);
                    self.spawn(listener, service, None);
                }
                Err(error) => logging::print(
                    LogLevel::Error,
                    &format!("External controller pipe listen error: {error}"),
                ),
            }
        }
        #[cfg(unix)]
        if let Some(path) = &config.controller_unix {
            match super::unix::bind(path).await {
                Ok((listener, bound)) => {
                    logging::print(
                        LogLevel::Info,
                        &format!("RESTful API unix listening at: {}", path.display()),
                    );
                    self.unix_path = Some(bound);
                    self.spawn(
                        listener,
                        super::endpoint(router, Arc::clone(&config), false),
                        None,
                    );
                }
                Err(error) => {
                    logging::print(
                        LogLevel::Error,
                        &format!("External controller unix listen error: {error}"),
                    );
                }
            }
        }
    }

    fn spawn<L: Listener>(&mut self, listener: L, router: Router, acceptor: Option<TlsAcceptor>) {
        self.tasks
            .spawn(serve(listener, router, acceptor, self.drain.clone()));
    }

    pub(crate) async fn graceful_shutdown(&mut self) {
        self.drain.cancel();
        if tokio::time::timeout(Duration::from_secs(1), async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            self.tasks.shutdown().await;
        }
    }

    pub(crate) async fn restart(
        &mut self,
        config: Arc<Config>,
        tcp_options: TcpOptions,
        runtime: &Arc<Runtime>,
        manager: &Arc<Manager>,
    ) {
        self.tasks.shutdown().await;
        #[cfg(unix)]
        if let Some(path) = self.unix_path.take() {
            path.remove();
        }
        let tcp = Self::bind_tcp(&config, tcp_options).await;
        self.start(config, tcp, tcp_options, runtime, manager).await;
    }
}

pub(super) async fn bind_address(
    address: &str,
    mark: u32,
    tcp_options: TcpOptions,
) -> io::Result<TcpListener> {
    let addresses = if let Some(port) = address
        .strip_prefix(':')
        .or_else(|| address.strip_prefix("0.0.0.0:"))
        .or_else(|| address.strip_prefix("[::]:"))
    {
        let port = port
            .parse::<u16>()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        vec![
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        ]
    } else {
        let mut addresses = lookup_host(address).await?.collect::<Vec<_>>();
        addresses.sort_by_key(SocketAddr::is_ipv6);
        addresses
    };
    let mut last = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for address in addresses {
        match bind_tcp_listener(address, mark, tcp_options) {
            Ok(listener) => return Ok(listener),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn serve<L: Listener>(
    mut listener: L,
    router: Router,
    acceptor: Option<TlsAcceptor>,
    drain: CancellationToken,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = drain.cancelled() => break,
            (stream, _) = listener.accept() => {
                let router = router.clone();
                let acceptor = acceptor.clone();
                let drain = drain.clone();
                connections.spawn(async move {
                    if let Some(acceptor) = acceptor {
                        let secured = tokio::select! {
                            _ = drain.cancelled() => return,
                            secured = acceptor.accept(stream) => secured,
                        };
                        if let Ok(stream) = secured {
                            let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                            serve_connection(stream, router, http2, drain).await;
                        }
                    } else {
                        serve_connection(stream, router, false, drain).await;
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    router: Router,
    use_http2: bool,
    drain: CancellationToken,
) {
    let io = TokioIo::new(stream);
    if use_http2 {
        let router = router.layer(middleware::from_fn(go_http2::screen));
        let service = TowerToHyperService::new(router);
        let connection = go_http2::server().serve_connection(io, service);
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = drain.cancelled() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    } else {
        let connection = http1::Builder::new()
            .serve_connection(io, TowerToHyperService::new(router))
            .with_upgrades();
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = drain.cancelled() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    }
}
