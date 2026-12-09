use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use axum::{Router, serve::Listener};
use hyper::server::conn::{http1, http2};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    service::TowerToHyperService,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, lookup_host},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;

use crate::{config::Config, runtime::Runtime, tunnel::statistics::Manager};

#[derive(Default)]
pub(crate) struct Servers {
    tasks: JoinSet<()>,
    #[cfg(unix)]
    unix_path: Option<super::unix::BoundPath>,
}

impl Servers {
    pub(crate) async fn bind_tcp(config: &Config) -> Option<TcpListener> {
        let address = config.controller.as_deref()?;
        match bind_address(address, config.controller_routing_mark).await {
            Ok(listener) => Some(listener),
            Err(error) => {
                eprintln!("oxidepath: bind controller {address}: {error}");
                None
            }
        }
    }

    pub(crate) async fn start(
        &mut self,
        config: Arc<Config>,
        tcp: Option<TcpListener>,
        runtime: &Arc<Runtime>,
        manager: &Arc<Manager>,
    ) {
        if tcp.is_none() && config.controller_tls.is_none() && config.controller_unix.is_none() {
            return;
        }
        let router = super::router(Arc::clone(runtime), Arc::clone(manager));
        if let Some(listener) = tcp {
            let service = super::endpoint(router.clone(), Arc::clone(&config), true);
            self.tasks.spawn(serve(listener, service, None));
        }
        if let Some(endpoint) = &config.controller_tls {
            match endpoint.bind(config.controller_routing_mark).await {
                Ok(bound) => {
                    let service = super::endpoint(router.clone(), Arc::clone(&config), true);
                    if let Some(watcher) = bound.watcher {
                        self.tasks.spawn(watcher.run());
                    }
                    self.tasks
                        .spawn(serve(bound.listener, service, Some(bound.acceptor)));
                }
                Err(error) => {
                    eprintln!(
                        "oxidepath: bind HTTPS controller {}: {error}",
                        endpoint.address
                    );
                }
            }
        }
        #[cfg(unix)]
        if let Some(path) = &config.controller_unix {
            match super::unix::bind(path).await {
                Ok((listener, bound)) => {
                    self.unix_path = Some(bound);
                    self.tasks.spawn(serve(
                        listener,
                        super::endpoint(router, Arc::clone(&config), false),
                        None,
                    ));
                }
                Err(error) => {
                    eprintln!(
                        "oxidepath: bind Unix controller {}: {error}",
                        path.display()
                    );
                }
            }
        }
    }

    pub(crate) async fn restart(
        &mut self,
        config: Arc<Config>,
        runtime: &Arc<Runtime>,
        manager: &Arc<Manager>,
    ) {
        self.tasks.shutdown().await;
        #[cfg(unix)]
        if let Some(path) = self.unix_path.take() {
            path.remove();
        }
        let tcp = Self::bind_tcp(&config).await;
        self.start(config, tcp, runtime, manager).await;
    }
}

pub(super) async fn bind_address(address: &str, mark: u32) -> io::Result<TcpListener> {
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
        match bind_socket(address, mark) {
            Ok(listener) => return Ok(listener),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn bind_socket(address: SocketAddr, mark: u32) -> io::Result<TcpListener> {
    let socket = crate::runtime::listener_socket(address, socket2::Type::STREAM)?;
    #[cfg(target_os = "linux")]
    if mark != 0 {
        socket.set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

async fn serve<L: Listener>(mut listener: L, router: Router, acceptor: Option<TlsAcceptor>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            (stream, _) = listener.accept() => {
                let router = router.clone();
                let acceptor = acceptor.clone();
                connections.spawn(async move {
                    if let Some(acceptor) = acceptor {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                            serve_connection(stream, router, http2).await;
                        }
                    } else {
                        serve_connection(stream, router, false).await;
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    router: Router,
    use_http2: bool,
) {
    let io = TokioIo::new(stream);
    let service = TowerToHyperService::new(router);
    if use_http2 {
        let _ = http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await;
    } else {
        let _ = http1::Builder::new()
            .serve_connection(io, service)
            .with_upgrades()
            .await;
    }
}
