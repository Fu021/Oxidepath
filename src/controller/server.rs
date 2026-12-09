use std::{io, sync::Arc};

use axum::{Router, serve::Listener};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use tokio::{net::TcpListener, task::JoinSet};

use crate::{config::Config, runtime::Runtime, tunnel::statistics::Manager};

#[derive(Default)]
pub(crate) struct Servers {
    tasks: JoinSet<()>,
    #[cfg(unix)]
    unix_path: Option<super::unix::BoundPath>,
}

impl Servers {
    pub(crate) async fn bind_tcp(config: &Config) -> io::Result<Option<TcpListener>> {
        let Some(address) = config.controller else {
            return Ok(None);
        };
        TcpListener::bind(address).await.map(Some).map_err(|error| {
            io::Error::new(error.kind(), format!("bind controller {address}: {error}"))
        })
    }

    pub(crate) async fn start(
        &mut self,
        config: Arc<Config>,
        tcp: Option<TcpListener>,
        runtime: &Arc<Runtime>,
        manager: &Arc<Manager>,
    ) {
        if tcp.is_none() && config.controller_unix.is_none() {
            return;
        }
        let router = super::router(Arc::clone(runtime), Arc::clone(manager));
        if let Some(listener) = tcp {
            let service = super::endpoint(router.clone(), Arc::clone(&config), true);
            self.tasks.spawn(serve(listener, service));
        }
        #[cfg(unix)]
        if let Some(path) = &config.controller_unix {
            match super::unix::bind(path).await {
                Ok((listener, bound)) => {
                    self.unix_path = Some(bound);
                    self.tasks.spawn(serve(
                        listener,
                        super::endpoint(router, Arc::clone(&config), false),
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
        let tcp = match Self::bind_tcp(&config).await {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("oxidepath: {error}");
                None
            }
        };
        self.start(config, tcp, runtime, manager).await;
    }
}

async fn serve<L: Listener>(mut listener: L, router: Router) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            (stream, _) = listener.accept() => {
                let service = TowerToHyperService::new(router.clone());
                connections.spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}
