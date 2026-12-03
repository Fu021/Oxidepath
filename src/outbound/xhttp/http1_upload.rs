use std::{
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hyper::{Request, client::conn::http1::SendRequest};
use hyper_util::rt::TokioIo;
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};
use tokio_util::either::Either;

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{Target, dial_endpoint},
};

use super::{RequestBody, discard, response_body, tls};

const MAX_IDLE_CONNECTIONS: usize = 2;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(super) struct Pool {
    idle: Mutex<Vec<Socket>>,
}

struct Socket {
    sender: SendRequest<RequestBody>,
    remote: IpAddr,
    deadline: watch::Sender<Option<Instant>>,
}

pub(super) struct Upload {
    pool: Arc<Pool>,
    first: Option<Socket>,
    target: Target,
    tls: Option<Arc<tls::TransportClient>>,
    config: Arc<Config>,
    resolver: Option<Arc<Resolver>>,
}

impl Upload {
    pub async fn connect(
        pool: Arc<Pool>,
        target: Target,
        tls: Option<Arc<tls::TransportClient>>,
        config: Arc<Config>,
        resolver: Option<Arc<Resolver>>,
    ) -> io::Result<(Self, IpAddr)> {
        let mut upload = Self {
            pool,
            first: None,
            target,
            tls,
            config,
            resolver,
        };
        let socket = upload.socket().await?;
        let remote = socket.remote;
        upload.first = Some(socket);
        Ok((upload, remote))
    }

    async fn socket(&self) -> io::Result<Socket> {
        {
            let mut idle = self
                .pool
                .idle
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            while let Some(socket) = idle.pop() {
                let deadline = socket.deadline.send_replace(None);
                if deadline.is_some_and(|until| until > Instant::now())
                    && !socket.sender.is_closed()
                {
                    return Ok(socket);
                }
            }
        }
        let resolver = self.resolver.as_deref();
        let stream = dial_endpoint(&self.target, &self.config, resolver).await?;
        let remote = stream.peer_addr()?.ip().to_canonical();
        let stream = match &self.tls {
            Some(tls) => tls.connect(stream, &self.config, resolver).await?,
            None => Either::Left(stream),
        };
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let (deadline, idle) = watch::channel(None);
        tokio::spawn(async move {
            tokio::select! {
                _ = connection => {},
                _ = idle_expired(idle) => {},
            }
        });
        Ok(Socket {
            sender,
            remote,
            deadline,
        })
    }

    pub async fn send(&mut self, mut request: Request<RequestBody>) -> io::Result<()> {
        let mut socket = match self.first.take() {
            Some(socket) => socket,
            None => self.socket().await?,
        };
        if socket.sender.ready().await.is_err() {
            socket = self.socket().await?;
            socket.sender.ready().await.map_err(io::Error::other)?;
        }
        let response = match socket.sender.try_send_request(request).await {
            Ok(response) => response,
            Err(mut error) => {
                request = error
                    .take_message()
                    .ok_or_else(|| io::Error::other(error.into_error()))?;
                socket = self.socket().await?;
                socket.sender.ready().await.map_err(io::Error::other)?;
                socket
                    .sender
                    .send_request(request)
                    .await
                    .map_err(io::Error::other)?
            }
        };
        let result = discard(response_body(response, true)?).await;
        if result.is_ok() && socket.sender.ready().await.is_ok() {
            let mut idle = self
                .pool
                .idle
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            idle.retain(|socket| !socket.sender.is_closed());
            if idle.len() < MAX_IDLE_CONNECTIONS {
                socket
                    .deadline
                    .send_replace(Some(Instant::now() + IDLE_TIMEOUT));
                idle.push(socket);
            }
        }
        result
    }
}

async fn idle_expired(mut idle: watch::Receiver<Option<Instant>>) {
    loop {
        let deadline = *idle.borrow_and_update();
        let changed = match deadline {
            Some(deadline) => tokio::select! {
                biased;
                changed = idle.changed() => changed,
                _ = sleep_until(deadline) => return,
            },
            None => idle.changed().await,
        };
        if changed.is_err() {
            return;
        }
    }
}
