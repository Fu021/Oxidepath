use std::{io, sync::Arc, time::Duration};

use quinn_jls::rustls::{self, jls::JlsState};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep_until, timeout},
};
use tokio_util::either::Either;

use super::{HANDSHAKE_TIMEOUT, Peer, named, tunnel::parse_target};
use crate::{
    runtime::Snapshot,
    tunnel::{
        Target, inner,
        jls::{self, Stream},
        statistics::Manager,
    },
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct Options {
    pub enable: bool,
    users: Vec<User>,
    dest: String,
    #[serde(default)]
    sni: String,
    alpn: Option<Vec<String>>,
    #[serde(default)]
    proxy: String,
    #[serde(default)]
    rate_limit: u64,
}

#[derive(Deserialize)]
struct User {
    username: String,
    password: String,
}

pub(super) struct Server {
    tls: Arc<rustls::ServerConfig>,
    dest: Target,
    proxy: String,
    rate: u64,
}

impl Server {
    pub(super) fn new(options: Options) -> io::Result<Self> {
        let dest = parse_target(&options.dest).ok_or(io::ErrorKind::InvalidInput)?;
        if options.users.is_empty()
            || options
                .users
                .iter()
                .any(|u| u.username.is_empty() || u.password.is_empty())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .map_err(io::Error::other)?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(vec![pair.cert.der().clone()], key.into())
            .map_err(io::Error::other)?;
        tls.alpn_protocols = jls::alpn(options.alpn.filter(|v| !v.is_empty()));
        tls.send_tls13_tickets = 0;
        let sni = if options.sni.is_empty() {
            dest.host.clone()
        } else {
            options.sni
        };
        tls.jls_config = Arc::new(rustls::jls::JlsServerConfig {
            enable: true,
            users: options
                .users
                .into_iter()
                .map(|u| rustls::jls::JlsUser::new(&u.password, &u.username))
                .collect(),
            upstream_addr: Some(options.dest),
            upstream_sni: Some(sni),
            ..Default::default()
        });
        Ok(Self {
            tls: Arc::new(tls),
            dest,
            proxy: options.proxy,
            rate: options.rate_limit,
        })
    }

    async fn fallback(
        &self,
        mut socket: TcpStream,
        prefix: Vec<u8>,
        snapshot: &Snapshot,
    ) -> io::Result<()> {
        let mut dest = inner::connect(snapshot, &self.proxy, self.dest.clone()).await?;
        if self.rate == 0 {
            dest.write_all(&prefix).await?;
            tokio::io::copy_bidirectional(&mut socket, &mut dest).await?;
        } else {
            let (read, write) = socket.split();
            let (up, down) = tokio::io::split(dest);
            tokio::try_join!(
                relay(prefix.as_slice().chain(read), down, self.rate),
                relay(up, write, self.rate)
            )?;
        }
        Ok(())
    }
}

// Record the prefix only until the first authenticated server flight. Once we
// start writing TLS, even a later handshake error must never trigger fallback.
async fn client_hello(
    socket: &mut TcpStream,
    tls: &mut rustls::ServerConnection,
    prefix: &mut Vec<u8>,
) -> io::Result<bool> {
    const MAX_PREFIX: usize = 128 * 1024;
    let mut buffer = [0; 4096];
    while !tls.wants_write() {
        if prefix.len() >= MAX_PREFIX {
            return Ok(false);
        }
        let n = socket.read(&mut buffer).await?;
        if n == 0 {
            return Ok(false);
        }
        prefix.extend_from_slice(&buffer[..n]);
        let mut bytes = &buffer[..n];
        while !bytes.is_empty() {
            if tls.read_tls(&mut bytes)? == 0
                || tls.process_new_packets().is_err()
                || matches!(tls.jls_authed, JlsState::AuthFailed(_))
            {
                return Ok(false);
            }
        }
    }
    Ok(matches!(tls.jls_authed, JlsState::AuthSuccess(_)))
}

pub(super) type Socket = Either<TcpStream, Box<Stream<TcpStream>>>;

impl Server {
    pub(super) async fn serve(
        &self,
        socket: TcpStream,
        server: &named::Server,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let Some((stream, user)) = self.accept(socket, snapshot).await? else {
            return Ok(());
        };
        // SS and Snell can use the outer identity. The other protocols
        // authenticate the inner request and expose that user's name.
        match server {
            named::Server::Shadowsocks(server) => {
                server.serve(stream, user, peer, snapshot, manager).await
            }
            named::Server::Snell(server) => {
                server.serve(stream, user, peer, snapshot, manager).await
            }
            named::Server::Trojan(server) => {
                server
                    .serve_transport(stream, peer, snapshot, manager)
                    .await
            }
            named::Server::Vless(server) => {
                server
                    .serve_transport(stream, peer, snapshot, manager)
                    .await
            }
            named::Server::Vmess(server) => {
                server
                    .serve_transport(stream, peer, snapshot, manager)
                    .await
            }
            named::Server::AnyTls(server) => {
                server
                    .serve_transport(stream, peer, snapshot, manager)
                    .await
            }
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    async fn accept(
        &self,
        mut socket: TcpStream,
        snapshot: &Snapshot,
    ) -> io::Result<Option<(Socket, String)>> {
        let mut tls = rustls::ServerConnection::new(self.tls.clone()).map_err(io::Error::other)?;
        let mut prefix = Vec::new();
        if !timeout(
            HANDSHAKE_TIMEOUT,
            client_hello(&mut socket, &mut tls, &mut prefix),
        )
        .await??
        {
            self.fallback(socket, prefix, snapshot).await?;
            return Ok(None);
        }
        drop(prefix);
        let stream = timeout(HANDSHAKE_TIMEOUT, Stream::handshake(socket, tls.into())).await??;
        let JlsState::AuthSuccess(user) = &stream.get_ref().1.jls_authed else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let name = user.user_iv.clone();
        Ok(Some((Either::Right(Box::new(stream)), name)))
    }
}

async fn relay(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    rate: u64,
) -> io::Result<()> {
    let mut buffer = vec![0; (rate / 800).clamp(1, 65536) as usize];
    let mut next = Instant::now();
    loop {
        let n = read.read(&mut buffer).await?;
        if n == 0 {
            return write.shutdown().await;
        }
        let ready = next.max(Instant::now());
        next = ready + Duration::from_nanos(n as u64 * 8_000_000_000 / rate);
        if ready > Instant::now() {
            sleep_until(ready).await;
        }
        write.write_all(&buffer[..n]).await?;
    }
}
