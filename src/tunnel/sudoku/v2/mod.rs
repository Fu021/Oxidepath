//! Sudoku v2。常规 TCP 会话用 tsumux，原生 UDP 会话在校验会话身份后使用
//! QUIC。两条路径采用相同的目标地址和用户语义，独立维护各自的会话。

mod association;
mod codec;
mod datagram;
mod handshake;
pub(crate) mod http;
mod mux;
pub(crate) mod native;
mod socket;

use std::{io, net::UdpSocket, sync::Arc};
use tokio::{
    io::{AsyncBufRead, AsyncRead, AsyncWrite},
    sync::mpsc,
};

pub(crate) use association::{Datagrams, Writer};
pub(crate) use codec::Layout;
pub(crate) use handshake::{Client, Server};
pub(crate) use mux::{Channel, Incoming, Session};

fn invalid(value: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, value.into())
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Mode {
    On,
    Off,
    Force,
}

impl Mode {
    pub(crate) fn parse(raw: &str) -> io::Result<Self> {
        match raw {
            "" | "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            "force" => Ok(Self::Force),
            _ => Err(invalid(r#"udp-mode: "on", "off" or "force""#)),
        }
    }
}

pub(crate) struct Authenticated(handshake::Accepted);

impl Server {
    pub(crate) fn listen(self: &Arc<Self>, socket: UdpSocket) -> io::Result<native::Listener> {
        native::Listener::new(socket, Arc::clone(self))
    }

    pub(crate) async fn authenticate(
        &self,
        stream: &mut (impl AsyncBufRead + Unpin),
    ) -> io::Result<Authenticated> {
        self.accept(stream, 255).await.map(Authenticated)
    }
    pub(crate) fn start(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        accepted: Authenticated,
    ) -> (Session, Arc<str>, mpsc::Receiver<Incoming>) {
        let name = Arc::clone(&accepted.0.name);
        let (tx, rx) = mpsc::channel(256);
        let session = Session::server(stream, accepted.0, self.rate, tx);
        (session, name, rx)
    }
}
