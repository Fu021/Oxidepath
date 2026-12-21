use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex, split,
};

use crate::tunnel::BoxedProxyStream;

const BUFFER: usize = 32 * 1024;

// tokio_smux writes frames with write_all and then selects between reading
// and the next outgoing frame. Drive buffered transports (e.g. VMess and
// sing-mux padding) while waiting for input, even if no more frames arrive.
pub(crate) struct Transport(pub(crate) BoxedProxyStream);

impl AsyncRead for Transport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut stream = Pin::new(&mut self.0);
        // Keep reading under write backpressure so both peers can make progress.
        if let Poll::Ready(Err(error)) = stream.as_mut().poll_flush(cx) {
            return Poll::Ready(Err(error));
        }
        stream.poll_read(cx, buffer)
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

pub(crate) fn bridge(stream: tokio_smux::Stream) -> DuplexStream {
    let (local, remote) = duplex(BUFFER);
    tokio::spawn(async move {
        let _ = transfer(stream, remote).await;
    });
    local
}

async fn transfer(mut stream: tokio_smux::Stream, remote: DuplexStream) -> io::Result<()> {
    let (mut receive, mut send) = split(remote);
    let mut outgoing = vec![0; BUFFER];
    let mut incoming = Vec::new();
    let mut written = 0;
    loop {
        tokio::select! {
            result = receive.read(&mut outgoing) => {
                let length = result?;
                if length == 0 {
                    return Ok(());
                }
                stream.send_message(outgoing[..length].to_vec()).await.map_err(io::Error::other)?;
            }
            result = stream.recv_message(), if written == incoming.len() => {
                let Some(packet) = result.map_err(io::Error::other)? else {
                    return Ok(());
                };
                incoming = packet;
                written = 0;
            }
            result = send.write(&incoming[written..]), if written < incoming.len() => {
                let length = result?;
                if length == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                written += length;
            }
        }
    }
}

// Both GOST relay and gost-plugin start a fresh session for each connection.
// Keep it alive for exactly as long as its one application stream. Since mihomo
// v1.19.35 the relay keeps smux's default keepalive and gost-plugin disables it.
pub(crate) async fn single(
    stream: BoxedProxyStream,
    keep_alive: bool,
) -> io::Result<BoxedProxyStream> {
    let options = tokio_smux::SmuxConfig {
        keep_alive_disable: !keep_alive,
        ..Default::default()
    };
    let mut session = tokio_smux::Session::client(stream, options).map_err(io::Error::other)?;
    let opened = session.open_stream().await.map_err(io::Error::other)?;
    Ok(Box::new(MuxStream {
        stream: bridge(opened),
        _session: session,
    }))
}

struct MuxStream {
    stream: DuplexStream,
    _session: tokio_smux::Session,
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
