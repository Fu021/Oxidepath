use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 请求头挂起到首次写出的连接。
///
/// mihomo 的 VLESS、sing-mux 和 Hysteria2 连接在建立时不发请求头，而是与首段数据合为一次写出，
/// 线路上因此只有一条记录。写出数据、刷新或关闭都会发出请求头，读取不会。
pub(crate) struct Opening<Io> {
    stream: Io,
    request: Vec<u8>,
    written: usize,
    state: State,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Sending,
    Open,
}

impl<Io> Opening<Io> {
    pub(crate) fn new(stream: Io, request: Vec<u8>) -> Self {
        Self {
            stream,
            request,
            written: 0,
            state: State::Waiting,
        }
    }

    /// 请求头已全部交给内层连接时返回内层连接，供绕过本层的快速路径使用。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn opened(&mut self) -> Option<&mut Io> {
        (self.state == State::Open).then_some(&mut self.stream)
    }
}

impl<Io: AsyncWrite + Unpin> Opening<Io> {
    fn poll_send(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state == State::Open {
            return Poll::Ready(Ok(()));
        }
        self.state = State::Sending;
        while self.written < self.request.len() {
            let count = ready!(
                Pin::new(&mut self.stream).poll_write(context, &self.request[self.written..])
            )?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += count;
        }
        self.request = Vec::new();
        self.state = State::Open;
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Opening<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Opening<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state == State::Waiting && !input.is_empty() {
            self.request.extend_from_slice(input);
            // 数据已收下，未写完的部分由后续的写出或刷新继续。
            return match self.poll_send(context) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Ready(Ok(input.len())),
            };
        }
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(context))?;
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// 首次写出前忽略刷新。hyper 在发送请求前会先刷新连接，否则请求头会单独发出。
pub(crate) struct Quiet<Io> {
    stream: Io,
    used: bool,
}

impl<Io> Quiet<Io> {
    pub(crate) fn new(stream: Io) -> Self {
        Self {
            stream,
            used: false,
        }
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for Quiet<Io> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, output)
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for Quiet<Io> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.used |= !input.is_empty();
        Pin::new(&mut self.stream).poll_write(context, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.used {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{Opening, Quiet};

    #[tokio::test]
    async fn the_request_leaves_with_the_first_data() -> io::Result<()> {
        let (client, mut server) = duplex(1024);
        let mut stream = Opening::new(client, b"head".to_vec());
        stream.write_all(b"data").await?;
        let mut received = [0; 64];
        assert_eq!(server.read(&mut received).await?, 8);
        assert_eq!(&received[..8], b"headdata");
        Ok(())
    }

    #[tokio::test]
    async fn a_flush_sends_the_request_alone() -> io::Result<()> {
        let (client, mut server) = duplex(1024);
        let mut stream = Quiet::new(Opening::new(client, b"head".to_vec()));
        stream.flush().await?;
        stream.stream.flush().await?;
        let mut received = [0; 64];
        assert_eq!(server.read(&mut received).await?, 4);
        stream.write_all(b"data").await?;
        assert_eq!(server.read(&mut received).await?, 4);
        assert_eq!(&received[..4], b"data");
        Ok(())
    }

    #[tokio::test]
    async fn a_narrow_pipe_keeps_the_order() -> io::Result<()> {
        let (client, mut server) = duplex(3);
        let mut stream = Opening::new(client, b"head".to_vec());
        let (written, received) = tokio::join!(
            async {
                stream.write_all(b"first").await?;
                stream.write_all(b"second").await?;
                stream.shutdown().await
            },
            async {
                let mut received = Vec::new();
                server.read_to_end(&mut received).await?;
                io::Result::Ok(received)
            }
        );
        written?;
        assert_eq!(received?, b"headfirstsecond");
        Ok(())
    }
}
