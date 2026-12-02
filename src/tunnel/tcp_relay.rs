use std::io;

use tokio::{
    io::{BufReader, copy_bidirectional, copy_bidirectional_with_sizes},
    net::TcpStream,
};
use tokio_util::either::Either::{Left, Right};

use super::{
    TcpTunnel,
    statistics::{Guard, Metered},
};

const ANYTLS_DOWNLOAD_BUFFER: usize = 32 * 1024;
const VLESS_DOWNLOAD_BUFFER: usize = 32 * 1024;

pub(crate) async fn relay(
    mut client: BufReader<TcpStream>,
    mut origin: TcpTunnel,
    guard: &Guard,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Left(Left(origin)) = &origin {
        return linux::relay(&client, origin, guard).await;
    }
    #[cfg(target_os = "linux")]
    if let Right(Right(Right(Left(Left(origin))))) = &mut origin {
        match origin.as_mut() {
            Right(vision) => return linux::relay_vision(&mut client, vision, guard).await,
            Left(origin) => {
                if let Some((reality, response)) = origin.reality_tcp() {
                    return linux::relay_reality(&mut client, reality, response, guard).await;
                }
            }
        }
    }

    let download_buffer = match &origin {
        Right(Right(Right(Right(Left(_))))) => Some(anytls_download_buffer()),
        Right(Right(Right(Right(Right(stream))))) => Some(stream.download_buffer),
        Right(Right(Right(Left(Left(_))))) => Some(VLESS_DOWNLOAD_BUFFER),
        _ => None,
    };
    let mut origin = Metered {
        stream: &mut origin,
        guard,
    };
    if let Some(download_buffer) = download_buffer {
        copy_bidirectional_with_sizes(&mut client, &mut origin, 8 * 1024, download_buffer).await?;
    } else {
        copy_bidirectional(&mut client, &mut origin).await?;
    }
    Ok(())
}

#[cfg(not(feature = "bench-anytls-relay"))]
const fn anytls_download_buffer() -> usize {
    ANYTLS_DOWNLOAD_BUFFER
}

#[cfg(feature = "bench-anytls-relay")]
fn anytls_download_buffer() -> usize {
    use std::sync::OnceLock;

    static DOWNLOAD_BUFFER: OnceLock<usize> = OnceLock::new();
    *DOWNLOAD_BUFFER.get_or_init(|| {
        match std::env::var("OXIDEPATH_BENCH_ANYTLS_DOWNLOAD_KIB").as_deref() {
            Ok("8") => 8 * 1024,
            Ok("64") => 64 * 1024,
            _ => ANYTLS_DOWNLOAD_BUFFER,
        }
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        future::poll_fn,
        io,
        pin::Pin,
        task::{Context, Poll, ready},
    };

    use rustix::{
        io::{Errno, fcntl_dupfd_cloexec, read},
        net::{RecvFlags, SendFlags, Shutdown, recv, send, shutdown},
        pipe::{PipeFlags, SpliceFlags, fcntl_setpipe_size, pipe_with, splice},
    };
    use tokio::{
        io::{
            AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Interest, ReadBuf, copy,
            copy_bidirectional_with_sizes,
        },
        net::TcpStream,
    };

    use super::{Guard, Metered, VLESS_DOWNLOAD_BUFFER};
    use crate::tunnel::{shaped_tls, vision, vless::ResponseHeader};

    const BUFFER_SIZE: usize = 8 * 1024;
    const SPLICE_THRESHOLD: usize = 64 * 1024;
    const PIPE_SIZE: usize = 1024 * 1024;
    const SPLICE_FLAGS: SpliceFlags = SpliceFlags::NONBLOCK.union(SpliceFlags::MOVE);

    pub(super) async fn relay_reality(
        client: &mut BufReader<TcpStream>,
        origin: &mut shaped_tls::Stream,
        response: &mut ResponseHeader,
        guard: &Guard,
    ) -> io::Result<()> {
        let mut upload = BufferedDirection::new(BUFFER_SIZE);
        let mut download_closed = false;
        poll_fn(|context| {
            let mut transferred = 0;
            let result = (|| {
                for _ in 0..16 {
                    let uploaded = upload.poll_step(
                        context,
                        client,
                        origin,
                        |_| {},
                        |count| guard.uploaded(count),
                    )?;
                    let downloaded = if download_closed {
                        Poll::Ready(false)
                    } else {
                        poll_reality_download(
                            context,
                            client,
                            origin,
                            response,
                            &mut transferred,
                            &mut download_closed,
                        )?
                    };
                    if upload.closed && download_closed {
                        return Poll::Ready(Ok(()));
                    }
                    if !matches!(uploaded, Poll::Ready(true))
                        && !matches!(downloaded, Poll::Ready(true))
                    {
                        return Poll::Pending;
                    }
                }
                context.waker().wake_by_ref();
                Poll::Pending
            })();
            if transferred != 0 {
                guard.downloaded(transferred);
            }
            result
        })
        .await
    }

    fn poll_reality_download(
        context: &mut Context<'_>,
        client: &mut BufReader<TcpStream>,
        origin: &mut shaped_tls::Stream,
        response: &mut ResponseHeader,
        transferred: &mut usize,
        closed: &mut bool,
    ) -> Poll<io::Result<bool>> {
        ready!(response.poll_read(origin, context))?;
        let plaintext = ready!(origin.poll_plaintext(context))?;
        if plaintext.is_empty() {
            ready!(Pin::new(client.get_mut()).poll_shutdown(context))?;
            *closed = true;
        } else {
            let count = ready!(Pin::new(client.get_mut()).poll_write(context, plaintext))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            origin.consume_plaintext(count);
            *transferred += count;
        }
        Poll::Ready(Ok(true))
    }

    pub(super) async fn relay_vision(
        client: &mut BufReader<TcpStream>,
        origin: &mut vision::Stream,
        guard: &Guard,
    ) -> io::Result<()> {
        let switched = {
            let mut upload = BufferedDirection::new(BUFFER_SIZE);
            let mut download = BufferedDirection::new(VLESS_DOWNLOAD_BUFFER);
            poll_fn(|context| {
                let can_switch = |upload: &BufferedDirection,
                                  download: &BufferedDirection,
                                  origin: &vision::Stream| {
                    upload.can_switch()
                        && download.can_switch()
                        && (origin.direct_read_socket().is_some() || origin.continues_tls())
                };
                for _ in 0..16 {
                    if upload.closed && download.closed {
                        return Poll::Ready(Ok::<_, io::Error>(false));
                    }
                    if can_switch(&upload, &download, origin) {
                        return Poll::Ready(Ok(true));
                    }
                    let uploaded = upload.poll_step(
                        context,
                        client,
                        origin,
                        |_| {},
                        |count| guard.uploaded(count),
                    )?;
                    let downloaded = download.poll_step(
                        context,
                        origin,
                        client,
                        |count| guard.downloaded(count),
                        |_| {},
                    )?;
                    if !matches!(uploaded, Poll::Ready(true))
                        && !matches!(downloaded, Poll::Ready(true))
                    {
                        if can_switch(&upload, &download, origin) {
                            return Poll::Ready(Ok(true));
                        }
                        return Poll::Pending;
                    }
                }
                context.waker().wake_by_ref();
                Poll::Pending
            })
            .await?
        };
        if switched {
            if let Some(socket) = origin.direct_socket() {
                return relay(client, socket, guard).await;
            }
            if let Some(socket) = origin.direct_read_socket()
                && let (Ok(source), Ok(destination)) =
                    (duplicate(socket), duplicate(client.get_ref()))
            {
                let upload = async {
                    let mut metered = Metered {
                        stream: origin,
                        guard,
                    };
                    copy(client, &mut metered).await?;
                    metered.shutdown().await
                };
                let download = transfer(
                    &source,
                    &destination,
                    &[],
                    |count| guard.downloaded(count),
                    |_| {},
                );
                tokio::try_join!(upload, download)?;
                return Ok(());
            }
            copy_bidirectional_with_sizes(
                client,
                &mut Metered {
                    stream: origin,
                    guard,
                },
                BUFFER_SIZE,
                VLESS_DOWNLOAD_BUFFER,
            )
            .await?;
        }
        Ok(())
    }

    fn duplicate(socket: &TcpStream) -> io::Result<TcpStream> {
        let socket = std::net::TcpStream::from(fcntl_dupfd_cloexec(socket, 0)?);
        TcpStream::from_std(socket)
    }

    struct BufferedDirection {
        buffer: Box<[u8]>,
        start: usize,
        end: usize,
        flushing: bool,
        eof: bool,
        closed: bool,
    }

    impl BufferedDirection {
        fn new(size: usize) -> Self {
            Self {
                buffer: vec![0; size].into_boxed_slice(),
                start: 0,
                end: 0,
                flushing: false,
                eof: false,
                closed: false,
            }
        }

        fn can_switch(&self) -> bool {
            !self.eof && !self.flushing && self.start == self.end
        }

        fn poll_step(
            &mut self,
            context: &mut Context<'_>,
            source: &mut (impl AsyncRead + Unpin),
            destination: &mut (impl AsyncWrite + Unpin),
            on_read: impl Fn(usize),
            on_write: impl Fn(usize),
        ) -> Poll<io::Result<bool>> {
            if self.closed {
                return Poll::Ready(Ok(false));
            }
            let mut destination = Pin::new(destination);
            if self.flushing {
                ready!(destination.poll_flush(context))?;
                self.flushing = false;
                return Poll::Ready(Ok(true));
            }
            if self.can_switch() {
                let mut read = ReadBuf::new(&mut self.buffer);
                match Pin::new(source).poll_read(context, &mut read) {
                    Poll::Ready(result) => result?,
                    Poll::Pending => {
                        ready!(destination.as_mut().poll_flush(context))?;
                        return Poll::Pending;
                    }
                }
                self.start = 0;
                self.end = read.filled().len();
                self.eof = self.end == 0;
                on_read(self.end);
            }
            if self.eof {
                ready!(destination.poll_shutdown(context))?;
                self.closed = true;
            } else {
                let count = ready!(
                    destination
                        .as_mut()
                        .poll_write(context, &self.buffer[self.start..self.end])
                )?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.start += count;
                on_write(count);
                self.flushing = self.start == self.end;
                if self.flushing {
                    ready!(destination.poll_flush(context))?;
                    self.flushing = false;
                }
            }
            Poll::Ready(Ok(true))
        }
    }

    pub(super) async fn relay(
        client: &BufReader<TcpStream>,
        origin: &TcpStream,
        guard: &Guard,
    ) -> io::Result<()> {
        let buffered = client.buffer();
        let client = client.get_ref();
        tokio::try_join!(
            transfer(
                client,
                origin,
                buffered,
                |_| {},
                |count| guard.uploaded(count)
            ),
            transfer(origin, client, &[], |count| guard.downloaded(count), |_| {}),
        )?;
        Ok(())
    }

    async fn transfer(
        source: &TcpStream,
        destination: &TcpStream,
        buffered: &[u8],
        on_read: impl Fn(usize),
        on_write: impl Fn(usize),
    ) -> io::Result<()> {
        write(destination, buffered, &on_write).await?;
        let mut consecutive = 0;
        let mut splice_available = true;
        let mut buffer = Box::new([0; BUFFER_SIZE]);
        loop {
            let count = source
                .async_io(Interest::READABLE, || {
                    retry(|| {
                        recv(source, &mut buffer[..], RecvFlags::empty()).map(|(_, count)| count)
                    })
                })
                .await?;
            if count == 0 {
                break;
            }
            on_read(count);
            write(destination, &buffer[..count], &on_write).await?;
            if splice_available {
                consecutive = if count == BUFFER_SIZE {
                    consecutive + count
                } else {
                    0
                };
                if consecutive >= SPLICE_THRESHOLD {
                    if splice_transfer(source, destination, &mut buffer, &on_read, &on_write)
                        .await?
                    {
                        break;
                    }
                    splice_available = false;
                }
            }
        }
        retry(|| shutdown(destination, Shutdown::Write))
    }

    async fn write(
        destination: &TcpStream,
        mut data: &[u8],
        on_write: &impl Fn(usize),
    ) -> io::Result<()> {
        while !data.is_empty() {
            let count = destination
                .async_io(Interest::WRITABLE, || {
                    retry(|| send(destination, data, SendFlags::NOSIGNAL))
                })
                .await?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            on_write(count);
            data = &data[count..];
        }
        Ok(())
    }

    async fn splice_transfer(
        source: &TcpStream,
        destination: &TcpStream,
        buffer: &mut [u8; BUFFER_SIZE],
        on_read: &impl Fn(usize),
        on_write: &impl Fn(usize),
    ) -> io::Result<bool> {
        let Ok((reader, writer)) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC) else {
            return Ok(false);
        };
        let capacity = fcntl_setpipe_size(&writer, PIPE_SIZE).unwrap_or(PIPE_SIZE);
        loop {
            let mut pending = match source
                .async_io(Interest::READABLE, || {
                    retry(|| splice(source, None, &writer, None, capacity, SPLICE_FLAGS))
                })
                .await
            {
                Ok(0) => return Ok(true),
                Ok(count) => count,
                Err(error) if unsupported(&error) => return Ok(false),
                Err(error) => return Err(error),
            };
            on_read(pending);
            while pending > 0 {
                let count = match destination
                    .async_io(Interest::WRITABLE, || {
                        retry(|| splice(&reader, None, destination, None, pending, SPLICE_FLAGS))
                    })
                    .await
                {
                    Ok(count) => count,
                    Err(error) if unsupported(&error) => {
                        while pending > 0 {
                            let limit = pending.min(buffer.len());
                            let count = retry(|| read(&reader, &mut buffer[..limit]))?;
                            if count == 0 {
                                return Err(io::ErrorKind::UnexpectedEof.into());
                            }
                            write(destination, &buffer[..count], on_write).await?;
                            pending -= count;
                        }
                        return Ok(false);
                    }
                    Err(error) => return Err(error),
                };
                if count == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                on_write(count);
                pending -= count;
            }
        }
    }

    fn retry<T>(mut operation: impl FnMut() -> rustix::io::Result<T>) -> io::Result<T> {
        loop {
            match operation() {
                Err(Errno::INTR) => continue,
                result => return result.map_err(io::Error::from),
            }
        }
    }

    fn unsupported(error: &io::Error) -> bool {
        error.raw_os_error().is_some_and(|code| {
            matches!(
                Errno::from_raw_os_error(code),
                Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP | Errno::PERM
            )
        })
    }

    #[cfg(test)]
    mod tests {
        use std::{cell::Cell, io, time::Duration};

        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
            time::timeout,
        };

        use super::{SPLICE_THRESHOLD, transfer};

        async fn pair() -> io::Result<(TcpStream, TcpStream)> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let dialed = TcpStream::connect(listener.local_addr()?).await?;
            let (accepted, _) = listener.accept().await?;
            Ok((dialed, accepted))
        }

        #[tokio::test]
        async fn preserves_buffered_bytes_and_reverse_traffic_after_half_close() -> io::Result<()> {
            let (mut downstream, client) = pair().await?;
            let (mut upstream, origin) = pair().await?;
            let buffered = b"buffered application data";
            let payload = (0..16 * SPLICE_THRESHOLD)
                .map(|index| (index % 251) as u8)
                .collect::<Vec<_>>();
            let uploaded = Cell::new(0);
            let downloaded = Cell::new(0);
            let response = b"response after EOF";

            timeout(Duration::from_secs(5), async {
                let client_side = async {
                    downstream.write_all(&payload).await?;
                    downstream.shutdown().await?;
                    let mut received = Vec::new();
                    downstream.read_to_end(&mut received).await?;
                    assert_eq!(received, response);
                    Ok(())
                };
                let origin_side = async {
                    let mut received = Vec::new();
                    upstream.read_to_end(&mut received).await?;
                    assert_eq!(received.len(), buffered.len() + payload.len());
                    assert_eq!(&received[..buffered.len()], buffered);
                    assert_eq!(&received[buffered.len()..], payload);
                    upstream.write_all(response).await?;
                    upstream.shutdown().await
                };
                tokio::try_join!(
                    client_side,
                    origin_side,
                    transfer(
                        &client,
                        &origin,
                        buffered,
                        |_| {},
                        |count| {
                            uploaded.set(uploaded.get() + count);
                        }
                    ),
                    transfer(
                        &origin,
                        &client,
                        &[],
                        |count| downloaded.set(downloaded.get() + count),
                        |_| {}
                    ),
                )
            })
            .await??;

            assert_eq!(uploaded.get(), buffered.len() + payload.len());
            assert_eq!(downloaded.get(), response.len());
            Ok(())
        }

        #[tokio::test]
        async fn vision_transition_flushes_partial_writes_before_switching() -> io::Result<()> {
            use std::task::Poll;

            use tokio::io::{AsyncWrite, duplex};

            use super::BufferedDirection;

            struct FlushRequired {
                staged: Vec<u8>,
                flushed: Vec<u8>,
            }

            impl AsyncWrite for FlushRequired {
                fn poll_write(
                    mut self: std::pin::Pin<&mut Self>,
                    _: &mut std::task::Context<'_>,
                    input: &[u8],
                ) -> Poll<io::Result<usize>> {
                    let count = input.len().min(3);
                    self.staged.extend_from_slice(&input[..count]);
                    Poll::Ready(Ok(count))
                }

                fn poll_flush(
                    mut self: std::pin::Pin<&mut Self>,
                    _: &mut std::task::Context<'_>,
                ) -> Poll<io::Result<()>> {
                    let staged = std::mem::take(&mut self.staged);
                    self.flushed.extend(staged);
                    Poll::Ready(Ok(()))
                }

                fn poll_shutdown(
                    self: std::pin::Pin<&mut Self>,
                    context: &mut std::task::Context<'_>,
                ) -> Poll<io::Result<()>> {
                    self.poll_flush(context)
                }
            }

            let payload = b"transition data";
            let (mut writer, mut reader) = duplex(64);
            writer.write_all(payload).await?;
            let mut destination = FlushRequired {
                staged: Vec::new(),
                flushed: Vec::new(),
            };
            let mut transfer = BufferedDirection::new(64);
            let sent = Cell::new(0);
            loop {
                std::future::poll_fn(|context| {
                    transfer.poll_step(
                        context,
                        &mut reader,
                        &mut destination,
                        |_| {},
                        |count| sent.set(sent.get() + count),
                    )
                })
                .await?;
                if transfer.can_switch() {
                    break;
                }
            }
            assert_eq!(sent.get(), payload.len());
            assert_eq!(destination.flushed, payload);
            assert!(destination.staged.is_empty());
            Ok(())
        }
    }
}
