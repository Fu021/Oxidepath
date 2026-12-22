//! Relay buffers that idle connections do not keep. Each worker thread holds a few spare
//! buffers, and a relay direction borrows one only while it has bytes in flight.

use std::{
    cell::RefCell,
    future::poll_fn,
    io, mem,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::{bytes::BufMut, io::poll_read_buf};

pub(crate) const SMALL: usize = 8 * 1024;
pub(crate) const LARGE: usize = 32 * 1024;
/// Room for a frame header in front of a full payload.
pub(crate) const HEADROOM: usize = 64;
const MAX_SPARE: usize = 4;

thread_local! {
    static SPARE: RefCell<[Vec<Vec<u8>>; 2]> = const { RefCell::new([Vec::new(), Vec::new()]) };
}

const fn class(size: usize) -> (usize, usize) {
    if size <= SMALL {
        (0, SMALL)
    } else {
        (1, LARGE + HEADROOM)
    }
}

/// Returns an empty buffer with room for `size` bytes.
pub(crate) fn take(size: usize) -> Vec<u8> {
    let (class, capacity) = class(size);
    SPARE
        .try_with(|spare| spare.borrow_mut()[class].pop())
        .ok()
        .flatten()
        .unwrap_or_else(|| Vec::with_capacity(capacity.max(size)))
}

/// Leaves `buffer` without an allocation, keeping it for the next [`take`] on this thread.
pub(crate) fn put(buffer: &mut Vec<u8>) {
    let mut buffer = mem::take(buffer);
    let class = match buffer.capacity() {
        SMALL => 0,
        capacity if capacity == LARGE + HEADROOM => 1,
        _ => return,
    };
    buffer.clear();
    let _ = SPARE.try_with(|spare| {
        let spare = &mut spare.borrow_mut()[class];
        if spare.len() < MAX_SPARE {
            spare.push(buffer);
        }
    });
}

/// Appends up to `size` bytes to `buffer`, which stays unallocated while it is empty and
/// `source` has nothing to read.
pub(crate) fn poll_fill(
    context: &mut Context<'_>,
    source: &mut (impl AsyncRead + Unpin),
    buffer: &mut Vec<u8>,
    size: usize,
) -> Poll<io::Result<usize>> {
    if buffer.capacity() == 0 {
        *buffer = take(size);
    }
    let result = poll_read_buf(Pin::new(source), context, &mut buffer.limit(size));
    if buffer.is_empty() {
        put(buffer);
    }
    result
}

struct Direction {
    buffer: Vec<u8>,
    size: usize,
    start: usize,
    need_flush: bool,
    read_done: bool,
    closed: bool,
}

impl Direction {
    fn new(size: usize) -> Self {
        Self {
            buffer: Vec::new(),
            size,
            start: 0,
            need_flush: false,
            read_done: false,
            closed: false,
        }
    }

    fn poll_fill(
        &mut self,
        context: &mut Context<'_>,
        source: &mut (impl AsyncRead + Unpin),
    ) -> Poll<io::Result<()>> {
        let room = self.size - self.buffer.len();
        let count = ready!(poll_fill(context, source, &mut self.buffer, room))?;
        self.read_done = count == 0;
        Poll::Ready(Ok(()))
    }

    fn can_fill(&self) -> bool {
        !self.read_done && self.buffer.len() < self.size
    }

    /// Like `tokio::io::copy`, keeps reading while the destination is slower than the source
    /// and flushes once the source has nothing more to offer.
    fn poll_copy(
        &mut self,
        context: &mut Context<'_>,
        source: &mut (impl AsyncRead + Unpin),
        destination: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<io::Result<()>> {
        let mut destination = Pin::new(destination);
        while !self.closed {
            let budget = ready!(tokio::task::coop::poll_proceed(context));
            if self.can_fill() {
                match self.poll_fill(context, source) {
                    Poll::Ready(result) => {
                        result?;
                        budget.made_progress();
                    }
                    Poll::Pending if self.buffer.is_empty() => {
                        if self.need_flush {
                            ready!(destination.as_mut().poll_flush(context))?;
                            self.need_flush = false;
                        }
                        return Poll::Pending;
                    }
                    Poll::Pending => {}
                }
            }
            while self.start < self.buffer.len() {
                match destination
                    .as_mut()
                    .poll_write(context, &self.buffer[self.start..])
                {
                    Poll::Ready(count) => {
                        let count = count?;
                        if count == 0 {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                        }
                        budget.made_progress();
                        self.start += count;
                        self.need_flush = true;
                    }
                    Poll::Pending => {
                        while self.can_fill() {
                            ready!(self.poll_fill(context, source))?;
                            budget.made_progress();
                        }
                        return Poll::Pending;
                    }
                }
            }
            self.start = 0;
            self.buffer.clear();
            if self.read_done {
                put(&mut self.buffer);
                if self.need_flush {
                    ready!(destination.as_mut().poll_flush(context))?;
                    self.need_flush = false;
                }
                ready!(destination.as_mut().poll_shutdown(context))?;
                self.closed = true;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Direction {
    fn drop(&mut self) {
        put(&mut self.buffer);
    }
}

/// `tokio::io::copy_bidirectional` without buffers held by idle connections, which allows for
/// larger ones.
pub(crate) async fn relay(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    origin: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<()> {
    relay_sized(client, origin, LARGE).await
}

pub(crate) async fn relay_sized(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    origin: &mut (impl AsyncRead + AsyncWrite + Unpin),
    download: usize,
) -> io::Result<()> {
    let mut upload = Direction::new(LARGE);
    let mut download = Direction::new(download);
    poll_fn(|context| {
        let uploaded = upload.poll_copy(context, client, origin)?;
        let downloaded = download.poll_copy(context, origin, client)?;
        if uploaded.is_ready() && downloaded.is_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::{io, time::Duration};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::timeout,
    };

    use super::{LARGE, SMALL, relay, take};

    #[test]
    fn reuses_buffers_of_the_same_class() {
        for size in [SMALL, LARGE, LARGE + 7] {
            let mut buffer = take(size);
            assert!(buffer.capacity() >= size);
            buffer.push(1);
            let address = buffer.as_ptr();
            super::put(&mut buffer);
            assert_eq!(buffer.capacity(), 0);
            let reused = take(size);
            assert!(reused.is_empty());
            assert_eq!(reused.as_ptr(), address);
        }
        let mut grown = Vec::with_capacity(3 * LARGE);
        super::put(&mut grown);
        assert!(take(LARGE).capacity() < 3 * LARGE);
    }

    #[tokio::test]
    async fn relays_both_directions_and_half_closes() -> io::Result<()> {
        let payload = (0..1_000_000)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        // A narrow pipe forces partial writes.
        let (mut downstream, mut client) = duplex(1000);
        let (mut upstream, mut origin) = duplex(777);
        timeout(Duration::from_secs(20), async {
            tokio::try_join!(
                relay(&mut client, &mut origin),
                async {
                    downstream.write_all(&payload).await?;
                    downstream.shutdown().await?;
                    let mut response = Vec::new();
                    downstream.read_to_end(&mut response).await?;
                    assert_eq!(response, payload[1..]);
                    Ok(())
                },
                async {
                    let mut request = Vec::new();
                    upstream.read_to_end(&mut request).await?;
                    assert_eq!(request, payload);
                    upstream.write_all(&payload[1..]).await?;
                    upstream.shutdown().await
                },
            )
        })
        .await??;
        Ok(())
    }
}
