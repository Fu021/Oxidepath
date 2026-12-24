//! Hands connections without REALITY credentials to the cover site.

use std::{io, time::Duration};

use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional, split},
    net::TcpStream,
    time::{Instant, sleep},
    try_join,
};

const BUFFER: usize = 8 * 1024;

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Limit {
    after_bytes: u64,
    bytes_per_sec: u64,
    burst_bytes_per_sec: u64,
}

/// Relays both directions after the client receives what the site has already sent.
pub(super) async fn relay(
    mut client: TcpStream,
    mut site: impl AsyncRead + AsyncWrite + Unpin,
    received: &[u8],
    upload: Limit,
    download: Limit,
) -> io::Result<()> {
    client.write_all(received).await?;
    if upload.bytes_per_sec == 0 && download.bytes_per_sec == 0 {
        copy_bidirectional(&mut client, &mut site).await?;
        return Ok(());
    }
    let (from_client, to_client) = client.split();
    let (from_site, to_site) = split(site);
    try_join!(
        copy(from_client, to_site, upload),
        copy(from_site, to_client, download),
    )?;
    Ok(())
}

async fn copy(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    limit: Limit,
) -> io::Result<()> {
    let mut buffer = vec![0; BUFFER];
    let mut bucket = Bucket::new(limit, Instant::now());
    loop {
        let size = read.read(&mut buffer).await?;
        if size == 0 {
            return write.shutdown().await;
        }
        if let Some(bucket) = &mut bucket {
            let delay = bucket.take(size, Instant::now());
            if !delay.is_zero() {
                sleep(delay).await;
            }
        }
        write.write_all(&buffer[..size]).await?;
        write.flush().await?;
    }
}

struct Bucket {
    /// Bytes which pass before the limit applies.
    free: u64,
    rate: f64,
    capacity: f64,
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    fn new(limit: Limit, now: Instant) -> Option<Self> {
        if limit.bytes_per_sec == 0 {
            return None;
        }
        let capacity = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
        Some(Self {
            free: limit.after_bytes,
            rate: limit.bytes_per_sec as f64,
            capacity,
            tokens: capacity,
            updated: now,
        })
    }

    /// Takes the tokens at once and returns how long the caller waits for them.
    fn take(&mut self, size: usize, now: Instant) -> Duration {
        if self.free > 0 {
            // The read which crosses the threshold still passes as a whole.
            self.free = self.free.saturating_sub(size as u64);
            return Duration::ZERO;
        }
        let earned = now.duration_since(self.updated).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + earned).min(self.capacity) - size as f64;
        self.updated = now;
        Duration::from_secs_f64((-self.tokens / self.rate).max(0.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_starts_full_and_refills_at_the_rate() {
        let start = Instant::now();
        let limit = Limit {
            after_bytes: 10,
            bytes_per_sec: 100,
            burst_bytes_per_sec: 50,
        };
        let mut bucket = Bucket::new(limit, start).unwrap();
        assert_eq!(bucket.take(1000, start), Duration::ZERO);
        assert_eq!(bucket.take(100, start), Duration::ZERO);
        assert_eq!(bucket.take(50, start), Duration::from_millis(500));
        let later = start + Duration::from_secs(60);
        assert_eq!(bucket.take(200, later), Duration::from_secs(1));
        assert!(Bucket::new(Limit::default(), start).is_none());
    }
}
