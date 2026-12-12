use std::{io, time::Duration};

use quinn_jls::{Connection, RecvStream, SendStream};
use tokio::{io::AsyncReadExt, time::timeout};

use super::{EXTENSION, congestion};

pub(super) const OPCODE: u64 = 0x6d69_686f_6d6f_0001;

#[derive(Clone, Copy, Hash)]
pub(crate) struct Bandwidth {
    pub up: u64,
    pub down: u64,
    pub ignore_client: bool,
}

impl Bandwidth {
    pub(crate) fn negotiate(self, connection: &Connection) {
        if self.up == 0 && self.down == 0 {
            return;
        }
        let connection = connection.clone();
        // The upgrade is optional. Older servers may reject or ignore it,
        // and application streams can be opened before it completes.
        tokio::spawn(async move {
            let _ = timeout(Duration::from_secs(10), self.request(&connection)).await;
        });
    }

    async fn request(self, connection: &Connection) -> io::Result<()> {
        let (mut send, mut receive) = connection.open_bi().await?;
        let mut request = [0; 21];
        request[0] = EXTENSION;
        request[1..9].copy_from_slice(&OPCODE.to_be_bytes());
        request[9..].copy_from_slice(&frame(self.down, false));
        send.write_all(&request).await?;
        let (remote, auto) = read_frame(&mut receive).await?;
        let rate = if auto {
            0
        } else {
            self.up.min(limit_or_unbounded(remote))
        };
        congestion::select(connection, rate);
        Ok(())
    }

    pub(super) async fn respond(
        self,
        connection: &Connection,
        receive: &mut RecvStream,
        send: &mut SendStream,
    ) -> io::Result<()> {
        let (remote, _) = read_frame(receive).await?;
        let rate = self.server_rate(remote).ok_or(io::ErrorKind::InvalidData)?;
        congestion::select(connection, rate);
        send.write_all(&frame(self.down, rate == 0)).await?;
        Ok(())
    }

    fn server_rate(self, remote: u64) -> Option<u64> {
        if self.ignore_client {
            if self.down == 0 {
                return Some(0);
            }
            if remote == 0 {
                return None;
            }
        }
        Some(remote.min(limit_or_unbounded(self.up)))
    }
}

fn limit_or_unbounded(rate: u64) -> u64 {
    if rate == 0 { u64::MAX } else { rate }
}

fn frame(rate: u64, auto: bool) -> [u8; 12] {
    let mut frame = [0; 12];
    frame[..4].copy_from_slice(&[1, u8::from(auto), 0, 8]);
    frame[4..].copy_from_slice(&rate.to_be_bytes());
    frame
}

async fn read_frame(receive: &mut RecvStream) -> io::Result<(u64, bool)> {
    let version = receive.read_u8().await?;
    let flags = receive.read_u8().await?;
    let length = usize::from(receive.read_u16().await?);
    if version != 1 || !(8..=64).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let rate = receive.read_u64().await?;
    if length > 8 {
        let mut extra = [0; 56];
        receive
            .read_exact(&mut extra[..length - 8])
            .await
            .map_err(io::Error::other)?;
    }
    Ok((rate, flags & 1 != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_limits_the_requested_rate_and_handles_automatic_mode() {
        let mut options = Bandwidth {
            up: 500,
            down: 0,
            ignore_client: false,
        };
        assert_eq!(options.server_rate(250), Some(250));
        assert_eq!(options.server_rate(1000), Some(500));
        options.ignore_client = true;
        assert_eq!(options.server_rate(1000), Some(0));
        options.down = 100;
        assert_eq!(options.server_rate(0), None);
        assert_eq!(options.server_rate(1000), Some(500));
    }
}
