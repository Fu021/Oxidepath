use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split};

const BUFFER: usize = 32 * 1024;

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
