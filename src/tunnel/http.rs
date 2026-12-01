use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

pub(crate) async fn read_header(
    stream: &mut (impl AsyncBufRead + Unpin),
    limit: u64,
) -> io::Result<Vec<u8>> {
    let mut header = Vec::new();
    let mut limited = stream.take(limit);
    loop {
        let previous = header.len();
        if limited.read_until(b'\n', &mut header).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete or oversized HTTP header",
            ));
        }
        if matches!(&header[previous..], b"\r\n" | b"\n") {
            return Ok(header);
        }
    }
}
