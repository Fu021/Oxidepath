//! Server-side ShadowTLS handshake relay and transition to application records.
use std::io;

use aws_lc_rs::hmac;
use futures_util::StreamExt;
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::{
    bytes::Bytes,
    codec::{Framed, FramedRead},
};

use super::{
    APPLICATION_DATA, HandshakeRecords, PROOF_LEN, RECORD_HEADER, RecordStream, Records, V2Stream,
    v3,
};
use crate::tunnel::ProxyIo;

pub(crate) async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0; RECORD_HEADER];
    reader.read_exact(&mut header).await?;
    let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut data = vec![0; size + RECORD_HEADER];
    data[..RECORD_HEADER].copy_from_slice(&header);
    reader.read_exact(&mut data[RECORD_HEADER..]).await?;
    Ok(data)
}

async fn relay_tls12(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut changed = false;
    loop {
        let frame = read_frame(&mut src).await?;
        dst.write_all(&frame).await?;
        dst.flush().await?;
        if !matches!(frame[0], 20 | 22) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if changed {
            return Ok(());
        }
        changed = frame[0] == 20;
    }
}

pub(crate) async fn v1(client: &mut TcpStream, origin: &mut dyn ProxyIo) -> io::Result<()> {
    let (cr, cw) = client.split();
    let (sr, sw) = tokio::io::split(origin);
    tokio::try_join!(relay_tls12(cr, sw), relay_tls12(sr, cw))?;
    Ok(())
}

pub(crate) async fn v2(
    client: &mut TcpStream,
    origin: &mut dyn ProxyIo,
    password: &[u8],
) -> io::Result<Option<Bytes>> {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
    let mut transcript = hmac::Context::with_key(&key);
    let mut current = None;
    let mut previous = None;
    let mut buffer = vec![0; 32768];
    let (mut reader, mut writer) = client.split();
    let mut attempts = 0;
    loop {
        // A response from the handshake target must not discard a partially
        // read client record. Keep the same read pending until it completes.
        let next = read_frame(&mut reader);
        tokio::pin!(next);
        let frame = loop {
            tokio::select! {
                data = &mut next => break data?,
                n = origin.read(&mut buffer) => {
                    let n = n?;
                    if n == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    writer.write_all(&buffer[..n]).await?;
                    previous = current;
                    transcript.update(&buffer[..n]);
                    current = Some(transcript.clone().sign());
                }
            }
        };
        if frame[0] == APPLICATION_DATA {
            if let Some(current) = current.as_ref()
                && let Some(tag) = frame.get(RECORD_HEADER..RECORD_HEADER + PROOF_LEN)
            {
                let matches =
                    |candidate: &hmac::Tag| bool::from(candidate.as_ref()[..PROOF_LEN].ct_eq(tag));
                let matched = if matches(current) {
                    Some("[ShadowTLS] match current hashcode")
                } else if previous.as_ref().is_some_and(matches) {
                    Some("[ShadowTLS] match last hashcode")
                } else {
                    None
                };
                crate::logging::print(
                    crate::config::LogLevel::Debug,
                    matched.unwrap_or("[ShadowTLS] hashcode mismatch"),
                );
                if matched.is_some() {
                    return Ok(Some(Bytes::copy_from_slice(
                        &frame[RECORD_HEADER + PROOF_LEN..],
                    )));
                }
            }
            attempts += 1;
        }
        origin.write_all(&frame).await?;
        origin.flush().await?;
        if attempts > 2 {
            return Ok(None);
        }
    }
}

pub(crate) fn v2_stream(client: TcpStream, received: Bytes) -> V2Stream {
    RecordStream {
        framed: Framed::new(
            client,
            Records {
                proof: None,
                outer_tls: None,
            },
        ),
        received,
    }
}

pub(crate) fn verify_hello(frame: &[u8], password: &[u8]) -> bool {
    v3::verify_hello(frame, password)
}

/// mihomo `verifyClientHello` 在没有用户匹配时的报错，先检查记录结构再归为 HMAC 不符。
pub(crate) fn hello_error(frame: &[u8]) -> &'static str {
    const SESSION_ID_LENGTH: usize = RECORD_HEADER + 1 + 3 + 2 + 32;
    if frame.len() < SESSION_ID_LENGTH + 1 + 32 {
        "unexpected EOF"
    } else if frame[0] != 22 || frame[RECORD_HEADER] != 1 {
        "shadow-tls: unexpected ClientHello record"
    } else if frame[SESSION_ID_LENGTH] != 32 {
        "shadow-tls: unexpected session ID length"
    } else {
        "shadow-tls: ClientHello HMAC mismatch"
    }
}

pub(crate) fn tls13(hello: &[u8]) -> Option<bool> {
    let offset = 47 + usize::from(*hello.get(43)?);
    let mut extensions = hello
        .get(offset + 2..)?
        .get(..usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]])))?;
    while !extensions.is_empty() {
        let (header, tail) = extensions.split_at_checked(4)?;
        let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let (value, next) = tail.split_at_checked(len)?;
        if header[..2] == [0, 43] {
            return Some(value == [3, 4]);
        }
        extensions = next;
    }
    Some(false)
}

pub(crate) async fn v3(
    mut client: TcpStream,
    origin: &mut dyn ProxyIo,
    password: &[u8],
    random: &[u8],
) -> io::Result<v3::Stream> {
    let mut state = v3::ServerHandshake::new(password, random);
    let (mut reader, mut writer) = client.split();
    let (sr, mut sw) = tokio::io::split(origin);
    let mut from_server = FramedRead::new(sr, HandshakeRecords);
    let received = loop {
        let next = read_frame(&mut reader);
        tokio::pin!(next);
        let frame = loop {
            tokio::select! {
                data = &mut next => break data?,
                data = from_server.next() => {
                    let mut record = data.ok_or(io::ErrorKind::UnexpectedEof)??.to_vec();
                    state.wrap(&mut record)?;
                    writer.write_all(&record).await?;
                }
            }
        };
        if let Some(payload) = state.accept(&frame) {
            break payload;
        }
        sw.write_all(&frame).await?;
        sw.flush().await?;
    };
    Ok(state.finish(client, received))
}
