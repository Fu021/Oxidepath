//! Relay an ordinary handshake until the peer proves possession of the
//! password. All bytes read before that decision are forwarded unmodified.
use std::{io, sync::Arc};

use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpStream,
};
use tokio_util::bytes::{Buf, BytesMut};

use super::{
    BAD, Config, Hello, Key, Negotiated,
    records::{self, next, wire},
};
use crate::tunnel::{BoxedProxyStream, ProxyIo, shadowtls::server::read_frame};

pub(crate) enum Handshake {
    Authenticated(DuplexStream),
    Relay(TcpStream, BoxedProxyStream),
}

async fn forward(to: &mut dyn ProxyIo, bytes: &[u8]) -> io::Result<()> {
    to.write_all(bytes).await?;
    to.flush().await
}

async fn first(from: &mut dyn ProxyIo, to: &mut dyn ProxyIo) -> io::Result<Vec<u8>> {
    let mut frame = vec![0; 5];
    from.read_exact(&mut frame).await?;
    let len = usize::from(u16::from_be_bytes([frame[3], frame[4]]));
    if frame[0] == 22 && frame[1] == 3 && (1..=4).contains(&frame[2]) && len <= 18432 {
        frame.resize(5 + len, 0);
        from.read_exact(&mut frame[5..]).await?;
    }
    forward(to, &frame).await?;
    Ok(frame)
}

pub(crate) async fn accept(
    mut socket: TcpStream,
    mut target: BoxedProxyStream,
    config: &Arc<Config>,
) -> io::Result<Handshake> {
    let client = first(&mut socket, target.as_mut()).await?;
    let Some(hello) = Hello::parse(&client[5..]).filter(|h| h.session.len() == 32) else {
        return Ok(Handshake::Relay(socket, target));
    };
    let server = first(target.as_mut(), &mut socket).await?;
    let Some(mut hs) = Negotiated::parse(&server) else {
        return Ok(Handshake::Relay(socket, target));
    };
    if !hs.tls13 {
        if !tls12(
            &mut socket,
            target.as_mut(),
            &config.key,
            &hello,
            &server,
            &mut hs,
        )
        .await?
        {
            return Ok(Handshake::Relay(socket, target));
        }
        return Ok(Handshake::Authenticated(records::start(
            wire(socket),
            config,
            hs,
            records::Peer::Server(wire(target)),
        )));
    }
    if !hello.verified(&config.key) {
        return Ok(Handshake::Relay(socket, target));
    }
    let mut socket = wire(socket);
    let mut target = wire(target);
    let ccs = next(&mut target).await?;
    if ccs[..] != [20, 3, 3, 0, 1, 1] {
        return Err(BAD.into());
    }
    forward(socket.get_mut(), &ccs).await?;
    let mut auth = next(&mut target).await?;
    if auth[0] != 23 {
        return Err(BAD.into());
    }
    hs.mask(&config.key, &mut auth)?;
    forward(socket.get_mut(), &auth).await?;
    // Both flights may span multiple TLS records. FramedRead retains partial
    // reads when the other side wins the select.
    loop {
        tokio::select! {
            record=next(&mut target)=>{
                let record=record?;
                if record[0]!=23{return Err(BAD.into())}
                forward(socket.get_mut(),&record).await?;
            }
            record=next(&mut socket)=>{
                let record=record?;
                if record[0]!=23 && record[..]!=[20,3,3,0,1,1]{return Err(BAD.into())}
                forward(target.get_mut().as_mut(),&record).await?;
                if record[0]==23{
                    hs.finished=record.to_vec();
                    break
                }
            }
        }
    }
    Ok(Handshake::Authenticated(records::start(
        socket,
        config,
        hs,
        records::Peer::Server(target),
    )))
}

fn message(pending: &mut BytesMut) -> io::Result<Option<BytesMut>> {
    if pending.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([0, pending[1], pending[2], pending[3]]) as usize;
    if len > 65536 {
        return Err(BAD.into());
    }
    if pending.len() < len + 4 {
        return Ok(None);
    }
    pending.advance(4);
    Ok(Some(pending.split_to(len)))
}

fn matches_proof(hello: &Hello<'_>, key: &Key, index: usize, public: &[u8]) -> bool {
    let layout = if hello.ticket.is_empty() {
        [0, 11, 22, 32, 32]
    } else {
        [0, 8, 16, 24, 32]
    };
    let actual = &hello.session[layout[index]..layout[index + 1]];
    !actual.is_empty()
        && bool::from(actual.ct_eq(&blake3::keyed_hash(key, public).as_bytes()[..actual.len()]))
}

async fn tls12(
    socket: &mut TcpStream,
    mut target: &mut dyn ProxyIo,
    key: &Key,
    hello: &Hello<'_>,
    server: &[u8],
    hs: &mut Negotiated,
) -> io::Result<bool> {
    let mut pending = BytesMut::from(&server[5..]);
    let mut group = None;
    let resumed = 'flight: loop {
        while !pending.is_empty() {
            let kind = pending[0];
            let Some(body) = message(&mut pending)? else {
                break;
            };
            match kind {
                12 => {
                    group = match body.get(..3) {
                        Some([3, 0, 29]) => Some(0),
                        Some([3, 0, 23]) => Some(1),
                        Some([3, 0, 24]) => Some(2),
                        _ => None,
                    }
                }
                14 => break 'flight false,
                _ => {}
            }
        }
        let frame = read_frame(&mut target).await?;
        forward(socket, &frame).await?;
        match frame[0] {
            22 => pending.extend_from_slice(&frame[5..]),
            20 if matches_proof(hello, key, 3, hello.ticket) => break true,
            _ => return Ok(false),
        }
    };
    if !resumed {
        let Some(group) = group else { return Ok(false) };
        let mut verified = false;
        pending.clear();
        loop {
            let frame = read_frame(socket).await?;
            forward(target, &frame).await?;
            match frame[0] {
                20 if verified => break,
                22 => pending.extend_from_slice(&frame[5..]),
                _ => return Ok(false),
            }
            while !pending.is_empty() {
                let kind = pending[0];
                let Some(body) = message(&mut pending)? else {
                    break;
                };
                if kind == 16 {
                    if body.is_empty()
                        || usize::from(body[0]) + 1 != body.len()
                        || !matches_proof(hello, key, group, &body[1..])
                    {
                        return Ok(false);
                    }
                    verified = true;
                }
            }
        }
        let finished = read_frame(socket).await?;
        if finished[0] != 22 {
            return Err(BAD.into());
        }
        forward(target, &finished).await?;
        loop {
            let record = read_frame(&mut target).await?;
            forward(socket, &record).await?;
            match record[0] {
                20 => break,
                22 => {}
                _ => return Err(BAD.into()),
            }
        }
    }
    let mut record = read_frame(&mut target).await?;
    if record[0] != 22 {
        return Err(BAD.into());
    }
    hs.mask(key, &mut record)?;
    forward(socket, &record).await?;
    if resumed {
        let ccs = read_frame(socket).await?;
        if ccs != [20, 3, 3, 0, 1, 1] {
            return Err(BAD.into());
        }
        forward(target, &ccs).await?;
        hs.finished = read_frame(socket).await?;
        forward(target, &hs.finished).await?;
    }
    Ok(true)
}
