//! DERP relay client (`derp/derp_client.go`, `derp/derphttp`).
use std::{
    io,
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::mpsc,
    time::{sleep, timeout},
};

use super::{
    control::Dial,
    keys::{NodePublic, Private, Public},
    tailcfg::{DerpNode, DerpRegion},
    tls,
};
use crate::tunnel::BoxedProxyStream;

const MAGIC: &[u8] = "DERP🔑".as_bytes();
const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const FRAME_KEEP_ALIVE: u8 = 0x06;
const FRAME_NOTE_PREFERRED: u8 = 0x07;
const FRAME_PEER_GONE: u8 = 0x08;
const FRAME_PING: u8 = 0x12;
const FRAME_PONG: u8 = 0x13;
const MAX_FRAME: usize = 1 << 20;
const READ_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) enum Outgoing {
    Send(NodePublic, Vec<u8>),
    Preferred(bool),
}

pub(super) enum Event {
    Packet {
        region: i32,
        source: NodePublic,
        data: Vec<u8>,
    },
    /// 对端已不在这个区域。
    Gone {
        region: i32,
        peer: NodePublic,
    },
    Connected(i32),
    Closed(i32, String),
}

type Stream = BufReader<BoxedProxyStream>;

async fn read_frame(stream: &mut Stream) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
    if length > MAX_FRAME {
        return Err(io::Error::other(format!(
            "unexpectedly large frame of {length} bytes returned"
        )));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    Ok((header[0], body))
}

fn frame(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(5 + length);
    out.push(kind);
    out.extend_from_slice(&(length as u32).to_be_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// 建立到节点的 TLS 连接，并返回握手用时，约等于一次往返。
async fn secure(dial: &Dial, node: &DerpNode) -> io::Result<(BoxedProxyStream, u16, Duration)> {
    let port = if node.derp_port > 0 {
        node.derp_port as u16
    } else {
        443
    };
    let address = if !node.ipv4.is_empty() && node.ipv4 != "none" {
        node.ipv4.clone()
    } else if !node.ipv6.is_empty() && node.ipv6 != "none" {
        node.ipv6.clone()
    } else {
        node.host_name.clone()
    };
    let stream = dial.tcp(&address, port).await?;
    let verify = if node.insecure_for_tests {
        tls::Verify::None
    } else if let Some(hash) = node.cert_name.strip_prefix("sha256-raw:") {
        let raw = hex::decode(hash)
            .ok()
            .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
            .ok_or_else(|| {
                io::Error::other(format!("invalid DERP cert name {:?}", node.cert_name))
            })?;
        tls::Verify::Pinned(raw)
    } else if !node.cert_name.is_empty() {
        tls::Verify::Named(&node.cert_name)
    } else {
        tls::Verify::Roots
    };
    let started = Instant::now();
    let secured = tls::connect(stream, &node.host_name, verify).await?;
    Ok((Box::new(secured), port, started.elapsed()))
}

/// UDP 不通时用来比较各区域的时延。
pub(super) async fn latency(dial: &Dial, node: &DerpNode) -> io::Result<Duration> {
    let (_, _, elapsed) = secure(dial, node).await?;
    Ok(elapsed)
}

async fn connect_node(dial: &Dial, node: &DerpNode, private: &Private) -> io::Result<Stream> {
    let (secured, port, _) = secure(dial, node).await?;
    let mut stream: Stream = BufReader::new(secured);
    let host = if port == 443 {
        node.host_name.clone()
    } else if node.host_name.contains(':') {
        format!("[{}]:{port}", node.host_name)
    } else {
        format!("{}:{port}", node.host_name)
    };
    let request = format!(
        "GET /derp HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"
    );
    stream.get_mut().write_all(request.as_bytes()).await?;
    stream.get_mut().flush().await?;
    let mut status = String::new();
    stream.read_line(&mut status).await?;
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line.trim_end().is_empty() {
            break;
        }
    }
    if status.split_whitespace().nth(1) != Some("101") {
        return Err(io::Error::other(format!(
            "GET failed: {}",
            status.trim_end()
        )));
    }
    let (kind, body) = read_frame(&mut stream).await?;
    if kind != FRAME_SERVER_KEY || body.len() < 40 || &body[..MAGIC.len()] != MAGIC {
        return Err(io::Error::other("invalid server greeting"));
    }
    let server = Public(body[8..40].try_into().unwrap());
    let info = serde_json::json!({"version": 2, "CanAckPings": false});
    let sealed = private.seal_to(&server, info.to_string().as_bytes());
    let public = private.public();
    stream
        .get_mut()
        .write_all(&frame(FRAME_CLIENT_INFO, &[&public.0, &sealed]))
        .await?;
    stream.get_mut().flush().await?;
    Ok(stream)
}

async fn connect_region(dial: &Dial, region: &DerpRegion, private: &Private) -> io::Result<Stream> {
    let mut first = None;
    for node in &region.nodes {
        if node.stun_only {
            first.get_or_insert_with(|| {
                io::Error::other(format!(
                    "no non-STUNOnly nodes for region {}",
                    region.region_id
                ))
            });
            continue;
        }
        match timeout(Duration::from_secs(10), connect_node(dial, node, private)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                first.get_or_insert(error);
            }
            Err(_) => {
                first.get_or_insert_with(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "DERP dial timed out")
                });
            }
        }
    }
    Err(first
        .unwrap_or_else(|| io::Error::other(format!("no nodes for region {}", region.region_id))))
}

/// Runs one region's connection until `outgoing` closes, reconnecting with backoff.
pub(super) async fn run(
    dial: Dial,
    region: DerpRegion,
    private: Private,
    mut outgoing: mpsc::Receiver<Outgoing>,
    events: mpsc::Sender<Event>,
) {
    let id = region.region_id;
    let mut backoff = Duration::from_millis(100);
    let mut preferred = false;
    loop {
        let mut stream = match connect_region(&dial, &region, &private).await {
            Ok(stream) => stream,
            Err(error) => {
                if events
                    .send(Event::Closed(id, error.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
                // 断开期间丢弃待发数据，避免积压过期的 WireGuard 包。
                let wait = sleep(backoff);
                tokio::pin!(wait);
                loop {
                    tokio::select! {
                        _ = &mut wait => break,
                        message = outgoing.recv() => match message {
                            Some(Outgoing::Preferred(value)) => preferred = value,
                            Some(Outgoing::Send(..)) => {}
                            None => return,
                        },
                    }
                }
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        backoff = Duration::from_millis(100);
        if preferred {
            let _ = stream
                .get_mut()
                .write_all(&frame(FRAME_NOTE_PREFERRED, &[&[1]]))
                .await;
        }
        if events.send(Event::Connected(id)).await.is_err() {
            return;
        }
        let reason = loop {
            tokio::select! {
                received = timeout(READ_TIMEOUT, read_frame(&mut stream)) => {
                    let (kind, body) = match received {
                        Ok(Ok(frame)) => frame,
                        Ok(Err(error)) => break error.to_string(),
                        Err(_) => break "derp.Recv: read timeout".into(),
                    };
                    match kind {
                        FRAME_RECV_PACKET if body.len() >= 32 => {
                            let source = NodePublic(Public(body[..32].try_into().unwrap()));
                            let event = Event::Packet { region: id, source, data: body[32..].to_vec() };
                            if events.send(event).await.is_err() {
                                return;
                            }
                        }
                        FRAME_PING if body.len() >= 8 => {
                            if let Err(error) = stream.get_mut().write_all(&frame(FRAME_PONG, &[&body[..8]])).await {
                                break error.to_string();
                            }
                            let _ = stream.get_mut().flush().await;
                        }
                        FRAME_PEER_GONE if body.len() >= 32 => {
                            let peer = NodePublic(Public(body[..32].try_into().unwrap()));
                            if events.send(Event::Gone { region: id, peer }).await.is_err() {
                                return;
                            }
                        }
                        FRAME_SERVER_INFO | FRAME_KEEP_ALIVE => {}
                        _ => {}
                    }
                }
                message = outgoing.recv() => {
                    let data = match message {
                        Some(Outgoing::Send(destination, packet)) => {
                            frame(FRAME_SEND_PACKET, &[&destination.0.0, &packet])
                        }
                        Some(Outgoing::Preferred(value)) => {
                            preferred = value;
                            frame(FRAME_NOTE_PREFERRED, &[&[u8::from(value)]])
                        }
                        None => return,
                    };
                    if let Err(error) = stream.get_mut().write_all(&data).await {
                        break error.to_string();
                    }
                    if let Err(error) = stream.get_mut().flush().await {
                        break error.to_string();
                    }
                }
            }
        };
        if events.send(Event::Closed(id, reason)).await.is_err() {
            return;
        }
    }
}
