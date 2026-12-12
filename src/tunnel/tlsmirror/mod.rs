//! TLSMirror carrier and application record multiplexing for VMess.
mod crypto;
mod enrollment;
mod traffic;

pub(crate) use enrollment::Verification;

use std::{io, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use rand::Rng;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex},
    sync::oneshot,
    time::{sleep, timeout},
};

use super::{BoxedProxyStream, ProxyIo};
use crypto::Direction;

const MAX_RECORD: usize = 16384;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Options {
    pub primary_key: String,
    pub dest: String,
    pub proxy: String,
    explicit_nonce_ciphersuites: Vec<u16>,
    sequence_watermarking_enabled: bool,
    transport_layer_padding: Padding,
    defer_instance_derived_write_time: Delay,
    connection_enrolment: Option<enrollment::Config>,
    embedded_traffic_generator: Option<traffic::Generator>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Padding {
    enabled: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Delay {
    #[serde(deserialize_with = "nanoseconds")]
    base_nanoseconds: i64,
    #[serde(deserialize_with = "nanoseconds")]
    uniform_random_multiplier_nanoseconds: i64,
}

fn nanoseconds<'de, D: serde::Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    match serde_json::Value::deserialize(input)? {
        serde_json::Value::Number(n) => n.as_i64().or_else(|| n.as_u64().map(|v| v as i64)),
        serde_json::Value::String(n) => n.parse::<u64>().ok().map(|v| v as i64),
        _ => None,
    }
    .ok_or_else(|| serde::de::Error::custom("invalid TLSMirror duration"))
}

impl Delay {
    fn duration(&self) -> Duration {
        let range = self.uniform_random_multiplier_nanoseconds;
        let jitter = if range > 0 {
            rand::rng().random_range(0..range)
        } else {
            0
        };
        Duration::from_nanos(self.base_nanoseconds.wrapping_add(jitter).max(0) as u64)
    }
}

impl Options {
    pub fn enabled(&self) -> bool {
        !self.primary_key.is_empty()
    }

    fn key(&self) -> io::Result<[u8; 32]> {
        STANDARD
            .decode(self.primary_key.as_bytes())
            .ok()
            .and_then(|key| key.try_into().ok())
            .ok_or_else(|| io::ErrorKind::InvalidInput.into())
    }
}

enum Side {
    Client(oneshot::Sender<[u8; 64]>),
    Server(oneshot::Sender<()>),
}

pub(crate) struct Client {
    pub app: DuplexStream,
    pub carrier: DuplexStream,
    pub randoms: oneshot::Receiver<[u8; 64]>,
    pub closed: tokio_util::sync::CancellationToken,
}

pub(crate) fn client(socket: BoxedProxyStream, options: &Arc<Options>) -> io::Result<Client> {
    let key = options.key()?;
    let (app, transport) = duplex(64 * 1024);
    let (tls, carrier) = duplex(64 * 1024);
    let (sender, randoms) = oneshot::channel();
    let closed = tokio_util::sync::CancellationToken::new();
    let close = closed.clone().drop_guard();
    let options = options.clone();
    tokio::spawn(async move {
        let _ = run(
            socket,
            carrier,
            transport,
            &options,
            key,
            Side::Client(sender),
        )
        .await;
        drop(close);
    });
    Ok(Client {
        app,
        carrier: tls,
        randoms,
        closed,
    })
}

pub(crate) async fn server(
    socket: impl ProxyIo + 'static,
    carrier: impl ProxyIo + 'static,
    options: &Arc<Options>,
) -> io::Result<DuplexStream> {
    let key = options.key()?;
    let (app, transport) = duplex(64 * 1024);
    let (ready, accepted) = oneshot::channel();
    let options = options.clone();
    tokio::spawn(async move {
        let _ = run(
            socket,
            carrier,
            transport,
            &options,
            key,
            Side::Server(ready),
        )
        .await;
    });
    accepted
        .await
        .map_err(|_| io::ErrorKind::ConnectionAborted)?;
    Ok(app)
}

async fn hello(
    src: &mut dyn ProxyIo,
    dst: &mut dyn ProxyIo,
    kind: u8,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 5];
    src.read_exact(&mut header).await?;
    dst.write_all(&header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if header[0] != 22 || !(38..=MAX_RECORD).contains(&len) {
        return Ok(None);
    }
    let mut body = vec![0; len];
    src.read_exact(&mut body).await?;
    dst.write_all(&body).await?;
    dst.flush().await?;
    Ok((body[0] == kind).then_some(body))
}

async fn run(
    mut socket: impl ProxyIo,
    mut carrier: impl ProxyIo,
    app: DuplexStream,
    options: &Options,
    key: [u8; 32],
    side: Side,
) -> io::Result<()> {
    let server = matches!(side, Side::Server(_));
    let handshake = async {
        let (client, origin): (&mut dyn ProxyIo, &mut dyn ProxyIo) = if server {
            (&mut socket, &mut carrier)
        } else {
            (&mut carrier, &mut socket)
        };
        let Some(first) = hello(client, origin, 1).await? else {
            return Ok(None);
        };
        let Some(second) = hello(origin, client, 2).await? else {
            return Ok(None);
        };
        let Some(session) = second.get(38) else {
            return Ok(None);
        };
        let offset = 39 + usize::from(*session);
        let Some(suite) = second.get(offset..offset + 2) else {
            return Ok(None);
        };
        let mut material = [0; 96];
        material[..32].copy_from_slice(&key);
        material[32..64].copy_from_slice(&first[6..38]);
        material[64..].copy_from_slice(&second[6..38]);
        Ok::<_, io::Error>(Some((material, u16::from_be_bytes([suite[0], suite[1]]))))
    };
    let Some((material, suite)) = timeout(Duration::from_secs(10), handshake).await?? else {
        tokio::io::copy_bidirectional(&mut socket, &mut carrier).await?;
        return Ok(());
    };
    let (ready, _registration) = match side {
        Side::Client(sender) => {
            let _ = sender.send(material[32..].try_into().unwrap());
            (None, None)
        }
        Side::Server(sender) => {
            let registration = options
                .connection_enrolment
                .as_ref()
                .map(|_| enrollment::Registration::new(&material))
                .transpose()?;
            (Some(sender), registration)
        }
    };
    let c2s = Direction::new(&material, "c2s", options, suite)?;
    let s2c = Direction::new(&material, "s2c", options, suite)?;
    let (tx, rx) = if server { (s2c, c2s) } else { (c2s, s2c) };
    let (wire_read, wire_write) = tokio::io::split(socket);
    let (tls_read, tls_write) = tokio::io::split(carrier);
    let (app_read, app_write) = tokio::io::split(app);
    tokio::select! {
        result = receive(wire_read, tls_write, app_write, rx, ready) => result,
        result = transmit(tls_read, wire_write, app_read, tx, options.defer_instance_derived_write_time.duration()) => result,
    }
}

async fn record(read: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0; 5];
    read.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut packet = vec![0; len + 5];
    packet[..5].copy_from_slice(&header);
    read.read_exact(&mut packet[5..]).await?;
    Ok(packet)
}

async fn receive(
    mut wire: impl AsyncRead + Unpin,
    mut tls: impl AsyncWrite + Unpin,
    mut app: impl AsyncWrite + Unpin,
    mut rx: Direction,
    mut ready: Option<oneshot::Sender<()>>,
) -> io::Result<()> {
    loop {
        let mut data = record(&mut wire).await?;
        if let Some(payload) = rx.open(&mut data) {
            if let Some(sender) = ready.take() {
                let _ = sender.send(());
            }
            app.write_all(&payload).await?;
        } else {
            tls.write_all(&data).await?;
            tls.flush().await?;
        }
    }
}

async fn transmit(
    mut tls: impl AsyncRead + Unpin,
    mut wire: impl AsyncWrite + Unpin,
    mut app: impl AsyncRead + Unpin,
    mut tx: Direction,
    delay: Duration,
) -> io::Result<()> {
    let mut buffer = vec![0; MAX_RECORD - tx.explicit - 16 - usize::from(tx.padding) * 4];
    let mut first = true;
    let mut ready = false;
    let mut change_cipher = false;
    loop {
        // Keep partial TLS record reads alive when an application write wins.
        let next = record(&mut tls);
        tokio::pin!(next);
        loop {
            tokio::select! {
                biased;
                data = &mut next => {
                    let mut data = data?;
                    ready |= data[0] == 23 || (change_cipher && data[0] == 22);
                    change_cipher = data[0] == 20 && tx.explicit > 0;
                    tx.watermark(&mut data);
                    wire.write_all(&data).await?;
                    wire.flush().await?;
                    break;
                }
                n = app.read(&mut buffer), if ready => {
                    let n = n?;
                    if n == 0 {
                        return Ok(());
                    }
                    if first {
                        first = false;
                        if !delay.is_zero() {
                            sleep(delay).await;
                        }
                    }
                    wire.write_all(&tx.seal(&buffer[..n])?).await?;
                    wire.flush().await?;
                }
            }
        }
    }
}
