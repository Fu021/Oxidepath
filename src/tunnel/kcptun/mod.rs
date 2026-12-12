//! Shadowsocks KcpTun transport, including the datagram session pool.
mod crypt;
mod fec;
mod session;
mod smux;

use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use crate::outbound::Socks5Association;
use serde::{Deserialize, Deserializer};
use session::Endpoint;
use tokio::{
    io::DuplexStream,
    net::UdpSocket,
    sync::{Mutex, mpsc},
    task::JoinSet,
    time::Instant,
};

#[derive(Deserialize)]
pub(crate) struct Listener {
    pub enable: bool,
    #[serde(flatten)]
    pub options: Options,
}

fn key<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde_json::Value;
    match Value::deserialize(deserializer)? {
        Value::String(value) => Ok(value),
        Value::Number(value) => Ok(value.to_string()),
        _ => Err(serde::de::Error::custom("invalid KcpTun key")),
    }
}

#[derive(Default, Deserialize, Hash)]
#[serde(default)]
pub(crate) struct Options {
    #[serde(deserialize_with = "key")]
    key: String,
    crypt: String,
    mode: String,
    conn: i32,
    autoexpire: i32,
    scavengettl: i32,
    mtu: i32,
    ratelimit: i32,
    sndwnd: i32,
    rcvwnd: i32,
    datashard: i32,
    parityshard: i32,
    dscp: i32,
    nocomp: bool,
    acknodelay: bool,
    nodelay: i32,
    interval: i32,
    resend: i32,
    nc: i32,
    sockbuf: i32,
    smuxver: i32,
    smuxbuf: i32,
    framesize: i32,
    streambuf: i32,
    keepalive: i32,
}

fn defaulted(value: i32, default: i32) -> i32 {
    if value == 0 { default } else { value }
}

impl Options {
    fn version(&self) -> u8 {
        self.smuxver.clamp(1, 2) as u8
    }
    fn frame_size(&self) -> usize {
        defaulted(self.framesize, 8192).clamp(1, 65535) as usize
    }
    fn stream_window(&self) -> u32 {
        defaulted(self.streambuf, 2097152).max(1) as u32
    }
    fn check_mux(&self) -> io::Result<()> {
        // Like smux, validate only when the transport session is started.
        let receive = defaulted(self.smuxbuf, 4194304);
        let stream = defaulted(self.streambuf, 2097152);
        if self.smuxver < 0
            || !(0..=65535).contains(&self.framesize)
            || stream <= 0
            || stream > receive
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid KcpTun smux configuration",
            ));
        }
        Ok(())
    }

    fn configure_socket(&self, socket: &UdpSocket) {
        let socket = socket2::SockRef::from(socket);
        let size = defaulted(self.sockbuf, 4194304);
        if size > 0 {
            let _ = socket.set_recv_buffer_size(size as usize);
            let _ = socket.set_send_buffer_size(size as usize);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        ))]
        if (0..=63).contains(&self.dscp) {
            let _ = socket.set_tos_v4((self.dscp as u32) << 2);
            let _ = socket.set_tclass_v6(self.dscp as u32);
        }
    }

    fn tuning(&self) -> (bool, i32, i32, bool) {
        match self.mode.as_str() {
            "normal" => (false, 40, 2, true),
            "" | "fast" => (false, 30, 2, true),
            "fast2" => (true, 20, 2, true),
            "fast3" => (true, 10, 2, true),
            _ => (
                self.nodelay != 0,
                defaulted(self.interval, 50).clamp(10, 5000),
                self.resend,
                self.nc != 0,
            ),
        }
    }
    pub(crate) fn revision(&self) -> u64 {
        let mut hash = DefaultHasher::new();
        self.hash(&mut hash);
        hash.finish()
    }
}

pub(crate) struct Config {
    options: Arc<Options>,
    cipher: crypt::Cipher,
    code: fec::Code,
}

impl Config {
    pub(crate) fn new(mut options: Options) -> io::Result<Arc<Self>> {
        options.keepalive = defaulted(options.keepalive, 10);
        let pass = if options.key.is_empty() {
            "it's a secrect"
        } else {
            &options.key
        };
        let cipher = crypt::Cipher::new(&options.crypt, pass)?;
        let code = fec::Code::new(
            defaulted(options.datashard, 10),
            defaulted(options.parityshard, 3),
        );
        Ok(Arc::new(Self {
            cipher,
            code,
            options: Arc::new(options),
        }))
    }
    pub(crate) fn revision(&self) -> u64 {
        self.options.revision()
    }
}

struct Pooled {
    sender: mpsc::Sender<DuplexStream>,
    created: Instant,
}

#[derive(Default)]
struct Pool {
    next: u32,
    sessions: HashMap<u32, Pooled>,
}

pub(crate) struct Client {
    cfg: Arc<Config>,
    pool: Mutex<Pool>,
}

impl Client {
    pub(crate) fn new(options: Options) -> io::Result<Self> {
        Ok(Self {
            cfg: Config::new(options)?,
            pool: Mutex::default(),
        })
    }

    pub(crate) async fn open(
        &self,
        dial: impl Future<Output = io::Result<Socks5Association>>,
    ) -> io::Result<DuplexStream> {
        let opts = &self.cfg.options;
        opts.check_mux()?;
        let mut pool = self.pool.lock().await;
        let slot = pool.next;
        pool.next = (slot + 1) % opts.conn.max(1) as u32;
        let expired = |item: &Pooled| {
            opts.autoexpire > 0 && item.created.elapsed().as_secs() >= opts.autoexpire as u64
        };
        if pool
            .sessions
            .get(&slot)
            .is_none_or(|item| item.sender.is_closed() || expired(item))
        {
            let association = dial.await?;
            opts.configure_socket(association.datagrams.socket());
            let (sender, streams) = mpsc::channel(64);
            let cfg = self.cfg.clone();
            tokio::spawn(async move {
                let mut control = association.control;
                let socket = Arc::new(association.datagrams);
                let (tx, rx) = mpsc::channel(512);
                let id = rand::random();
                let receive = async {
                    let mut packet = vec![0; 65536];
                    while let Ok(n) = socket.recv(&mut packet).await {
                        if let Some(raw) = cfg.cipher.open(&mut packet[..n]) {
                            let _ = tx.try_send(raw.to_vec());
                        }
                    }
                };
                let session = session::run(
                    id,
                    cfg.clone(),
                    Endpoint::Client(socket.clone()),
                    rx,
                    smux::Side::Client(streams),
                );
                tokio::select! {
                    () = control.closed() => {}
                    () = receive => {}
                    _ = session => {}
                }
            });
            if let Some(old) = pool.sessions.insert(
                slot,
                Pooled {
                    sender,
                    created: Instant::now(),
                },
            ) && !old.sender.is_closed()
            {
                let lifetime =
                    i64::from(opts.autoexpire) + i64::from(defaulted(opts.scavengettl, 600));
                tokio::spawn(async move {
                    let deadline = old.created + Duration::from_secs(lifetime.max(0) as u64);
                    tokio::time::sleep_until(deadline).await;
                    drop(old);
                });
            }
        }
        let sender = pool.sessions[&slot].sender.clone();
        drop(pool);
        let (app, pipe) = tokio::io::duplex(65536);
        sender
            .send(pipe)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(app)
    }
}

pub(crate) async fn serve(
    socket: UdpSocket,
    cfg: Arc<Config>,
    accept: mpsc::Sender<(SocketAddr, DuplexStream)>,
) -> io::Result<()> {
    cfg.options.configure_socket(&socket);
    let socket = Arc::new(socket);
    let mut clients = HashMap::<SocketAddr, (u32, mpsc::Sender<Vec<u8>>)>::new();
    let mut tasks = JoinSet::new();
    let mut packet = vec![0; 65536];
    loop {
        tokio::select! {
            Some(Ok((peer, id))) = tasks.join_next(), if !tasks.is_empty() => {
                if clients.get(&peer).is_some_and(|(active, _)| *active == id) {
                    clients.remove(&peer);
                }
            }
            result = socket.recv_from(&mut packet) => {
                let (n, peer) = result?;
                let Some(raw) = cfg.cipher.open(&mut packet[..n]) else { continue };
                if let Some(id) = cfg.code.conversation(raw)
                    && clients.get(&peer).is_none_or(|(active, _)| *active != id)
                {
                    if tasks.len() >= 4096 || cfg.options.check_mux().is_err() {
                        continue;
                    }
                    let (tx, rx) = mpsc::channel(512);
                    let endpoint = Endpoint::Server(socket.clone(), peer);
                    let side = smux::Side::Server(peer, accept.clone());
                    let cfg = cfg.clone();
                    tasks.spawn(async move {
                        let _ = session::run(id, cfg, endpoint, rx, side).await;
                        (peer, id)
                    });
                    clients.insert(peer, (id, tx));
                }
                if let Some((_, tx)) = clients.get(&peer) {
                    let _ = tx.try_send(raw.to_vec());
                }
            }
        }
    }
}
