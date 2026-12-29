use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use sha2::Digest as _;
use shadowsocks::{
    ProxySocket, ServerAddr, ServerConfig,
    config::{ServerType, ServerUser, ServerUserManager, method_support_eih},
    context::{Context, SharedContext},
    crypto::CipherKind,
    net::UdpSocket as ProxyUdpSocket,
    relay::{
        socks5::Address,
        tcprelay::crypto_io::{DecryptedReader, EncryptedWriter, StreamType},
        udprelay::{options::UdpSocketControlData, proxy_socket::UdpSocketType},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf},
    net::UdpSocket,
    sync::mpsc,
};
use tokio_util::{bytes::Bytes, either::Either, sync::CancellationToken};

use crate::{
    outbound::encode_socks_address,
    runtime::{Runtime, Snapshot},
    tunnel::{
        Target, kcptun,
        shadowaead::{Cipher as LegacyCipher, LENGTH_RECORD, crypto_error},
        snell::obfs,
        statistics::Manager,
    },
};

use super::{
    Binding, Listener, Peer,
    named::Server as NamedServer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tcp::read_socks_target,
    uot,
};

const MAX_AEAD_2022_PADDING: usize = 900;
const MAX_UDP_DATAGRAM: usize = 65507;
const SESSION_QUEUE: usize = 128;
const MAX_UDP_SESSIONS: usize = 1024;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct SimpleObfsOptions {
    enable: bool,
    mode: String,
}

#[derive(Clone)]
enum CipherMode {
    Legacy(LegacyCipher),
    LegacyMulti {
        salt_len: usize,
        users: Arc<Vec<(String, LegacyCipher)>>,
    },
    Aead2022 {
        method: CipherKind,
        key: Arc<[u8]>,
        server_config: Arc<ServerConfig>,
        context: SharedContext,
        user_manager: Option<Arc<ServerUserManager>>,
        user_names: Arc<HashMap<Vec<u8>, String>>,
    },
}

#[derive(Clone)]
pub(super) struct Server {
    pub(super) kcptun: Option<Arc<kcptun::Config>>,
    mode: CipherMode,
    simple_obfs: Option<obfs::ServerMode>,
    started: bool,
    start_error: Option<String>,
}

impl Server {
    pub fn new(
        cipher: &str,
        password: &str,
        users: Option<BTreeMap<String, String>>,
        simple_obfs: Option<SimpleObfsOptions>,
        kcptun: Option<kcptun::Options>,
    ) -> io::Result<Self> {
        let users = users.unwrap_or_default();
        if password.is_empty() && users.is_empty() {
            return Err(invalid("shadowsocks: missing password"));
        }
        let obfs_mode = match simple_obfs {
            Some(opts) if opts.enable => match opts.mode.as_str() {
                "http" => Some(obfs::ServerMode::Http),
                "tls" => Some(obfs::ServerMode::Tls),
                mode => {
                    return Err(invalid(format!(
                        "unsupported Shadowsocks simple-obfs mode {mode:?}"
                    )));
                }
            },
            _ => None,
        };
        let kcptun = kcptun.map(kcptun::Config::new).transpose()?;
        // mihomo accepts these configurations in -t; the listener then fails to start with this
        // error.
        let failed = |error: String| Self {
            start_error: Some(error),
            mode: CipherMode::Legacy(
                LegacyCipher::parse_exact("none", "").expect("none is a method"),
            ),
            simple_obfs: obfs_mode,
            kcptun: kcptun.clone(),
            started: false,
        };
        let unsupported_users =
            || format!("shadowsocks: users is not supported for method: {cipher}");
        let mode = if let Some(legacy) = LegacyCipher::parse_inbound(cipher, password) {
            // mihomo only builds multi-user services for the exactly named AEAD methods.
            let multi_user =
                LegacyCipher::parse_exact(cipher, password).is_some_and(|exact| exact.is_aead());
            if !users.is_empty() && !multi_user {
                return Ok(failed(unsupported_users()));
            } else if !users.is_empty() {
                if !password.is_empty() {
                    return Ok(failed(format!(
                        "shadowsocks: password must be empty when users is set for method: {cipher}"
                    )));
                }
                let salt_len = legacy.salt_len();
                let multi = users
                    .into_iter()
                    .map(|(name, user_password)| {
                        (
                            name,
                            LegacyCipher::parse_exact(cipher, &user_password)
                                .expect("valid legacy AEAD cipher"),
                        )
                    })
                    .collect();
                CipherMode::LegacyMulti {
                    salt_len,
                    users: Arc::new(multi),
                }
            } else {
                CipherMode::Legacy(legacy)
            }
        } else {
            let Ok(method) = parse_2022_method(cipher) else {
                // mihomo falls back to its older listener, which rejects the method.
                return Ok(failed(if users.is_empty() {
                    "cipher not supported".into()
                } else {
                    unsupported_users()
                }));
            };
            // sing-shadowsocks checks the server key, then whether the method identifies users
            // (only the AES methods have identity headers), then each user key.
            if !users.is_empty() && password.is_empty() {
                return Ok(failed("missing psk".into()));
            }
            let decoded = match decode_2022_psk(password) {
                Ok(decoded) => decoded,
                Err(error) => return Ok(failed(error)),
            };
            if !users.is_empty() && !method_support_eih(method) {
                return Ok(failed(unsupported_users()));
            }
            let normalized = match normalize_2022_key(decoded, method) {
                Ok(normalized) => normalized,
                Err(error) => return Ok(failed(error)),
            };
            let mut user_keys = Vec::with_capacity(users.len());
            for (name, user_password) in users {
                if user_password.is_empty() {
                    return Ok(failed("missing password".into()));
                }
                match decode_2022_psk(&user_password)
                    .and_then(|decoded| normalize_2022_key(decoded, method))
                {
                    Ok(encoded) => user_keys.push((name, encoded)),
                    Err(error) => return Ok(failed(error)),
                }
            }
            let dummy_addr = ServerAddr::SocketAddr(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0));
            let mut config = ServerConfig::new(dummy_addr, normalized, method)
                .map_err(|_| invalid("invalid Shadowsocks inbound key"))?;
            let mut user_names = HashMap::new();
            let user_manager = if !user_keys.is_empty() {
                let mut manager = ServerUserManager::new();
                for (name, encoded) in user_keys {
                    let user = ServerUser::with_encoded_key(name.clone(), &encoded)
                        .map_err(|_| invalid("invalid Shadowsocks user key"))?;
                    user_names.insert(user.key().to_vec(), name);
                    manager.add_user(user);
                }
                let manager = Arc::new(manager);
                config.set_user_manager((*manager).clone());
                Some(manager)
            } else {
                None
            };
            let key: Arc<[u8]> = Arc::from(config.key());
            CipherMode::Aead2022 {
                method,
                key,
                server_config: Arc::new(config),
                context: Context::new_shared(ServerType::Server),
                user_manager,
                user_names: Arc::new(user_names),
            }
        };
        Ok(Self {
            mode,
            simple_obfs: obfs_mode,
            kcptun,
            started: true,
            start_error: None,
        })
    }

    pub fn enabled(&self) -> bool {
        self.started
    }

    /// mihomo's error when this listener fails to start, if Oxidepath reproduces it.
    pub fn start_error(&self) -> Option<&str> {
        self.start_error.as_deref()
    }

    pub async fn serve(
        &self,
        stream: super::tcp::Socket,
        outer_user: String,
        peer: &Peer,
        snapshot: &Arc<Snapshot>,
        manager: &Arc<Manager>,
    ) -> io::Result<()> {
        let transport = match self.simple_obfs {
            Some(mode) => Either::Right(obfs::ServerSocket::new(stream, mode)),
            None => Either::Left(stream),
        };
        match &self.mode {
            CipherMode::Legacy(cipher) => {
                let mut client = BufReader::new(cipher.stream(transport));
                let address_type = client.read_u8().await?;
                let target = read_socks_target(&mut client, address_type).await?;
                Box::pin(dispatch_stream(
                    client, target, peer, snapshot, manager, outer_user,
                ))
                .await
            }
            CipherMode::LegacyMulti { salt_len, users } => {
                let mut transport = transport;
                let (matched_name, matched_cipher, opening_key, payload_len) = async {
                    let mut salt = vec![0u8; *salt_len];
                    transport.read_exact(&mut salt).await?;
                    let mut length_record = [0u8; LENGTH_RECORD];
                    transport.read_exact(&mut length_record).await?;
                    for (name, cipher) in users.iter() {
                        if let Some((key, len)) = cipher.try_open_header(&salt, &length_record) {
                            return Ok::<_, io::Error>((name.clone(), cipher.clone(), key, len));
                        }
                    }
                    Err(crypto_error())
                }
                .await?;
                let mut client = BufReader::new(matched_cipher.stream_after_header(
                    transport,
                    opening_key,
                    payload_len,
                ));
                let address_type = client.read_u8().await?;
                let target = read_socks_target(&mut client, address_type).await?;
                Box::pin(dispatch_stream(
                    client,
                    target,
                    peer,
                    snapshot,
                    manager,
                    matched_name,
                ))
                .await
            }
            CipherMode::Aead2022 {
                method,
                key,
                context,
                user_manager,
                user_names,
                ..
            } => {
                let crypto = Aead2022ServerStream::new(
                    context.clone(),
                    transport,
                    *method,
                    key,
                    user_manager.clone(),
                );
                let mut client = BufReader::new(crypto);
                let target = async {
                    let address_type = client.read_u8().await?;
                    let target = read_socks_target(&mut client, address_type).await?;
                    let padding = usize::from(client.read_u16().await?);
                    if padding > MAX_AEAD_2022_PADDING {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks 2022 padding too large",
                        ));
                    }
                    if padding > 0 {
                        let mut discard = vec![0u8; padding];
                        client.read_exact(&mut discard).await?;
                    }
                    Ok::<_, io::Error>(target)
                }
                .await?;
                let user = client
                    .get_ref()
                    .user_key()
                    .and_then(|key| user_names.get(key))
                    .cloned()
                    .unwrap_or(outer_user);
                Box::pin(dispatch_stream(
                    client, target, peer, snapshot, manager, user,
                ))
                .await
            }
        }
    }
}

async fn dispatch_stream<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    client: BufReader<S>,
    target: Target,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: String,
) -> io::Result<()> {
    uot::dispatch(
        client,
        target,
        peer,
        snapshot,
        manager,
        ("ShadowSocks", &user),
    )
    .await
}

struct Aead2022ServerStream<S> {
    stream: S,
    context: SharedContext,
    dec: DecryptedReader,
    enc: EncryptedWriter,
    prepared_response: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Aead2022ServerStream<S> {
    fn new(
        context: SharedContext,
        stream: S,
        method: CipherKind,
        key: &[u8],
        user_manager: Option<Arc<ServerUserManager>>,
    ) -> Self {
        let dec = DecryptedReader::with_user_manager(StreamType::Server, method, key, user_manager);
        let mut salt = vec![0u8; method.salt_len()];
        context.generate_nonce(method, &mut salt, false);
        let enc = EncryptedWriter::new(StreamType::Server, method, key, &salt);
        Self {
            stream,
            context,
            dec,
            enc,
            prepared_response: false,
        }
    }

    fn user_key(&self) -> Option<&[u8]> {
        self.dec.user_key()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Aead2022ServerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.dec
            .poll_read_decrypted(cx, &this.context, &mut this.stream, buf)
            .map_err(Into::into)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Aead2022ServerStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if !this.prepared_response {
            let Some(nonce) = this.dec.nonce() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Shadowsocks 2022 request salt not received",
                )));
            };
            if let Some(user_key) = this.dec.user_key() {
                this.enc.reset_cipher_with_key(user_key);
            }
            this.enc.set_request_nonce(Bytes::copy_from_slice(nonce));
            this.prepared_response = true;
        }
        this.enc
            .poll_write_encrypted(cx, &mut this.stream, buf)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.enc.release_idle_buffer();
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.enc.release_idle_buffer();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct LegacyUdpReply {
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    cipher: LegacyCipher,
}

impl DatagramReply for LegacyUdpReply {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let addr_len = if source.ip().to_canonical().is_ipv4() {
            7
        } else {
            19
        };
        if self.cipher.packet_overhead() + addr_len + payload.len() > MAX_UDP_DATAGRAM {
            return;
        }
        let sealed = self.cipher.seal_packet(buffer, |packet| {
            encode_socks_address(
                &Target {
                    host: source.ip().to_canonical().to_string(),
                    port: source.port(),
                },
                packet,
            )?;
            packet.extend_from_slice(payload);
            Ok(())
        });
        if sealed.is_ok() {
            let _ = self.socket.send_to(buffer, self.client).await;
        }
    }
}

fn decode_socks_datagram(packet: &[u8]) -> Option<(Target, &[u8])> {
    let (host, offset) = match *packet.first()? {
        1 => {
            let octets: [u8; 4] = packet.get(1..5)?.try_into().ok()?;
            (Ipv4Addr::from(octets).to_string(), 5)
        }
        3 => {
            let length = usize::from(*packet.get(1)?);
            let domain = std::str::from_utf8(packet.get(2..2 + length)?).ok()?;
            (domain.to_owned(), 2 + length)
        }
        4 => {
            let octets: [u8; 16] = packet.get(1..17)?.try_into().ok()?;
            (IpAddr::from(octets).to_canonical().to_string(), 17)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?);
    Some((Target { host, port }, &packet[offset + 2..]))
}

struct Aead2022ReplyMeta {
    client_session_id: u64,
    server_session_id: u64,
    packet_id: u64,
    user: Option<Arc<ServerUser>>,
}

struct Aead2022UdpReply {
    socket: Arc<ProxySocket<ProxyUdpSocket>>,
    client: SocketAddr,
    meta: Arc<Mutex<Aead2022ReplyMeta>>,
}

impl DatagramReply for Aead2022UdpReply {
    async fn send(&mut self, _buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let mut control = UdpSocketControlData::default();
        {
            let mut meta = self.meta.lock().unwrap();
            control.client_session_id = meta.client_session_id;
            control.server_session_id = meta.server_session_id;
            control.packet_id = meta.packet_id;
            meta.packet_id = meta.packet_id.wrapping_add(1);
            control.user = meta.user.clone();
        }
        let addr =
            Address::SocketAddress(SocketAddr::new(source.ip().to_canonical(), source.port()));
        let _ = self
            .socket
            .send_to_with_ctrl(self.client, &addr, &control, payload)
            .await;
    }
}

pub(crate) async fn listen_udp(
    socket: UdpSocket,
    binding: Binding,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let local = socket.local_addr()?;
    let snapshot = runtime.snapshot();
    let Some(Listener::Named(named)) = binding.listener(&snapshot) else {
        return Ok(());
    };
    let Some(NamedServer::Shadowsocks(server)) = &named.server else {
        return Ok(());
    };
    if let Some(cfg) = server.kcptun.clone() {
        let (tx, mut rx) = mpsc::channel(64);
        let listener = kcptun::serve(socket, cfg, tx);
        tokio::pin!(listener);
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                () = stop.cancelled() => return Ok(()),
                result = &mut listener => return result,
                Some((source, stream)) = rx.recv() => {
                    let snapshot = runtime.snapshot();
                    let Some(listener) = binding.listener(&snapshot) else { continue };
                    let peer = Peer { accepted_tcp: false, source, inbound: local, dscp: 0, listener };
                    let manager = Arc::clone(&manager);
                    tasks.spawn(async move {
                        if let Listener::Named(named) = &peer.listener
                            && let Some(NamedServer::Shadowsocks(server)) = &named.server
                        {
                            let socket = Either::Right(Box::new(stream) as crate::tunnel::BoxedProxyStream);
                            let _ = Box::pin(server.serve(socket, String::new(), &peer, &snapshot, &manager)).await;
                        }
                    });
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
    match &server.mode {
        CipherMode::Legacy(cipher) => {
            listen_udp_legacy(
                socket,
                local,
                binding,
                vec![(String::new(), cipher.clone())],
                runtime,
                manager,
                stop,
            )
            .await
        }
        CipherMode::LegacyMulti { users, .. } => {
            listen_udp_legacy(
                socket,
                local,
                binding,
                users.as_ref().clone(),
                runtime,
                manager,
                stop,
            )
            .await
        }
        CipherMode::Aead2022 {
            server_config,
            context,
            ..
        } => {
            listen_udp_2022(
                socket,
                local,
                binding,
                Arc::clone(server_config),
                context.clone(),
                runtime,
                manager,
                stop,
            )
            .await
        }
    }
}

async fn listen_udp_legacy(
    socket: UdpSocket,
    local: SocketAddr,
    binding: Binding,
    users: Vec<(String, LegacyCipher)>,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let Some((_, first_cipher)) = users.first() else {
        return Ok(());
    };
    let socket = Arc::new(socket);
    let mut sessions: HashMap<(SocketAddr, usize), mpsc::Sender<Packet>> = HashMap::new();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<(SocketAddr, usize)>();
    let mut buffer = vec![0u8; usize::from(u16::MAX) + 1];
    let mut scratch = Vec::new();
    let overhead = first_cipher.packet_overhead();

    loop {
        while let Ok(key) = closed_rx.try_recv() {
            if sessions.get(&key).is_some_and(|tx| tx.is_closed()) {
                sessions.remove(&key);
            }
        }
        let received = tokio::select! {
            _ = stop.cancelled() => break,
            result = socket.recv_from(&mut buffer) => result,
        };
        let Ok((count, client)) = received else {
            continue;
        };
        if count < overhead {
            continue;
        }
        let matched = if users.len() == 1 {
            users[0]
                .1
                .open_packet(&mut buffer[..count])
                .and_then(|plain| {
                    decode_socks_datagram(plain).map(|(t, p)| (0usize, t, p.to_vec()))
                })
        } else {
            let mut found = None;
            for (index, (_, cipher)) in users.iter().enumerate() {
                scratch.clear();
                scratch.extend_from_slice(&buffer[..count]);
                let Some(plaintext) = cipher.open_packet(&mut scratch) else {
                    continue;
                };
                if let Some((target, payload)) = decode_socks_datagram(plaintext) {
                    found = Some((index, target, payload.to_vec()));
                }
                break;
            }
            found
        };
        let Some((user_index, target, payload)) = matched else {
            continue;
        };
        let mut packet = Packet { target, payload };
        let session_key = (client, user_index);
        if let Some(sender) = sessions.get(&session_key) {
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    packet = returned;
                    sessions.remove(&session_key);
                }
            }
        }
        if sessions.len() >= MAX_UDP_SESSIONS {
            continue;
        }
        let snapshot = runtime.snapshot();
        let Some(listener) = binding.listener(&snapshot) else {
            continue;
        };
        let peer = Peer {
            accepted_tcp: false,
            source: client,
            dscp: 0,
            inbound: local,
            listener,
        };
        let (sender, receiver) = mpsc::channel(SESSION_QUEUE);
        let _ = sender.try_send(packet);
        let (user_name, cipher) = &users[user_index];
        let user_name = user_name.clone();
        let reply = LegacyUdpReply {
            socket: Arc::clone(&socket),
            client,
            cipher: cipher.clone(),
        };
        let manager = Arc::clone(&manager);
        let closed_tx = closed_tx.clone();
        tokio::spawn(async move {
            run_session(
                receiver,
                reply,
                &snapshot,
                &peer,
                &manager,
                ("ShadowSocks", &user_name),
            )
            .await;
            let _ = closed_tx.send(session_key);
        });
        sessions.insert(session_key, sender);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn listen_udp_2022(
    socket: UdpSocket,
    local: SocketAddr,
    binding: Binding,
    server_config: Arc<ServerConfig>,
    context: SharedContext,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let proxy_socket = Arc::new(ProxySocket::from_socket(
        UdpSocketType::Server,
        context,
        &server_config,
        ProxyUdpSocket::from(socket),
    ));
    let mut sessions: HashMap<SocketAddr, (mpsc::Sender<Packet>, Arc<Mutex<Aead2022ReplyMeta>>)> =
        HashMap::new();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<SocketAddr>();
    let mut buffer = vec![0u8; usize::from(u16::MAX) + 1];

    loop {
        while let Ok(addr) = closed_rx.try_recv() {
            if sessions.get(&addr).is_some_and(|(tx, _)| tx.is_closed()) {
                sessions.remove(&addr);
            }
        }
        let received = tokio::select! {
            _ = stop.cancelled() => break,
            result = proxy_socket.recv_from_with_ctrl(&mut buffer) => result,
        };
        let Ok((size, client, addr, _, control)) = received else {
            continue;
        };
        let target = address_to_target(addr);
        let mut packet = Packet {
            target,
            payload: buffer[..size].to_vec(),
        };
        let (client_session_id, user_arc) = match control {
            Some(ctrl) => (ctrl.client_session_id, ctrl.user),
            None => (0, None),
        };
        let user = user_arc
            .as_ref()
            .map(|u| u.name().to_owned())
            .unwrap_or_default();

        if let Some((sender, meta)) = sessions.get(&client) {
            {
                let mut guard = meta.lock().unwrap();
                guard.client_session_id = client_session_id;
                guard.user = user_arc.clone();
            }
            match sender.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    packet = returned;
                    sessions.remove(&client);
                }
            }
        }
        if sessions.len() >= MAX_UDP_SESSIONS {
            continue;
        }
        let snapshot = runtime.snapshot();
        let Some(listener) = binding.listener(&snapshot) else {
            continue;
        };
        let peer = Peer {
            accepted_tcp: false,
            source: client,
            dscp: 0,
            inbound: local,
            listener,
        };
        let meta = Arc::new(Mutex::new(Aead2022ReplyMeta {
            client_session_id,
            server_session_id: rand::random(),
            packet_id: 0,
            user: user_arc,
        }));
        let (sender, receiver) = mpsc::channel(SESSION_QUEUE);
        let _ = sender.try_send(packet);
        let reply = Aead2022UdpReply {
            socket: Arc::clone(&proxy_socket),
            client,
            meta: Arc::clone(&meta),
        };
        let manager = Arc::clone(&manager);
        let closed_tx = closed_tx.clone();
        tokio::spawn(async move {
            run_session(
                receiver,
                reply,
                &snapshot,
                &peer,
                &manager,
                ("ShadowSocks", &user),
            )
            .await;
            let _ = closed_tx.send(client);
        });
        sessions.insert(client, (sender, meta));
    }
    Ok(())
}

fn address_to_target(address: Address) -> Target {
    match address {
        Address::SocketAddress(addr) => Target {
            host: addr.ip().to_canonical().to_string(),
            port: addr.port(),
        },
        Address::DomainNameAddress(host, port) => Target { host, port },
    }
}

fn parse_2022_method(cipher: &str) -> io::Result<CipherKind> {
    cipher
        .parse::<CipherKind>()
        .ok()
        .filter(|kind| {
            matches!(
                kind,
                CipherKind::AEAD2022_BLAKE3_AES_128_GCM
                    | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
                    | CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
                    | CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305
                    | CipherKind::AEAD2022_BLAKE3_AES_128_CCM
                    | CipherKind::AEAD2022_BLAKE3_AES_256_CCM
            )
        })
        .ok_or_else(|| invalid(format!("unsupported Shadowsocks inbound cipher {cipher:?}")))
}

/// `base64.StdEncoding.DecodeString` with sing-shadowsocks' error text.
fn decode_2022_psk(key: &str) -> Result<Vec<u8>, String> {
    crate::go_base64::STD
        .decode_go(key)
        .map_err(|(_, offset)| format!("decode psk: illegal base64 data at input byte {offset}"))
}

/// Like `sing-shadowsocks`, a shorter key is rejected and a longer key is replaced by a prefix
/// of its SHA-256.
fn normalize_2022_key(mut decoded: Vec<u8>, method: CipherKind) -> Result<String, String> {
    if decoded.len() < method.key_len() {
        return Err("bad key".into());
    }
    if decoded.len() > method.key_len() {
        decoded = sha2::Sha256::digest(&decoded)[..method.key_len()].to_vec();
    }
    Ok(STANDARD.encode(decoded))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use std::{
        future::poll_fn,
        task::{Context, Waker},
    };

    use tokio::io::{AsyncReadExt, duplex};

    use super::{CipherKind, EncryptedWriter, StreamType};

    #[tokio::test]
    async fn buffered_2022_read_preserves_chunk_boundaries_and_truncated_eof() {
        use super::{DecryptedReader, ServerType};
        use tokio::io::ReadBuf;

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [1; 16];
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &[2; 16]);
        let mut wire = Vec::new();
        let chunks = [
            vec![1; 4096],
            vec![2; 7],
            vec![3; 63],
            vec![4; 65535],
            vec![5; 123],
        ];
        for data in &chunks {
            let written = poll_fn(|cx| writer.poll_write_encrypted(cx, &mut wire, data))
                .await
                .unwrap();
            assert_eq!(written, data.len());
        }
        // 一次底层读取也能拿到下一帧的长度，最后一个分块少一个字节。
        wire.pop();
        let mut source = &wire[..];
        let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
        let context = super::Context::new_shared(ServerType::Server);
        let mut buffer = [0; 1024];
        for (index, data) in chunks[..4].iter().enumerate() {
            let mut pos = 0;
            while pos < data.len() {
                let mut output = ReadBuf::new(&mut buffer);
                poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut output))
                    .await
                    .unwrap();
                let bytes = output.filled();
                assert!(!bytes.is_empty());
                assert_eq!(bytes, &data[pos..pos + bytes.len()]);
                pos += bytes.len();
                let DecryptedReader::Aead2022(inner) = &reader else {
                    unreachable!()
                };
                assert_eq!(
                    inner.current_data_chunk_remaining(),
                    (index as u64 + 1, data.len() - pos)
                );
            }
        }
        let mut output = ReadBuf::new(&mut buffer);
        let error =
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut output))
                .await
                .unwrap_err();
        assert_eq!(
            std::io::Error::from(error).kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        assert!(output.filled().is_empty());
    }

    #[tokio::test]
    async fn partial_2022_records_resume_across_idle_reads() {
        use super::{DecryptedReader, ServerType};
        use tokio::io::{AsyncWriteExt, ReadBuf};

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        for (extra, truncated) in [0, 1, 9, 17, 18, 19, 1024]
            .into_iter()
            .flat_map(|n| [(n, false), (n, true)])
        {
            let key = [1; 16];
            let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &[2; 16]);
            let mut wire = Vec::new();
            let one = vec![7; 32 * 1024];
            let two = vec![8; 16 * 1024];
            poll_fn(|cx| writer.poll_write_encrypted(cx, &mut wire, &one))
                .await
                .unwrap();
            writer.release_idle_buffer();
            let first_end = wire.len();
            poll_fn(|cx| writer.poll_write_encrypted(cx, &mut wire, &two))
                .await
                .unwrap();
            let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
            let context = super::Context::new_shared(ServerType::Server);
            let (mut sink, mut source) = duplex(wire.len());
            sink.write_all(&wire[..first_end + extra]).await.unwrap();
            let mut bytes = vec![0; one.len()];
            let mut out = ReadBuf::new(&mut bytes);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut out))
                .await
                .unwrap();
            assert_eq!(out.filled(), one);
            out.clear();
            assert!(
                reader
                    .poll_read_decrypted(
                        &mut Context::from_waker(Waker::noop()),
                        &context,
                        &mut source,
                        &mut out
                    )
                    .is_pending()
            );
            assert!(out.filled().is_empty());
            // 只在记录边界上允许正常 EOF。预读的半个长度记录也不能静默丢弃。
            if truncated {
                sink.shutdown().await.unwrap();
                let end =
                    poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut out))
                        .await;
                if extra == 0 {
                    end.unwrap();
                } else {
                    assert_eq!(
                        std::io::Error::from(end.unwrap_err()).kind(),
                        std::io::ErrorKind::UnexpectedEof
                    );
                }
                assert!(out.filled().is_empty());
                continue;
            }
            sink.write_all(&wire[first_end + extra..]).await.unwrap();
            sink.shutdown().await.unwrap();
            // 上一次 Pending 后外层可以换成更小、地址不同的缓冲。
            let mut next = vec![0; two.len()];
            let mut out = ReadBuf::new(&mut next);
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut out))
                .await
                .unwrap();
            assert_eq!(out.filled(), two);
            out.clear();
            poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut out))
                .await
                .unwrap();
            assert!(out.filled().is_empty());
        }
    }

    #[tokio::test]
    async fn direct_2022_read_appends_only_complete_authenticated_payloads() {
        use super::{DecryptedReader, ServerType};
        use std::mem::MaybeUninit;
        use tokio::io::ReadBuf;

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        for (extra, invalid) in [0, 1, 8, 16, 17, 18, 32]
            .into_iter()
            .flat_map(|n| [(n, false), (n, true)])
        {
            let key = [1; 16];
            let mut writer = EncryptedWriter::new(StreamType::Client, method, &key, &[2; 16]);
            let mut wire = Vec::new();
            let chunks = [vec![4; 32734], vec![5; 12345], vec![6; 16384]];
            for chunk in &chunks {
                poll_fn(|cx| writer.poll_write_encrypted(cx, &mut wire, chunk))
                    .await
                    .unwrap();
            }
            if invalid {
                *wire.last_mut().unwrap() ^= 1;
            }
            let mut source = &wire[..];
            let mut reader = DecryptedReader::new(StreamType::Server, method, &key);
            let context = super::Context::new_shared(ServerType::Server);
            let prefix = b"already filled";
            for (i, chunk) in chunks.iter().enumerate() {
                let mut space =
                    vec![MaybeUninit::uninit(); prefix.len() + chunk.len() + 16 + extra];
                let mut out = ReadBuf::uninit(&mut space);
                out.put_slice(prefix);
                let result =
                    poll_fn(|cx| reader.poll_read_decrypted(cx, &context, &mut source, &mut out))
                        .await;
                if invalid && i + 1 == chunks.len() {
                    // 验证失败时调用者已持有的前缀不变，填充长度也不前进。
                    assert!(result.is_err());
                    assert_eq!(out.filled(), prefix);
                    break;
                }
                result.unwrap();
                assert_eq!(&out.filled()[..prefix.len()], prefix);
                assert_eq!(&out.filled()[prefix.len()..], chunk);
                let DecryptedReader::Aead2022(inner) = &reader else {
                    unreachable!()
                };
                assert_eq!(inner.current_data_chunk_remaining(), (i as u64 + 1, 0));
            }
            assert!(source.is_empty());
        }
    }

    #[tokio::test]
    async fn blocked_2022_write_reports_only_what_it_encrypted() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let mut writer = EncryptedWriter::new(StreamType::Client, method, &[1; 16], &[2; 16]);
        let (mut near, mut far) = duplex(64);
        let mut write = |context: &mut Context<'_>, payload: &[u8]| {
            let result = writer
                .poll_write_encrypted(context, &mut near, payload)
                .map(|result| result.unwrap());
            writer.release_idle_buffer();
            result
        };
        let payload = [3; 9000];
        assert!(write(&mut Context::from_waker(Waker::noop()), &payload[..3000]).is_pending());
        tokio::spawn(async move {
            let mut sink = [0; 256];
            while far.read(&mut sink).await.unwrap() != 0 {}
        });
        // 转发层在等待期间读入更多数据，以更长的缓冲重试。
        assert_eq!(poll_fn(|context| write(context, &payload)).await, 3000);
        assert_eq!(
            poll_fn(|context| write(context, &payload[3000..])).await,
            6000
        );
    }
}
