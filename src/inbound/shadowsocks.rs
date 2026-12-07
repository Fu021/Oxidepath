use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
};

use aws_lc_rs::aead::{Aad, LessSafeKey, MAX_TAG_LEN};
use base64::{
    Engine, alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD},
};
use serde::Deserialize;
use shadowsocks::{
    ProxySocket, ServerAddr, ServerConfig,
    config::{ServerType, ServerUser, ServerUserManager},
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
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, WriteHalf,
        copy_bidirectional, split,
    },
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use tokio_util::{bytes::Bytes, either::Either, sync::CancellationToken};

use crate::{
    outbound::encode_socks_address,
    runtime::{Runtime, Snapshot},
    tunnel::{
        Target,
        shadowaead::{Cipher as LegacyCipher, zero_nonce},
        snell::obfs,
        statistics::Manager,
    },
};

use super::{
    Binding, HANDSHAKE_TIMEOUT, Listener, Peer,
    named::Server as NamedServer,
    socks5_udp::{DatagramReply, Packet, run_session},
    tcp::read_socks_target,
};

const MAX_AEAD_2022_PADDING: usize = 900;
const MAX_UDP_DATAGRAM: usize = 65507;
const SESSION_QUEUE: usize = 128;
const MAX_UDP_SESSIONS: usize = 1024;
const KEY_ENCODING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct SimpleObfsOptions {
    enable: bool,
    mode: String,
}

#[derive(Clone)]
enum CipherMode {
    Legacy(LegacyCipher),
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
    mode: CipherMode,
    simple_obfs: Option<obfs::ServerMode>,
}

impl Server {
    pub fn new(
        cipher: &str,
        password: &str,
        users: Option<BTreeMap<String, String>>,
        simple_obfs: Option<SimpleObfsOptions>,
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
        let mode = if let Some(legacy) = LegacyCipher::parse_exact(cipher, password) {
            if !users.is_empty() {
                return Err(invalid(
                    "Shadowsocks legacy AEAD multi-user inbound is not yet supported",
                ));
            }
            CipherMode::Legacy(legacy)
        } else {
            let method = parse_2022_method(cipher)?;
            let normalized = normalize_2022_key(password, method)?;
            let dummy_addr = ServerAddr::SocketAddr(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0));
            let mut config = ServerConfig::new(dummy_addr, normalized, method)
                .map_err(|_| invalid("invalid Shadowsocks inbound key"))?;
            let mut user_names = HashMap::new();
            let user_manager = if !users.is_empty() {
                if !matches!(
                    method,
                    CipherKind::AEAD2022_BLAKE3_AES_128_GCM
                        | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
                ) {
                    return Err(invalid(format!(
                        "Shadowsocks users is only supported for AEAD-2022 AES-GCM ciphers, got {cipher:?}"
                    )));
                }
                let mut manager = ServerUserManager::new();
                for (name, user_password) in users {
                    let encoded = normalize_2022_key(&user_password, method)?;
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
        })
    }

    pub async fn serve(
        &self,
        stream: TcpStream,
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
                let target = timeout(HANDSHAKE_TIMEOUT, async {
                    let address_type = client.read_u8().await?;
                    read_socks_target(&mut client, address_type).await
                })
                .await??;
                dispatch_stream(client, target, peer, snapshot, manager, String::new()).await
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
                let target = timeout(HANDSHAKE_TIMEOUT, async {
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
                })
                .await??;
                let user = client
                    .get_ref()
                    .user_key()
                    .and_then(|key| user_names.get(key))
                    .cloned()
                    .unwrap_or_default();
                dispatch_stream(client, target, peer, snapshot, manager, user).await
            }
        }
    }
}

async fn dispatch_stream<S: AsyncRead + AsyncWrite + Unpin + Send>(
    mut client: BufReader<S>,
    target: Target,
    peer: &Peer,
    snapshot: &Arc<Snapshot>,
    manager: &Arc<Manager>,
    user: String,
) -> io::Result<()> {
    if target.host.eq_ignore_ascii_case("sp.udp-over-tcp.arpa") {
        return relay_uot(client, false, peer, snapshot, manager, user).await;
    }
    if target.host.eq_ignore_ascii_case("sp.v2.udp-over-tcp.arpa") {
        return relay_uot(client, true, peer, snapshot, manager, user).await;
    }
    let mut origin = peer
        .open(target, snapshot, manager, "ShadowSocks", &user)
        .await?;
    let mut cancelled = origin.guard.cancelled.clone();
    tokio::select! {
        result = copy_bidirectional(&mut client, &mut origin) => {
            result?;
        }
        _ = cancelled.wait_for(|cancelled| *cancelled) => {}
    }
    Ok(())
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
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct UotReply<W> {
    writer: W,
    is_connect: bool,
}

impl<W: AsyncWrite + Unpin + Send> DatagramReply for UotReply<W> {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let Ok(length) = u16::try_from(payload.len()) else {
            return;
        };
        buffer.clear();
        if !self.is_connect {
            match source.ip().to_canonical() {
                IpAddr::V4(ip) => {
                    buffer.push(0);
                    buffer.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    buffer.push(1);
                    buffer.extend_from_slice(&ip.octets());
                }
            }
            buffer.extend_from_slice(&source.port().to_be_bytes());
        }
        buffer.extend_from_slice(&length.to_be_bytes());
        buffer.extend_from_slice(payload);
        if self.writer.write_all(buffer).await.is_ok() {
            let _ = self.writer.flush().await;
        }
    }
}

async fn read_uot_target<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Target>> {
    let mut kind = [0u8; 1];
    if reader.read(&mut kind).await? == 0 {
        return Ok(None);
    }
    let host = match kind[0] {
        0 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        1 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            IpAddr::from(octets).to_canonical().to_string()
        }
        2 => {
            let length = usize::from(reader.read_u8().await?);
            let mut domain = vec![0u8; length];
            reader.read_exact(&mut domain).await?;
            String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UoT domain address")
            })?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UoT address type",
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Some(Target { host, port }))
}

async fn relay_uot<S: AsyncRead + AsyncWrite + Unpin + Send>(
    client: BufReader<S>,
    is_v2: bool,
    peer: &Peer,
    snapshot: &Snapshot,
    manager: &Arc<Manager>,
    user: String,
) -> io::Result<()> {
    let (mut reader, writer) = split(client);
    let (is_connect, connect_target) = if is_v2 {
        timeout(HANDSHAKE_TIMEOUT, async {
            let is_connect = reader.read_u8().await? != 0;
            let address_type = reader.read_u8().await?;
            let target = read_socks_target(&mut reader, address_type).await?;
            Ok::<_, io::Error>((is_connect, Some(target)))
        })
        .await??
    } else {
        (false, None)
    };
    let (sender, receiver) = mpsc::channel(SESSION_QUEUE);
    let read_packets = async move {
        loop {
            let target = if is_connect {
                let mut len_buf = [0u8; 2];
                let first = reader.read(&mut len_buf[..1]).await?;
                if first == 0 {
                    break;
                }
                reader.read_exact(&mut len_buf[1..]).await?;
                let length = usize::from(u16::from_be_bytes(len_buf));
                let mut payload = vec![0u8; length];
                reader.read_exact(&mut payload).await?;
                let target = connect_target.clone().unwrap();
                if sender.send(Packet { target, payload }).await.is_err() {
                    break;
                }
                continue;
            } else {
                let Some(target) = read_uot_target(&mut reader).await? else {
                    break;
                };
                target
            };
            let length = usize::from(reader.read_u16().await?);
            let mut payload = vec![0u8; length];
            reader.read_exact(&mut payload).await?;
            if sender.send(Packet { target, payload }).await.is_err() {
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    let reply: UotReply<WriteHalf<BufReader<S>>> = UotReply { writer, is_connect };
    tokio::select! {
        result = read_packets => result,
        _ = run_session(receiver, reply, snapshot, peer, manager, ("ShadowSocks", &user)) => Ok(()),
    }
}

struct LegacyUdpReply {
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    cipher: LegacyCipher,
}

impl DatagramReply for LegacyUdpReply {
    async fn send(&mut self, buffer: &mut Vec<u8>, source: SocketAddr, payload: &[u8]) {
        let salt_len = self.cipher.key_len();
        let addr_len = if source.ip().to_canonical().is_ipv4() {
            7
        } else {
            19
        };
        if salt_len + addr_len + payload.len() + MAX_TAG_LEN > MAX_UDP_DATAGRAM {
            return;
        }
        buffer.clear();
        let Ok(unbound) = self.cipher.append_salt(buffer) else {
            return;
        };
        let key = LessSafeKey::new(unbound);
        if encode_socks_address(
            &Target {
                host: source.ip().to_canonical().to_string(),
                port: source.port(),
            },
            buffer,
        )
        .is_err()
        {
            return;
        }
        buffer.extend_from_slice(payload);
        let Ok(tag) =
            key.seal_in_place_separate_tag(zero_nonce(), Aad::empty(), &mut buffer[salt_len..])
        else {
            return;
        };
        buffer.extend_from_slice(tag.as_ref());
        let _ = self.socket.send_to(buffer, self.client).await;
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
    match &server.mode {
        CipherMode::Legacy(cipher) => {
            listen_udp_legacy(
                socket,
                local,
                binding,
                cipher.clone(),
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
    cipher: LegacyCipher,
    runtime: Arc<Runtime>,
    manager: Arc<Manager>,
    stop: CancellationToken,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let mut sessions: HashMap<SocketAddr, mpsc::Sender<Packet>> = HashMap::new();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<SocketAddr>();
    let mut buffer = vec![0u8; usize::from(u16::MAX) + 1];
    let salt_len = cipher.key_len();

    loop {
        while let Ok(addr) = closed_rx.try_recv() {
            if sessions.get(&addr).is_some_and(|tx| tx.is_closed()) {
                sessions.remove(&addr);
            }
        }
        let received = tokio::select! {
            _ = stop.cancelled() => break,
            result = socket.recv_from(&mut buffer) => result,
        };
        let Ok((count, client)) = received else {
            continue;
        };
        if count < salt_len + MAX_TAG_LEN {
            continue;
        }
        let (salt, ciphertext) = buffer[..count].split_at_mut(salt_len);
        let Ok(unbound) = cipher.session_key(salt) else {
            continue;
        };
        let key = LessSafeKey::new(unbound);
        let Ok(plaintext) = key.open_in_place(zero_nonce(), Aad::empty(), ciphertext) else {
            continue;
        };
        let Some((target, payload)) = decode_socks_datagram(plaintext) else {
            continue;
        };
        let mut packet = Packet {
            target,
            payload: payload.to_vec(),
        };
        if let Some(sender) = sessions.get(&client) {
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
            source: client,
            dscp: 0,
            inbound: local,
            listener,
        };
        let (sender, receiver) = mpsc::channel(SESSION_QUEUE);
        let _ = sender.try_send(packet);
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
                ("ShadowSocks", ""),
            )
            .await;
            let _ = closed_tx.send(client);
        });
        sessions.insert(client, sender);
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
            )
        })
        .ok_or_else(|| invalid(format!("unsupported Shadowsocks inbound cipher {cipher:?}")))
}

fn normalize_2022_key(key: &str, method: CipherKind) -> io::Result<String> {
    let decoded = KEY_ENCODING
        .decode(key.replace(['\r', '\n'], ""))
        .map_err(|_| invalid("invalid Shadowsocks 2022 key"))?;
    if decoded.len() != method.key_len() {
        return Err(invalid("invalid Shadowsocks 2022 key length"));
    }
    Ok(STANDARD.encode(decoded))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
