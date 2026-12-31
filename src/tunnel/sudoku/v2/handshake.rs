//! tsudoku/1 会话认证。双向的临时密钥只在握手期间存活，握手按实际消费的
//! 字节推进，允许客户端将首个 OPEN 帧随请求一同发出。

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use tokio::io::AsyncBufRead;
use x25519_dalek::{PublicKey, StaticSecret};

use super::{
    codec::{Ascii, Key, Layout, mac},
    invalid,
};

const MAX_BODY: usize = 1024;
const TAG: usize = 16;
const MAX_SKEW: Duration = Duration::from_secs(120);
type Uid = [u8; 8];

fn auth_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "sudoku v2 handshake failed",
    )
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn parse<const N: usize>(s: &str) -> io::Result<[u8; N]> {
    crate::go_base64::RAW_URL
        .decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| invalid("sudoku v2: malformed key"))
}

fn exchange(private: &StaticSecret, public: &PublicKey) -> io::Result<Key> {
    let shared = private.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(auth_error());
    }
    Ok(shared.to_bytes())
}

/// 输出恰好一个 SHA-256 摘要长，HKDF-Expand 只取第一个块。
fn expand(prk: &Key, label: &[u8]) -> Key {
    mac(prk, &[label, &[1]])
}

#[derive(Clone)]
struct Transcript {
    hash: Key,
    chain: Key,
}
impl Transcript {
    fn new(public: &Key) -> Self {
        let hash = Sha256::new()
            .chain_update(b"tsudoku/1")
            .chain_update(public)
            .finalize()
            .into();
        Self { hash, chain: hash }
    }
    fn absorb(&mut self, bytes: &[u8]) {
        self.hash = Sha256::new()
            .chain_update(self.hash)
            .chain_update(bytes)
            .finalize()
            .into();
    }
    fn mix(&mut self, shared: &Key) -> Key {
        let prk = mac(&self.chain, &[shared]);
        self.chain = expand(&prk, b"ck");
        expand(&prk, b"k")
    }
    fn tag(&self, key: &Key, bytes: &[u8]) -> [u8; TAG] {
        mac(key, &[&self.hash, bytes])[..TAG].try_into().unwrap()
    }
    fn seal(&mut self, key: &Key, body: &mut Vec<u8>) {
        mask(key, b"body", body);
        body.extend_from_slice(&self.tag(key, body));
        self.absorb(body);
    }
    async fn open(
        &mut self,
        reader: &mut (impl AsyncBufRead + Unpin),
        codec: &Ascii,
        layout: Layout,
        key: &Key,
        n: usize,
    ) -> io::Result<Vec<u8>> {
        if n > MAX_BODY {
            return Err(auth_error());
        }
        let mut frame = vec![0; n + TAG];
        codec.read(reader, layout, &mut frame).await?;
        if !bool::from(self.tag(key, &frame[..n]).ct_eq(&frame[n..])) {
            return Err(auth_error());
        }
        self.absorb(&frame);
        frame.truncate(n);
        mask(key, b"body", &mut frame);
        Ok(frame)
    }
}

fn mask(key: &Key, label: &[u8], data: &mut [u8]) {
    let mut shake = Shake256::default();
    shake.update(label);
    shake.update(key);
    let mut reader = shake.finalize_xof();
    let mut buffer = [0u8; 64];
    for bytes in data.chunks_mut(buffer.len()) {
        reader.read(&mut buffer);
        for (byte, mask) in bytes.iter_mut().zip(buffer) {
            *byte ^= mask;
        }
    }
}

fn extensions(prefix: usize, max_pad: u8) -> Vec<u8> {
    let n = (usize::from(rand::random::<u8>()) % (usize::from(max_pad) + 1)) as u8;
    let mut body = vec![0; prefix + 2 + usize::from(n)];
    body[prefix + 1] = n;
    body
}

pub(super) struct Keys {
    pub up: Key,
    pub down: Key,
    pub export: Key,
    pub layout: Layout,
}

impl Keys {
    fn finish(up: Key, t: &Transcript, layout: Layout) -> Self {
        Self {
            up,
            down: expand(&t.chain, b"s2c"),
            export: expand(&t.chain, b"export"),
            layout,
        }
    }
}

pub(crate) struct Client {
    server: PublicKey,
    secret: StaticSecret,
    uid: Uid,
    shared: Key,
    up: Ascii,
    down: Ascii,
    pub layout: Layout,
    pub rate: f64,
}
pub(super) struct Hello {
    private: StaticSecret,
    transcript: Transcript,
    pub bytes: Vec<u8>,
    pub up: Key,
}

impl Client {
    pub(crate) fn new(server: &str, key: &str, layout: Layout, rate: f64) -> io::Result<Self> {
        let server = PublicKey::from(parse::<32>(server)?);
        let secret = StaticSecret::from(parse::<32>(key)?);
        let uid = Sha256::digest(secret.as_bytes())[..8].try_into().unwrap();
        let shared = exchange(&secret, &server)?;
        Ok(Self {
            up: Ascii::new(server.as_bytes(), true),
            down: Ascii::new(server.as_bytes(), false),
            server,
            secret,
            uid,
            shared,
            layout,
            rate,
        })
    }

    pub(super) fn hello(&self, max_pad: u8) -> io::Result<Hello> {
        let private = StaticSecret::from(rand::random::<Key>());
        let public = PublicKey::from(&private);
        let mut t = Transcript::new(self.server.as_bytes());
        t.absorb(public.as_bytes());
        let key = t.mix(&exchange(&private, &self.server)?);
        let mut body = extensions(8, max_pad);
        body[..8].copy_from_slice(&now_millis().to_be_bytes());
        let mut head = [0; 10];
        head[..8].copy_from_slice(&self.uid);
        head[8..].copy_from_slice(&(body.len() as u16).to_be_bytes());
        mask(&key, b"head", &mut head);
        t.absorb(&head);
        let key = t.mix(&self.shared);
        t.seal(&key, &mut body);
        let plain = [public.as_bytes().as_slice(), &head, &body].concat();
        let bytes = self.up.encode(self.layout, self.rate, &plain);
        Ok(Hello {
            private,
            up: expand(&t.chain, b"c2s"),
            transcript: t,
            bytes,
        })
    }

    pub(super) async fn finish(
        &self,
        hello: &Hello,
        reader: &mut (impl AsyncBufRead + Unpin),
    ) -> io::Result<Keys> {
        let mut t = hello.transcript.clone();
        let mut first = [0; 34];
        self.down.read(reader, self.layout, &mut first).await?;
        let public = PublicKey::from(*first.first_chunk::<32>().unwrap());
        t.absorb(public.as_bytes());
        t.mix(&exchange(&hello.private, &public)?);
        let key = t.mix(&exchange(&self.secret, &public)?);
        let mut head = [first[32], first[33]];
        t.absorb(&head);
        mask(&key, b"head", &mut head);
        t.open(
            reader,
            &self.down,
            self.layout,
            &key,
            u16::from_be_bytes(head) as usize,
        )
        .await?;
        Ok(Keys::finish(hello.up, &t, self.layout))
    }
}

struct User {
    public: PublicKey,
    shared: Key,
    name: Arc<str>,
}

struct Replay {
    current: HashSet<[u8; 16]>,
    previous: HashSet<[u8; 16]>,
    rotated: Instant,
}
impl Replay {
    fn insert(&mut self, public: &Key) -> bool {
        let now = Instant::now();
        if now.duration_since(self.rotated) >= 2 * MAX_SKEW {
            self.previous = std::mem::take(&mut self.current);
            self.rotated = now;
        }
        let id = *public.first_chunk::<16>().unwrap();
        !self.previous.contains(&id) && self.current.insert(id)
    }
}

pub(crate) struct Server {
    secret: StaticSecret,
    public: PublicKey,
    users: HashMap<Uid, User>,
    up: Ascii,
    down: Ascii,
    pub rate: f64,
    seen: Mutex<Replay>,
}
pub(super) struct Accepted {
    pub keys: Keys,
    pub reply: Vec<u8>,
    pub name: Arc<str>,
}

impl Server {
    pub(crate) fn public_key(&self) -> String {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        URL_SAFE_NO_PAD.encode(self.public.as_bytes())
    }
    pub(crate) fn new(key: &str, users: &[(String, String)], rate: f64) -> io::Result<Self> {
        let secret = StaticSecret::from(parse::<32>(key)?);
        let public = PublicKey::from(&secret);
        let mut accounts = HashMap::new();
        for (credential, alias) in users {
            let bytes = parse::<40>(credential)?;
            let uid = *bytes.first_chunk::<8>().unwrap();
            let user = PublicKey::from(*bytes.last_chunk::<32>().unwrap());
            let name = if alias.is_empty() {
                format!("{:016x}", u64::from_be_bytes(uid))
            } else {
                alias.clone()
            };
            accounts.insert(
                uid,
                User {
                    public: user,
                    shared: exchange(&secret, &user)?,
                    name: name.into(),
                },
            );
        }
        let seen = Mutex::new(Replay {
            current: HashSet::new(),
            previous: HashSet::new(),
            rotated: Instant::now(),
        });
        Ok(Self {
            secret,
            up: Ascii::new(public.as_bytes(), true),
            down: Ascii::new(public.as_bytes(), false),
            public,
            users: accounts,
            rate,
            seen,
        })
    }

    pub(super) async fn accept(
        &self,
        reader: &mut (impl AsyncBufRead + Unpin),
        max_pad: u8,
    ) -> io::Result<Accepted> {
        let layout = Ascii::detect(reader).await?;
        let mut first = [0; 42];
        self.up.read(reader, layout, &mut first).await?;
        let peer = PublicKey::from(*first.first_chunk::<32>().unwrap());
        let mut t = Transcript::new(self.public.as_bytes());
        t.absorb(peer.as_bytes());
        let key = t.mix(&exchange(&self.secret, &peer)?);
        let head = &mut first[32..];
        t.absorb(head);
        mask(&key, b"head", head);
        let user = self
            .users
            .get(head.first_chunk::<8>().unwrap())
            .ok_or_else(auth_error)?;
        let n = u16::from_be_bytes([head[8], head[9]]) as usize;
        if n < 8 {
            return Err(auth_error());
        }
        let key = t.mix(&user.shared);
        let body = t.open(reader, &self.up, layout, &key, n).await?;
        let sent = u64::from_be_bytes(*body.first_chunk::<8>().unwrap());
        if sent.abs_diff(now_millis()) > MAX_SKEW.as_millis() as u64
            || !self.seen.lock().unwrap().insert(peer.as_bytes())
        {
            return Err(auth_error());
        }
        let up = expand(&t.chain, b"c2s");
        let private = StaticSecret::from(rand::random::<Key>());
        let public = PublicKey::from(&private);
        t.absorb(public.as_bytes());
        t.mix(&exchange(&private, &peer)?);
        let key = t.mix(&exchange(&private, &user.public)?);
        let mut reply = extensions(0, max_pad);
        let mut head = (reply.len() as u16).to_be_bytes();
        mask(&key, b"head", &mut head);
        t.absorb(&head);
        t.seal(&key, &mut reply);
        let plain = [public.as_bytes().as_slice(), &head, &reply].concat();
        let reply = self.down.encode(layout, self.rate, &plain);
        Ok(Accepted {
            keys: Keys::finish(up, &t, layout),
            reply,
            name: Arc::clone(&user.name),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
    #[tokio::test]
    async fn authentication_layout_replay_and_first_payload() {
        let user = StaticSecret::from(rand::random::<Key>());
        let server = StaticSecret::from(rand::random::<Key>());
        let uid = Sha256::digest(user.as_bytes());
        let credential = URL.encode([&uid[..8], PublicKey::from(&user).as_bytes()].concat());
        let srv = Server::new(
            &URL.encode(server.as_bytes()),
            &[(credential, "alice".into())],
            0.05,
        )
        .unwrap();
        for layout in [Layout::Dense, Layout::LowEntropy] {
            let cli = Client::new(
                &URL.encode(PublicKey::from(&server).as_bytes()),
                &URL.encode(user.as_bytes()),
                layout,
                1.,
            )
            .unwrap();
            let greeting = cli.hello(255).unwrap();
            let mut data = greeting.bytes.clone();
            data.extend_from_slice(b"open");
            let mut input = data.as_slice();
            let accepted = srv.accept(&mut input, 255).await.unwrap();
            assert_eq!(input, b"open");
            assert_eq!(accepted.name.as_ref(), "alice");
            assert!(srv.accept(&mut data.as_slice(), 255).await.is_err());
            let keys = cli
                .finish(&greeting, &mut accepted.reply.as_slice())
                .await
                .unwrap();
            assert_eq!(keys.up, accepted.keys.up);
            assert_eq!(keys.down, accepted.keys.down);
            assert_eq!(keys.export, accepted.keys.export);
            let other = cli.hello(255).unwrap();
            assert!(
                cli.finish(&other, &mut accepted.reply.as_slice())
                    .await
                    .is_err()
            );
        }
    }
}
