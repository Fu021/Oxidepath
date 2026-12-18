//! `control/controlbase`: Noise IK handshake and record layer for the ts2021 control channel.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use blake2::{Blake2s256, Digest};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Tag, aead::AeadInPlace};
use hmac::{Mac, SimpleHmac};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::keys::{MachinePublic, Private};

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &str = "Tailscale Control Protocol v";
const MSG_INITIATION: u8 = 1;
const MSG_RESPONSE: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_RECORD: u8 = 4;
const HEADER: usize = 3;
const MAX_MESSAGE: usize = 4096;
const MAX_PLAINTEXT: usize = MAX_MESSAGE - HEADER - 16;
pub(super) const INITIATION_LEN: usize = 101;
const RESPONSE_LEN: usize = 51;

type HmacBlake2s = SimpleHmac<Blake2s256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as Mac>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-BLAKE2s yielding two 32-byte outputs.
fn hkdf(salt: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hmac(salt, &[input]);
    let first = hmac(&prk, &[&[1]]);
    let second = hmac(&prk, &[&first, &[2]]);
    (first, second)
}

fn seal_once(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(&[0u8; 12].into(), aad, &mut buffer)
        .expect("sealing never fails");
    buffer.extend_from_slice(&tag);
    buffer
}

fn open_once(key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    if ciphertext.len() < 16 {
        return Err(io::Error::other(
            "plaintext is wrong size for given ciphertext",
        ));
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let (body, tag) = ciphertext.split_at(ciphertext.len() - 16);
    let mut buffer = body.to_vec();
    cipher
        .decrypt_in_place_detached(&[0u8; 12].into(), aad, &mut buffer, Tag::from_slice(tag))
        .map_err(|_| io::Error::other("chacha20poly1305: message authentication failed"))?;
    Ok(buffer)
}

struct Symmetric {
    hash: [u8; 32],
    chaining: [u8; 32],
}

impl Symmetric {
    fn new() -> Self {
        let hash: [u8; 32] = Blake2s256::digest(PROTOCOL_NAME).into();
        Self {
            hash,
            chaining: hash,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut digest = Blake2s256::new();
        digest.update(self.hash);
        digest.update(data);
        self.hash = digest.finalize().into();
    }

    fn mix_dh(&mut self, private: &Private, public: &[u8; 32]) -> [u8; 32] {
        let shared = private.shared(&super::keys::Public(*public));
        let (chaining, key) = hkdf(&self.chaining, &shared);
        self.chaining = chaining;
        key
    }

    fn encrypt_and_hash(&mut self, key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let sealed = seal_once(key, &self.hash, plaintext);
        self.mix_hash(&sealed);
        sealed
    }

    fn decrypt_and_hash(&mut self, key: &[u8; 32], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let plain = open_once(key, &self.hash, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plain)
    }

    fn split(&self) -> ([u8; 32], [u8; 32]) {
        hkdf(&self.chaining, &[])
    }
}

/// The client half of the handshake after the initiation message is built.
pub(super) struct Pending {
    state: Symmetric,
    machine: Private,
    ephemeral: Private,
}

/// Builds the initiation message sent in the `X-Tailscale-Handshake` header.
pub(super) fn initiate(
    machine: &Private,
    control: &MachinePublic,
    version: u16,
) -> ([u8; INITIATION_LEN], Pending) {
    let mut state = Symmetric::new();
    state.mix_hash(format!("{PROLOGUE}{version}").as_bytes());
    state.mix_hash(&control.0.0);
    let mut message = [0u8; INITIATION_LEN];
    message[..2].copy_from_slice(&version.to_be_bytes());
    message[2] = MSG_INITIATION;
    message[3..5].copy_from_slice(&((INITIATION_LEN - 5) as u16).to_be_bytes());
    let ephemeral = Private::generate();
    let ephemeral_public = ephemeral.public();
    message[5..37].copy_from_slice(&ephemeral_public.0);
    state.mix_hash(&ephemeral_public.0);
    let key = state.mix_dh(&ephemeral, &control.0.0);
    let sealed = state.encrypt_and_hash(&key, &machine.public().0);
    message[37..85].copy_from_slice(&sealed);
    let key = state.mix_dh(machine, &control.0.0);
    let tag = state.encrypt_and_hash(&key, &[]);
    message[85..].copy_from_slice(&tag);
    (
        message,
        Pending {
            state,
            machine: machine.clone(),
            ephemeral,
        },
    )
}

impl Pending {
    /// Reads the server response from `stream` and derives the transport keys.
    pub(super) async fn finish<T: AsyncRead + AsyncWrite + Unpin>(
        mut self,
        mut stream: T,
    ) -> io::Result<Conn<T>> {
        let mut header = [0u8; HEADER];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("reading response header: {e}")))?;
        let length = u16::from_be_bytes([header[1], header[2]]) as usize;
        if header[0] != MSG_RESPONSE {
            if header[0] != MSG_ERROR {
                return Err(io::Error::other(format!(
                    "unexpected response message type {}",
                    header[0]
                )));
            }
            let mut message = vec![0u8; length];
            stream.read_exact(&mut message).await?;
            return Err(io::Error::other(format!(
                "server error: {:?}",
                String::from_utf8_lossy(&message)
            )));
        }
        if length != RESPONSE_LEN - HEADER {
            return Err(io::Error::other(format!(
                "wrong length {length} received for handshake response"
            )));
        }
        let mut payload = [0u8; RESPONSE_LEN - HEADER];
        stream.read_exact(&mut payload).await?;
        let control_ephemeral: [u8; 32] = payload[..32].try_into().unwrap();
        self.state.mix_hash(&control_ephemeral);
        self.state.mix_dh(&self.ephemeral, &control_ephemeral);
        let key = self.state.mix_dh(&self.machine, &control_ephemeral);
        self.state
            .decrypt_and_hash(&key, &payload[32..])
            .map_err(|e| io::Error::other(format!("decrypting payload: {e}")))?;
        let (send, receive) = self.state.split();
        Ok(Conn {
            inner: stream,
            send: Cipher::new(send),
            receive: Cipher::new(receive),
            input: Vec::new(),
            plaintext: Vec::new(),
            plain_offset: 0,
            output: Vec::new(),
            output_offset: 0,
            read_closed: false,
        })
    }
}

struct Cipher {
    aead: ChaCha20Poly1305,
    nonce: u64,
}

impl Cipher {
    fn new(key: [u8; 32]) -> Self {
        Self {
            aead: ChaCha20Poly1305::new(&key.into()),
            nonce: 0,
        }
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.nonce == u64::MAX {
            return Err(io::Error::other(
                "cipher exhausted, no more nonces available for current key",
            ));
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_be_bytes());
        self.nonce += 1;
        Ok(nonce)
    }
}

/// An established control channel; plaintext in, Noise records out.
pub(super) struct Conn<T> {
    inner: T,
    send: Cipher,
    receive: Cipher,
    input: Vec<u8>,
    plaintext: Vec<u8>,
    plain_offset: usize,
    output: Vec<u8>,
    output_offset: usize,
    read_closed: bool,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Conn<T> {
    fn decrypt_record(&mut self) -> io::Result<bool> {
        if self.input.len() < HEADER {
            return Ok(false);
        }
        let length = u16::from_be_bytes([self.input[1], self.input[2]]) as usize;
        if HEADER + length > MAX_MESSAGE {
            return Err(io::Error::other(format!(
                "requested read of {} bytes exceeds max allowed Noise frame size",
                HEADER + length
            )));
        }
        if self.input.len() < HEADER + length {
            return Ok(false);
        }
        if self.input[0] != MSG_RECORD {
            return Err(io::Error::other(format!(
                "received message with unexpected type {}, want {MSG_RECORD}",
                self.input[0]
            )));
        }
        if length < 16 {
            return Err(io::Error::other("short Noise record"));
        }
        let nonce = self.receive.next_nonce()?;
        let mut body = self.input[HEADER..HEADER + length - 16].to_vec();
        let tag = Tag::clone_from_slice(&self.input[HEADER + length - 16..HEADER + length]);
        self.receive
            .aead
            .decrypt_in_place_detached(&nonce.into(), &[], &mut body, &tag)
            .map_err(|_| io::Error::other("chacha20poly1305: message authentication failed"))?;
        self.input.drain(..HEADER + length);
        self.plaintext = body;
        self.plain_offset = 0;
        Ok(true)
    }

    fn flush_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.output_offset < self.output.len() {
            let written = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.output[self.output_offset..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output_offset += written;
        }
        self.output.clear();
        self.output_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for Conn<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_offset < this.plaintext.len() {
                let take = buf
                    .remaining()
                    .min(this.plaintext.len() - this.plain_offset);
                buf.put_slice(&this.plaintext[this.plain_offset..this.plain_offset + take]);
                this.plain_offset += take;
                return Poll::Ready(Ok(()));
            }
            if this.decrypt_record()? {
                continue;
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; MAX_MESSAGE];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                this.read_closed = true;
                if !this.input.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                return Poll::Ready(Ok(()));
            }
            this.input.extend_from_slice(read.filled());
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Conn<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.flush_output(cx))?;
        let take = data.len().min(MAX_PLAINTEXT);
        let nonce = this.send.next_nonce()?;
        let mut body = data[..take].to_vec();
        let tag = this
            .send
            .aead
            .encrypt_in_place_detached(&nonce.into(), &[], &mut body)
            .map_err(|_| io::Error::other("sealing failed"))?;
        this.output.push(MSG_RECORD);
        this.output
            .extend_from_slice(&((body.len() + 16) as u16).to_be_bytes());
        this.output.extend_from_slice(&body);
        this.output.extend_from_slice(&tag);
        // 记录已加密，nonce 已消耗；剩余字节在下次写入或 flush 时送出。
        let _ = this.flush_output(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_output(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_output(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    /// Minimal responder mirroring `controlbase.Server`.
    async fn respond(
        control: &Private,
        initiation: &[u8; INITIATION_LEN],
        mut stream: tokio::io::DuplexStream,
    ) -> ([u8; 32], [u8; 32], tokio::io::DuplexStream) {
        let mut state = Symmetric::new();
        let version = u16::from_be_bytes([initiation[0], initiation[1]]);
        state.mix_hash(format!("{PROLOGUE}{version}").as_bytes());
        state.mix_hash(&control.public().0);
        let ephemeral: [u8; 32] = initiation[5..37].try_into().unwrap();
        state.mix_hash(&ephemeral);
        let key = state.mix_dh(control, &ephemeral);
        let machine: [u8; 32] = state
            .decrypt_and_hash(&key, &initiation[37..85])
            .unwrap()
            .try_into()
            .unwrap();
        let key = state.mix_dh(control, &machine);
        state.decrypt_and_hash(&key, &initiation[85..]).unwrap();
        let reply_ephemeral = Private::generate();
        let mut response = [0u8; RESPONSE_LEN];
        response[0] = MSG_RESPONSE;
        response[1..3].copy_from_slice(&((RESPONSE_LEN - HEADER) as u16).to_be_bytes());
        response[3..35].copy_from_slice(&reply_ephemeral.public().0);
        state.mix_hash(&reply_ephemeral.public().0);
        state.mix_dh(&reply_ephemeral, &ephemeral);
        let key = state.mix_dh(&reply_ephemeral, &machine);
        let tag = state.encrypt_and_hash(&key, &[]);
        response[35..].copy_from_slice(&tag);
        stream.write_all(&response).await.unwrap();
        let (first, second) = state.split();
        (first, second, stream)
    }

    #[tokio::test]
    async fn handshake_and_records_round_trip() {
        let control = Private::generate();
        let machine = Private::generate();
        let (initiation, pending) = initiate(&machine, &MachinePublic(control.public()), 142);
        assert_eq!(&initiation[..5], &[0, 142, 1, 0, 96]);
        let (client, server) = duplex(1 << 16);
        let responder = tokio::spawn(async move { respond(&control, &initiation, server).await });
        let mut conn = pending.finish(client).await.unwrap();
        let (client_to_server, server_to_client, mut server) = responder.await.unwrap();
        let payload = vec![7u8; 9000];
        conn.write_all(&payload).await.unwrap();
        conn.flush().await.unwrap();
        // 服务端按 c1 解密客户端记录。
        let mut receiver = Cipher::new(client_to_server);
        let mut received = Vec::new();
        while received.len() < payload.len() {
            let mut header = [0u8; HEADER];
            server.read_exact(&mut header).await.unwrap();
            let length = u16::from_be_bytes([header[1], header[2]]) as usize;
            let mut record = vec![0u8; length];
            server.read_exact(&mut record).await.unwrap();
            let (body, tag) = record.split_at_mut(length - 16);
            let nonce = receiver.next_nonce().unwrap();
            receiver
                .aead
                .decrypt_in_place_detached(&nonce.into(), &[], body, Tag::from_slice(tag))
                .unwrap();
            received.extend_from_slice(body);
        }
        assert_eq!(received, payload);
        let mut sender = Cipher::new(server_to_client);
        let nonce = sender.next_nonce().unwrap();
        let mut body = b"hello".to_vec();
        let tag = sender
            .aead
            .encrypt_in_place_detached(&nonce.into(), &[], &mut body)
            .unwrap();
        let mut record = vec![MSG_RECORD, 0, 21];
        record.extend_from_slice(&body);
        record.extend_from_slice(&tag);
        server.write_all(&record).await.unwrap();
        let mut reply = [0u8; 5];
        conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hello");
    }
}
