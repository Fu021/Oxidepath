use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    task::{Context, Poll, ready},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aes::Aes256;
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ctr::cipher::{KeyIvInit, StreamCipher};
use curve25519_dalek::MontgomeryPoint;
use ml_kem::{
    DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768,
    kem::{Decapsulate, Kem},
};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::buffer;

const X25519_KEY_LEN: usize = 32;
const MLKEM768_SEED_LEN: usize = 64;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const AEAD_TAG_LEN: usize = 16;
const HEADER_LEN: usize = 5;
const MAX_CHUNK_LEN: usize = 8192;
const MAX_NONCE: [u8; 12] = [0xff; 12];

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type PaddingSpec = [i32; 3];
type PaddingLists = (Vec<PaddingSpec>, Vec<PaddingSpec>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum XorMode {
    Native = 0,
    XorPub = 1,
    Random = 2,
}

enum ClientKey {
    X25519([u8; X25519_KEY_LEN]),
    MlKem768(Box<EncapsulationKey768>),
}

enum ServerKey {
    X25519([u8; X25519_KEY_LEN]),
    MlKem768(Box<DecapsulationKey768>),
}

#[derive(Default)]
struct ClientCache {
    expire: Option<Instant>,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

pub(crate) struct ClientInstance {
    nfs_pkeys: Vec<ClientKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: XorMode,
    seconds: u32,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    cache: RwLock<ClientCache>,
}

struct ServerSession {
    pfs_key: [u8; 64],
    nfs_keys: Mutex<HashSet<[u8; 32]>>,
}

struct ServerState {
    lasts: HashMap<i64, [u8; 16]>,
    tickets: VecDeque<[u8; 16]>,
    sessions: HashMap<[u8; 16], Arc<ServerSession>>,
}

pub(crate) struct ServerInstance {
    nfs_skeys: Vec<ServerKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: XorMode,
    seconds_from: i64,
    seconds_to: i64,
    padding_lens: Vec<[i32; 3]>,
    padding_gaps: Vec<[i32; 3]>,
    state: Arc<RwLock<ServerState>>,
    cleanup: Option<tokio::task::AbortHandle>,
}

impl Drop for ServerInstance {
    fn drop(&mut self) {
        if let Some(handle) = self.cleanup.take() {
            handle.abort();
        }
    }
}

impl ClientInstance {
    pub(crate) fn parse(encryption: &str) -> io::Result<Option<Arc<Self>>> {
        if matches!(encryption, "" | "none") {
            return Ok(None);
        }
        let invalid_value = || invalid(format!("invalid vless encryption value: {encryption}"));
        let parts: Vec<&str> = encryption.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(invalid_value());
        }
        let xor_mode = match parts[1] {
            "native" => XorMode::Native,
            "xorpub" => XorMode::XorPub,
            "random" => XorMode::Random,
            _ => return Err(invalid_value()),
        };
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            _ => return Err(invalid_value()),
        };
        let mut nfs_pkeys = Vec::new();
        let mut nfs_pkeys_bytes = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_length = 0usize;
        let mut paddings = Vec::new();
        for part in &parts[3..] {
            if part.len() < 20 {
                paddings.push(*part);
                continue;
            }
            let decoded = crate::go_base64::RAW_URL
                .decode(part.as_bytes())
                .map_err(|_| invalid_value())?;
            match decoded.len() {
                X25519_KEY_LEN => {
                    let key: [u8; X25519_KEY_LEN] = decoded.as_slice().try_into().unwrap();
                    nfs_pkeys.push(ClientKey::X25519(key));
                    relays_length += X25519_KEY_LEN + 32;
                }
                MLKEM768_EK_LEN => {
                    let key_bytes: [u8; MLKEM768_EK_LEN] = decoded.as_slice().try_into().unwrap();
                    let ek = EncapsulationKey768::new(&key_bytes.into())
                        .map_err(|_| invalid("invalid ML-KEM-768 encapsulation key"))?;
                    nfs_pkeys.push(ClientKey::MlKem768(Box::new(ek)));
                    relays_length += MLKEM768_CT_LEN + 32;
                }
                _ => return Err(invalid_value()),
            }
            hash32s.push(*blake3::hash(&decoded).as_bytes());
            nfs_pkeys_bytes.push(decoded);
        }
        if nfs_pkeys.is_empty() {
            return Err(invalid("empty nfsPKeysBytes"));
        }
        relays_length -= 32;
        let padding = paddings.join(".");
        let (padding_lens, padding_gaps) = parse_padding(&padding)?;
        Ok(Some(Arc::new(Self {
            nfs_pkeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding_lens,
            padding_gaps,
            cache: RwLock::new(ClientCache::default()),
        })))
    }

    pub(crate) async fn handshake<Io: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        mut conn: Io,
    ) -> io::Result<EncryptedStream<Io>> {
        let use_aes = has_aes_gcm_hardware();
        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_exchange_len = 18 + MLKEM768_EK_LEN + X25519_KEY_LEN + AEAD_TAG_LEN;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);

        let mut client_hello = vec![0u8; iv_and_relays_len + pfs_exchange_len + padding_len];
        let mut iv = [0u8; 16];
        rand::fill(&mut iv[..]);
        client_hello[..16].copy_from_slice(&iv);

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.nfs_pkeys.iter().enumerate() {
            let index = match key {
                ClientKey::X25519(server_pub) => {
                    let ephemeral = random_x25519_private();
                    let ephemeral_pub = x25519_public(ephemeral);
                    client_hello[offset..offset + X25519_KEY_LEN].copy_from_slice(&ephemeral_pub);
                    nfs_key = x25519_ecdh(ephemeral, *server_pub)?;
                    X25519_KEY_LEN
                }
                ClientKey::MlKem768(ek) => {
                    let mut m = [0u8; 32];
                    rand::fill(&mut m[..]);
                    let (ct, ss) = ek.encapsulate_deterministic(&m.into());
                    client_hello[offset..offset + MLKEM768_CT_LEN].copy_from_slice(ct.as_slice());
                    nfs_key.copy_from_slice(ss.as_slice());
                    MLKEM768_CT_LEN
                }
            };
            if self.xor_mode != XorMode::Native {
                new_ctr(&self.nfs_pkeys_bytes[j], &iv)
                    .apply_keystream(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut client_hello[offset..offset + 32]);
            }
            if j + 1 == self.nfs_pkeys.len() {
                break;
            }
            let mut next_ctr = new_ctr(&nfs_key, &iv);
            let mut next_hash = self.hash32s[j + 1];
            next_ctr.apply_keystream(&mut next_hash);
            client_hello[offset + index..offset + index + 32].copy_from_slice(&next_hash);
            last_ctr = Some(next_ctr);
            offset += index + 32;
        }

        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        if self.seconds > 0 {
            let cached = {
                let guard = self.cache.read().unwrap();
                guard
                    .expire
                    .is_some_and(|expire| Instant::now() < expire)
                    .then(|| (guard.pfs_key.clone(), guard.ticket))
            };
            if let Some((pfs_key, ticket)) = cached {
                let mut united_key = Vec::with_capacity(pfs_key.len() + nfs_key.len());
                united_key.extend_from_slice(&pfs_key);
                united_key.extend_from_slice(&nfs_key);

                let enc_len = nfs_aead.seal_next(&encode_len(32), &[])?;
                let enc_ticket = nfs_aead.seal_next(&ticket, &[])?;
                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&client_hello[..iv_and_relays_len]);
                pre_write.extend_from_slice(&enc_len);
                pre_write.extend_from_slice(&enc_ticket);

                let write_aead = AeadState::new(&enc_ticket, &united_key, use_aes);
                let inner = if self.xor_mode == XorMode::Random {
                    let out_ctr = new_ctr(&united_key, &iv);
                    InnerStream::Xor(Box::new(XorStream::new(
                        conn,
                        out_ctr,
                        None,
                        pre_write.len(),
                        16,
                    )))
                } else {
                    InnerStream::Plain(conn)
                };
                return Ok(EncryptedStream::new(
                    inner,
                    use_aes,
                    united_key,
                    Some(pre_write),
                    write_aead,
                    None,
                    0,
                    Some((Arc::clone(self), pfs_key)),
                ));
            }
        }

        // 1-RTT handshake
        let enc_pfs_len = nfs_aead.seal_next(&encode_len(pfs_exchange_len - 18), &[])?;
        let mut mlkem_seed = [0u8; MLKEM768_SEED_LEN];
        rand::fill(&mut mlkem_seed[..]);
        let mlkem_dk = <MlKem768 as Kem>::DecapsulationKey::from_seed(mlkem_seed.into());
        let x25519_sk = random_x25519_private();
        let mut pfs_public_key = Vec::with_capacity(MLKEM768_EK_LEN + X25519_KEY_LEN);
        pfs_public_key.extend_from_slice(mlkem_dk.encapsulation_key().to_bytes().as_slice());
        pfs_public_key.extend_from_slice(&x25519_public(x25519_sk));
        let enc_pfs_pk = nfs_aead.seal_next(&pfs_public_key, &[])?;

        let pfs_start = iv_and_relays_len;
        client_hello[pfs_start..pfs_start + 18].copy_from_slice(&enc_pfs_len);
        client_hello[pfs_start + 18..pfs_start + pfs_exchange_len].copy_from_slice(&enc_pfs_pk);

        let pad_start = pfs_start + pfs_exchange_len;
        let enc_pad_len = nfs_aead.seal_next(&encode_len(padding_len - 18), &[])?;
        let pad_plain_len = padding_len - 18 - AEAD_TAG_LEN;
        let enc_pad = nfs_aead.seal_next(&vec![0u8; pad_plain_len], &[])?;
        client_hello[pad_start..pad_start + 18].copy_from_slice(&enc_pad_len);
        client_hello[pad_start + 18..pad_start + padding_len].copy_from_slice(&enc_pad);

        padding_lens[0] += iv_and_relays_len + pfs_exchange_len;
        let mut cursor = 0usize;
        for (idx, chunk_len) in padding_lens.into_iter().enumerate() {
            if chunk_len > 0 {
                conn.write_all(&client_hello[cursor..cursor + chunk_len])
                    .await?;
                conn.flush().await?;
                cursor += chunk_len;
            }
            if let Some(gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }

        let mut encrypted_peer_pfs = vec![0u8; MLKEM768_CT_LEN + X25519_KEY_LEN + AEAD_TAG_LEN];
        conn.read_exact(&mut encrypted_peer_pfs).await?;
        let peer_pfs = nfs_aead.open_with_nonce(MAX_NONCE, &encrypted_peer_pfs, &[])?;
        let ct: [u8; MLKEM768_CT_LEN] = peer_pfs[..MLKEM768_CT_LEN].try_into().unwrap();
        let mlkem_ss = mlkem_dk.decapsulate(&ct.into());
        let peer_x25519_pk: [u8; X25519_KEY_LEN] = peer_pfs
            [MLKEM768_CT_LEN..MLKEM768_CT_LEN + X25519_KEY_LEN]
            .try_into()
            .unwrap();
        let x25519_ss = x25519_ecdh(x25519_sk, peer_x25519_pk)?;

        let mut pfs_key = vec![0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_slice());
        pfs_key[32..].copy_from_slice(&x25519_ss);

        let mut united_key = Vec::with_capacity(64 + 32);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let write_aead = AeadState::new(&pfs_public_key, &united_key, use_aes);
        let mut read_aead = AeadState::new(&peer_pfs, &united_key, use_aes);

        let mut encrypted_ticket = [0u8; 32];
        conn.read_exact(&mut encrypted_ticket).await?;
        let ticket_plain = read_aead.open_next(&encrypted_ticket, &[])?;
        let ticket: [u8; 16] = ticket_plain
            .as_slice()
            .try_into()
            .map_err(|_| invalid("invalid VLESS ticket length"))?;
        let ticket_seconds = decode_len(&ticket[..2]);
        if self.seconds > 0 && ticket_seconds > 0 {
            let mut guard = self.cache.write().unwrap();
            guard.expire = Some(Instant::now() + Duration::from_secs(ticket_seconds as u64));
            guard.pfs_key = pfs_key;
            guard.ticket = ticket;
        }

        let mut encrypted_pad_len = [0u8; 18];
        conn.read_exact(&mut encrypted_pad_len).await?;
        let pad_len_plain = read_aead.open_next(&encrypted_pad_len, &[])?;
        let peer_padding_len = decode_len(&pad_len_plain);

        let inner = if self.xor_mode == XorMode::Random {
            let out_ctr = new_ctr(&united_key, &iv);
            let in_ctr = new_ctr(&united_key, &ticket);
            InnerStream::Xor(Box::new(XorStream::new(
                conn,
                out_ctr,
                Some(in_ctr),
                0,
                peer_padding_len,
            )))
        } else {
            InnerStream::Plain(conn)
        };

        Ok(EncryptedStream::new(
            inner,
            use_aes,
            united_key,
            None,
            write_aead,
            Some(read_aead),
            peer_padding_len,
            None,
        ))
    }

    fn invalidate_ticket(&self, united_key: &[u8]) {
        let mut guard = self.cache.write().unwrap();
        if !guard.pfs_key.is_empty() && united_key.starts_with(&guard.pfs_key) {
            guard.expire = Some(Instant::now());
        }
    }
}

impl ServerInstance {
    pub(crate) fn parse(decryption: &str) -> io::Result<Option<Arc<Self>>> {
        if matches!(decryption, "" | "none") {
            return Ok(None);
        }
        let invalid_value = || invalid(format!("invalid vless decryption value: {decryption}"));
        let parts: Vec<&str> = decryption.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(invalid_value());
        }
        let xor_mode = match parts[1] {
            "native" => XorMode::Native,
            "xorpub" => XorMode::XorPub,
            "random" => XorMode::Random,
            _ => return Err(invalid_value()),
        };
        let time_spec = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let (seconds_from, seconds_to) = match time_spec.split_once('-') {
            Some((from, to)) => (
                go_atoi(from).ok_or_else(invalid_value)?,
                go_atoi(to).ok_or_else(invalid_value)?,
            ),
            None => (go_atoi(time_spec).ok_or_else(invalid_value)?, 0),
        };
        let mut nfs_skeys = Vec::new();
        let mut nfs_pkeys_bytes = Vec::new();
        let mut hash32s = Vec::new();
        let mut relays_length = 0usize;
        let mut paddings = Vec::new();
        for part in &parts[3..] {
            if part.len() < 20 {
                paddings.push(*part);
                continue;
            }
            let decoded = crate::go_base64::RAW_URL
                .decode(part.as_bytes())
                .map_err(|_| invalid_value())?;
            let pub_bytes = match decoded.len() {
                X25519_KEY_LEN => {
                    let priv_key: [u8; X25519_KEY_LEN] = decoded.as_slice().try_into().unwrap();
                    let pub_key = x25519_public(priv_key);
                    nfs_skeys.push(ServerKey::X25519(priv_key));
                    relays_length += X25519_KEY_LEN + 32;
                    pub_key.to_vec()
                }
                MLKEM768_SEED_LEN => {
                    let seed: [u8; MLKEM768_SEED_LEN] = decoded.as_slice().try_into().unwrap();
                    let dk = <MlKem768 as Kem>::DecapsulationKey::from_seed(seed.into());
                    let ek_bytes = dk.encapsulation_key().to_bytes().as_slice().to_vec();
                    nfs_skeys.push(ServerKey::MlKem768(Box::new(dk)));
                    relays_length += MLKEM768_CT_LEN + 32;
                    ek_bytes
                }
                _ => return Err(invalid_value()),
            };
            hash32s.push(*blake3::hash(&pub_bytes).as_bytes());
            nfs_pkeys_bytes.push(pub_bytes);
        }
        if nfs_skeys.is_empty() {
            return Err(invalid("empty nfsSKeysBytes"));
        }
        relays_length -= 32;
        let padding = paddings.join(".");
        let (padding_lens, padding_gaps) = parse_padding(&padding)?;
        let state = Arc::new(RwLock::new(ServerState {
            lasts: HashMap::new(),
            tickets: VecDeque::new(),
            sessions: HashMap::new(),
        }));
        let cleanup = if (seconds_from > 0 || seconds_to > 0)
            && tokio::runtime::Handle::try_current().is_ok()
        {
            let state = Arc::clone(&state);
            Some(
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(60));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let minute = unix_seconds() / 60;
                        let mut guard = state.write().unwrap();
                        let last = guard.lasts.remove(&minute);
                        guard.lasts.remove(&(minute - 1));
                        if let Some(last_ticket) = last {
                            while let Some(ticket) = guard.tickets.pop_front() {
                                guard.sessions.remove(&ticket);
                                if ticket == last_ticket {
                                    break;
                                }
                            }
                        }
                    }
                })
                .abort_handle(),
            )
        } else {
            None
        };
        Ok(Some(Arc::new(Self {
            nfs_skeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding_lens,
            padding_gaps,
            state,
            cleanup,
        })))
    }

    pub(crate) async fn handshake<Io: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        mut conn: Io,
    ) -> io::Result<EncryptedStream<Io>> {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;

        let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.nfs_skeys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut iv_and_relays[offset..offset + 32]);
            }
            let index = match key {
                ServerKey::X25519(_) => X25519_KEY_LEN,
                ServerKey::MlKem768(_) => MLKEM768_CT_LEN,
            };
            if self.xor_mode != XorMode::Native {
                new_ctr(&self.nfs_pkeys_bytes[j], &iv)
                    .apply_keystream(&mut iv_and_relays[offset..offset + index]);
            }
            match key {
                ServerKey::X25519(priv_key) => {
                    let peer_pub: [u8; X25519_KEY_LEN] =
                        iv_and_relays[offset..offset + index].try_into().unwrap();
                    if peer_pub[31] > 127 {
                        return Err(invalid(
                            "the highest bit of the last byte of the peer-sent X25519 public key is not 0",
                        ));
                    }
                    nfs_key = x25519_ecdh(*priv_key, peer_pub)?;
                }
                ServerKey::MlKem768(dk) => {
                    let ct: [u8; MLKEM768_CT_LEN] =
                        iv_and_relays[offset..offset + index].try_into().unwrap();
                    let ss = dk.decapsulate(&ct.into());
                    nfs_key.copy_from_slice(ss.as_slice());
                }
            }
            if j + 1 == self.nfs_skeys.len() {
                break;
            }
            offset += index;
            let mut next_ctr = new_ctr(&nfs_key, &iv);
            next_ctr.apply_keystream(&mut iv_and_relays[offset..offset + 32]);
            if iv_and_relays[offset..offset + 32] != self.hash32s[j + 1] {
                return Err(invalid("unexpected hash32"));
            }
            last_ctr = Some(next_ctr);
            offset += 32;
        }

        let mut encrypted_length = [0u8; 18];
        conn.read_exact(&mut encrypted_length).await?;
        let mut use_aes = true;
        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
        let decrypted_length = match nfs_aead.open_next(&encrypted_length, &[]) {
            Ok(plain) => plain,
            Err(_) => {
                use_aes = false;
                nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
                nfs_aead.open_next(&encrypted_length, &[])?
            }
        };
        let length = decode_len(&decrypted_length);

        if length == 32 {
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(invalid("0-RTT is not allowed"));
            }
            let mut encrypted_ticket = [0u8; 32];
            conn.read_exact(&mut encrypted_ticket).await?;
            let ticket_plain = nfs_aead.open_next(&encrypted_ticket, &[])?;
            let ticket: [u8; 16] = ticket_plain
                .as_slice()
                .try_into()
                .map_err(|_| invalid("invalid VLESS ticket length"))?;
            let session = {
                let guard = self.state.read().unwrap();
                guard.sessions.get(&ticket).cloned()
            };
            let Some(session) = session else {
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noises = vec![0u8; noise_len];
                loop {
                    rand::fill(&mut noises[..]);
                    if decode_header(&noises[..HEADER_LEN]).is_err() {
                        break;
                    }
                }
                let _ = conn.write_all(&noises).await;
                let _ = conn.flush().await;
                return Err(invalid("expired ticket"));
            };
            if !session.nfs_keys.lock().unwrap().insert(nfs_key) {
                return Err(invalid("replay detected"));
            }
            let mut united_key = Vec::with_capacity(64 + 32);
            united_key.extend_from_slice(&session.pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let mut server_random = [0u8; 16];
            rand::fill(&mut server_random[..]);
            let write_aead = AeadState::new(&server_random, &united_key, use_aes);
            let read_aead = AeadState::new(&encrypted_ticket, &united_key, use_aes);
            let inner = if self.xor_mode == XorMode::Random {
                let out_ctr = new_ctr(&united_key, &server_random);
                let in_ctr = new_ctr(&united_key, &iv);
                InnerStream::Xor(Box::new(XorStream::new(conn, out_ctr, Some(in_ctr), 16, 0)))
            } else {
                InnerStream::Plain(conn)
            };
            return Ok(EncryptedStream::new(
                inner,
                use_aes,
                united_key,
                Some(server_random.to_vec()),
                write_aead,
                Some(read_aead),
                0,
                None,
            ));
        }

        if length < MLKEM768_EK_LEN + X25519_KEY_LEN + AEAD_TAG_LEN {
            return Err(invalid("too short length"));
        }
        let mut encrypted_pfs_pk = vec![0u8; length];
        conn.read_exact(&mut encrypted_pfs_pk).await?;
        let peer_pfs_pk = nfs_aead.open_next(&encrypted_pfs_pk, &[])?;

        let ek_bytes: [u8; MLKEM768_EK_LEN] = peer_pfs_pk[..MLKEM768_EK_LEN].try_into().unwrap();
        let peer_ek = EncapsulationKey768::new(&ek_bytes.into())
            .map_err(|_| invalid("invalid client ML-KEM-768 encapsulation key"))?;
        let mut m = [0u8; 32];
        rand::fill(&mut m[..]);
        let (mlkem_ct, mlkem_ss) = peer_ek.encapsulate_deterministic(&m.into());

        let peer_x25519_pk: [u8; X25519_KEY_LEN] = peer_pfs_pk
            [MLKEM768_EK_LEN..MLKEM768_EK_LEN + X25519_KEY_LEN]
            .try_into()
            .unwrap();
        let server_x25519_sk = random_x25519_private();
        let server_x25519_pk = x25519_public(server_x25519_sk);
        let x25519_ss = x25519_ecdh(server_x25519_sk, peer_x25519_pk)?;

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_slice());
        pfs_key[32..].copy_from_slice(&x25519_ss);

        let mut server_pfs_pub = Vec::with_capacity(MLKEM768_CT_LEN + X25519_KEY_LEN);
        server_pfs_pub.extend_from_slice(mlkem_ct.as_slice());
        server_pfs_pub.extend_from_slice(&server_x25519_pk);

        let mut united_key = Vec::with_capacity(64 + 32);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let mut write_aead = AeadState::new(&server_pfs_pub, &united_key, use_aes);
        let read_aead = AeadState::new(
            &peer_pfs_pk[..MLKEM768_EK_LEN + X25519_KEY_LEN],
            &united_key,
            use_aes,
        );

        let mut ticket = [0u8; 16];
        rand::fill(&mut ticket[..]);
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        ticket[..2].copy_from_slice(&encode_len(seconds.max(0) as usize));
        if seconds > 0 {
            let expire_minute = (unix_seconds() + self.seconds_from.max(self.seconds_to)) / 60 + 2;
            let mut guard = self.state.write().unwrap();
            guard.lasts.insert(expire_minute, ticket);
            guard.tickets.push_back(ticket);
            guard.sessions.insert(
                ticket,
                Arc::new(ServerSession {
                    pfs_key,
                    nfs_keys: Mutex::new(HashSet::new()),
                }),
            );
        }

        let pfs_exchange_len = MLKEM768_CT_LEN + X25519_KEY_LEN + AEAD_TAG_LEN;
        let ticket_len = 32usize;
        let (padding_len, mut padding_lens, padding_gaps) =
            create_padding(&self.padding_lens, &self.padding_gaps);
        let mut server_hello = vec![0u8; pfs_exchange_len + ticket_len + padding_len];
        let enc_server_pfs = nfs_aead.seal_with_nonce(MAX_NONCE, &server_pfs_pub, &[])?;
        let enc_ticket = write_aead.seal_next(&ticket, &[])?;
        let enc_pad_len = write_aead.seal_next(&encode_len(padding_len - 18), &[])?;
        let pad_plain_len = padding_len - 18 - AEAD_TAG_LEN;
        let enc_pad = write_aead.seal_next(&vec![0u8; pad_plain_len], &[])?;

        server_hello[..pfs_exchange_len].copy_from_slice(&enc_server_pfs);
        server_hello[pfs_exchange_len..pfs_exchange_len + ticket_len].copy_from_slice(&enc_ticket);
        let pad_start = pfs_exchange_len + ticket_len;
        server_hello[pad_start..pad_start + 18].copy_from_slice(&enc_pad_len);
        server_hello[pad_start + 18..pad_start + padding_len].copy_from_slice(&enc_pad);

        padding_lens[0] += pfs_exchange_len + ticket_len;
        let mut cursor = 0usize;
        for (idx, chunk_len) in padding_lens.into_iter().enumerate() {
            if chunk_len > 0 {
                conn.write_all(&server_hello[cursor..cursor + chunk_len])
                    .await?;
                conn.flush().await?;
                cursor += chunk_len;
            }
            if let Some(gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }

        // Read client's 1-RTT padding
        conn.read_exact(&mut encrypted_length).await?;
        let client_pad_len_plain = nfs_aead.open_next(&encrypted_length, &[])?;
        let client_pad_len = decode_len(&client_pad_len_plain);
        let mut client_padding = vec![0u8; client_pad_len];
        conn.read_exact(&mut client_padding).await?;
        let _ = nfs_aead.open_next(&client_padding, &[])?;

        let inner = if self.xor_mode == XorMode::Random {
            let out_ctr = new_ctr(&united_key, &ticket);
            let in_ctr = new_ctr(&united_key, &iv);
            InnerStream::Xor(Box::new(XorStream::new(conn, out_ctr, Some(in_ctr), 0, 0)))
        } else {
            InnerStream::Plain(conn)
        };

        Ok(EncryptedStream::new(
            inner,
            use_aes,
            united_key,
            None,
            write_aead,
            Some(read_aead),
            0,
            None,
        ))
    }
}

pub(crate) struct XorStream<Io> {
    inner: Io,
    out_ctr: Aes256Ctr,
    in_ctr: Option<Aes256Ctr>,
    out_skip: usize,
    out_header: [u8; HEADER_LEN],
    out_header_len: usize,
    in_skip: usize,
    in_header: [u8; HEADER_LEN],
    in_header_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<Io> XorStream<Io> {
    fn new(
        inner: Io,
        out_ctr: Aes256Ctr,
        in_ctr: Option<Aes256Ctr>,
        out_skip: usize,
        in_skip: usize,
    ) -> Self {
        Self {
            inner,
            out_ctr,
            in_ctr,
            out_skip,
            out_header: [0; HEADER_LEN],
            out_header_len: 0,
            in_skip,
            in_header: [0; HEADER_LEN],
            in_header_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    fn set_in_ctr(&mut self, ctr: Aes256Ctr) {
        self.in_ctr = Some(ctr);
    }

    fn mask_outgoing(&mut self, data: &mut [u8]) {
        let mut p = data;
        while !p.is_empty() {
            if p.len() <= self.out_skip {
                self.out_skip -= p.len();
                break;
            }
            p = &mut p[self.out_skip..];
            self.out_skip = 0;
            let need = HEADER_LEN - self.out_header_len;
            if p.len() < need {
                self.out_header[self.out_header_len..self.out_header_len + p.len()]
                    .copy_from_slice(p);
                self.out_header_len += p.len();
                self.out_ctr.apply_keystream(p);
                break;
            }
            self.out_header[self.out_header_len..HEADER_LEN].copy_from_slice(&p[..need]);
            self.out_skip = decode_header(&self.out_header).unwrap_or(0);
            self.out_header_len = 0;
            self.out_ctr.apply_keystream(&mut p[..need]);
            p = &mut p[need..];
        }
    }

    fn unmask_incoming(&mut self, data: &mut [u8]) {
        let mut p = data;
        while !p.is_empty() {
            if p.len() <= self.in_skip {
                self.in_skip -= p.len();
                break;
            }
            p = &mut p[self.in_skip..];
            self.in_skip = 0;
            let Some(ctr) = self.in_ctr.as_mut() else {
                break;
            };
            let need = HEADER_LEN - self.in_header_len;
            if p.len() < need {
                ctr.apply_keystream(p);
                self.in_header[self.in_header_len..self.in_header_len + p.len()].copy_from_slice(p);
                self.in_header_len += p.len();
                break;
            }
            ctr.apply_keystream(&mut p[..need]);
            self.in_header[self.in_header_len..HEADER_LEN].copy_from_slice(&p[..need]);
            self.in_skip = decode_header(&self.in_header).unwrap_or(0);
            self.in_header_len = 0;
            p = &mut p[need..];
        }
    }

    fn poll_flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        Io: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for XorStream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let filled = buf.filled_mut();
        if filled.len() > before {
            this.unmask_incoming(&mut filled[before..]);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for XorStream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.poll_flush_buf(cx))?;
        this.write_buf.extend_from_slice(buf);
        let mut temp = std::mem::take(&mut this.write_buf);
        this.mask_outgoing(&mut temp);
        this.write_buf = temp;
        this.write_pos = 0;
        if let Poll::Ready(Err(err)) = this.poll_flush_buf(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) enum InnerStream<Io> {
    Plain(Io),
    Xor(Box<XorStream<Io>>),
}

impl<Io: AsyncRead + Unpin> AsyncRead for InnerStream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            InnerStream::Plain(io) => Pin::new(io).poll_read(cx, buf),
            InnerStream::Xor(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for InnerStream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            InnerStream::Plain(io) => Pin::new(io).poll_write(cx, buf),
            InnerStream::Xor(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            InnerStream::Plain(io) => Pin::new(io).poll_flush(cx),
            InnerStream::Xor(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            InnerStream::Plain(io) => Pin::new(io).poll_shutdown(cx),
            InnerStream::Xor(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}

enum ReadPhase {
    ServerRandom {
        buf: [u8; 16],
        read: usize,
    },
    PeerPadding {
        buf: Vec<u8>,
        read: usize,
    },
    Header {
        buf: [u8; HEADER_LEN],
        read: usize,
    },
    Body {
        header: [u8; HEADER_LEN],
        buf: Vec<u8>,
        read: usize,
    },
}

pub(crate) struct EncryptedStream<Io> {
    inner: InnerStream<Io>,
    use_aes: bool,
    united_key: Vec<u8>,
    pre_write: Option<Vec<u8>>,
    write_aead: AeadState,
    read_aead: Option<AeadState>,
    client_0rtt: Option<(Arc<ClientInstance>, Vec<u8>)>,
    read_phase: ReadPhase,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<Io> EncryptedStream<Io> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        inner: InnerStream<Io>,
        use_aes: bool,
        united_key: Vec<u8>,
        pre_write: Option<Vec<u8>>,
        write_aead: AeadState,
        read_aead: Option<AeadState>,
        peer_padding_len: usize,
        client_0rtt: Option<(Arc<ClientInstance>, Vec<u8>)>,
    ) -> Self {
        let read_phase = if read_aead.is_none() {
            ReadPhase::ServerRandom {
                buf: [0; 16],
                read: 0,
            }
        } else if peer_padding_len > 0 {
            ReadPhase::PeerPadding {
                buf: vec![0; peer_padding_len],
                read: 0,
            }
        } else {
            ReadPhase::Header {
                buf: [0; HEADER_LEN],
                read: 0,
            }
        };
        Self {
            inner,
            use_aes,
            united_key,
            pre_write,
            write_aead,
            read_aead,
            client_0rtt,
            read_phase,
            plain_buf: Vec::new(),
            plain_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    pub(crate) fn inner_mut(&mut self) -> &mut InnerStream<Io> {
        &mut self.inner
    }

    pub(crate) fn take_pending_plain(&mut self, output: &mut ReadBuf<'_>) -> usize {
        if self.plain_pos >= self.plain_buf.len() {
            return 0;
        }
        let available = self.plain_buf.len() - self.plain_pos;
        let count = available.min(output.remaining());
        output.put_slice(&self.plain_buf[self.plain_pos..self.plain_pos + count]);
        self.plain_pos += count;
        if self.plain_pos == self.plain_buf.len() {
            self.plain_buf.clear();
            self.plain_pos = 0;
        }
        count
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        Io: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for EncryptedStream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.take_pending_plain(output) > 0 {
                return Poll::Ready(Ok(()));
            }
            match &mut this.read_phase {
                ReadPhase::ServerRandom { buf, read } => {
                    while *read < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*read..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *read += n;
                    }
                    let server_random = *buf;
                    this.read_aead = Some(AeadState::new(
                        &server_random,
                        &this.united_key,
                        this.use_aes,
                    ));
                    if let InnerStream::Xor(xor) = &mut this.inner {
                        xor.set_in_ctr(new_ctr(&this.united_key, &server_random));
                    }
                    this.read_phase = ReadPhase::Header {
                        buf: [0; HEADER_LEN],
                        read: 0,
                    };
                }
                ReadPhase::PeerPadding { buf, read } => {
                    while *read < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*read..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *read += n;
                    }
                    let read_aead = this.read_aead.as_mut().unwrap();
                    read_aead.open_next(buf, &[])?;
                    this.read_phase = ReadPhase::Header {
                        buf: [0; HEADER_LEN],
                        read: 0,
                    };
                }
                ReadPhase::Header { buf, read } => {
                    while *read < HEADER_LEN {
                        let mut rb = ReadBuf::new(&mut buf[*read..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(if *read == 0 {
                                Ok(())
                            } else {
                                Err(io::ErrorKind::UnexpectedEof.into())
                            });
                        }
                        *read += n;
                    }
                    let header = *buf;
                    let length = match decode_header(&header) {
                        Ok(len) => len,
                        Err(err) => {
                            if let Some((client, _)) = this.client_0rtt.take() {
                                client.invalidate_ticket(&this.united_key);
                                return Poll::Ready(Err(invalid("new handshake needed")));
                            }
                            return Poll::Ready(Err(err));
                        }
                    };
                    this.client_0rtt = None;
                    this.read_phase = ReadPhase::Body {
                        header,
                        buf: vec![0u8; length],
                        read: 0,
                    };
                }
                ReadPhase::Body { header, buf, read } => {
                    while *read < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*read..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        *read += n;
                    }
                    let header_bytes = *header;
                    let read_aead = this.read_aead.as_mut().unwrap();
                    let next_aead = if read_aead.nonce == MAX_NONCE {
                        let mut ctx = Vec::with_capacity(HEADER_LEN + buf.len());
                        ctx.extend_from_slice(&header_bytes);
                        ctx.extend_from_slice(buf);
                        Some(AeadState::new(&ctx, &this.united_key, this.use_aes))
                    } else {
                        None
                    };
                    let plain = read_aead.open_next(buf, &header_bytes)?;
                    if let Some(new_aead) = next_aead {
                        this.read_aead = Some(new_aead);
                    }
                    this.plain_buf = plain;
                    this.plain_pos = 0;
                    this.read_phase = ReadPhase::Header {
                        buf: [0; HEADER_LEN],
                        read: 0,
                    };
                }
            }
        }
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for EncryptedStream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.poll_flush_write_buf(cx))?;
        let chunk = &input[..input.len().min(MAX_CHUNK_LEN)];
        let header = encode_header(chunk.len() + AEAD_TAG_LEN);
        let at_max = this.write_aead.nonce == MAX_NONCE;
        let sealed = this.write_aead.seal_next(chunk, &header)?;

        let mut frame = Vec::with_capacity(HEADER_LEN + sealed.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&sealed);
        if at_max {
            this.write_aead = AeadState::new(&frame, &this.united_key, this.use_aes);
        }

        if let Some(pre) = this.pre_write.take() {
            this.write_buf.reserve(pre.len() + frame.len());
            this.write_buf.extend_from_slice(&pre);
            this.write_buf.extend_from_slice(&frame);
        } else {
            this.write_buf = frame;
        }
        this.write_pos = 0;
        if let Poll::Ready(Err(err)) = this.poll_flush_write_buf(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_write_buf(cx))?;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        buffer::close_whole();
        Poll::Ready(Ok(()))
    }
}

struct AeadState {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let derived = blake3_derive_key_bytes(ctx, key);
        let algo = if use_aes {
            &AES_256_GCM
        } else {
            &CHACHA20_POLY1305
        };
        let unbound = UnboundKey::new(algo, &derived).expect("32-byte AEAD key");
        Self {
            key: LessSafeKey::new(unbound),
            nonce: [0; 12],
        }
    }

    fn seal_next(&mut self, plaintext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        increase_nonce(&mut self.nonce);
        self.seal_with_nonce(self.nonce, plaintext, aad)
    }

    fn seal_with_nonce(
        &self,
        nonce: [u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut out,
            )
            .map_err(|_| invalid("VLESS AEAD seal failed"))?;
        Ok(out)
    }

    fn open_next(&mut self, ciphertext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        increase_nonce(&mut self.nonce);
        self.open_with_nonce(self.nonce, ciphertext, aad)
    }

    fn open_with_nonce(
        &self,
        nonce: [u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        let plain_len = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| invalid("VLESS AEAD open failed"))?
            .len();
        buf.truncate(plain_len);
        Ok(buf)
    }
}

fn increase_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn new_ctr(key: &[u8], iv: &[u8; 16]) -> Aes256Ctr {
    let k = blake3_derive_key_bytes(b"VLESS", key);
    Aes256Ctr::new((&k).into(), iv.into())
}

fn encode_len(len: usize) -> [u8; 2] {
    [(len >> 8) as u8, len as u8]
}

fn decode_len(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 8) | (bytes[1] as usize)
}

fn encode_header(len: usize) -> [u8; HEADER_LEN] {
    [23, 3, 3, (len >> 8) as u8, len as u8]
}

fn decode_header(header: &[u8]) -> io::Result<usize> {
    let mut len = ((header[3] as usize) << 8) | (header[4] as usize);
    if header[0] != 23 || header[1] != 3 || header[2] != 3 {
        len = 0;
    }
    if !(17..=17000).contains(&len) {
        return Err(invalid("invalid header"));
    }
    Ok(len)
}

fn parse_padding(padding: &str) -> io::Result<PaddingLists> {
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    if padding.is_empty() {
        return Ok((lens, gaps));
    }
    let mut max_len: i64 = 0;
    for (i, segment) in padding.split('.').enumerate() {
        let parts: Vec<&str> = segment.split('-').collect();
        if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
            return Err(invalid(format!(
                "invalid padding length/gap parameter: {segment}"
            )));
        }
        let y0 = go_atoi(parts[0]).ok_or_else(|| invalid("invalid padding integer"))? as i32;
        let y1 = go_atoi(parts[1]).ok_or_else(|| invalid("invalid padding integer"))? as i32;
        let y2 = go_atoi(parts[2]).ok_or_else(|| invalid("invalid padding integer"))? as i32;
        if i == 0 && (y0 < 100 || y1 < 35 || y2 < 35) {
            return Err(invalid("first padding length must not be smaller than 35"));
        }
        if i % 2 == 0 {
            lens.push([y0, y1, y2]);
            max_len += i64::from(y1.max(y2));
        } else {
            gaps.push([y0, y1, y2]);
        }
    }
    if max_len > 18 + 65535 {
        return Err(invalid(
            "total padding length must not be larger than 65553",
        ));
    }
    Ok((lens, gaps))
}

fn create_padding(
    padding_lens: &[[i32; 3]],
    padding_gaps: &[[i32; 3]],
) -> (usize, Vec<usize>, Vec<Duration>) {
    const DEFAULT_LENS: [[i32; 3]; 2] = [[100, 111, 1111], [50, 0, 3333]];
    const DEFAULT_GAPS: [[i32; 3]; 1] = [[75, 0, 111]];
    let (lens_cfg, gaps_cfg): (&[[i32; 3]], &[[i32; 3]]) = if padding_lens.is_empty() {
        (&DEFAULT_LENS, &DEFAULT_GAPS)
    } else {
        (padding_lens, padding_gaps)
    };
    let mut total = 0usize;
    let mut lens = Vec::with_capacity(lens_cfg.len());
    for y in lens_cfg {
        let mut l = 0usize;
        if i64::from(y[0]) >= rand_between(0, 100) {
            l = rand_between(i64::from(y[1]), i64::from(y[2])).max(0) as usize;
        }
        lens.push(l);
        total += l;
    }
    let mut gaps = Vec::with_capacity(gaps_cfg.len());
    for y in gaps_cfg {
        let mut g = 0u64;
        if i64::from(y[0]) >= rand_between(0, 100) {
            g = rand_between(i64::from(y[1]), i64::from(y[2])).max(0) as u64;
        }
        gaps.push(Duration::from_millis(g));
    }
    (total, lens, gaps)
}

fn rand_between(mut from: i64, mut to: i64) -> i64 {
    if from == to {
        return from;
    }
    if to < from {
        std::mem::swap(&mut from, &mut to);
    }
    from + rand::rng().random_range(0..(to - from))
}

fn random_x25519_private() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::fill(&mut key[..]);
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    key
}

fn x25519_public(private: [u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(private).to_bytes()
}

fn x25519_ecdh(private: [u8; 32], public: [u8; 32]) -> io::Result<[u8; 32]> {
    let shared = MontgomeryPoint(public).mul_clamped(private).to_bytes();
    if shared == [0u8; 32] {
        return Err(invalid("low-order X25519 public key"));
    }
    Ok(shared)
}

fn go_atoi(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn has_aes_gcm_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

// Standard BLAKE3 key derivation supporting arbitrary non-UTF-8 byte contexts,
// matching Go's `blake3.DeriveKey(out, string(ctx), key)`.
fn blake3_derive_key_bytes(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const DERIVE_KEY_CONTEXT: u8 = 1 << 5;
    const DERIVE_KEY_MATERIAL: u8 = 1 << 6;

    let context_key = blake3_hash_with_flags(context, IV, DERIVE_KEY_CONTEXT);
    let mut context_words = [0u32; 8];
    for (word, chunk) in context_words.iter_mut().zip(context_key.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    blake3_hash_with_flags(key_material, context_words, DERIVE_KEY_MATERIAL)
}

fn blake3_hash_with_flags(input: &[u8], key_words: [u32; 8], base_flags: u8) -> [u8; 32] {
    const CHUNK_START: u8 = 1 << 0;
    const CHUNK_END: u8 = 1 << 1;
    const PARENT: u8 = 1 << 2;
    const ROOT: u8 = 1 << 3;
    const BLOCK_LEN: usize = 64;
    const CHUNK_LEN: usize = 1024;

    struct Output {
        input_cv: [u32; 8],
        block_words: [u32; 16],
        counter: u64,
        block_len: u32,
        flags: u8,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            let state = blake3_compress(
                &self.input_cv,
                &self.block_words,
                self.counter,
                self.block_len,
                self.flags,
            );
            [
                state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
            ]
        }

        fn root_bytes(&self) -> [u8; 32] {
            let state = blake3_compress(
                &self.input_cv,
                &self.block_words,
                0,
                self.block_len,
                self.flags | ROOT,
            );
            let mut out = [0u8; 32];
            for (chunk, word) in out.chunks_exact_mut(4).zip(&state[..8]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            out
        }
    }

    fn chunk_output(chunk: &[u8], counter: u64, key_words: [u32; 8], base_flags: u8) -> Output {
        let mut cv = key_words;
        let mut offset = 0usize;
        let mut block_index = 0usize;
        while chunk.len().saturating_sub(offset) > BLOCK_LEN {
            let block_words = words_from_block(&chunk[offset..offset + BLOCK_LEN]);
            let flags = base_flags | if block_index == 0 { CHUNK_START } else { 0 };
            let state = blake3_compress(&cv, &block_words, counter, BLOCK_LEN as u32, flags);
            cv.copy_from_slice(&state[..8]);
            offset += BLOCK_LEN;
            block_index += 1;
        }
        let rem = &chunk[offset..];
        let block_words = words_from_block(rem);
        let flags = base_flags | CHUNK_END | if block_index == 0 { CHUNK_START } else { 0 };
        Output {
            input_cv: cv,
            block_words,
            counter,
            block_len: rem.len() as u32,
            flags,
        }
    }

    fn parent_output(
        left: [u32; 8],
        right: [u32; 8],
        key_words: [u32; 8],
        base_flags: u8,
    ) -> Output {
        let mut block_words = [0u32; 16];
        block_words[..8].copy_from_slice(&left);
        block_words[8..].copy_from_slice(&right);
        Output {
            input_cv: key_words,
            block_words,
            counter: 0,
            block_len: BLOCK_LEN as u32,
            flags: base_flags | PARENT,
        }
    }

    if input.len() <= CHUNK_LEN {
        return chunk_output(input, 0, key_words, base_flags).root_bytes();
    }

    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let mut chunks = input.chunks(CHUNK_LEN).peekable();
    let mut counter = 0u64;
    let mut last_out: Option<Output> = None;
    while let Some(chunk) = chunks.next() {
        let out = chunk_output(chunk, counter, key_words, base_flags);
        if chunks.peek().is_none() {
            last_out = Some(out);
            break;
        }
        let mut new_cv = out.chaining_value();
        let mut total_chunks = counter + 1;
        while total_chunks & 1 == 0 {
            let left = cv_stack.pop().unwrap();
            new_cv = parent_output(left, new_cv, key_words, base_flags).chaining_value();
            total_chunks >>= 1;
        }
        cv_stack.push(new_cv);
        counter += 1;
    }

    let mut output = last_out.unwrap();
    while let Some(left) = cv_stack.pop() {
        output = parent_output(left, output.chaining_value(), key_words, base_flags);
    }
    output.root_bytes()
}

fn words_from_block(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for (word, chunk) in words.iter_mut().zip(padded.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    words
}

fn blake3_compress(
    cv: &[u32; 8],
    msg: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u8,
) -> [u32; 16] {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const SCHEDULE: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];

    #[inline(always)]
    fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
        s[d] = (s[d] ^ s[a]).rotate_right(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(12);
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
        s[d] = (s[d] ^ s[a]).rotate_right(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(7);
    }

    let mut s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        u32::from(flags),
    ];

    for sched in &SCHEDULE {
        g(&mut s, 0, 4, 8, 12, msg[sched[0]], msg[sched[1]]);
        g(&mut s, 1, 5, 9, 13, msg[sched[2]], msg[sched[3]]);
        g(&mut s, 2, 6, 10, 14, msg[sched[4]], msg[sched[5]]);
        g(&mut s, 3, 7, 11, 15, msg[sched[6]], msg[sched[7]]);
        g(&mut s, 0, 5, 10, 15, msg[sched[8]], msg[sched[9]]);
        g(&mut s, 1, 6, 11, 12, msg[sched[10]], msg[sched[11]]);
        g(&mut s, 2, 7, 8, 13, msg[sched[12]], msg[sched[13]]);
        g(&mut s, 3, 4, 9, 14, msg[sched[14]], msg[sched[15]]);
    }

    for i in 0..8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_derive_matches_crate_across_chunk_boundaries() {
        for ctx_len in [0usize, 5, 16, 63, 64, 65, 1024, 1025, 1216, 2048, 8213] {
            let ctx = "A".repeat(ctx_len);
            for key_len in [0usize, 32, 96, 1024, 1500] {
                let key = vec![0x42u8; key_len];
                assert_eq!(
                    blake3_derive_key_bytes(ctx.as_bytes(), &key),
                    blake3::derive_key(&ctx, &key),
                    "mismatch for ctx_len={ctx_len} key_len={key_len}"
                );
            }
        }
    }
}
