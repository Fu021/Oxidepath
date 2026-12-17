//! age file encryption (age-encryption.org/v1) as mihomo uses it for configurations and
//! proxy-provider payloads: ASCII-armored files encrypted to X25519 (`age1…`) or
//! ML-KEM-768 + X25519 hybrid (`age1pq1…`) recipients, following the metacubex/age fork the
//! reference links.

use std::{borrow::Cow, sync::RwLock};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Tag, aead::AeadInPlace};
use curve25519_dalek::MontgomeryPoint;
use hmac::{Hmac, Mac};
use ml_kem::{
    DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768,
    kem::{Decapsulate, Kem},
};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// The first line of an armored file, which also marks data that needs decrypting.
pub(crate) const HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const FOOTER: &str = "-----END AGE ENCRYPTED FILE-----";
const INTRO: &str = "age-encryption.org/v1\n";
const X25519_LABEL: &[u8] = b"age-encryption.org/v1/X25519";
const PQ_LABEL: &[u8] = b"age-encryption.org/mlkem768x25519";
const XWING_LABEL: &[u8] = b"\\.//^\\";
const FILE_KEY_SIZE: usize = 16;
const TAG_SIZE: usize = 16;
const CHUNK_SIZE: usize = 64 * 1024;
const COLUMNS_PER_LINE: usize = 64;
const BYTES_PER_LINE: usize = COLUMNS_PER_LINE / 4 * 3;
const MLKEM_KEY_SIZE: usize = 1184;
const MLKEM_CIPHERTEXT_SIZE: usize = 1088;
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

pub(crate) type Error = String;

/// Keys from `-age-secret-key` or `CLASH_AGE_SECRET_KEY`, tried after any provider key.
static GLOBAL_SECRET_KEYS: RwLock<Vec<String>> = RwLock::new(Vec::new());

pub(crate) fn set_global_secret_keys(keys: Vec<String>) {
    *GLOBAL_SECRET_KEYS.write().unwrap() = keys;
}

/// Checks that `secret_key` holds at least one parsable identity.
pub(crate) fn verify_secret_key(secret_key: &str) -> Result<(), Error> {
    parse_identities(secret_key).map(drop)
}

/// Decrypts armored age data with `secret_keys` and the global keys, mirroring mihomo's
/// `DecryptBytes`: anything not starting with the armor header is returned unchanged, and
/// empty keys are skipped.
pub(crate) fn decrypt<'a>(data: &'a [u8], secret_keys: &[&str]) -> Result<Cow<'a, [u8]>, Error> {
    if !data.starts_with(HEADER.as_bytes()) {
        return Ok(Cow::Borrowed(data));
    }
    let mut identities = Vec::new();
    for key in secret_keys.iter().filter(|key| !key.is_empty()) {
        identities.extend(parse_identities(key)?);
    }
    for key in GLOBAL_SECRET_KEYS.read().unwrap().iter() {
        identities.extend(parse_identities(key)?);
    }
    let (binary, end) = dearmor(data);
    decrypt_binary(&binary, end.as_deref(), &identities).map(Cow::Owned)
}

/// Encrypts `data` to the recipients listed in `public_keys` as an armored file.
pub(crate) fn encrypt(data: &[u8], public_keys: &str) -> Result<Vec<u8>, Error> {
    let recipients = parse_recipients(public_keys)?;
    let mut file_key = [0; FILE_KEY_SIZE];
    rand::fill(&mut file_key);
    let mut stanzas = Vec::new();
    let mut post_quantum = None;
    for recipient in &recipients {
        let hybrid = matches!(recipient, Recipient::Hybrid { .. });
        if post_quantum.is_some_and(|first| first != hybrid) {
            return Err(
                "incompatible recipients: can't mix post-quantum and classic recipients, or the file would be vulnerable to quantum computers"
                    .into(),
            );
        }
        post_quantum = Some(hybrid);
        stanzas.push(recipient.wrap(&file_key)?);
    }
    let mut binary = header_without_mac(&stanzas).into_bytes();
    let mac = header_mac(&file_key, &binary);
    binary.push(b' ');
    binary.extend_from_slice(STANDARD_NO_PAD.encode(mac).as_bytes());
    binary.push(b'\n');
    let mut nonce = [0; 16];
    rand::fill(&mut nonce);
    binary.extend_from_slice(&nonce);
    let cipher = ChaCha20Poly1305::new(&hkdf(&file_key, &nonce, b"payload").into());
    let mut chunks = data.chunks(CHUNK_SIZE).peekable();
    let mut counter = 0_u64;
    if data.is_empty() {
        binary.extend(seal_chunk(&cipher, counter, true, &[]));
    }
    while let Some(chunk) = chunks.next() {
        binary.extend(seal_chunk(&cipher, counter, chunks.peek().is_none(), chunk));
        counter += 1;
    }
    Ok(armor(&binary))
}

/// Returns the public keys matching the identities in `secret_key`.
pub(crate) fn public_keys(secret_key: &str) -> Result<Vec<String>, Error> {
    Ok(parse_identities(secret_key)?
        .iter()
        .map(Identity::public_key)
        .collect())
}

/// Generates an X25519 identity, returning the secret and public key.
pub(crate) fn generate_x25519() -> (String, String) {
    let mut secret = [0; 32];
    rand::fill(&mut secret);
    let identity = Identity::X25519 {
        public: x25519_base(secret),
        secret,
    };
    (
        bech32_encode("AGE-SECRET-KEY-", &secret),
        identity.public_key(),
    )
}

/// Generates a hybrid ML-KEM-768 + X25519 identity, returning the secret and public key.
pub(crate) fn generate_hybrid() -> (String, String) {
    let mut seed = [0; 32];
    rand::fill(&mut seed);
    let identity = Identity::Hybrid(Box::new(HybridIdentity::new(seed)));
    (
        bech32_encode("AGE-SECRET-KEY-PQ-", &seed),
        identity.public_key(),
    )
}

enum Identity {
    X25519 { secret: [u8; 32], public: [u8; 32] },
    Hybrid(Box<HybridIdentity>),
}

struct HybridIdentity {
    decapsulation: DecapsulationKey768,
    x25519_secret: [u8; 32],
    x25519_public: [u8; 32],
}

impl HybridIdentity {
    /// Expands a 32-byte seed as the X-Wing (MLKEM768-X25519) KEM does.
    fn new(seed: [u8; 32]) -> Self {
        let mut shake = Shake256::default();
        shake.update(&seed);
        let mut reader = shake.finalize_xof();
        let mut mlkem_seed = [0; 64];
        reader.read(&mut mlkem_seed);
        let mut x25519_secret = [0; 32];
        reader.read(&mut x25519_secret);
        Self {
            decapsulation: <MlKem768 as Kem>::DecapsulationKey::from_seed(mlkem_seed.into()),
            x25519_public: x25519_base(x25519_secret),
            x25519_secret,
        }
    }

    fn public_bytes(&self) -> Vec<u8> {
        let mut bytes = self
            .decapsulation
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .to_vec();
        bytes.extend_from_slice(&self.x25519_public);
        bytes
    }
}

/// Why an identity could not unwrap a stanza: `Incorrect` moves on to the next stanza or
/// identity, anything else aborts decryption.
enum UnwrapError {
    Incorrect,
    Fatal(Error),
}

impl Identity {
    fn public_key(&self) -> String {
        match self {
            Self::X25519 { public, .. } => bech32_encode("age", public),
            Self::Hybrid(identity) => bech32_encode("age1pq", &identity.public_bytes()),
        }
    }

    fn unwrap_any(&self, stanzas: &[Stanza]) -> Result<[u8; FILE_KEY_SIZE], UnwrapError> {
        for stanza in stanzas {
            match self.unwrap(stanza) {
                Err(UnwrapError::Incorrect) => continue,
                result => return result,
            }
        }
        Err(UnwrapError::Incorrect)
    }

    fn unwrap(&self, stanza: &Stanza) -> Result<[u8; FILE_KEY_SIZE], UnwrapError> {
        let fatal = |message: &str| UnwrapError::Fatal(message.to_owned());
        match self {
            Self::X25519 { secret, public } => {
                if stanza.kind != "X25519" {
                    return Err(UnwrapError::Incorrect);
                }
                let [argument] = stanza.arguments.as_slice() else {
                    return Err(fatal("invalid X25519 recipient block"));
                };
                let share = decode_raw(argument).map_err(|error| {
                    fatal(&format!("failed to parse X25519 recipient: {error}"))
                })?;
                let share: [u8; 32] = share
                    .try_into()
                    .map_err(|_| fatal("invalid X25519 recipient block"))?;
                let shared = x25519(*secret, share).ok_or_else(|| {
                    fatal("invalid X25519 recipient: bad input point: low order point")
                })?;
                if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
                    return Err(fatal(
                        "invalid X25519 recipient block: incorrect file key size",
                    ));
                }
                let salt = [share, *public].concat();
                let key = hkdf(&shared, &salt, X25519_LABEL);
                open_file_key(&key, &[0; 12], &stanza.body).ok_or(UnwrapError::Incorrect)
            }
            Self::Hybrid(identity) => {
                if stanza.kind != "mlkem768x25519" {
                    return Err(UnwrapError::Incorrect);
                }
                let [argument] = stanza.arguments.as_slice() else {
                    return Err(fatal("invalid mlkem768x25519 recipient block"));
                };
                let encapsulated = decode_raw(argument).map_err(|error| {
                    fatal(&format!(
                        "failed to parse mlkem768x25519 recipient: {error}"
                    ))
                })?;
                if stanza.body.len() != FILE_KEY_SIZE + TAG_SIZE {
                    return Err(fatal("encrypted value has unexpected length"));
                }
                if encapsulated.len() != MLKEM_CIPHERTEXT_SIZE + 32 {
                    return Err(fatal(
                        "invalid mlkem768x25519 recipient: invalid encapsulated key size",
                    ));
                }
                let (mlkem, share) = encapsulated.split_at(MLKEM_CIPHERTEXT_SIZE);
                let mlkem: [u8; MLKEM_CIPHERTEXT_SIZE] = mlkem.try_into().unwrap();
                let share: [u8; 32] = share.try_into().unwrap();
                let mlkem_shared = identity.decapsulation.decapsulate(&mlkem.into());
                let x25519_shared = x25519(identity.x25519_secret, share).ok_or_else(|| {
                    fatal("invalid mlkem768x25519 recipient: bad input point: low order point")
                })?;
                let shared = xwing_secret(
                    mlkem_shared.as_slice(),
                    &x25519_shared,
                    &share,
                    &identity.x25519_public,
                );
                let (key, nonce) = hpke_schedule(&shared);
                open_file_key(&key, &nonce, &stanza.body).ok_or(UnwrapError::Incorrect)
            }
        }
    }
}

enum Recipient {
    X25519([u8; 32]),
    Hybrid {
        encapsulation: Box<EncapsulationKey768>,
        x25519: [u8; 32],
    },
}

impl Recipient {
    fn wrap(&self, file_key: &[u8; FILE_KEY_SIZE]) -> Result<Stanza, Error> {
        match self {
            Self::X25519(public) => {
                let mut ephemeral = [0; 32];
                rand::fill(&mut ephemeral);
                let share = x25519_base(ephemeral);
                let shared = x25519(ephemeral, *public).ok_or(
                    "failed to wrap key for recipient #0: bad input point: low order point",
                )?;
                let key = hkdf(&shared, &[share, *public].concat(), X25519_LABEL);
                Ok(Stanza {
                    kind: "X25519".into(),
                    arguments: vec![STANDARD_NO_PAD.encode(share)],
                    body: seal(&key, &[0; 12], file_key),
                })
            }
            Self::Hybrid {
                encapsulation,
                x25519: public,
            } => {
                let mut ephemeral = [0; 32];
                rand::fill(&mut ephemeral);
                let share = x25519_base(ephemeral);
                let x25519_shared = x25519(ephemeral, *public)
                    .ok_or("failed to set up HPKE sender: bad input point: low order point")?;
                let mut m = [0; 32];
                rand::fill(&mut m);
                let (ciphertext, mlkem_shared) = encapsulation.encapsulate_deterministic(&m.into());
                let shared = xwing_secret(mlkem_shared.as_slice(), &x25519_shared, &share, public);
                let (key, nonce) = hpke_schedule(&shared);
                let mut encapsulated = ciphertext.as_slice().to_vec();
                encapsulated.extend_from_slice(&share);
                Ok(Stanza {
                    kind: "mlkem768x25519".into(),
                    arguments: vec![STANDARD_NO_PAD.encode(encapsulated)],
                    body: seal(&key, &nonce, file_key),
                })
            }
        }
    }
}

struct Stanza {
    kind: String,
    arguments: Vec<String>,
    body: Vec<u8>,
}

/// Parses identity lines like `age.ParseIdentities`, skipping blank and `#` lines.
fn parse_identities(text: &str) -> Result<Vec<Identity>, Error> {
    let mut identities = Vec::new();
    for (number, line) in scan_lines(text)? {
        let identity = if line.starts_with("AGE-SECRET-KEY-1") {
            parse_secret(line, "AGE-SECRET-KEY-").and_then(|key| {
                let secret: [u8; 32] = key
                    .try_into()
                    .map_err(|_| "malformed secret key: invalid X25519 secret key".to_owned())?;
                Ok(Identity::X25519 {
                    public: x25519_base(secret),
                    secret,
                })
            })
        } else if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            parse_secret(line, "AGE-SECRET-KEY-PQ-").and_then(|key| {
                let seed: [u8; 32] = key.try_into().map_err(|_| {
                    "malformed secret key: invalid MLKEM768-X25519 secret key".to_owned()
                })?;
                Ok(Identity::Hybrid(Box::new(HybridIdentity::new(seed))))
            })
        } else {
            Err(format!("unknown identity type: {line:?}"))
        };
        identities.push(identity.map_err(|error| format!("error at line {number}: {error}"))?);
    }
    if identities.is_empty() {
        return Err("no identities found".into());
    }
    Ok(identities)
}

fn parse_secret(line: &str, kind: &str) -> Result<Vec<u8>, Error> {
    let (hrp, key) =
        bech32_decode(line).map_err(|error| format!("malformed secret key: {error}"))?;
    if hrp != kind {
        return Err(format!("malformed secret key: unknown type {hrp:?}"));
    }
    Ok(key)
}

/// Parses recipient lines like `age.ParseRecipients`.
fn parse_recipients(text: &str) -> Result<Vec<Recipient>, Error> {
    let mut recipients = Vec::new();
    for (number, line) in scan_lines(text)? {
        let recipient = if line.starts_with("age1pq1") {
            parse_public(line, "age1pq").and_then(|key| {
                if key.len() != MLKEM_KEY_SIZE + 32 {
                    return Err(format!(
                        "malformed recipient {line:?}: invalid MLKEM768-X25519 public key"
                    ));
                }
                let (mlkem, x25519) = key.split_at(MLKEM_KEY_SIZE);
                let mlkem: [u8; MLKEM_KEY_SIZE] = mlkem.try_into().unwrap();
                let encapsulation = EncapsulationKey768::new(&mlkem.into()).map_err(|_| {
                    format!("malformed recipient {line:?}: invalid MLKEM768-X25519 public key")
                })?;
                Ok(Recipient::Hybrid {
                    encapsulation: Box::new(encapsulation),
                    x25519: x25519.try_into().unwrap(),
                })
            })
        } else if line.starts_with("age1") {
            parse_public(line, "age").and_then(|key| {
                key.try_into()
                    .map(Recipient::X25519)
                    .map_err(|_| format!("malformed recipient {line:?}: invalid X25519 public key"))
            })
        } else {
            Err(format!("unknown recipient type: {line:?}"))
        };
        recipients.push(recipient.map_err(|error| format!("error at line {number}: {error}"))?);
    }
    if recipients.is_empty() {
        return Err("no recipients found".into());
    }
    Ok(recipients)
}

fn parse_public(line: &str, kind: &str) -> Result<Vec<u8>, Error> {
    let (hrp, key) =
        bech32_decode(line).map_err(|error| format!("malformed recipient {line:?}: {error}"))?;
    if hrp != kind {
        return Err(format!(
            "malformed recipient {line:?}: invalid type {hrp:?}"
        ));
    }
    Ok(key)
}

/// Splits lines as Go's `bufio.Scanner` does, dropping a trailing carriage return, and
/// keeps the numbered lines that are neither blank nor comments.
fn scan_lines(text: &str) -> Result<Vec<(usize, &str)>, Error> {
    let mut lines = Vec::new();
    let mut rest = text;
    let mut number = 0;
    while !rest.is_empty() {
        let (line, next) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = next;
        if line.len() > 64 * 1024 {
            return Err("failed to read identities file: bufio.Scanner: token too long".into());
        }
        number += 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.is_empty() && !line.starts_with('#') {
            lines.push((number, line));
        }
    }
    Ok(lines)
}

/// Decrypts the binary format; `end` replaces EOF after `binary` as in [`dearmor`].
fn decrypt_binary(
    binary: &[u8],
    end: Option<&str>,
    identities: &[Identity],
) -> Result<Vec<u8>, Error> {
    let (stanzas, mac, payload) = parse_header(binary, end)?;
    if identities.is_empty() {
        return Err("no identities specified".into());
    }
    let mut file_key = None;
    let mut incorrect = 0;
    for identity in identities {
        match identity.unwrap_any(&stanzas) {
            Ok(key) => {
                file_key = Some(key);
                break;
            }
            Err(UnwrapError::Incorrect) => incorrect += 1,
            Err(UnwrapError::Fatal(error)) => return Err(error),
        }
    }
    let file_key = file_key.ok_or(if incorrect == 1 {
        "identity did not match any of the recipients: incorrect identity for recipient block"
    } else {
        "no identity matched any of the recipients"
    })?;
    if header_mac(&file_key, header_without_mac(&stanzas).as_bytes()) != mac {
        return Err("bad header MAC".into());
    }
    let nonce = payload.get(..16).ok_or_else(|| match end {
        Some(error) => format!("failed to read nonce: {error}"),
        None if payload.is_empty() => "failed to read nonce: EOF".into(),
        None => "failed to read nonce: unexpected EOF".into(),
    })?;
    let cipher = ChaCha20Poly1305::new(&hkdf(&file_key, nonce, b"payload").into());
    let mut payload = &payload[16..];
    let mut plaintext = Vec::new();
    for counter in 0_u64.. {
        let size = payload.len().min(CHUNK_SIZE + TAG_SIZE);
        if size < CHUNK_SIZE + TAG_SIZE
            && let Some(error) = end
        {
            return Err(error.into());
        }
        if size == 0 {
            return Err("unexpected EOF".into());
        }
        let (chunk, rest) = payload.split_at(size);
        payload = rest;
        let short = size < CHUNK_SIZE + TAG_SIZE;
        if short && counter != 0 && size == TAG_SIZE {
            return Err(
                "last chunk is empty, try age v1.0.0, and please consider reporting this".into(),
            );
        }
        let opened = if short {
            open_chunk(&cipher, counter, true, chunk).map(|data| (data, true))
        } else {
            open_chunk(&cipher, counter, false, chunk)
                .map(|data| (data, false))
                .or_else(|| open_chunk(&cipher, counter, true, chunk).map(|data| (data, true)))
        };
        let (data, last) = opened.ok_or(
            "failed to decrypt and authenticate payload chunk, file may be corrupted or tampered with",
        )?;
        plaintext.extend_from_slice(&data);
        if last {
            if !payload.is_empty() {
                return Err("trailing data after end of encrypted file".into());
            }
            if let Some(error) = end {
                return Err(format!(
                    "non-EOF error reading after end of encrypted file: {error}"
                ));
            }
            break;
        }
    }
    Ok(plaintext)
}

/// Recipient stanzas, header MAC and the payload that follows.
type Header<'a> = (Vec<Stanza>, Vec<u8>, &'a [u8]);

/// Parses the binary header strictly, with the errors of `format.Parse`.
fn parse_header<'a>(binary: &'a [u8], end: Option<&str>) -> Result<Header<'a>, Error> {
    const READ: &str = "failed to read header: ";
    const PARSE: &str = "failed to read header: parsing age header: ";
    const STANZA: &str = "failed to read header: failed to parse header: ";
    fn next_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let end = rest.iter().position(|&byte| byte == b'\n')?;
        let line = &rest[..=end];
        *rest = &rest[end + 1..];
        Some(line)
    }
    let eof = end.unwrap_or("EOF");
    let mut rest = binary;
    match next_line(&mut rest) {
        Some(line) if line == INTRO.as_bytes() => {}
        Some(line) => return Err(format!("{PARSE}unexpected intro: {}", go_quote(line))),
        None if end.is_none() => return Err(format!("{PARSE}file is empty")),
        None => return Err(format!("{PARSE}failed to read intro: {eof}")),
    }
    let mut stanzas = Vec::new();
    loop {
        if rest.len() < 3 {
            return Err(format!("{PARSE}failed to read header: {eof}"));
        }
        if rest.starts_with(b"---") {
            let line = next_line(&mut rest)
                .ok_or_else(|| format!("{READ}failed to read header: {eof}"))?;
            let text = String::from_utf8_lossy(&line[..line.len() - 1]);
            let mut parts = text.split(' ');
            let prefix = parts.next().unwrap_or_default();
            let arguments: Vec<_> = parts.collect();
            let [mac] = arguments.as_slice() else {
                return Err(format!("{PARSE}malformed closing line: {}", go_quote(line)));
            };
            if prefix != "---" {
                return Err(format!("{PARSE}malformed closing line: {}", go_quote(line)));
            }
            let mac = match decode_raw(mac) {
                Ok(mac) if mac.len() == 32 => mac,
                Ok(_) => {
                    return Err(format!(
                        "{PARSE}malformed closing line {}: <nil>",
                        go_quote(line)
                    ));
                }
                Err(error) => {
                    return Err(format!(
                        "{PARSE}malformed closing line {}: {error}",
                        go_quote(line)
                    ));
                }
            };
            return Ok((stanzas, mac, rest));
        }
        let line =
            next_line(&mut rest).ok_or_else(|| format!("{STANZA}failed to read line: {eof}"))?;
        if !line.starts_with(b"->") {
            return Err(format!(
                "{STANZA}malformed stanza opening line: {}",
                go_quote(line)
            ));
        }
        let text = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
        let mut parts = text.split(' ');
        let prefix = parts.next().unwrap_or_default();
        let arguments: Vec<String> = parts.map(str::to_owned).collect();
        let valid = |argument: &String| {
            !argument.is_empty() && argument.bytes().all(|byte| (33..=126).contains(&byte))
        };
        if prefix != "->" || arguments.is_empty() || !arguments.iter().all(valid) {
            return Err(format!("{STANZA}malformed stanza: {}", go_quote(line)));
        }
        let mut body = Vec::new();
        loop {
            let line = next_line(&mut rest)
                .ok_or_else(|| format!("{STANZA}failed to read line: {eof}"))?;
            let decoded = match decode_raw_bytes(&line[..line.len() - 1]) {
                Ok(decoded) => decoded,
                Err(_) if line.starts_with(b"---") || line.starts_with(b"->") => {
                    return Err(format!(
                        "{STANZA}malformed body line {}: stanza ended without a short line\nnote: this might be a file encrypted with an old beta version of age or rage; use age v1.0.0-beta6 or rage to decrypt it",
                        go_quote(line)
                    ));
                }
                Err(error) => {
                    return Err(format!(
                        "{STANZA}parsing age header: malformed body line {}: {error}",
                        go_quote(line)
                    ));
                }
            };
            if decoded.len() > BYTES_PER_LINE {
                return Err(format!(
                    "{STANZA}parsing age header: malformed body line {}: too long",
                    go_quote(line)
                ));
            }
            body.extend_from_slice(&decoded);
            if decoded.len() < BYTES_PER_LINE {
                break;
            }
        }
        stanzas.push(Stanza {
            kind: arguments[0].clone(),
            arguments: arguments[1..].to_vec(),
            body,
        });
    }
}

/// Quotes bytes like Go's `%q`.
fn go_quote(bytes: &[u8]) -> String {
    let mut quoted = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        for character in chunk.valid().chars() {
            match character {
                '"' => quoted.push_str("\\\""),
                '\\' => quoted.push_str("\\\\"),
                '\n' => quoted.push_str("\\n"),
                '\r' => quoted.push_str("\\r"),
                '\t' => quoted.push_str("\\t"),
                character if character.is_control() => {
                    quoted.push_str(&format!("\\x{:02x}", u32::from(character)));
                }
                character => quoted.push(character),
            }
        }
        for byte in chunk.invalid() {
            quoted.push_str(&format!("\\x{byte:02x}"));
        }
    }
    quoted.push('"');
    quoted
}

fn header_without_mac(stanzas: &[Stanza]) -> String {
    let mut header = INTRO.to_owned();
    for stanza in stanzas {
        header.push_str("->");
        for argument in std::iter::once(&stanza.kind).chain(&stanza.arguments) {
            header.push(' ');
            header.push_str(argument);
        }
        header.push('\n');
        let encoded = STANDARD_NO_PAD.encode(&stanza.body);
        for line in encoded.as_bytes().chunks(COLUMNS_PER_LINE) {
            header.push_str(std::str::from_utf8(line).unwrap());
            if line.len() == COLUMNS_PER_LINE {
                header.push('\n');
            }
        }
        header.push('\n');
    }
    header.push_str("---");
    header
}

fn header_mac(file_key: &[u8], header: &[u8]) -> Vec<u8> {
    let key = hkdf(file_key, &[], b"header");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(header);
    mac.finalize().into_bytes().to_vec()
}

/// Decodes the armor like `armor.NewReader`, returning the bytes it yields before stopping and
/// the error that replaces the end of the stream, if any. Readers of the binary format see the
/// error where they would otherwise see EOF.
fn dearmor(data: &[u8]) -> (Vec<u8>, Option<String>) {
    const MAX_WHITESPACE: usize = 1024;
    fn line<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], String> {
        if rest.is_empty() {
            return Err("unexpected EOF".into());
        }
        let end = rest
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(rest.len(), |end| end + 1);
        let (line, next) = rest.split_at(end);
        *rest = next;
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        Ok(line.strip_suffix(b"\r").unwrap_or(line))
    }
    fn drain(rest: &[u8]) -> Option<String> {
        let trailing = &rest[..rest.len().min(MAX_WHITESPACE)];
        if !go_blank(trailing) {
            Some("invalid armor: trailing data after armored file".into())
        } else if trailing.len() == MAX_WHITESPACE {
            Some("invalid armor: too much trailing whitespace".into())
        } else {
            None
        }
    }
    let mut binary = Vec::new();
    let mut rest = data;
    let result = (|| -> Result<Option<String>, String> {
        let mut removed = 0;
        loop {
            let current = line(&mut rest)?;
            if go_blank(current) {
                removed += current.len() + 1;
                if removed > MAX_WHITESPACE {
                    return Err("too much leading whitespace".into());
                }
                continue;
            }
            if current != HEADER.as_bytes() {
                return Err(format!("invalid first line: {}", go_quote(current)));
            }
            break;
        }
        loop {
            let current = line(&mut rest)?;
            if current == FOOTER.as_bytes() {
                return Ok(drain(rest));
            }
            if current.is_empty() {
                return Err("empty line in armored data".into());
            }
            if current.len() > COLUMNS_PER_LINE {
                return Err("column limit exceeded".into());
            }
            let decoded = go_base64(current, true)?;
            if decoded.len() < BYTES_PER_LINE {
                let closing = line(&mut rest)?;
                if closing != FOOTER.as_bytes() {
                    return Err(format!("invalid closing line: {}", go_quote(closing)));
                }
                binary.extend_from_slice(&decoded);
                return Ok(drain(rest));
            }
            binary.extend_from_slice(&decoded);
        }
    })();
    let end = result.unwrap_or_else(|error| Some(format!("invalid armor: {error}")));
    (binary, end)
}

/// Whether the bytes are empty after Go's `bytes.TrimSpace` (ASCII whitespace).
fn go_blank(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| b"\t\n\x0b\x0c\r ".contains(byte))
}

/// Strict standard Base64 decoding with the errors of Go's `encoding/base64`, which skips
/// carriage returns and line feeds.
fn go_base64(source: &[u8], padded: bool) -> Result<Vec<u8>, String> {
    let corrupt = |offset: usize| format!("illegal base64 data at input byte {offset}");
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let newline = |byte: u8| byte == b'\n' || byte == b'\r';
    let mut output = Vec::with_capacity(source.len() / 4 * 3 + 3);
    let mut index = 0;
    while index < source.len() {
        let mut quantum = [0_u8; 4];
        let mut length = 4;
        let mut trailing = None;
        let mut j = 0;
        while j < 4 {
            if index == source.len() {
                if j == 0 {
                    return Ok(output);
                }
                if j == 1 || padded {
                    return Err(corrupt(index - j));
                }
                length = j;
                break;
            }
            let byte = source[index];
            index += 1;
            if let Some(decoded) = value(byte) {
                quantum[j] = decoded;
                j += 1;
                continue;
            }
            if newline(byte) {
                continue;
            }
            if !padded || byte != b'=' || j < 2 {
                return Err(corrupt(index - 1));
            }
            if j == 2 {
                while index < source.len() && newline(source[index]) {
                    index += 1;
                }
                if index == source.len() {
                    return Err(corrupt(source.len()));
                }
                if source[index] != b'=' {
                    return Err(corrupt(index - 1));
                }
                index += 1;
            }
            while index < source.len() && newline(source[index]) {
                index += 1;
            }
            if index < source.len() {
                trailing = Some(corrupt(index));
            }
            length = j;
            break;
        }
        let bits = u32::from(quantum[0]) << 18
            | u32::from(quantum[1]) << 12
            | u32::from(quantum[2]) << 6
            | u32::from(quantum[3]);
        let bytes = [(bits >> 16) as u8, (bits >> 8) as u8, bits as u8];
        if length == 3 && bytes[2] != 0 {
            return Err(corrupt(index - 1));
        }
        if length == 2 && (bytes[1] != 0 || bytes[2] != 0) {
            return Err(corrupt(index - 2));
        }
        output.extend_from_slice(&bytes[..length - 1]);
        if let Some(error) = trailing {
            return Err(error);
        }
    }
    Ok(output)
}

fn armor(binary: &[u8]) -> Vec<u8> {
    let encoded = STANDARD.encode(binary);
    let mut armored = format!("{HEADER}\n");
    for line in encoded.as_bytes().chunks(COLUMNS_PER_LINE) {
        armored.push_str(std::str::from_utf8(line).unwrap());
        armored.push('\n');
    }
    armored.push_str(FOOTER);
    armored.push('\n');
    armored.into_bytes()
}

fn decode_raw(text: &str) -> Result<Vec<u8>, String> {
    decode_raw_bytes(text.as_bytes())
}

/// `format.DecodeString`: strict unpadded Base64 without line breaks.
fn decode_raw_bytes(text: &[u8]) -> Result<Vec<u8>, String> {
    if text.contains(&b'\n') || text.contains(&b'\r') {
        return Err("unexpected newline character".into());
    }
    go_base64(text, false)
}

fn chunk_nonce(counter: u64, last: bool) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[3..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(last);
    nonce
}

fn seal_with(cipher: &ChaCha20Poly1305, nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let mut sealed = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce.into(), &[], &mut sealed)
        .expect("ChaCha20-Poly1305 encryption cannot fail");
    sealed.extend_from_slice(&tag);
    sealed
}

fn open_with(cipher: &ChaCha20Poly1305, nonce: &[u8; 12], sealed: &[u8]) -> Option<Vec<u8>> {
    let (ciphertext, tag) = sealed.split_at_checked(sealed.len().checked_sub(TAG_SIZE)?)?;
    let mut plaintext = ciphertext.to_vec();
    cipher
        .decrypt_in_place_detached(nonce.into(), &[], &mut plaintext, Tag::from_slice(tag))
        .ok()?;
    Some(plaintext)
}

fn seal_chunk(cipher: &ChaCha20Poly1305, counter: u64, last: bool, chunk: &[u8]) -> Vec<u8> {
    seal_with(cipher, &chunk_nonce(counter, last), chunk)
}

fn open_chunk(
    cipher: &ChaCha20Poly1305,
    counter: u64,
    last: bool,
    chunk: &[u8],
) -> Option<Vec<u8>> {
    open_with(cipher, &chunk_nonce(counter, last), chunk)
}

fn seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    seal_with(&ChaCha20Poly1305::new(key.into()), nonce, plaintext)
}

fn open_file_key(key: &[u8; 32], nonce: &[u8; 12], body: &[u8]) -> Option<[u8; FILE_KEY_SIZE]> {
    open_with(&ChaCha20Poly1305::new(key.into()), nonce, body)?
        .try_into()
        .ok()
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 with a single output block, enough for every key age derives.
fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, &[ikm]);
    hmac_sha256(&prk, &[info, &[1]])
}

/// HPKE (RFC 9180) base mode for the MLKEM768-X25519 KEM with HKDF-SHA256 and
/// ChaCha20-Poly1305, returning the key and nonce of the first sealed message.
fn hpke_schedule(shared: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    const SUITE: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";
    let extract =
        |salt: &[u8], label: &[u8], ikm: &[u8]| hmac_sha256(salt, &[b"HPKE-v1", SUITE, label, ikm]);
    let expand = |prk: &[u8; 32], label: &[u8], info: &[u8], length: u16| {
        hmac_sha256(
            prk,
            &[&length.to_be_bytes(), b"HPKE-v1", SUITE, label, info, &[1]],
        )
    };
    let context = [
        &[0][..],
        &extract(&[], b"psk_id_hash", &[]),
        &extract(&[], b"info_hash", PQ_LABEL),
    ]
    .concat();
    let secret = extract(shared, b"secret", &[]);
    let key = expand(&secret, b"key", &context, 32);
    let nonce = expand(&secret, b"base_nonce", &context, 12);
    (key, nonce[..12].try_into().unwrap())
}

fn xwing_secret(mlkem: &[u8], x25519: &[u8; 32], share: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    Digest::update(&mut hash, mlkem);
    Digest::update(&mut hash, x25519);
    Digest::update(&mut hash, share);
    Digest::update(&mut hash, public);
    Digest::update(&mut hash, XWING_LABEL);
    hash.finalize().into()
}

fn x25519_base(secret: [u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(secret).to_bytes()
}

/// X25519, rejecting the all-zero output of low-order points as Go does.
fn x25519(secret: [u8; 32], public: [u8; 32]) -> Option<[u8; 32]> {
    let shared = MontgomeryPoint(public).mul_clamped(secret).to_bytes();
    (shared != [0; 32]).then_some(shared)
}

fn bech32_polymod(values: impl IntoIterator<Item = u8>) -> u32 {
    const GENERATOR: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut checksum = 1_u32;
    for value in values {
        let top = checksum >> 25;
        checksum = (checksum & 0x1ffffff) << 5 ^ u32::from(value);
        for (index, generator) in GENERATOR.iter().enumerate() {
            if top >> index & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let hrp = hrp.to_lowercase();
    let bytes = hrp.as_bytes();
    bytes
        .iter()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(bytes.iter().map(|byte| byte & 31))
        .collect()
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    let mut accumulator = 0_u32;
    let mut bits = 0;
    let maximum = (1_u32 << to) - 1;
    for (index, &value) in data.iter().enumerate() {
        if u32::from(value) >> from != 0 {
            return Err(format!(
                "invalid data range: data[{index}]={value} (frombits={from})"
            ));
        }
        accumulator = accumulator << from | u32::from(value);
        bits += from;
        while bits >= to {
            bits -= to;
            output.push((accumulator >> bits & maximum) as u8);
        }
    }
    if pad {
        if bits > 0 {
            output.push((accumulator << (to - bits) & maximum) as u8);
        }
    } else if bits >= from {
        return Err("illegal zero padding".into());
    } else if accumulator << (to - bits) & maximum != 0 {
        return Err("non-zero padding".into());
    }
    Ok(output)
}

fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let values = convert_bits(data, 8, 5, true).unwrap();
    let lower = hrp.to_lowercase() == hrp;
    let checksum = bech32_polymod(
        bech32_hrp_expand(hrp)
            .into_iter()
            .chain(values.iter().copied())
            .chain([0; 6]),
    ) ^ 1;
    let mut encoded = hrp.to_lowercase();
    encoded.push('1');
    encoded.extend(
        values
            .iter()
            .map(|&value| char::from(BECH32_CHARSET[usize::from(value)])),
    );
    encoded
        .extend((0..6).map(|index| {
            char::from(BECH32_CHARSET[(checksum >> (5 * (5 - index)) & 31) as usize])
        }));
    if lower {
        encoded
    } else {
        encoded.to_uppercase()
    }
}

/// Decodes Bech32 without a length limit, returning the human-readable part as written.
fn bech32_decode(text: &str) -> Result<(String, Vec<u8>), String> {
    if text.to_lowercase() != text && text.to_uppercase() != text {
        return Err("mixed case".into());
    }
    let position = text.rfind('1').unwrap_or(0);
    if position < 1 || position + 7 > text.len() {
        return Err(format!(
            "separator '1' at invalid position: pos={position}, len={}",
            text.len()
        ));
    }
    let hrp = &text[..position];
    if let Some((index, character)) = hrp.char_indices().find(|(_, c)| !('!'..='~').contains(c)) {
        return Err(format!(
            "invalid character human-readable part: s[{index}]={}",
            u32::from(character)
        ));
    }
    let lower = text.to_lowercase();
    let mut values = Vec::new();
    for (index, character) in lower[position + 1..].char_indices() {
        let value = BECH32_CHARSET
            .iter()
            .position(|&c| char::from(c) == character)
            .ok_or_else(|| {
                format!(
                    "invalid character data part: s[{index}]={}",
                    u32::from(character)
                )
            })?;
        values.push(value as u8);
    }
    if bech32_polymod(
        bech32_hrp_expand(hrp)
            .into_iter()
            .chain(values.iter().copied()),
    ) != 1
    {
        return Err("invalid checksum".into());
    }
    let data = convert_bits(&values[..values.len() - 6], 5, 8, false)?;
    Ok((hrp.to_owned(), data))
}

#[cfg(test)]
mod tests {
    use super::*;

    const X25519_SECRET: &str =
        "AGE-SECRET-KEY-15LU0M5H5H3FTGHTNFAVEHTKV5J58LKS4NPW8QSQ4RKX5926HM8WQ27930Q";
    const X25519_PUBLIC: &str = "age1058fuzk0gjtcvkmzmk4v8tt346854jmrfaq998zskd7hgjy5643qxfrukl";
    /// Encrypted to `X25519_PUBLIC` by the reference.
    const X25519_FILE: &str = "-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB6cHdHWHZUR3lvalhBU2VM
WURWS3BWbldyWS9YU3FlaExFVkhQUTY3TjI0CmxrSThjMFUvOS9rWlZ0Q0tYblQv
QUJieGs1Tm43Ym5sSlVtdVZEWG15UU0KLS0tIElzNU9ZN1ZETGFQYkcyQ3NiK1Bx
cVc3L1I1Y2hocUZHYndaOCs4NVdPeW8KjMAHkcAdy6OCqXi3Xn0azHU8RvzS0IfT
c9DawNYRZJuMDpIJS44bFDI7
-----END AGE ENCRYPTED FILE-----
";

    #[test]
    fn reference_files_decrypt() {
        assert_eq!(public_keys(X25519_SECRET).unwrap(), [X25519_PUBLIC]);
        let plaintext = decrypt(X25519_FILE.as_bytes(), &[X25519_SECRET]).unwrap();
        assert_eq!(&*plaintext, b"hello age\n");
        // A hybrid key and file generated by the reference.
        let secret =
            "AGE-SECRET-KEY-PQ-17F5G28S8QE8PEZJFW0GUGZARH7DYZYMTZ0QYG6EJNP9UWXQ6RUYSEL4PGF";
        assert!(
            public_keys(secret).unwrap()[0].starts_with("age1pq1zsf8px0ptetpkdqeq2kfvwvg9xapaajxg")
        );
        let plaintext = decrypt(include_bytes!("age/hybrid.age"), &["", secret]).unwrap();
        assert_eq!(&*plaintext, b"mixed-port: 7890\n");
    }

    #[test]
    fn round_trips_across_chunk_boundaries() {
        let (x25519_secret, x25519_public) = generate_x25519();
        let (hybrid_secret, hybrid_public) = generate_hybrid();
        assert_eq!(
            public_keys(&hybrid_secret).unwrap(),
            std::slice::from_ref(&hybrid_public)
        );
        for size in [0, 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE] {
            let data: Vec<u8> = (0..size).map(|index| index as u8).collect();
            for (secret, public) in [
                (&x25519_secret, &x25519_public),
                (&hybrid_secret, &hybrid_public),
            ] {
                let armored = encrypt(&data, public).unwrap();
                assert_eq!(&*decrypt(&armored, &[secret]).unwrap(), data.as_slice());
            }
        }
    }

    #[test]
    fn mismatched_identities_and_plain_data() {
        let (_, public) = generate_x25519();
        let armored = encrypt(b"x", &public).unwrap();
        assert!(decrypt(&armored, &[X25519_SECRET]).is_err());
        assert_eq!(
            &*decrypt(b"proxies: []", &["not a key"]).unwrap(),
            b"proxies: []"
        );
        assert!(verify_secret_key("# comment only").is_err());
    }
}
