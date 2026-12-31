//! Standalone command-line tools for key generation, data conversion and configuration edits.

pub(crate) mod yq;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use curve25519_dalek::{EdwardsPoint, Scalar, montgomery::MontgomeryPoint};
use ml_kem::{KeyExport, MlKem768, kem::Kem};

const USAGE: &str = "Using: generate uuid/ss-password/reality-keypair/wg-keypair/ech-keypair/vless-mlkem768/vless-x25519/sudoku-keypair/sudoku-v2-keypair/sudoku-v2-user";

/// Runs `generate` with the arguments after the subcommand and returns the
/// exit status. Misuse ends like a Go panic: a message on stderr and status 2.
pub(crate) fn generate(args: &[String]) -> i32 {
    finish(run(args).map(|output| print!("{output}")))
}

/// Runs `convert-ruleset` with the arguments after the subcommand.
pub(crate) fn convert_ruleset(args: &[String]) -> i32 {
    finish(crate::rules::provider::convert::main(args))
}

/// Runs `age` with the arguments after the subcommand; unknown actions do nothing.
pub(crate) fn age(args: &[String]) -> i32 {
    finish(run_age(args))
}

fn run_age(args: &[String]) -> Result<(), String> {
    use std::io::{Read, Write};

    let index_error = |index: usize| {
        format!(
            "runtime error: index out of range [{index}] with length {}",
            args.len()
        )
    };
    let Some(action) = args.first() else {
        return Err("Using: age keygen/keygen-pq/convert/decrypt/encrypt".into());
    };
    match action.as_str() {
        "keygen" | "keygen-pq" => {
            let (secret, public) = if action == "keygen" {
                crate::age::generate_x25519()
            } else {
                crate::age::generate_hybrid()
            };
            let created = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            print!("# created: {created}\n# public key: {public}\n{secret}\n");
        }
        "convert" => {
            let secret = args.get(1).ok_or_else(|| index_error(1))?;
            for public in crate::age::public_keys(secret)? {
                println!("{public}");
            }
        }
        "decrypt" | "encrypt" => {
            if args.len() < 3 {
                return Err(if action == "decrypt" {
                    "Using: age decrypt <secret_key> <source_file> <target_file>".into()
                } else {
                    "Using: age encrypt <public_key> <source_file> <target_file>".into()
                });
            }
            let data = if args[2] == "-" {
                let mut data = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut data)
                    .map_err(|error| error.to_string())?;
                data
            } else {
                std::fs::read(&args[2]).map_err(|error| go_path_error("open", &args[2], &error))?
            };
            let result = if action == "decrypt" {
                crate::age::decrypt(&data, &[&args[1]])?.into_owned()
            } else {
                crate::age::encrypt(&data, &args[1])?
            };
            let target = args.get(3).ok_or_else(|| index_error(3))?;
            if target == "-" {
                std::io::stdout()
                    .write_all(&result)
                    .map_err(|error| error.to_string())?;
            } else {
                write_file(target, &result)
                    .map_err(|error| go_path_error("open", target, &error))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Writes like Go's `os.WriteFile(name, data, 0644)`.
fn write_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    options.open(path)?.write_all(data)
}

/// Formats an I/O error like Go's `*PathError`.
fn go_path_error(operation: &str, path: &str, error: &std::io::Error) -> String {
    if cfg!(windows) {
        return format!("{operation} {path}: {}", crate::logging::go_errno(error));
    }
    let message = match error.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".to_owned(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        std::io::ErrorKind::IsADirectory => "is a directory".to_owned(),
        _ => error.to_string(),
    };
    format!("{operation} {path}: {message}")
}

fn finish(result: Result<(), String>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("panic: {message}\n\ngoroutine 1 [running]:\nmain.main()");
            2
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let Some(command) = args.first() else {
        return Err(USAGE.into());
    };
    Ok(match command.as_str() {
        "uuid" => format!("{}\n", uuid_v4()),
        "ss-password" => {
            const SS_USAGE: &str = "Using: generate ss-password <128|256|512>";
            if args.len() != 2 {
                return Err(SS_USAGE.into());
            }
            let bits = go_atoi(&args[1]).ok_or(SS_USAGE)?;
            if !matches!(bits, 128 | 256 | 512) {
                return Err(SS_USAGE.into());
            }
            format!(
                "{}\n",
                STANDARD.encode(&random::<64>()[..bits as usize / 8])
            )
        }
        "reality-keypair" => {
            let private = clamp(random());
            format!(
                "PrivateKey: {}\nPublicKey: {}\n",
                URL_SAFE_NO_PAD.encode(private),
                URL_SAFE_NO_PAD.encode(x25519_public(private))
            )
        }
        "wg-keypair" => {
            let private = clamp(random());
            format!(
                "PrivateKey: {}\nPublicKey: {}\n",
                STANDARD.encode(private),
                STANDARD.encode(x25519_public(private))
            )
        }
        "ech-keypair" => {
            let Some(name) = args.get(1) else {
                return Err("Using: generate ech-keypair <plain_server_name>".into());
            };
            ech_keypair(name)?
        }
        "vless-mlkem768" => {
            let seed: [u8; 64] = match args.get(1).filter(|seed| !seed.is_empty()) {
                Some(text) => go_raw_url_decode(text)
                    .try_into()
                    .map_err(|_| format!("invalid length of ML-KEM-768 seed: {text}"))?,
                None => random(),
            };
            let key = <MlKem768 as Kem>::DecapsulationKey::from_seed(seed.into());
            let client = key.encapsulation_key().to_bytes();
            lazy_config(
                &format!("Seed: {}", URL_SAFE_NO_PAD.encode(seed)),
                &URL_SAFE_NO_PAD.encode(seed),
                &format!("Client: {}", URL_SAFE_NO_PAD.encode(client)),
                &URL_SAFE_NO_PAD.encode(client),
                blake3::hash(&client).as_bytes(),
            )
        }
        "vless-x25519" => {
            let private: [u8; 32] = match args.get(1).filter(|key| !key.is_empty()) {
                Some(text) => go_raw_url_decode(text)
                    .try_into()
                    .map_err(|_| format!("invalid length of X25519 private key: {text}"))?,
                None => random(),
            };
            let private = clamp(private);
            let password = x25519_public(private);
            lazy_config(
                &format!("PrivateKey: {}", URL_SAFE_NO_PAD.encode(private)),
                &URL_SAFE_NO_PAD.encode(private),
                &format!("Password: {}", URL_SAFE_NO_PAD.encode(password)),
                &URL_SAFE_NO_PAD.encode(password),
                blake3::hash(&password).as_bytes(),
            )
        }
        "sudoku-keypair" => {
            // A master scalar x and a random split x = r + k, printed as r || k.
            let master = Scalar::from_bytes_mod_order_wide(&random());
            let public = EdwardsPoint::mul_base(&master).compress();
            let r = Scalar::from_bytes_mod_order_wide(&random());
            let k = master - r;
            format!(
                "PrivateKey: {}{}\nPublicKey: {}\n",
                hex(r.as_bytes()),
                hex(k.as_bytes()),
                hex(public.as_bytes())
            )
        }
        "sudoku-v2-keypair" | "sudoku-v2-user" => {
            use sha2::{Digest, Sha256};

            let private = random();
            let public = x25519_public(private);
            let secret = URL_SAFE_NO_PAD.encode(private);
            let (label, value, server, client) = if command == "sudoku-v2-user" {
                // The credential includes the UID derived from the original, unclamped bytes.
                let mut credential = [0; 40];
                credential[..8].copy_from_slice(&Sha256::digest(private)[..8]);
                credential[8..].copy_from_slice(&public);
                let value = URL_SAFE_NO_PAD.encode(credential);
                let users = format!("users: [{{key: \"{value}\"}}]");
                ("Credential", value, users, format!("key: \"{secret}\""))
            } else {
                let value = URL_SAFE_NO_PAD.encode(public);
                let client = format!("server-key: \"{value}\"");
                ("PublicKey", value, format!("key: \"{secret}\""), client)
            };
            format!(
                "PrivateKey: {secret}\n{label}: {value}\n-----------------------\n      Lazy-Config      \n-----------------------\n\
                 [Server] {server}\n[Client] {client}\n"
            )
        }
        // mihomo prints nothing for other names.
        _ => String::new(),
    })
}

fn lazy_config(first: &str, server: &str, second: &str, client: &str, hash32: &[u8; 32]) -> String {
    format!(
        "{first}\n{second}\nHash32: {}\n-----------------------\n      Lazy-Config      \n-----------------------\n\
         [Server] decryption: \"mlkem768x25519plus.native.600s.{server}\"\n\
         [Client] encryption: \"mlkem768x25519plus.native.0rtt.{client}\"\n",
        URL_SAFE_NO_PAD.encode(hash32)
    )
}

/// An ECHConfigList with one X25519 config, and the PEM `ECH KEYS` block
/// holding the private key and the same config.
pub(crate) fn ech_keypair(public_name: &str) -> Result<String, String> {
    if public_name.len() > 255 {
        return Err(format!(
            "cryptobyte: pending child length {} exceeds 1-byte length prefix",
            public_name.len()
        ));
    }
    let private: [u8; 32] = random();
    let mut contents = vec![0]; // config id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&x25519_public(private));
    contents.extend_from_slice(&12u16.to_be_bytes());
    for aead in [1u16, 2, 3] {
        contents.extend_from_slice(&1u16.to_be_bytes()); // HKDF-SHA256
        contents.extend_from_slice(&aead.to_be_bytes());
    }
    contents.push(0); // maximum name length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions
    let mut config = 0xfe0du16.to_be_bytes().to_vec();
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);

    let mut list = (config.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&config);
    let mut keys = 32u16.to_be_bytes().to_vec();
    keys.extend_from_slice(&private);
    keys.extend_from_slice(&(config.len() as u16).to_be_bytes());
    keys.extend_from_slice(&config);

    let encoded = STANDARD.encode(&keys);
    let mut pem = String::from("-----BEGIN ECH KEYS-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END ECH KEYS-----\n");
    Ok(format!("Config: {}\nKey: {pem}\n", STANDARD.encode(&list)))
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand::fill(&mut bytes[..]);
    bytes
}

fn uuid_v4() -> String {
    let mut bytes: [u8; 16] = random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let text = hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &text[..8],
        &text[8..12],
        &text[12..16],
        &text[16..20],
        &text[20..]
    )
}

/// Clamps random bytes so equivalent X25519 private keys are not printed.
fn clamp(mut key: [u8; 32]) -> [u8; 32] {
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    key
}

fn x25519_public(private: [u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(private).to_bytes()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Go's `strconv.Atoi` for decimal text with an optional sign.
fn go_atoi(text: &str) -> Option<i64> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Go's `base64.RawURLEncoding.DecodeString` with the error ignored: the
/// bytes of complete groups before an invalid character, or all of them.
fn go_raw_url_decode(text: &str) -> Vec<u8> {
    let value = |byte: u8| match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let mut output = Vec::new();
    let mut group = Vec::with_capacity(4);
    for byte in text.bytes().filter(|byte| !matches!(byte, b'\r' | b'\n')) {
        let Some(sextet) = value(byte) else {
            return output;
        };
        group.push(sextet);
        if group.len() == 4 {
            output.push(group[0] << 2 | group[1] >> 4);
            output.push(group[1] << 4 | group[2] >> 2);
            output.push(group[2] << 6 | group[3]);
            group.clear();
        }
    }
    match group.len() {
        2 => output.push(group[0] << 2 | group[1] >> 4),
        3 => {
            output.push(group[0] << 2 | group[1] >> 4);
            output.push(group[1] << 4 | group[2] >> 2);
        }
        _ => {}
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_url_decoding_keeps_bytes_before_an_error() {
        assert_eq!(go_raw_url_decode("AQID"), [1, 2, 3]);
        assert_eq!(go_raw_url_decode("AQIDBA"), [1, 2, 3, 4]);
        assert_eq!(go_raw_url_decode("AQIDBA=="), [1, 2, 3]);
        assert_eq!(go_raw_url_decode("!AQID"), [] as [u8; 0]);
    }

    #[test]
    fn x25519_matches_a_known_vector() {
        // RFC 7748 section 6.1, Alice's key pair.
        let private: [u8; 32] = std::array::from_fn(|index| {
            u8::from_str_radix(
                &"77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
                    [index * 2..index * 2 + 2],
                16,
            )
            .unwrap()
        });
        assert_eq!(
            hex(&x25519_public(private)),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }
}
