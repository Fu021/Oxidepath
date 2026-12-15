//! TLS control records, key method 2 and PUSH_REPLY negotiation.
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use std::{
    fmt::Write as _,
    io::{self, Read, Write},
    net::Ipv4Addr,
    sync::Arc,
};
use tokio_rustls::rustls::{
    ClientConfig, ClientConnection, RootCertStore,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};

use super::{
    Control, Settings,
    crypto::derive,
    data::{self, Data},
    invalid,
};
use crate::outbound::tls::chain_verifier;

fn tls(settings: &Settings) -> io::Result<ClientConnection> {
    let mut roots = RootCertStore::empty();
    let (count, _) = roots.add_parsable_certificates(
        CertificateDer::pem_slice_iter(settings.ca.as_bytes()).flatten(),
    );
    if count == 0 {
        return Err(invalid("invalid OpenVPN CA"));
    }
    let provider = Arc::new(default_provider());
    let verifier = chain_verifier(roots, provider.signature_verification_algorithms);
    let builder = ClientConfig::builder_with_details(provider, crate::ntp::time_provider())
        .with_safe_default_protocol_versions()
        .map_err(invalid)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = if settings.cert.trim().is_empty() {
        builder.with_no_client_auth()
    } else {
        let chain = CertificateDer::pem_slice_iter(settings.cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let key = PrivateKeyDer::from_pem_slice(settings.key.as_bytes()).map_err(invalid)?;
        builder.with_client_auth_cert(chain, key).map_err(invalid)?
    };
    config.enable_sni = false;
    let name = ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into());
    ClientConnection::new(Arc::new(config), name).map_err(invalid)
}

fn field(out: &mut Vec<u8>, value: &str) {
    if value.is_empty() {
        out.extend_from_slice(&[0, 0]);
        return;
    }
    let n = value.len().min(65534);
    out.extend_from_slice(&((n + 1) as u16).to_be_bytes());
    out.extend_from_slice(&value.as_bytes()[..n]);
    out.push(0);
}

impl Settings {
    fn client_record(&self, source: &[u8; 112], user: &str, password: &str) -> Vec<u8> {
        let primary = self.offered.first().unwrap_or(&self.cipher);
        let proto = if self.tcp { "TCPv4_CLIENT" } else { "UDPv4" };
        let (mtu, comp) = if self.lzo {
            (1544, "comp-lzo,")
        } else {
            (1550, "")
        };
        // The reference advertises keysize 128 for AES-192 too.
        let size = if primary.contains("256") || primary == "CHACHA20-POLY1305" {
            256
        } else {
            128
        };
        let options = format!(
            "V4,dev-type tun,link-mtu {mtu},tun-mtu 1500,proto {proto},{comp}cipher {primary},auth {},keysize {size},key-method 2,tls-client",
            self.digest.name()
        );
        let version = self
            .peer_info
            .get("IV_VER")
            .map_or("mihomo-openvpn", String::as_str);
        let ciphers = if self.offered.is_empty() {
            primary.clone()
        } else {
            self.offered.join(":")
        };
        let mut info = format!("IV_VER={version}\nIV_PROTO=22\n");
        if self.lzo {
            info.push_str("IV_LZO=1\n")
        }
        writeln!(info, "IV_CIPHERS={ciphers}").unwrap();
        for (key, value) in &self.peer_info {
            if !(matches!(key.as_str(), "IV_VER" | "IV_PROTO" | "IV_CIPHERS")
                || key == "IV_LZO" && self.lzo)
            {
                writeln!(info, "{key}={value}").unwrap();
            }
        }
        let mut record = vec![0, 0, 0, 0, 2];
        record.extend_from_slice(source);
        for value in [options.as_str(), user, password, &info] {
            field(&mut record, value)
        }
        record
    }

    fn negotiate(&self, pushed: &[String], single: Option<&String>) -> io::Result<String> {
        if pushed.is_empty() && single.is_none() {
            return Ok(self.cipher.clone());
        }
        if !self.offered.is_empty() {
            let choices = if pushed.is_empty() {
                std::slice::from_ref(single.unwrap())
            } else {
                pushed
            };
            return choices
                .iter()
                .find(|c| self.offered.contains(c))
                .or(self.fallback.as_ref())
                .cloned()
                .ok_or_else(|| invalid("no common OpenVPN data cipher"));
        }
        if let Some(cipher) = single {
            if cipher != &self.cipher
                && let Some(fallback) = &self.fallback
            {
                return Ok(fallback.clone());
            }
            return Ok(cipher.clone());
        }
        Ok(pushed
            .iter()
            .find(|c| data::supported(c))
            .map_or(&self.cipher, |c| self.fallback.as_ref().unwrap_or(c))
            .clone())
    }
}

#[derive(Default)]
struct Push {
    user: Option<String>,
    token: Option<String>,
    networks: Vec<IpNet>,
    peer: Option<u32>,
    cipher: Option<String>,
    ciphers: Vec<String>,
}

impl Push {
    fn parse(&mut self, msg: &[u8]) -> io::Result<bool> {
        let msg = std::str::from_utf8(msg).map_err(invalid)?;
        if msg.starts_with("AUTH_FAILED") || msg.starts_with("RESTART") || msg.starts_with("HALT") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "OpenVPN server rejected session",
            ));
        }
        if !msg.starts_with("PUSH_REPLY") {
            return Ok(false);
        }
        let mut more = false;
        for option in msg.split(',').skip(1) {
            let parts: Vec<_> = option.split_whitespace().collect();
            match parts.as_slice() {
                ["ifconfig", local, mask, ..] => {
                    let mask = u32::from(mask.parse::<Ipv4Addr>().map_err(invalid)?);
                    let prefix = if mask.leading_ones() + mask.trailing_zeros() == 32 {
                        mask.leading_ones() as u8
                    } else {
                        32
                    };
                    let net =
                        IpNet::new(local.parse::<Ipv4Addr>().map_err(invalid)?.into(), prefix)
                            .map_err(invalid)?;
                    self.networks.push(net);
                }
                ["ifconfig-ipv6", local, ..] => self.networks.push(local.parse().map_err(invalid)?),
                ["peer-id", value, ..] => {
                    let id = value.parse::<u32>().map_err(invalid)?;
                    if id > 0xffffff {
                        return Err(invalid("invalid OpenVPN peer ID"));
                    }
                    self.peer = Some(id);
                }
                ["auth-token", value, ..] => self.token = Some(value.to_string()),
                ["auth-token-user", value, ..] => {
                    self.user = Some(
                        String::from_utf8(STANDARD.decode(value).map_err(invalid)?)
                            .map_err(invalid)?,
                    )
                }
                ["cipher", value, ..] => self.cipher = Some(data::normalize(value)),
                ["data-ciphers" | "ncp-ciphers", value, ..] => self.ciphers.extend(
                    value
                        .split(':')
                        .filter(|v| !v.is_empty())
                        .map(data::normalize),
                ),
                ["push-continuation", "2", ..] => more = true,
                _ => {}
            }
        }
        Ok(!more)
    }
}

async fn flush(control: &mut Control, tls: &mut ClientConnection) -> io::Result<()> {
    let mut outgoing = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut outgoing)?;
    }
    control.write_tls(&outgoing).await
}

async fn receive(
    control: &mut Control,
    tls: &mut ClientConnection,
    buffer: &mut Vec<u8>,
    packet: &[u8],
) -> io::Result<()> {
    let mut wire = packet;
    while !wire.is_empty() {
        if tls.read_tls(&mut wire)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let state = tls.process_new_packets().map_err(invalid)?;
        let n = state.plaintext_bytes_to_read();
        if buffer.len() + n > 1 << 20 {
            return Err(invalid("OpenVPN control buffer limit"));
        }
        if n != 0 {
            let offset = buffer.len();
            buffer.resize(offset + n, 0);
            tls.reader().read_exact(&mut buffer[offset..])?;
        }
        if state.peer_has_closed() && n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    flush(control, tls).await
}

fn server_record(bytes: &[u8]) -> io::Result<Option<usize>> {
    if bytes.starts_with(b"AUTH_FAILED") {
        return Err(invalid("OpenVPN authentication failed"));
    }
    if bytes.len() < 69 {
        return Ok(None);
    }
    if bytes[..4] != [0; 4] || bytes[4] & 0xf != 2 {
        return Err(invalid("invalid OpenVPN key method"));
    }
    let mut pos = 69;
    for i in 0..4 {
        let tail = &bytes[pos..];
        if i > 0 && (tail.is_empty() || tail.starts_with(b"PUSH_") || tail.starts_with(b"AUTH_")) {
            break;
        }
        if tail.len() < 2 {
            return Ok(None);
        }
        let n = u16::from_be_bytes([tail[0], tail[1]]) as usize;
        if tail.len() < n + 2 {
            return Ok(None);
        }
        pos += n + 2;
    }
    Ok(Some(pos))
}

// Keep the TLS reader alive after PUSH_REPLY. Servers can rotate credentials
// independently of a soft reset and can revoke authentication at any time.
pub(super) struct Exchange {
    settings: Arc<Settings>,
    tls: ClientConnection,
    buffer: Vec<u8>,
    push: Push,
    credentials: (String, String),
    stage: Stage,
}

enum Stage {
    Tls,
    Method([u8; 112]),
    WaitingForPush(Box<[u8; 256]>),
    Established,
}

impl Exchange {
    pub(super) fn established(&self) -> bool {
        matches!(self.stage, Stage::Established)
    }

    pub(super) fn transition(&self) -> std::time::Duration {
        self.settings.transition
    }

    pub(super) async fn restart(&mut self, control: &mut Control) -> io::Result<()> {
        self.buffer.clear();
        self.tls = tls(&self.settings)?;
        self.stage = Stage::Tls;
        flush(control, &mut self.tls).await
    }

    fn channel(&self, material: &[u8; 256], key_id: u8) -> io::Result<Data> {
        let cipher = self
            .settings
            .negotiate(&self.push.ciphers, self.push.cipher.as_ref())?;
        let mut channel = Data::new(
            material,
            &cipher,
            self.settings.digest,
            self.push.peer.unwrap_or(0xffffff),
            self.settings.lzo,
        )?;
        channel.set_key_id(key_id);
        Ok(channel)
    }

    pub(super) async fn advance(
        &mut self,
        control: &mut Control,
        packet: &[u8],
    ) -> io::Result<Option<Data>> {
        receive(control, &mut self.tls, &mut self.buffer, packet).await?;
        if matches!(self.stage, Stage::Tls) && !self.tls.is_handshaking() {
            let mut source = [0; 112];
            aws_lc_rs::rand::fill(&mut source).map_err(invalid)?;
            let (user, password) = &self.credentials;
            self.tls
                .writer()
                .write_all(&self.settings.client_record(&source, user, password))?;
            flush(control, &mut self.tls).await?;
            self.stage = Stage::Method(source);
        }
        let mut channel = None;
        if let Stage::Method(source) = &self.stage {
            let Some(consumed) = server_record(&self.buffer)? else {
                return Ok(None);
            };
            let material = derive(source, &self.buffer[5..69], &control.local, &control.remote);
            self.buffer.drain(..consumed);
            if control.key_id == 0 {
                self.tls.writer().write_all(b"PUSH_REQUEST\0")?;
                flush(control, &mut self.tls).await?;
                self.stage = Stage::WaitingForPush(Box::new(material));
            } else {
                // A rekey retains the original assignment and needs no PUSH_REQUEST.
                channel = Some(self.channel(&material, control.key_id)?);
                self.stage = Stage::Established;
            }
        }
        while let Some(pos) = self.buffer.iter().position(|&b| b == 0) {
            let mut followup = Push::default();
            let push = if self.established() {
                &mut followup
            } else {
                &mut self.push
            };
            let complete = push.parse(&self.buffer[..pos])?;
            self.buffer.drain(..=pos);
            if let Some(token) = push.token.take() {
                if let Some(user) = push.user.take().filter(|value| !value.is_empty()) {
                    self.credentials.0 = user;
                }
                self.credentials.1 = token;
            }
            if complete && let Stage::WaitingForPush(material) = &self.stage {
                if self.push.networks.is_empty() {
                    return Err(invalid("OpenVPN server did not assign an IP address"));
                }
                channel = Some(self.channel(material, 0)?);
                self.stage = Stage::Established;
            }
        }
        Ok(channel)
    }
}

pub(super) async fn handshake(
    control: &mut Control,
    settings: Arc<Settings>,
) -> io::Result<(Vec<IpNet>, Data, Exchange)> {
    control.reset().await?;
    let mut exchange = Exchange {
        tls: tls(&settings)?,
        buffer: Vec::new(),
        push: Push::default(),
        credentials: (settings.username.clone(), settings.password.clone()),
        stage: Stage::Tls,
        settings,
    };
    flush(control, &mut exchange.tls).await?;
    loop {
        let packet = control.read_tls().await?;
        if let Some(channel) = exchange.advance(control, &packet).await? {
            return Ok((
                std::mem::take(&mut exchange.push.networks),
                channel,
                exchange,
            ));
        }
    }
}
