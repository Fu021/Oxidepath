use std::{borrow::Cow, fs, io, net::IpAddr, path::Path, str::FromStr, sync::Arc};

use rand::Rng;
use russh::{
    MethodKind, SshId,
    client::{self, Handle},
    keys::{
        Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
        PublicKeyOrCertificate, decode_secret_key,
    },
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Mutex as AsyncMutex,
};

use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{
        BoxedProxyStream, Target, check_dialer_cycle, dial_endpoint_with, dial_via_proxy,
        statistics::make_id,
    },
};

use super::{Dialing, HealthHistory, group::invalid};

/// Match the reference order, with the composite key after conventional keys.
const HOST_KEY_ALGORITHMS: &[Algorithm] = &[
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa { hash: None },
    Algorithm::Ed25519,
    Algorithm::MlDsa44Ed25519,
];

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct SshOptions {
    name: String,
    server: String,
    #[serde(
        default = "super::scalar::missing_port",
        deserialize_with = "super::scalar::port"
    )]
    port: i64,
    username: String,
    password: String,
    private_key: String,
    private_key_passphrase: String,
    host_key: Vec<String>,
    host_key_algorithms: Vec<String>,
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Ssh {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub server: Target,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    config: Arc<client::Config>,
    username: String,
    password: String,
    key: Option<Arc<PrivateKey>>,
    host_keys: Arc<[PublicKey]>,
    /// mihomo shares one SSH client per outbound and redials once it has shut down.
    client: AsyncMutex<Option<Session>>,
}

#[derive(Clone)]
struct Session {
    handle: Arc<Handle<Verifier>>,
    remote: IpAddr,
}

struct Verifier {
    /// Empty accepts every server key, like `ssh.InsecureIgnoreHostKey`.
    host_keys: Arc<[PublicKey]>,
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(self.host_keys.is_empty()
            || matches!(key, PublicKeyOrCertificate::PublicKey { key, .. }
                if self.host_keys.iter().any(|expected| expected.key_data() == key.key_data())))
    }
}

impl Ssh {
    pub fn new(options: SshOptions, directory: &Path) -> io::Result<Self> {
        super::scalar::require_port(options.port)?;
        let key = if options.private_key.is_empty() {
            None
        } else {
            let text = if options.private_key.contains("PRIVATE KEY") {
                options.private_key
            } else {
                let path = crate::controller::ui::configured_path(
                    directory,
                    Some(Path::new(&options.private_key)),
                    None,
                )?
                .ok_or_else(|| invalid("empty SSH private key path"))?;
                fs::read_to_string(path)?
            };
            let passphrase =
                Some(options.private_key_passphrase.as_str()).filter(|v| !v.is_empty());
            Some(Arc::new(
                decode_secret_key(&text, passphrase).map_err(invalid)?,
            ))
        };
        let host_keys = options
            .host_key
            .iter()
            .map(|line| parse_authorized_key(line))
            .collect::<io::Result<Arc<[_]>>>()?;
        let algorithms = if options.host_key_algorithms.is_empty() {
            Cow::Borrowed(HOST_KEY_ALGORITHMS)
        } else {
            Cow::Owned(
                options
                    .host_key_algorithms
                    .iter()
                    .filter_map(|name| Algorithm::from_str(name).ok())
                    .collect(),
            )
        };
        let mut rng = rand::rng();
        let version = if rng.random_bool(0.5) {
            format!("SSH-2.0-OpenSSH_7.{}", rng.random_range(0..10))
        } else {
            format!("SSH-2.0-OpenSSH_8.{}", rng.random_range(0..9))
        };
        let config = client::Config {
            client_id: SshId::Standard(version.into()),
            preferred: russh::Preferred {
                key: algorithms,
                ..Default::default()
            },
            ..Default::default()
        };
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            server: Target {
                host: options.server,
                port: super::scalar::dial_port(options.port),
            },
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            config: Arc::new(config),
            username: options.username,
            password: options.password,
            key,
            host_keys,
            client: AsyncMutex::default(),
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        check_dialer_cycle(&self.id)?;
        let session = self.session(config, resolver).await?;
        let channel = session
            .handle
            .channel_open_direct_tcpip(target.host.as_str(), u32::from(target.port), "0.0.0.0", 0)
            .await
            .map_err(io::Error::other)?;
        Ok((Box::new(channel.into_stream()), session.remote))
    }

    async fn session(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Session> {
        let mut client = self.client.lock().await;
        if let Some(session) = client.as_ref()
            && !session.handle.is_closed()
        {
            return Ok(session.clone());
        }
        *client = None;
        let session = if self.dialer_proxy.is_empty() {
            let (socket, remote) = dial_endpoint_with(
                &self.server,
                config,
                resolver.map(Arc::as_ref),
                Some(&self.dialing),
            )
            .await?;
            self.handshake(socket, remote).await?
        } else {
            let (socket, remote) =
                dial_via_proxy(&self.id, &self.dialer_proxy, &self.server, config, resolver)
                    .await?;
            self.handshake(socket, remote).await?
        };
        *client = Some(session.clone());
        Ok(session)
    }

    async fn handshake(
        &self,
        socket: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        remote: IpAddr,
    ) -> io::Result<Session> {
        let verifier = Verifier {
            host_keys: Arc::clone(&self.host_keys),
        };
        let mut handle = client::connect_stream(Arc::clone(&self.config), socket, verifier)
            .await
            .map_err(io::Error::other)?;
        if !self
            .authenticate(&mut handle)
            .await
            .map_err(io::Error::other)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ssh: unable to authenticate",
            ));
        }
        Ok(Session {
            handle: Arc::new(handle),
            remote,
        })
    }

    /// 先协商服务端允许的方式。公钥优先，每种凭据最多用一次，
    /// 每一步都重新读取允许的方式，以支持要求两步认证的服务端。
    async fn authenticate(&self, handle: &mut Handle<Verifier>) -> Result<bool, russh::Error> {
        let user = self.username.as_str();
        let mut key = self.key.as_ref();
        let mut password = (!self.password.is_empty()).then_some(self.password.as_str());
        let mut result = handle.authenticate_none(user).await?;
        while let client::AuthResult::Failure {
            remaining_methods, ..
        } = result
        {
            result = if remaining_methods.contains(&MethodKind::PublicKey)
                && let Some(key) = key.take()
            {
                let hash = if key.algorithm().is_rsa() {
                    handle.best_supported_rsa_hash().await?.flatten()
                } else {
                    None
                };
                let key = PrivateKeyWithHashAlg::new(Arc::clone(key), hash);
                handle.authenticate_publickey(user, key).await?
            } else if remaining_methods.contains(&MethodKind::Password)
                && let Some(password) = password.take()
            {
                handle.authenticate_password(user, password).await?
            } else {
                return Ok(false);
            };
        }
        Ok(true)
    }
}

/// Mirrors `ssh.ParseAuthorizedKey`: `[options] <type> <base64> [comment]`.
fn parse_authorized_key(text: &str) -> io::Result<PublicKey> {
    fn decode(line: &str) -> Option<PublicKey> {
        let mut fields = line.split([' ', '\t']).filter(|field| !field.is_empty());
        // Keep the declared type so ssh-key checks it against the encoded key.
        PublicKey::from_openssh(&format!("{} {}", fields.next()?, fields.next()?)).ok()
    }

    for line in text.lines() {
        let line = line.split('\r').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(key) = decode(line) {
            return Ok(key);
        }
        // A single options field can include spaces and escaped quotes.
        let mut quoted = false;
        for (index, byte) in line.bytes().enumerate() {
            match byte {
                b'"' if index == 0 || line.as_bytes()[index - 1] != b'\\' => quoted = !quoted,
                b' ' | b'\t' if !quoted => {
                    if let Some(key) = decode(&line[index + 1..]) {
                        return Ok(key);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    Err(invalid("parse host key :<nil>"))
}

#[cfg(test)]
mod tests {
    use super::parse_authorized_key;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA6zqGpwDQX7217MbtRA27jsl//rxAUfJlUXzR83+DaH fixture";

    #[test]
    fn host_keys_accept_authorized_key_lines() {
        let plain = parse_authorized_key(KEY).unwrap();
        let optioned = parse_authorized_key(&format!("no-pty,from=\"127.0.0.1\" {KEY}")).unwrap();
        assert_eq!(plain.key_data(), optioned.key_data());
        assert!(parse_authorized_key("not a key").is_err());
    }

    #[test]
    fn host_keys_skip_comments_and_only_split_unquoted_options() {
        let expected = parse_authorized_key(KEY).unwrap();
        let tabbed = KEY.replace(' ', "\t  ");
        let line = format!("# disabled\r\n\ncommand=\"echo \\\"a b\\\"\",no-pty\t{tabbed}");
        assert_eq!(
            parse_authorized_key(&line).unwrap().key_data(),
            expected.key_data()
        );
        assert!(parse_authorized_key(&format!(" # {KEY}")).is_err());
        assert!(parse_authorized_key(&format!("command=\"echo {KEY}")).is_err());
        assert!(parse_authorized_key(&KEY.replace("ssh-ed25519", "ssh-rsa")).is_err());
    }
}
