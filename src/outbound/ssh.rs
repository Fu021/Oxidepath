use std::{borrow::Cow, fs, io, net::IpAddr, path::Path, str::FromStr, sync::Arc};

use rand::Rng;
use russh::{
    SshId,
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

/// golang.org/x/crypto/ssh's default host-key preference: ECDSA, then RSA, then Ed25519.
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
];

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct SshOptions {
    name: String,
    server: String,
    port: u16,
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
        if options.name.is_empty() || options.server.is_empty() || options.port == 0 {
            return Err(invalid(
                "SSH outbounds require a name, server and nonzero port",
            ));
        }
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
                port: options.port,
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

    /// x/crypto tries public-key authentication before the password.
    async fn authenticate(&self, handle: &mut Handle<Verifier>) -> Result<bool, russh::Error> {
        if let Some(key) = &self.key {
            let hash = if key.algorithm().is_rsa() {
                handle.best_supported_rsa_hash().await?.flatten()
            } else {
                None
            };
            let key = PrivateKeyWithHashAlg::new(Arc::clone(key), hash);
            if handle
                .authenticate_publickey(self.username.as_str(), key)
                .await?
                .success()
            {
                return Ok(true);
            }
        }
        if !self.password.is_empty() {
            return Ok(handle
                .authenticate_password(self.username.as_str(), self.password.as_str())
                .await?
                .success());
        }
        Ok(false)
    }
}

/// Mirrors `ssh.ParseAuthorizedKey`: `[options] <type> <base64> [comment]`.
fn parse_authorized_key(line: &str) -> io::Result<PublicKey> {
    let error = || invalid("parse host key :<nil>");
    let line = line.trim();
    if let Ok(key) = PublicKey::from_openssh(line) {
        return Ok(key);
    }
    // Skip a leading options field such as `cert-authority` or `no-pty,from="..."`.
    let mut fields = line.splitn(2, char::is_whitespace);
    fields.next();
    PublicKey::from_openssh(fields.next().ok_or_else(error)?.trim_start()).map_err(|_| error())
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
}
