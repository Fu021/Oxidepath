use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};

use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_RSA_SHA256};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    },
};

use crate::inbound::tls;

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Material {
    certificate: String,
    private_key: String,
    client_auth_type: String,
    client_auth_cert: String,
}

#[derive(Clone)]
pub(crate) struct Endpoint {
    pub address: String,
    pub directory: PathBuf,
    pub material: Material,
}

pub(super) struct Bound {
    pub listener: TcpListener,
    pub acceptor: TlsAcceptor,
    pub watcher: Option<Watcher>,
}

impl Endpoint {
    pub(super) async fn bind(&self, mark: u32) -> io::Result<Bound> {
        let endpoint = self.clone();
        let (config, watcher) = tokio::task::spawn_blocking(move || endpoint.configure())
            .await
            .map_err(io::Error::other)??;
        let listener = if self.address.starts_with(':') {
            super::server::bind_address(format!("[::]{}", self.address), mark).await?
        } else {
            super::server::bind_address(self.address.as_str(), mark).await?
        };
        Ok(Bound {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            watcher,
        })
    }

    fn configure(self) -> io::Result<(ServerConfig, Option<Watcher>)> {
        let Endpoint {
            directory,
            material,
            ..
        } = self;
        let (certificate, private_key) = (&material.certificate, &material.private_key);
        let mut watcher = None;
        let mut config = match (certificate.as_str(), private_key.as_str()) {
            ("", "") => {
                let (certificate, key) = generated_key_pair()?;
                material.load(&directory, &certificate, &key)?
            }
            ("", _) | (_, "") => {
                return Err(io::Error::other("TLS requires certificate and private-key"));
            }
            (certificate, private_key) => {
                let inline = certificate.contains("-----BEGIN ");
                if inline != private_key.contains("-----BEGIN ") {
                    return Err(io::Error::other(
                        "TLS requires two PEM values or two file paths",
                    ));
                }
                let previous = (!inline)
                    .then(|| versions(&directory, certificate, private_key))
                    .transpose()?;
                let config = material.load(&directory, certificate, private_key)?;
                if let Some(previous) = previous {
                    let resolver = Arc::new(RotatingCertificate(RwLock::new(Arc::clone(
                        &config.cert_resolver,
                    ))));
                    watcher = Some(Watcher {
                        previous,
                        resolver,
                        directory,
                        certificate: material.certificate,
                        private_key: material.private_key,
                    });
                }
                config
            }
        };
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        if let Some(watcher) = &watcher {
            config.cert_resolver = watcher.resolver.clone();
        }
        Ok((config, watcher))
    }
}

impl Material {
    fn load(
        &self,
        directory: &Path,
        certificate: &str,
        private_key: &str,
    ) -> io::Result<ServerConfig> {
        tls::Options {
            certificate,
            private_key,
            client_auth_type: &self.client_auth_type,
            client_auth_cert: &self.client_auth_cert,
        }
        .config(directory, Vec::new())?
        .ok_or_else(|| io::Error::other("TLS requires certificate and private-key"))
    }
}

fn generated_key_pair() -> io::Result<(String, String)> {
    let key = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(io::Error::other)?;
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(1u64.into());
    params.not_before = now - time::Duration::days(365);
    params.not_after = now + time::Duration::days(365);
    let certificate = params.self_signed(&key).map_err(io::Error::other)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

#[derive(Debug)]
struct RotatingCertificate(RwLock<Arc<dyn ResolvesServerCert>>);

impl ResolvesServerCert for RotatingCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.read().unwrap().resolve(hello)
    }
}

type Versions = [(SystemTime, u64); 2];

pub(super) struct Watcher {
    resolver: Arc<RotatingCertificate>,
    directory: PathBuf,
    certificate: String,
    private_key: String,
    previous: Versions,
}

impl Watcher {
    pub async fn run(mut self) {
        let mut interval = tokio::time::interval(Duration::from_millis(400));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let refreshed = tokio::task::spawn_blocking(move || {
                self.refresh();
                self
            })
            .await;
            match refreshed {
                Ok(watcher) => self = watcher,
                Err(_) => return,
            }
        }
    }

    fn refresh(&mut self) {
        let Ok(next) = versions(&self.directory, &self.certificate, &self.private_key) else {
            return;
        };
        if next == self.previous {
            return;
        }
        if let Ok(config) =
            Material::default().load(&self.directory, &self.certificate, &self.private_key)
        {
            *self.resolver.0.write().unwrap() = config.cert_resolver;
            self.previous = next;
        }
    }
}

fn versions(directory: &Path, certificate: &str, key: &str) -> io::Result<Versions> {
    let stamp = |path: &str| -> io::Result<(SystemTime, u64)> {
        let info = fs::metadata(directory.join(path))?;
        Ok((info.modified()?, info.len()))
    };
    Ok([stamp(certificate)?, stamp(key)?])
}
