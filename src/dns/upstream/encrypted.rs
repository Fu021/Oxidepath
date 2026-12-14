use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use percent_encoding::percent_decode_str;
use tokio_rustls::rustls::pki_types::ServerName;
use url::{Host, Url};

use super::Bootstrap;
use crate::tunnel::Target;

const DEFAULT_PORT: u16 = 853;

#[derive(PartialEq, Eq)]
pub(super) struct EncryptedTarget {
    pub(super) host: String,
    pub(super) options: UpstreamOptions,
    port: u16,
    ip: Option<IpAddr>,
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct UpstreamOptions {
    pub(super) skip_cert_verify: bool,
    pub(super) name_cert_verify: String,
    pub(super) disable_reuse: bool,
    pub(super) http3: bool,
    pub(super) prefer_h3: bool,
}

impl UpstreamOptions {
    pub(super) fn parse(url: &Url) -> io::Result<Self> {
        let mut options = Self::default();
        let Some(fragment) = url.fragment() else {
            return Ok(options);
        };
        let fragment = percent_decode_str(fragment)
            .decode_utf8()
            .map_err(io::Error::other)?;
        for part in fragment.split('&') {
            match part.split_once('=') {
                Some(("skip-cert-verify", option)) => options.skip_cert_verify = option == "true",
                Some(("name-cert-verify", option)) => options.name_cert_verify = option.into(),
                Some(("disable-reuse", option)) if url.scheme() == "tls" => {
                    options.disable_reuse = option == "true";
                }
                Some(("h3", option)) if url.scheme() == "https" => options.http3 = option == "true",
                Some(_) | None => {}
            }
        }
        Ok(options)
    }
}

impl EncryptedTarget {
    pub(super) fn parse(value: &str) -> io::Result<Self> {
        let url = Url::parse(value).map_err(io::Error::other)?;
        let host = match url.host() {
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            Some(Host::Domain(domain)) => domain.to_owned(),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DNS upstream requires a host",
                ));
            }
        };
        ServerName::try_from(host.as_str()).map_err(io::Error::other)?;
        let ip = host.parse().ok();
        Ok(Self {
            host,
            options: UpstreamOptions::parse(&url)?,
            port: url.port().unwrap_or(DEFAULT_PORT),
            ip,
        })
    }

    pub(super) fn address(&self) -> Option<SocketAddr> {
        self.ip.map(|ip| SocketAddr::new(ip, self.port))
    }

    pub(super) fn target(&self) -> Target {
        Target {
            host: self.host.clone(),
            port: self.port,
        }
    }

    pub(super) async fn addresses(&self, bootstrap: &Bootstrap) -> io::Result<Vec<SocketAddr>> {
        if let Some(address) = self.address() {
            return Ok(vec![address]);
        }
        let addresses = bootstrap.addresses(&self.host, self.port).await;
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "encrypted DNS upstream could not be resolved",
            ));
        }
        Ok(addresses)
    }
}
