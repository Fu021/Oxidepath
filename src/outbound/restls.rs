use std::{io, sync::Arc};

use serde::Deserialize;
use serde_json::Value;

use super::{
    group::invalid,
    tls::{CertificateCheck, Options},
    tls_fingerprint::{self, Mode, Profile},
};
use crate::tunnel::{
    restls::{Client, Config, GROUPS},
    shaped_tls::ClientSettings,
};

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub(super) struct Settings {
    password: String,
    version_hint: String,
    restls_script: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Plugin {
    host: String,
    password: String,
    version_hint: String,
    #[serde(default)]
    restls_script: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    skip_cert_verify: bool,
    #[serde(default)]
    name_cert_verify: String,
    #[serde(default)]
    force_tls12: bool,
}

pub(super) fn plugin(raw: Value, profile: &str) -> io::Result<Client> {
    let plugin: Plugin =
        serde_json::from_value(raw).map_err(|e| invalid(format!("invalid ResTLS options: {e}")))?;
    super::tls::validate_fingerprint(&plugin.fingerprint)?;
    let check = CertificateCheck::new(
        plugin.skip_cert_verify,
        &plugin.name_cert_verify,
        &plugin.fingerprint,
    )?;
    Settings {
        password: plugin.password,
        version_hint: plugin.version_hint,
        restls_script: plugin.restls_script,
    }
    .build(&plugin.host, profile, check, plugin.force_tls12)
}

impl Settings {
    pub(super) fn client(
        &self,
        server: &str,
        profile: &str,
        tls: Options<'_>,
        enabled: bool,
    ) -> io::Result<Option<Client>> {
        if self.password.is_empty() && self.version_hint.is_empty() && self.restls_script.is_empty()
        {
            return Ok(None);
        }
        if !enabled {
            return Err(invalid("ResTLS requires TLS"));
        }
        let check =
            CertificateCheck::new(tls.skip_cert_verify, tls.name_cert_verify, tls.fingerprint)?;
        self.build(server, profile, check, false).map(Some)
    }

    fn build(
        &self,
        server: &str,
        profile: &str,
        check: CertificateCheck,
        force_tls12: bool,
    ) -> io::Result<Client> {
        let tls12 = match self.version_hint.to_ascii_lowercase().as_str() {
            "tls12" => true,
            "tls13" => false,
            _ => return Err(invalid("invalid ResTLS version hint")),
        };
        let config = Config::new(&self.password, &self.restls_script, 0)
            .map_err(|_| invalid("invalid ResTLS script"))?;
        let settings = ClientSettings::new(check, None);
        // force-tls12 restricts negotiation, it does not change the authentication hint.
        let tls = if tls12 || force_tls12 {
            settings.tls12(&GROUPS)?
        } else {
            let mut tls = settings.config(None)?;
            let profile = Profile::parse(profile)
                .ok()
                .flatten()
                .unwrap_or(Profile::Chrome);
            tls_fingerprint::configure(&mut tls, profile, Mode::Tls);
            tls
        };
        Ok(Client {
            config,
            tls: Arc::new(tls),
            name: server.to_owned(),
            tls12,
        })
    }
}
