//! ShadowTLS wrapper for named TCP listeners.
use serde::Deserialize;
use std::{collections::HashMap, io};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};

use super::{HANDSHAKE_TIMEOUT, tunnel::parse_target};
use crate::{
    config::LogLevel,
    runtime::Snapshot,
    tunnel::{BoxedProxyStream, Target, inner, shadowtls::server, sniffer},
};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct Options {
    pub enable: bool,
    #[serde(default)]
    version: i32,
    #[serde(default)]
    password: String,
    #[serde(default)]
    users: Vec<User>,
    handshake: Option<Handshake>,
    #[serde(default)]
    handshake_for_server_name: HashMap<String, Handshake>,
    #[serde(default)]
    strict_mode: bool,
    #[serde(default)]
    wildcard_sni: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct User {
    name: String,
    password: String,
}

#[derive(Deserialize, Default)]
struct Handshake {
    dest: String,
    #[serde(default)]
    proxy: String,
}

impl Options {
    pub fn valid(&self) -> bool {
        (1..=3).contains(&self.version)
            && (self.version != 3 || !self.users.is_empty())
            && (self.handshake.as_ref().is_some_and(|h| !h.dest.is_empty())
                || (self.version == 3 && matches!(self.wildcard_sni.as_str(), "authed" | "all")))
            && (self.version == 1
                || self
                    .handshake_for_server_name
                    .iter()
                    .all(|(name, h)| !name.is_empty() && !h.dest.is_empty()))
    }

    fn destination(&self, host: Option<&str>, authenticated: bool) -> io::Result<(&str, Target)> {
        let custom = host.and_then(|name| self.handshake_for_server_name.get(name));
        let chosen = custom.or(self.handshake.as_ref());
        let proxy = chosen.map_or("", |h| h.proxy.as_str());
        if self.version == 3
            && custom.is_none()
            && (self.wildcard_sni == "all" || (authenticated && self.wildcard_sni == "authed"))
        {
            return Ok((
                proxy,
                Target {
                    host: host.ok_or(io::ErrorKind::InvalidInput)?.to_owned(),
                    port: 443,
                },
            ));
        }
        let target = chosen
            .and_then(|h| parse_target(&h.dest))
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok((proxy, target))
    }

    pub(super) async fn accept(
        &self,
        mut socket: TcpStream,
        snapshot: &Snapshot,
    ) -> io::Result<Option<(BoxedProxyStream, String)>> {
        if self.version == 1 {
            let (proxy, dest) = self.destination(None, false)?;
            let mut origin = inner::connect(snapshot, proxy, dest).await?;
            timeout(HANDSHAKE_TIMEOUT, server::v1(&mut socket, &mut origin)).await??;
            debug("[ShadowTLS] handshake finished");
            return Ok(Some((Box::new(socket), String::new())));
        }
        let hello = timeout(HANDSHAKE_TIMEOUT, server::read_frame(&mut socket)).await??;
        let host = sniffer::tls_host(&hello).ok().flatten();
        let user = if self.version == 3 {
            if host.is_none() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.users
                .iter()
                .find(|u| server::verify_hello(&hello, u.password.as_bytes()))
        } else {
            None
        };
        if self.version == 3 {
            match user {
                Some(_) => debug("[ShadowTLS] client hello verify success"),
                None => crate::logging::print(
                    LogLevel::Warning,
                    &format!(
                        "[ShadowTLS] client hello verify failed: {}",
                        server::hello_error(&hello)
                    ),
                ),
            }
        }
        let (proxy, dest) = self.destination(host.as_deref(), user.is_some())?;
        let mut origin = inner::connect(snapshot, proxy, dest).await?;
        origin.write_all(&hello).await?;
        origin.flush().await?;
        if self.version == 2 {
            if let Some(first) = timeout(
                HANDSHAKE_TIMEOUT,
                server::v2(&mut socket, &mut origin, self.password.as_bytes()),
            )
            .await??
            {
                debug("[ShadowTLS] handshake finished");
                return Ok(Some((
                    Box::new(server::v2_stream(socket, first)),
                    String::new(),
                )));
            }
            crate::logging::print(LogLevel::Warning, "[ShadowTLS] fallback connection");
        } else if let Some(user) = user {
            let reply = timeout(HANDSHAKE_TIMEOUT, server::read_frame(&mut origin)).await??;
            socket.write_all(&reply).await?;
            let random = (reply[0] == 22 && reply.get(5) == Some(&2))
                .then(|| reply.get(11..43))
                .flatten();
            let warning = if random.is_none() {
                Some("[ShadowTLS] server random extract failed, will copy bidirectional")
            } else if self.strict_mode && server::tls13(&reply) != Some(true) {
                Some("[ShadowTLS] TLS 1.3 is not supported, will copy bidirectional")
            } else {
                None
            };
            match (random, warning) {
                (Some(random), None) => {
                    crate::logging::log(LogLevel::Debug, || {
                        format!(
                            "[ShadowTLS] client authenticated, server random extracted: {}",
                            hex(random)
                        )
                    });
                    let stream = timeout(
                        HANDSHAKE_TIMEOUT,
                        server::v3(socket, &mut origin, user.password.as_bytes(), random),
                    )
                    .await??;
                    debug("[ShadowTLS] handshake relay finished");
                    return Ok(Some((Box::new(stream), user.name.clone())));
                }
                (_, warning) => {
                    crate::logging::print(LogLevel::Warning, warning.unwrap_or_default());
                }
            }
        }
        copy_bidirectional(&mut socket, &mut origin).await?;
        Ok(None)
    }
}

fn debug(message: &str) {
    crate::logging::print(LogLevel::Debug, message);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
