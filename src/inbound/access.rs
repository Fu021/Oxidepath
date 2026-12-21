use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::RwLock,
};

use super::{Binding, Protocol};
use ipnet::IpNet;
use serde::Deserialize;
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct Lan {
    pub enabled: bool,
    pub bind_address: String,
    pub allowed: Option<Vec<IpNet>>,
    pub denied: Option<Vec<IpNet>>,
    pub skip_auth: Option<Vec<IpNet>>,
}

impl Lan {
    pub fn address(&self) -> Result<IpAddr, String> {
        if !self.enabled {
            return Ok(Ipv4Addr::LOCALHOST.into());
        }
        match self.bind_address.as_str() {
            "*" => return Ok(Ipv6Addr::UNSPECIFIED.into()),
            // mihomo resolves only `localhost` before listening; other host names fail
            // when the listeners start.
            "localhost" => return Ok(Ipv4Addr::LOCALHOST.into()),
            _ => {}
        }
        let address = self
            .bind_address
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(&self.bind_address);
        address
            .parse()
            .map_err(|_| format!("invalid bind-address: {:?}", self.bind_address))
    }

    pub fn allows(&self, source: IpAddr) -> bool {
        let source = source.to_canonical();
        self.allowed
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|prefix| prefix.contains(&source)))
            && self
                .denied
                .as_ref()
                .is_none_or(|denied| !denied.iter().any(|prefix| prefix.contains(&source)))
    }
}

#[derive(PartialEq, Eq)]
pub struct Credentials(HashMap<String, String>);

impl Credentials {
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        Self(pairs.into_iter().collect())
    }

    pub fn required(&self) -> Option<&Self> {
        (!self.0.is_empty()).then_some(self)
    }

    fn parse(records: Vec<String>) -> Self {
        Self(
            records
                .iter()
                .filter_map(|record| record.split_once(':'))
                .map(|(user, password)| (user.to_owned(), password.to_owned()))
                .collect(),
        )
    }

    pub fn verify(&self, user: &str, password: &[u8]) -> bool {
        self.0
            .get(user)
            .is_some_and(|configured| bool::from(configured.as_bytes().ct_eq(password)))
    }
}

#[derive(Clone)]
pub(crate) struct DefaultListeners {
    pub lan: Lan,
    // GetPorts reports the mixed port even if its UDP bind closed the TCP socket.
    // Keep the reported ports separate from the sockets used for loop detection.
    pub ports: [(Protocol, u16); 5],
    pub active: Vec<Binding>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct ListenerPatch {
    port: Option<i64>,
    socks_port: Option<i64>,
    redir_port: Option<i64>,
    tproxy_port: Option<i64>,
    mixed_port: Option<i64>,
    allow_lan: Option<bool>,
    bind_address: Option<String>,
    lan_allowed_ips: Option<Vec<IpNet>>,
    lan_disallowed_ips: Option<Vec<IpNet>>,
    skip_auth_prefixes: Option<Vec<IpNet>>,
}

impl DefaultListeners {
    pub fn patch(&mut self, patch: ListenerPatch) {
        for (protocol, port) in &mut self.ports {
            let change = match protocol {
                Protocol::HttpConnect => patch.port,
                Protocol::Socks5 => patch.socks_port,
                Protocol::Redir => patch.redir_port,
                Protocol::Tproxy => patch.tproxy_port,
                Protocol::Mixed => patch.mixed_port,
                _ => unreachable!(),
            };
            if let Some(value) = change {
                *port = u16::try_from(value).unwrap_or_default();
            }
        }
        if let Some(value) = patch.allow_lan {
            self.lan.enabled = value;
        }
        if let Some(value) = patch.bind_address {
            self.lan.bind_address = value;
        }
        if let Some(value) = patch.lan_allowed_ips {
            self.lan.allowed = Some(value);
        }
        if let Some(value) = patch.lan_disallowed_ips {
            self.lan.denied = Some(value);
        }
        if let Some(value) = patch.skip_auth_prefixes {
            self.lan.skip_auth = Some(value);
        }
    }

    pub fn bindings(&self, address: IpAddr) -> Vec<Binding> {
        self.ports
            .iter()
            .filter(|(_, port)| *port != 0)
            .map(|&(protocol, port)| {
                Binding::default_listener(SocketAddr::new(address, port), protocol)
            })
            .collect()
    }
}

pub struct Access {
    pub(crate) defaults: RwLock<DefaultListeners>,
    users: Credentials,
    usernames: Vec<String>,
}

impl Access {
    pub fn new(defaults: DefaultListeners, authentication: Vec<String>) -> Self {
        Self {
            defaults: RwLock::new(defaults),
            usernames: authentication
                .iter()
                .filter_map(|record| record.split_once(':'))
                .map(|(user, _)| user.to_owned())
                .collect(),
            users: Credentials::parse(authentication),
        }
    }

    pub fn usernames(&self) -> Option<&[String]> {
        (!self.usernames.is_empty()).then_some(&self.usernames)
    }

    pub fn credentials(&self, source: IpAddr) -> Option<&Credentials> {
        let source = source.to_canonical();
        if self.users.0.is_empty()
            || self
                .defaults
                .read()
                .unwrap()
                .lan
                .skip_auth
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|prefix| prefix.contains(&source))
        {
            None
        } else {
            Some(&self.users)
        }
    }
}
