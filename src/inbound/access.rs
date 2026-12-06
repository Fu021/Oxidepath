use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::IpNet;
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
        if self.bind_address == "*" {
            return Ok(Ipv6Addr::UNSPECIFIED.into());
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

pub struct Access {
    pub lan: Lan,
    users: Credentials,
    usernames: Vec<String>,
}

impl Access {
    pub fn new(lan: Lan, authentication: Vec<String>) -> Self {
        Self {
            lan,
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
