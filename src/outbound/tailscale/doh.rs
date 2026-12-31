//! Tailnet DNS has its own provider list, wire format and fallback policy.
mod providers;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod quick_ack;
mod transport;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_proto::op::Message;
use url::{Host, Url};

use super::{forward::Forwarder, tailcfg};
use crate::{dns::parse_datagram, tunnel::Target};
use providers::Upgrade;

const HEAD_START: Duration = Duration::from_millis(500);
const BACKUP: Duration = Duration::from_millis(200);

#[derive(Clone)]
pub(super) enum Endpoint {
    Plain(SocketAddr, Duration),
    Web(Arc<Client>),
}

// Compare the resolver configuration, never the state of an in-flight query.
impl PartialEq for Endpoint {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Plain(a, delay), Self::Plain(b, other_delay)) => a == b && delay == other_delay,
            (Self::Web(a), Self::Web(b)) => a.url == b.url && a.targets == b.targets,
            _ => false,
        }
    }
}

fn resolver_address(text: &str) -> Option<SocketAddr> {
    text.parse().ok().or_else(|| {
        text.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })
}

/// Share sessions across split DNS routes. Snapshot updates may retain a plan
/// only while both the resolver configuration and the peer routes stay valid.
#[derive(Default)]
pub(super) struct Plan {
    clients: HashMap<String, Arc<Client>>,
}

impl Plan {
    pub(super) fn endpoints(&mut self, resolvers: &[tailcfg::Resolver]) -> Arc<[Endpoint]> {
        let mut preferred = HashSet::new();
        let mut families = HashSet::new();
        let mut result = Vec::new();
        for resolver in resolvers {
            let Some(address) = resolver_address(&resolver.addr) else {
                self.add_web(&resolver.addr, &mut result);
                continue;
            };
            let delay = match providers::upgrade(address.ip()) {
                Some(Upgrade::Only(base)) => {
                    if preferred.insert(base.clone()) {
                        self.add_web(&base, &mut result);
                    }
                    continue;
                }
                Some(Upgrade::Prefer(base)) => {
                    if preferred.insert(base.to_owned()) {
                        self.add_web(base, &mut result);
                    }
                    if families.insert((base, address.is_ipv4())) {
                        HEAD_START
                    } else {
                        HEAD_START + BACKUP
                    }
                }
                None => Duration::ZERO,
            };
            result.push(Endpoint::Plain(address, delay));
        }
        result.into()
    }

    fn add_web(&mut self, base: &str, result: &mut Vec<Endpoint>) {
        if let Some(client) = self.clients.get(base) {
            result.push(Endpoint::Web(client.clone()));
        } else if let Some(client) = Client::parse(base) {
            let client = Arc::new(client);
            self.clients.insert(base.to_owned(), client.clone());
            result.push(Endpoint::Web(client));
        }
    }
}

pub(super) struct Client {
    url: Url,
    targets: Box<[Target]>,
    pool: transport::Pool,
}

impl Client {
    fn parse(base: &str) -> Option<Self> {
        let url = Url::parse(base).ok()?;
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return None;
        }
        let port = url.port_or_known_default()?;
        let targets = if base.starts_with("https://") {
            providers::addresses(base)?
                .into_iter()
                .map(|host| Target { host, port })
                .collect()
        } else if base.starts_with("http://") {
            let host = match url.host()? {
                Host::Domain(name) => name.to_owned(),
                Host::Ipv4(ip) => ip.to_string(),
                Host::Ipv6(ip) => ip.to_string(),
            };
            Box::from([Target { host, port }])
        } else {
            return None;
        };
        Some(Self {
            url,
            targets,
            pool: transport::Pool::default(),
        })
    }

    pub(super) async fn query(
        &self,
        forwarder: &Forwarder,
        request: &Message,
    ) -> io::Result<Message> {
        // QueryDNS 构造一个全新的查询，不透传本地 EDNS、ID 或额外记录。
        let mut query = Message::query();
        query.metadata.id = 1;
        query.metadata.recursion_desired = true;
        query.add_query(
            request
                .queries
                .first()
                .ok_or(io::ErrorKind::InvalidInput)?
                .clone(),
        );
        let body = query.to_vec().map_err(io::Error::other)?;
        let response = self.post(forwarder, body.into()).await?;
        parse_datagram(&response, &query)?.ok_or_else(|| io::Error::other("wrong DoH response ID"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(addresses: &[&str]) -> Vec<tailcfg::Resolver> {
        addresses
            .iter()
            .map(|addr| tailcfg::Resolver {
                addr: (*addr).to_owned(),
            })
            .collect()
    }

    #[test]
    fn upgrade_once_and_stagger_plain_resolvers_by_family() {
        let mut plan = Plan::default();
        let routes = plan.endpoints(&list(&[
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "100.64.0.2:1053",
        ]));
        let [
            Endpoint::Web(web),
            Endpoint::Plain(_, a),
            Endpoint::Plain(_, b),
            Endpoint::Plain(_, v6),
            Endpoint::Plain(tail, plain),
        ] = &*routes
        else {
            panic!()
        };
        assert_eq!(
            (*a, *b, *v6, *plain),
            (HEAD_START, HEAD_START + BACKUP, HEAD_START, Duration::ZERO)
        );
        assert_eq!(tail.port(), 1053);
        let same = plan.endpoints(&list(&["https://dns.google/dns-query"]));
        assert!(matches!(&*same, [Endpoint::Web(other)] if Arc::ptr_eq(web, other)));
    }

    #[test]
    fn no_plaintext_fallback_for_profile_ips_or_unknown_https() {
        let mut plan = Plan::default();
        let routes = plan.endpoints(&list(&[
            "https://unknown.example/dns-query",
            "2a07:a8c0::aa:bbcc",
            "2a07:a8c1::aa:bbcc",
            "2a07:a8c0::",
        ]));
        assert!(
            matches!(&*routes, [Endpoint::Web(web)] if web.url.as_str() == "https://dns.nextdns.io/aabbcc")
        );
    }
}
