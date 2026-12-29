//! systemd-resolved sends otherwise unmatched queries to the TUN's "~." domain.
//! Sending them to its stub again would wait for our own outstanding answer.

use std::{
    fs, io,
    net::{IpAddr, SocketAddr},
    process::Command,
    time::{Duration, Instant, SystemTime},
};

use hickory_proto::{op::Message, rr::Name};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::sync::Mutex;

use super::{EXCLUDED_SERVERS, read_servers};

const SERVICE: &str = "org.freedesktop.resolve1";
const MANAGER: &str = "/org/freedesktop/resolve1";
const UPLINKS: &str = "/run/systemd/resolve/resolv.conf";

fn stub(address: IpAddr) -> bool {
    matches!(address.to_canonical(), IpAddr::V4(ip) if matches!(ip.octets(), [127, 0, 0, 53 | 54]))
}

#[derive(Clone, PartialEq)]
struct Configuration {
    servers: Vec<SocketAddr>,
    excluded: Vec<IpAddr>,
    network: usize,
    links_changed: Option<SystemTime>,
}

struct Cached {
    config: Configuration,
    expires: Instant,
    routes: io::Result<Routes>,
}

// Only one snapshot, shared between concurrent lookups. Never keep per-name entries here.
static CURRENT: Mutex<Option<Cached>> = Mutex::const_new(None);

pub(super) fn clear() {
    if let Ok(mut snapshot) = CURRENT.try_lock() {
        *snapshot = None;
    }
}

pub(super) async fn route(servers: &mut Vec<SocketAddr>, request: &Message) -> io::Result<()> {
    if !servers.iter().any(|s| stub(s.ip())) {
        return Ok(());
    }
    let excluded = EXCLUDED_SERVERS.read().unwrap().clone();
    if excluded.is_empty() {
        return Ok(());
    }
    // A TUN without an active resolved registration must not change the system resolver.
    let Ok(uplinks) = read_servers(UPLINKS) else {
        return Ok(());
    };
    if !uplinks.iter().any(|s| excluded.contains(&s.ip())) {
        return Ok(());
    }
    let config = Configuration {
        servers: uplinks,
        excluded,
        network: crate::egress::network_generation(),
        // A route-only domain change need not rewrite either resolv.conf. The directory
        // timestamp is only a hint. Never parse resolved's private per-link files.
        links_changed: fs::metadata("/run/systemd/resolve/netif")
            .and_then(|m| m.modified())
            .ok(),
    };
    let mut cache = CURRENT.lock().await;
    if cache
        .as_ref()
        .is_none_or(|old| old.config != config || old.expires <= Instant::now())
    {
        let input = config.clone();
        let routes = tokio::task::spawn_blocking(move || Routes::load(&input))
            .await
            .map_err(io::Error::other)?;
        let ttl = if routes.is_ok() && config.links_changed.is_some() {
            10
        } else {
            1
        };
        *cache = Some(Cached {
            config,
            routes,
            expires: Instant::now() + Duration::from_secs(ttl),
        });
    }
    let routes = cache.as_ref().unwrap().routes.as_ref().map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("read systemd-resolved routing domains: {err}"),
        )
    })?;
    if let Some(query) = request.queries.first()
        && routes.use_stub(&query.name)
    {
        servers.retain(|s| stub(s.ip()));
        return Ok(());
    }
    servers.retain(|s| !stub(s.ip()));
    for server in &routes.defaults {
        if !servers.contains(server) {
            servers.push(*server);
        }
    }
    if servers.is_empty() {
        // Do not fall back to public DNS or silently downgrade a protected uplink to UDP.
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no usable system DNS upstream outside the TUN; configure nameserver or use dns-mode: disabled",
        ));
    }
    Ok(())
}

struct Routes {
    domains: Vec<Name>,
    defaults: Vec<SocketAddr>,
}

#[derive(Deserialize)]
struct Server(i32, i32, Vec<u8>, u16, String);

impl Routes {
    fn use_stub(&self, name: &Name) -> bool {
        name.num_labels() <= 1
            || name.is_localhost()
            || name
                .iter()
                .next_back()
                .is_some_and(|label| label.eq_ignore_ascii_case(b"local"))
            || self.domains.iter().any(|zone| zone.zone_of(name))
    }

    fn load(config: &Configuration) -> io::Result<Self> {
        let manager = properties(
            MANAGER,
            "Manager",
            &["Domains", "DNSEx", "DNSOverTLS", "DNSSEC"],
        )?;
        Self::from_properties(config, &manager, |index| {
            // D-Bus object paths escape a leading digit as its hexadecimal byte value.
            let index = index.to_string();
            let path = format!("{MANAGER}/link/_{:02x}{}", index.as_bytes()[0], &index[1..]);
            let link = properties(&path, "Link", &["DNSOverTLS", "DNSSEC"])?;
            plain_dns(&mut link.lines())
        })
    }

    fn from_properties(
        config: &Configuration,
        manager: &str,
        mut allowed: impl FnMut(i32) -> io::Result<bool>,
    ) -> io::Result<Self> {
        let mut lines = manager.lines();
        let domains: Vec<(i32, String, bool)> = property(&mut lines)?;
        let dns: Vec<Server> = property(&mut lines)?;
        let global = plain_dns(&mut lines)?;
        let mut active = Vec::new();
        let mut available = Vec::new();
        for Server(index, family, bytes, port, tls_name) in dns {
            let ip = match (family, bytes.len()) {
                (libc::AF_INET, 4) => IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()),
                (libc::AF_INET6, 16) => IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()),
                _ => continue,
            };
            if config.excluded.contains(&ip) || stub(ip) {
                continue;
            }
            active.push(index);
            if !tls_name.is_empty() || !matches!(port, 0 | 53) {
                continue;
            }
            if let Some(server) = config.servers.iter().find(|s| {
                s.ip() == ip
                    && match s {
                        SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id() == index as u32,
                        _ => true,
                    }
            }) {
                available.push((index, *server));
            }
        }
        // "~." on another link is an explicit route even with DefaultRoute=no. Such
        // servers need not appear in resolv.conf. Let resolved handle them, including
        // its per-link DNSSEC, TLS, port and interface selection.
        let mut scoped = Vec::new();
        for (index, domain, _) in domains {
            if !active.contains(&index) {
                continue;
            }
            if domain == "." {
                return Ok(Self {
                    domains: vec![Name::root()],
                    defaults: Vec::new(),
                });
            }
            scoped.push(Name::from_ascii(domain).map_err(io::Error::other)?);
        }
        let mut defaults = Vec::new();
        let mut links = std::collections::HashMap::from([(0, global)]);
        for (index, server) in available {
            if let std::collections::hash_map::Entry::Vacant(link) = links.entry(index) {
                link.insert(allowed(index)?);
            }
            if links[&index] && !defaults.contains(&server) {
                defaults.push(server);
            }
        }
        Ok(Self {
            domains: scoped,
            defaults,
        })
    }
}

fn properties(path: &str, interface: &str, fields: &[&str]) -> io::Result<String> {
    let output = Command::new("busctl")
        .args([
            "--system",
            "--json=short",
            "--timeout=2s",
            "get-property",
            SERVICE,
            path,
        ])
        .arg(format!("{SERVICE}.{interface}"))
        .args(fields)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    String::from_utf8(output.stdout).map_err(io::Error::other)
}

fn plain_dns(lines: &mut std::str::Lines<'_>) -> io::Result<bool> {
    let tls: String = property(lines)?;
    let dnssec: String = property(lines)?;
    Ok(tls != "yes" && dnssec != "yes")
}

fn property<T: DeserializeOwned>(lines: &mut std::str::Lines<'_>) -> io::Result<T> {
    #[derive(Deserialize)]
    struct Property<T> {
        data: T,
    }
    let line = lines
        .next()
        .ok_or_else(|| io::Error::other("missing resolve1 property"))?;
    Ok(serde_json::from_str::<Property<T>>(line)?.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Configuration {
        Configuration {
            servers: ["192.0.2.53:53", "198.18.0.2:53", "127.0.0.53:53"]
                .map(|s| s.parse().unwrap())
                .to_vec(),
            excluded: vec!["198.18.0.2".parse().unwrap()],
            network: 0,
            links_changed: None,
        }
    }

    const REPLY: &str = r#"{"type":"a(isb)","data":[[3,"corp.test",true],[2,"lan.example",false],[4,".",true]]}
{"type":"a(iiayqs)","data":[[3,2,[198,51,100,53],0,""],[2,2,[192,0,2,53],0,""],[4,2,[198,18,0,2],0,""],[0,2,[127,0,0,53],0,""]]}
{"type":"s","data":"no"}
{"type":"s","data":"no"}"#;

    #[test]
    fn split_domains_stay_with_resolved_and_only_default_servers_are_used_directly() {
        let routes = Routes::from_properties(&config(), REPLY, |link| {
            assert_eq!(link, 2);
            Ok(true)
        })
        .unwrap();
        assert_eq!(routes.defaults, [config().servers[0]]);
        for domain in [
            "corp.test.",
            "a.CORP.test.",
            "b.lan.example.",
            "host.local.",
            "localhost.",
        ] {
            assert!(routes.use_stub(&domain.parse().unwrap()), "{domain}");
        }
        for domain in ["uncorp.test.", "corp.test.invalid.", "outside.test."] {
            assert!(!routes.use_stub(&domain.parse().unwrap()), "{domain}");
        }
    }

    #[test]
    fn another_root_route_stays_with_resolved_even_if_missing_from_resolv_conf() {
        let reply = REPLY.replace("corp.test", ".");
        let mut listed = config();
        listed.servers.push("198.51.100.53:53".parse().unwrap());
        for settings in [config(), listed] {
            let routes = Routes::from_properties(&settings, &reply, |_| unreachable!()).unwrap();
            assert!(routes.defaults.is_empty());
            assert!(routes.use_stub(&"outside.test.".parse().unwrap()));
        }
        let inactive = reply.replace("[3,2,[198", "[5,2,[198");
        let routes = Routes::from_properties(&config(), &inactive, |_| Ok(true)).unwrap();
        assert_eq!(routes.defaults, [config().servers[0]]);
    }

    #[test]
    fn protected_servers_are_never_downgraded_to_plain_udp() {
        for (tls, dnssec) in [("no", "yes"), ("yes", "no")] {
            let mode = format!("{{\"data\":\"{tls}\"}}\n{{\"data\":\"{dnssec}\"}}");
            assert!(!plain_dns(&mut mode.lines()).unwrap());
        }
        let routes = Routes::from_properties(&config(), REPLY, |_| Ok(false)).unwrap();
        assert!(routes.defaults.is_empty());
        for protected in ["853,\"\"", "0,\"dns.example\""] {
            let reply = REPLY.replace("192,0,2,53],0,\"\"", &format!("192,0,2,53],{protected}"));
            let routes = Routes::from_properties(&config(), &reply, |_| Ok(true)).unwrap();
            assert!(routes.defaults.is_empty());
        }
        assert!(Routes::from_properties(&config(), "{}", |_| Ok(true)).is_err());
    }
}
