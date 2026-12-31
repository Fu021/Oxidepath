//! 尾网 DNS 的已知解析器。地址与固定版的 net/dns/publicdns 一致，启动 DoH 时无需再解析域名。
use std::net::{IpAddr, Ipv6Addr};

const NEXT_DNS: &str = "https://dns.nextdns.io/";
const CONTROL_D: &str = "https://dns.controld.com/";

const PROVIDERS: &[(&str, &[&str])] = &[
    (
        "https://cloudflare-dns.com/dns-query",
        &[
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
        ],
    ),
    (
        "https://security.cloudflare-dns.com/dns-query",
        &[
            "1.1.1.2",
            "1.0.0.2",
            "2606:4700:4700::1112",
            "2606:4700:4700::1002",
        ],
    ),
    (
        "https://family.cloudflare-dns.com/dns-query",
        &[
            "1.1.1.3",
            "1.0.0.3",
            "2606:4700:4700::1113",
            "2606:4700:4700::1003",
        ],
    ),
    (
        "https://dns.google/dns-query",
        &[
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
        ],
    ),
    (
        "https://dns.quad9.net/dns-query",
        &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
    ),
    (
        "https://dns11.quad9.net/dns-query",
        &[
            "9.9.9.11",
            "149.112.112.11",
            "2620:fe::11",
            "2620:fe::fe:11",
        ],
    ),
    (
        "https://dns10.quad9.net/dns-query",
        &[
            "9.9.9.10",
            "149.112.112.10",
            "2620:fe::10",
            "2620:fe::fe:10",
        ],
    ),
    (
        "https://dns.mullvad.net/dns-query",
        &["194.242.2.2", "2a07:e340::2"],
    ),
    (
        "https://adblock.dns.mullvad.net/dns-query",
        &["194.242.2.3", "2a07:e340::3"],
    ),
    (
        "https://base.dns.mullvad.net/dns-query",
        &["194.242.2.4", "2a07:e340::4"],
    ),
    (
        "https://extended.dns.mullvad.net/dns-query",
        &["194.242.2.5", "2a07:e340::5"],
    ),
    (
        "https://family.dns.mullvad.net/dns-query",
        &["194.242.2.6", "2a07:e340::6"],
    ),
    (
        "https://all.dns.mullvad.net/dns-query",
        &["194.242.2.9", "2a07:e340::9"],
    ),
    (
        "https://freedns.controld.com/p0",
        &["76.76.2.0", "76.76.10.0", "2606:1a40::", "2606:1a40:1::"],
    ),
    (
        "https://freedns.controld.com/p1",
        &["76.76.2.1", "76.76.10.1", "2606:1a40::1", "2606:1a40:1::1"],
    ),
    (
        "https://freedns.controld.com/p2",
        &["76.76.2.2", "76.76.10.2", "2606:1a40::2", "2606:1a40:1::2"],
    ),
    (
        "https://freedns.controld.com/p3",
        &["76.76.2.3", "76.76.10.3", "2606:1a40::3", "2606:1a40:1::3"],
    ),
    (
        "https://freedns.controld.com/family",
        &["76.76.2.4", "76.76.10.4", "2606:1a40::4", "2606:1a40:1::4"],
    ),
    (
        "https://private.canadianshield.cira.ca/dns-query",
        &[
            "149.112.121.10",
            "149.112.122.10",
            "2620:10a:80bb::10",
            "2620:10a:80bc::10",
        ],
    ),
    (
        "https://protected.canadianshield.cira.ca/dns-query",
        &[
            "149.112.121.20",
            "149.112.122.20",
            "2620:10a:80bb::20",
            "2620:10a:80bc::20",
        ],
    ),
    (
        "https://family.canadianshield.cira.ca/dns-query",
        &[
            "149.112.121.30",
            "149.112.122.30",
            "2620:10a:80bb::30",
            "2620:10a:80bc::30",
        ],
    ),
    (
        "https://wikimedia-dns.org/dns-query",
        &["185.71.138.138", "2001:67c:930::1"],
    ),
];

pub(super) enum Upgrade {
    Prefer(&'static str),
    Only(String),
}

pub(super) fn upgrade(ip: IpAddr) -> Option<Upgrade> {
    let key = ip.to_string();
    if let Some((base, _)) = PROVIDERS
        .iter()
        .find(|(_, ips)| ips.contains(&key.as_str()))
    {
        return Some(Upgrade::Prefer(base));
    }
    // NextDNS 的两个 /33 范围编码配置标识。即使标识无效也不能回退到明文。
    if let IpAddr::V6(ip) = ip {
        let bytes = ip.octets();
        if matches!(ip.segments(), [0x2a07, 0xa8c0 | 0xa8c1, 0..=0x7fff, ..]) {
            let pos = (4..16).find(|&i| bytes[i] != 0).unwrap_or(16);
            return Some(Upgrade::Only(format!(
                "{NEXT_DNS}{}",
                hex::encode(&bytes[pos..])
            )));
        }
    }
    None
}

pub(super) fn addresses(base: &str) -> Option<Vec<String>> {
    if let Some((_, ips)) = PROVIDERS.iter().find(|(url, _)| *url == base) {
        return Some(ips.iter().map(|ip| (*ip).to_owned()).collect());
    }
    if base.starts_with(CONTROL_D) {
        return Some(
            [
                "76.76.2.22",
                "76.76.10.22",
                "2606:1a40::22",
                "2606:1a40:1::22",
            ]
            .map(str::to_owned)
            .into(),
        );
    }
    let id = base.strip_prefix(NEXT_DNS)?.split(['/', '?']).next()?;
    if !(2..=24).contains(&id.len()) {
        return None;
    }
    let id = hex::decode(id).ok()?;
    let ipv6 = |prefix| {
        let mut bytes = Ipv6Addr::new(0x2a07, prefix, 0, 0, 0, 0, 0, 0).octets();
        bytes[16 - id.len()..].copy_from_slice(&id);
        Ipv6Addr::from(bytes).to_string()
    };
    Some(vec![
        "45.90.28.0".into(),
        "45.90.30.0".into(),
        ipv6(0xa8c0),
        ipv6(0xa8c1),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_providers_round_trip() {
        for (url, ips) in PROVIDERS {
            let targets = addresses(url).unwrap();
            assert_eq!(targets, *ips);
            for ip in targets {
                assert!(
                    matches!(upgrade(ip.parse().unwrap()), Some(Upgrade::Prefer(base)) if &base == url),
                    "{ip}"
                );
            }
        }
        assert!(addresses("https://dns.google/dns-query?a=1").is_none());
        assert!(addresses("https://127.0.0.1/dns-query").is_none());
        assert!(upgrade("2606:1a40::22".parse().unwrap()).is_none());
    }

    #[test]
    fn nextdns_profile_and_prefix_boundaries() {
        let ips = addresses("https://dns.nextdns.io/ABab03/model?name=client").unwrap();
        assert_eq!(ips[2], "2a07:a8c0::ab:ab03");
        for ip in &ips[2..] {
            assert!(
                matches!(upgrade(ip.parse().unwrap()), Some(Upgrade::Only(url)) if url == "https://dns.nextdns.io/abab03")
            );
        }
        for id in ["", "a", "xx", "abbaabbaabbaabbaabbaabba00"] {
            assert!(addresses(&format!("{NEXT_DNS}{id}")).is_none());
        }
        assert!(upgrade("2a07:a8c1:8000::23".parse().unwrap()).is_none());
        assert!(upgrade("45.90.28.0".parse().unwrap()).is_none());
    }
}
