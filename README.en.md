# Oxidepath

[简体中文](README.md) · English

Oxidepath is an experimental Rust proxy core targeting behavioral compatibility with mihomo `v1.19.34`. It runs independently of mihomo and Go. The project is at the alpha stage.

## Current support

| Area | Development version `0.1.0-alpha.2` |
| --- | --- |
| Inbounds | Loopback HTTP CONNECT and unauthenticated SOCKS5 TCP/UDP, with mixed or dedicated ports |
| Routing | Domain, CIDR, destination port and rule-set matching with `DIRECT` and `REJECT` |
| DNS | UDP/TCP listeners and upstreams, static hosts, TTL cache, in-memory fake IPs and `redir-host` |
| Rule providers | Inline, file and HTTP(S) sources, YAML, text and MRS v1, caching and scheduled refresh |
| Controller | Loopback REST/WebSocket, rule and connection statistics, rule toggles and config reload |

Outbound proxy protocols, proxy groups and providers, TUN, transparent proxying, full HTTP forwarding, inbound authentication, LAN binding, encrypted DNS and persistent fake IPs are pending. See the [compatibility matrix](compat/README.en.md) for the verified cases.

## Install

The published `0.1.0-alpha.1` preview provides loopback HTTP CONNECT, SOCKS5 TCP and basic routing.

```sh
cargo install oxidepath --version '=0.1.0-alpha.1' --locked
```

The [usage guide](docs/usage.en.md) includes installation and configuration for the development version. See the [documentation index](docs/README.en.md) for more.

Licensed under GPL-3.0-only.
