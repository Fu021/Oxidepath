# Oxidepath

[简体中文](README.md) · English

Oxidepath is an experimental Rust proxy core targeting behavioral compatibility with mihomo `v1.19.34`.

## Current support

| Area | Preview version `0.1.0-alpha.2` |
| --- | --- |
| Inbounds | HTTP forwarding and CONNECT, SOCKS4/4a CONNECT, SOCKS5 TCP/UDP, Trojan TCP/UDP, and VLESS over TCP, WebSocket, HTTP Upgrade, and gRPC with XUDP/packetaddr support. Named HTTP, SOCKS, mixed, Trojan, and VLESS listeners support mutual TLS. HTTP and SOCKS support TCP user authentication, LAN binding, and TCP source filtering |
| Outbounds | SOCKS5 TCP/UDP, HTTP CONNECT, Shadowsocks AEAD and AEAD-2022 TCP/UDP with UDP over TCP, AnyTLS TCP/UDP with session reuse, browser fingerprints, ECH, and ShadowTLS v1–v3, Hysteria2 TCP/UDP over QUIC with Salamander, Gecko, port hopping, and ECH, and TUIC v5 TCP/UDP. Snell supports TCP in v1–v6, UDP in v3–v6, and HTTP and TLS simple-obfs in v1–v5. Trojan supports TCP/UDP, WebSocket, HTTP Upgrade, gRPC, and ECH. VMess and VLESS support TCP, WebSocket early data, HTTP, HTTP Upgrade, HTTP/2, gRPC, XUDP/packetaddr, and ECH. SOCKS5, HTTP CONNECT, Trojan, VMess, and VLESS support TLS. Trojan, VMess, and VLESS support Reality over TCP and gRPC. VLESS also supports Vision and XHTTP over HTTP/1.1, HTTP/2, and HTTP/3, with ECH, separate download endpoints, and connection reuse for HTTP/1.1 packet uploads and over HTTP/2 and HTTP/3. Vision and XHTTP over HTTP/1.1 and HTTP/2 can use Reality |
| Routing | Domain, CIDR, port range, TCP/UDP, inbound name and rule-set matching, with logical conditions, nested sub-rules, `DIRECT`, `REJECT`, `PASS`, `PASS-RULE`, configured outbounds, `select`, `url-test`, `fallback` and `load-balance` proxy groups, and global mode |
| DNS | UDP/TCP listeners, UDP/TCP/DoT/DoH upstreams, upstream selection by domain and rule set, domain and CIDR fallback filters, static hosts, TTL cache, in-memory fake IPs and `redir-host` |
| Rule providers | Inline, file and HTTP(S) sources, YAML, text and MRS v1, caching and scheduled refresh |
| Proxy providers | Inline, local file and HTTP(S) YAML nodes, with proxy groups, name filters, caching, refresh and basic health checks |
| Controller | Loopback REST/WebSocket, proxy group switching and selection persistence, delay tests, rule and connection statistics, rule toggles and config reload |

Hysteria2 supports BBR profiles and configurable initial sizes and growth limits for QUIC stream and connection receive windows. Other inbound and outbound proxy protocols, other subscription formats, TUN, transparent proxying, DoQ and persistent fake IPs are pending. See the [compatibility matrix](compat/README.md) (Chinese) for verified cases.

## Install

Linux x86-64 and ARM64 preview packages and SHA-256 checksums are available from the [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.2). See the [usage guide](docs/usage.md#安装) for installation.

The published `0.1.0-alpha.1` preview provides loopback HTTP CONNECT, SOCKS5 TCP and basic routing.

```sh
cargo install oxidepath --version '=0.1.0-alpha.1' --locked
```

The [usage guide](docs/usage.md) and [documentation index](docs/README.md) are in Chinese.

Licensed under GPL-3.0-only.
