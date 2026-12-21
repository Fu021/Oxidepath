<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/oxidepath-icon-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/oxidepath-icon-light.svg">
    <img src="docs/assets/oxidepath-icon-light.svg" alt="" width="88" height="88">
  </picture><br>
  <img src="docs/assets/oxidepath-wordmark.svg" alt="Oxidepath" width="260">
</h1>

<p align="center">
  <a href="README.md">简体中文</a> · English
</p>

Oxidepath is an open-source proxy core written in Rust. It reimplements mihomo using `v1.19.35` as the reference.

<p align="center">
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.3">Download the preview</a> ·
  <a href="docs/usage.md">Usage guide</a> ·
  <a href="compat/README.md">Compatibility matrix</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

## Compatibility

| Area | Development version highlights |
| --- | --- |
| **Outbound protocols** | AnyTLS, Shadowsocks (all mihomo ciphers, plus KcpTun and `gost-plugin`), ShadowsocksR (TCP / UDP), GOST Relay (TCP / UDP, over WebSocket or via HTTP and SOCKS5 proxies), OpenVPN (TUN over TCP or UDP, server-initiated rekeying and token refresh), MASQUE (HTTP/3 L4 and CONNECT-IP over HTTP/2 or HTTP/3), ShadowQUIC (TCP / UDP, QUIC v1 / v2 negotiation and 0-RTT resumption, Brutal bandwidth negotiation), Hysteria v1, Hysteria2, TUIC v4/v5 (with QUIC connection pooling and `reduce-rtt` 0-RTT), WireGuard (dual-stack UDP source port reuse, legacy and v3 AmneziaWG forwarding), EasyTier (IPv4 TCP / UDP, overlay hostnames, and `easytier://` DNS), ZeroTier (a native node with TCP / UDP, controller-pushed DNS, and managed-route checks), Tailscale (a native node with TCP / UDP over DERP relays, MagicDNS and `tailscale://` DNS, subnet routes, and exit nodes), Snell, Trojan, TrustTunnel (HTTP/2 and HTTP/3), SSH, Sudoku (TCP multiplexing, sing-mux, WS / WSS, HTTP streaming and polling), Mieru (TCP / UDP with SOCKS5 chaining), VMess, VLESS, SOCKS5, and HTTP CONNECT. Selected protocols support Reality, Vision, VLESS encryption, XHTTP, gRPC, WebSocket, ECH, or ShadowTLS. Shadowsocks, Snell, AnyTLS, Trojan, VMess, and VLESS support JLS and ResTLS over TCP. VMess supports Mekya over HTTP/1.1 or HTTP/2 and mKCP over UDP. mKCP can dial through a UDP-enabled SOCKS5 proxy. VMess TLSMirror works with TCP, mKCP, WebSocket, and gRPC. It supports built-in HTTP/1.1 and HTTP/2 requests and connection enrolment over TCP, mKCP, and WebSocket. HTTP CONNECT, SOCKS5, Shadowsocks, Trojan, AnyTLS, Snell, TrustTunnel, VMess, and VLESS support `dialer-proxy` chaining. Hysteria2, TUIC, and TrustTunnel over HTTP/3 can dial through a UDP-enabled SOCKS5 node. Hysteria2 outbound also supports Realm signaling. The `smux` option supports h2mux, smux v1, yamux, and TCP Brutal bandwidth negotiation. The top-level `ntp` section corrects the clock used by VMess, Shadowsocks 2022, TLS certificate checks, and similar time-sensitive features against an NTP server. |
| **Inbound protocols** | HTTP forwarding and CONNECT, SOCKS4/4a, SOCKS5 TCP/UDP, AnyTLS (TLS / UoT), Shadowsocks (AEAD / stream ciphers / AEAD-2022 / UoT / simple-obfs / KcpTun), Trojan, VLESS, VMess, Snell v1–v6, Hysteria2 (including sing-mux and UoT), TUIC v4/v5, ShadowQUIC (TCP / UDP, JLS fallback routing, QUIC v1 / v2 early data, connection statistics, Brutal bandwidth negotiation), TrustTunnel (HTTP/2, HTTP/1.1, and HTTP/3), Sudoku (multiplexed TCP, sing-mux, UoT, WS, HTTP streaming and polling), Mieru (TCP / UDP), TCP/UDP port forwarding, Linux IPv4/IPv6 transparent proxying including TPROXY UDP on `redir-port` and automatic `iptables` rules, and Linux TUN with automatic IPv4/IPv6 routing and redirection, rule-set-based packet marking, interface and UID filters, outbound interface detection, and DNS hijacking. Shadowsocks, Snell, AnyTLS, Trojan, VMess, and VLESS listeners support JLS authentication and fallback routing as well as ShadowTLS v1–v3 and ResTLS. VMess listeners support Mekya over HTTP/1.1 or HTTP/2 and mKCP over UDP. They can use TLSMirror with TCP, mKCP, WebSocket, and gRPC and handle connection enrolment requests. Selected named listeners support TLS, client certificate authentication, and ECH (`ech-key`). VLESS and VMess inbound support native Mux. VLESS also supports Vision, VLESS encryption, gRPC, and XHTTP over HTTP/1.1 or HTTP/2. VLESS, Trojan, VMess, HTTP, SOCKS, and mixed listeners can use Reality. Hysteria2 can serve an HTTP/3 site and relay traffic over the same QUIC connection. Hysteria2 supports Realm inbound registration and a dedicated signaling listener. Shadowsocks, VMess, and TUIC can also be enabled with mihomo's legacy top-level `ss-config`, `vmess-config`, and `tuic-server`. |
| **Routing and proxy groups** | Domain, CIDR, IP suffix, port, transport protocol, inbound type and username, TPROXY UDP DSCP, GeoSite, GeoIP, ASN, Linux process and UID, and rule-set matching, with automatic geodata downloads and scheduled updates. Supports sub-rules, logical conditions, and `rematch`. Proxy groups include `select`, `url-test`, `fallback`, and `load-balance`. |
| **DNS** | UDP/TCP listeners, UDP/TCP/DoT/DoH/DoQ upstreams, domain-based routing, fallback filtering, hosts, a TTL cache with background refresh of expired records, in-memory/persistent fake IPs, and `redir-host`. |
| **Subscriptions and rule sets** | Inline, local-file, and HTTP(S) YAML proxy subscriptions, with plain-text and Base64 links for SOCKS, HTTP(S), Shadowsocks, ShadowsocksR, AnyTLS, Trojan, Hysteria v1, Hysteria2, VLESS, VMess, TUIC v4/v5, and Mieru (`mierus://`), refreshes, and basic health checks. Rule sets support YAML, text, and MRS v1. The main configuration and file or HTTP(S) subscriptions can be age-encrypted (X25519 and ML-KEM-768 hybrid identities). Supports `SAFE_PATHS` / `SKIP_SAFE_PATH_CHECK` path validation, persistent ETags across restarts, HTTP redirects, and custom HTTP(S) User-Agent headers. |
| **Controller** | REST/WebSocket, Unix sockets, HTTPS and mutual TLS, controller DoH, external UI downloads and updates, startup overrides for controller addresses and the API secret, browser CORS settings, active configuration and authentication usernames, live updates to default inbound ports and LAN access rules, named listener reloads, proxy group switching, latency tests, connection and rule statistics, Linux memory and forwarding log streams, DNS queries, cache flushes, and config reloads. PATCH requests can update settings while a reload waits for subscriptions. |

Long-running TUN tests on live networks, additional transparent proxy platforms and edge cases, and some protocol modes and subscription formats remain open. See the [compatibility matrix](compat/README.md) for tested transport combinations and remaining differences.

## Install and Try

Download the Linux preview package matching `uname -m` and its `.sha256` file from the [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.3). Follow the [package instructions](packaging/linux/README.md) to verify, extract, and install it, then use the [sample configuration](docs/usage.md#本机运行) to start a local HTTP or SOCKS proxy.

With the development build, run `oxidepath -t --f=config.yaml` to validate your configuration. `oxidepath convert-ruleset` converts text and YAML rule sets to and from MRS. `oxidepath generate` creates UUIDs, Shadowsocks 2022 passwords, and REALITY, WireGuard, ECH, VLESS encryption, and Sudoku keys. `oxidepath age` generates age keys and encrypts or decrypts files. `-post-up` and `-post-down` run commands after startup and before exit.

## Development and Contributions

Reproducible compatibility reports, protocol implementations, regression cases, and documentation improvements are welcome. Start with the [contribution guide](CONTRIBUTING.md) for reporting an issue or opening a pull request.

- [Development guidelines](AGENTS.md) cover the reference behavior, verification practices, and documentation conventions.
- [Architecture and layout](docs/architecture.md) show where protocols, routing, DNS, and compatibility cases live.
- The [documentation index](docs/README.md) links to usage, compatibility, and benchmark documentation. Project documentation is in Chinese.

Licensed under [GPL-3.0-only](LICENSE).
