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

Oxidepath is an open-source proxy core written in Rust. It reads mihomo configuration files as they are, uses about half the memory, and delivers comparable throughput.

<p align="center">
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.11">Download the preview</a> ·
  <a href="docs/usage.md">Usage guide</a> ·
  <a href="compat/README.md">Compatibility matrix</a> ·
  <a href="docs/benchmark.md">Benchmarks</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

> [!NOTE]
> This is an alpha preview with binaries for Linux on x86-64 and ARM64 only. Try it with your own configuration before switching, and keep your current core at hand.

## Why Oxidepath

- **Keep your configuration.** Proxies, proxy groups, rules, DNS, subscriptions, and the controller API follow mihomo's formats, so existing dashboards can connect to it.
- **Use less memory.** It suits small VPSes, home routers, and always-on devices, and returns memory to the system after large numbers of connections close.
- **Tested against the real thing.** The official mihomo `v1.19.35` binary is the reference. More than ten thousand black-box scenarios compare the two, including handshake details on the wire, connection shutdown, and camouflage fallback.
- **Run it on its own.** It is a single executable that needs neither Go nor mihomo at runtime.

## Memory and Performance

Memory (MiB):

| Scenario | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Minimal configuration, idle | 37.2 | **15.4** | 16.0 |
| Full configuration, idle | 80.4 | 51.2 | **29.5** |
| Full configuration, sampled peak during 1,000 downloads | 101.1 | 178.2 | **36.9** |
| Full configuration, after 1,000 connections download | 101.1 | 178.3 | **36.9** |
| Full configuration, after all connections close | 101.4 | 39.0 | **31.7** |

Single-stream download throughput (Gbit/s):

| Protocol | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Shadowsocks 2022 | **5.72** | 5.11 | 5.51 |
| Trojan | 4.23 | 3.93 | **4.68** |
| AnyTLS | 3.58 | 3.96 | **4.19** |
| VLESS Vision | 4.03 | **4.77** | 4.21 |
| VMess | 3.31 | 2.57 | **4.63** |
| Hysteria2 | 1.61 | 1.86 | **1.90** |

The best value in each row is in bold. We compared an optimized pre-release build of alpha.11 with mihomo `v1.19.35` and meow-rs `v0.33.1` over loopback on one 4-core ARM64 host. Minimal idle memory is the median of 10 starts. Each full configuration value is the median of 5 runs. For each run, we took the highest RSS sample during 1,000 downloads as the peak.

Across 48 tests covering 12 protocols, the geometric mean of Oxidepath's throughput relative to mihomo was **111%**. Oxidepath reached at least 90% of mihomo's throughput in 47 tests. The lowest ratio was 85.4% for Hysteria2 client uploads. See the [benchmarks](docs/benchmark.md) for methods and raw data.

## What Works

| Area | Supported |
| --- | --- |
| **Common protocols** (outbound and inbound) | Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Hysteria2, TUIC, Snell, SOCKS5, HTTP |
| **More protocols** (outbound and inbound) | TrustTunnel, ShadowQUIC, Sudoku, Mieru |
| **Outbound only** | ShadowsocksR, Hysteria v1, WireGuard (including AmneziaWG), OpenVPN, MASQUE, SSH, GOST Relay, EasyTier, ZeroTier, Tailscale |
| **Transports and camouflage** | TLS, REALITY, Vision, ECH, WebSocket, gRPC, XHTTP, ShadowTLS, ResTLS, JLS, and multiplexing. Available combinations depend on the protocol |
| **System integration** | Linux TUN, transparent proxying (REDIRECT and TPROXY), port forwarding |
| **Routing** | Domain, IP, GeoSite, GeoIP, ASN, process, rule-set, logical, and sub-rules, with manual, latency-tested, failover, and load-balancing groups and outbound chains via `dialer-proxy`, including UDP forwarding for SOCKS5, Shadowsocks and ShadowsocksR, plus QUIC connections for Hysteria2, TUIC, ShadowQUIC and TrustTunnel |
| **DNS** | UDP, TCP, DoT, DoH, and DoQ upstreams, domain-based routing, fake-IP, redir-host, and upstream queries through the controller |
| **Subscriptions and control** | Proxy subscriptions, YAML, text, and MRS rule sets, a REST and WebSocket controller, external dashboards, and live config reloads |

Main limitations today:

- Tailscale traffic goes through DERP relays. Direct connections are not available yet.
- TUN and transparent proxying work on Linux only, and some edge cases remain open.
- Some less common protocol options and transport combinations are not covered yet.

The [compatibility matrix](compat/README.md) lists tested combinations and remaining differences for each protocol. The [usage guide](docs/usage.md) shows how to configure them. Both are in Chinese.

## Install and Try

Download the Linux preview package matching `uname -m` and its `.sha256` file from the [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.11). Follow the [package instructions](packaging/linux/README.md) to verify, extract, and install it.

If you already have a mihomo configuration, check that it loads, then start:

```sh
oxidepath -t -f config.yaml
oxidepath -f config.yaml
```

Otherwise, begin with the [sample configuration](docs/usage.md#本机运行). The [usage guide](docs/usage.md#命令行解析启动脚本和密钥生成) also covers the subcommands for converting rule sets, generating keys, and encrypting configurations.

## Development and Contributions

Reproducible compatibility reports, protocol implementations, regression cases, and documentation improvements are welcome. Start with the [contribution guide](CONTRIBUTING.md) for reporting an issue or opening a pull request.

- [Development guidelines](AGENTS.md) cover the reference behavior, verification practices, and documentation conventions.
- [Architecture and layout](docs/architecture.md) show where protocols, routing, DNS, and compatibility cases live.
- The [documentation index](docs/README.md) links to usage, compatibility, and benchmark documentation. Project documentation is in Chinese.

Licensed under [GPL-3.0-only](LICENSE).
