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
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14">Download the preview</a> ·
  <a href="docs/usage.md">Usage guide</a> ·
  <a href="compat/README.md">Compatibility matrix</a> ·
  <a href="docs/benchmark.md">Benchmarks</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

> [!NOTE]
> The alpha preview ships 28 prebuilt packages, including optimized Linux glibc builds for x86-64 and ARM64 plus [26 cross-platform packages](packaging/platforms/README.md) covering Windows, macOS, FreeBSD, the Android command line, and Linux / OpenWrt targets. Try your own configuration before switching and keep your current core at hand.

## Why Oxidepath

- **Keep your configuration.** Proxies, proxy groups, rules, DNS, subscriptions, and the controller API follow mihomo's formats, so existing dashboards can connect to it.
- **Use less memory.** It suits small VPSes, home routers, and always-on devices, and returns memory to the system after large numbers of connections close.
- **Tested against the real thing.** The official mihomo `v1.19.36` binary is the reference. More than ten thousand black-box scenarios compare the two, including handshake details on the wire, connection shutdown, and camouflage fallback.
- **Run it on its own.** It is a single executable that needs neither Go nor mihomo at runtime.

## Memory and Performance

The [latest comparison](benchmarks/results/2026-12-31-linux-aarch64-mihomo-1.19.36/) uses alpha.14 and mihomo v1.19.36 and covers 12 protocols, memory usage with 1,000 connections, TUN, and tunnel throughput. The tables below retain the earlier 1 GiB loopback measurements. The payload sizes differ.

Memory (MiB):

| Scenario | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Minimal configuration, idle | 37.4 | **15.6** | 16.8 |
| Full configuration, idle | 74.6 | 49.0 | **29.5** |
| Full configuration, sampled peak during 1,000 downloads | 98.3 | 178.8 | **36.7** |
| Full configuration, after 1,000 connections download | 98.3 | 178.8 | **36.7** |
| Full configuration, after all connections close | 98.9 | 40.4 | **31.5** |

Single-stream download throughput (Gbit/s):

| Protocol | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Shadowsocks 2022 | **5.25** | 4.47 | 4.87 |
| Trojan | 4.18 | 3.98 | **4.66** |
| AnyTLS | 3.69 | **3.97** | 3.70 |
| VLESS Vision | 3.94 | 4.52 | **4.59** |
| VMess | 3.39 | 2.90 | **4.31** |
| Hysteria2 | 1.59 | 1.66 | **1.87** |

The best value in each row is in bold. We compared an optimized pre-release build of alpha.12 with mihomo `v1.19.35` and meow-rs `v0.33.1` over loopback on one 4-core ARM64 host. Minimal idle memory is the median of 10 starts. Each full configuration value is the median of 5 runs. For each run, we took the highest RSS sample during 1,000 downloads as the peak.

Across 48 tests covering 12 protocols, the geometric mean of Oxidepath's throughput relative to mihomo was **110.2%**. Oxidepath reached at least 90% of mihomo's throughput in 47 tests. The lowest ratio was 87.2% for TUIC server downloads. See the [benchmarks](docs/benchmark.md) for methods and raw data.

## What Works

| Area | Supported |
| --- | --- |
| **Common protocols** (outbound and inbound) | Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Hysteria2, TUIC, Snell, SOCKS5, HTTP |
| **More protocols** (outbound and inbound) | TrustTunnel, ShadowQUIC, Sudoku v1 and [v2](docs/usage.md#配置-sudoku-v2), Mieru, [Naive](docs/usage.md#配置-naive-入站) |
| **Outbound only** | ShadowsocksR, Hysteria v1, WireGuard (including AmneziaWG), OpenVPN, MASQUE, SSH, GOST Relay, EasyTier, ZeroTier, Tailscale |
| **Transports and camouflage** | TLS, REALITY, Vision, ECH, WebSocket, gRPC, XHTTP, ShadowTLS, ResTLS, JLS, and multiplexing. Available combinations depend on the protocol |
| **System integration** | TUN, transparent proxying (REDIRECT and TPROXY), and port forwarding, depending on the platform |
| **Routing** | Domain, IP, GeoSite, GeoIP, ASN, process, rule-set, logical, and sub-rules, with manual, latency-tested, failover, and load-balancing groups and outbound chains via `dialer-proxy`, including UDP forwarding for SOCKS5, Shadowsocks and ShadowsocksR, plus QUIC connections for Hysteria2, TUIC, ShadowQUIC and TrustTunnel |
| **DNS** | UDP, TCP, DoT, DoH, and DoQ upstreams, domain-based routing, fake-IP, redir-host, and upstream queries through the controller |
| **Subscriptions and control** | Proxy subscriptions, YAML, text, and MRS rule sets, a REST and WebSocket controller, external dashboards, and live config reloads |

Main limitations today:

- TUN is supported on Linux, Windows, macOS, and Android, while FreeBSD has no TUN support. TPROXY requires Linux or Android. See the [platform notes](docs/usage.md#其他平台的系统接入) for permissions and limitations.
- [YAML and JSON queries, arithmetic, multi-key sorting, deduplication, conditionals, dynamic paths, writable references, time zone conversion, document splitting, YAML line and column numbers, merge flags, bulk updates by path and in-place edits that preserve aliases and tags with `yq`](docs/usage.md#查询与修改配置), Naive, Sudoku v2, [composite SSH keys and two-step authentication](docs/usage.md#配置-ssh-出站), Tailscale `advertise-tags` and automatic DNS-over-HTTPS upgrades for known resolvers, TUN loopback addresses, ICMP Echo and reassembly of fragmented IPv4 and IPv6 UDP datagrams, and Linux TUN support for port exclusions, IPv6 interface-bound routing in manual mode, and host-provided file descriptors require a build from current source. The alpha.14 binaries predate these features. Some less common protocol options and transport combinations are not covered yet.

The [compatibility matrix](compat/README.md) lists tested combinations and remaining differences for each protocol. The [usage guide](docs/usage.md) shows how to configure them. Both are in Chinese.

## Install and Try

Download the preview package matching your OS and architecture together with its `.sha256` file from the [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14). Follow the [Linux package instructions](packaging/linux/README.md) for Linux glibc hosts, or the [multi-platform package guide](packaging/platforms/README.md) for Windows, macOS, FreeBSD, Android, and Linux / OpenWrt musl builds.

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
