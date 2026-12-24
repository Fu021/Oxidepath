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
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.7">Download the preview</a> ·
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
| Minimal configuration, idle | 37.2 | **15.1** | 15.7 |
| Full configuration, idle | 74.0 | 52.5 | **28.9** |
| Full configuration, after 1,000 connections download | 96.1 | 176.8 | **36.0** |
| Full configuration, after all connections close | 96.6 | 36.9 | **30.6** |

Single-stream download throughput (Gbit/s):

| Protocol | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Shadowsocks 2022 | **5.41** | 4.95 | 5.07 |
| Trojan | 4.27 | 3.64 | **4.99** |
| AnyTLS | 3.81 | 3.89 | **4.68** |
| VLESS Vision | 4.10 | 3.95 | **4.63** |
| VMess | **3.36** | 2.78 | 2.97 |
| Hysteria2 | 1.60 | 1.49 | **1.87** |

The best value in each row is in bold. These are loopback measurements on one 4-core ARM64 host, taken with `v0.1.0-alpha.7` for memory and `v0.1.0-alpha.5` for throughput, compared with mihomo `v1.19.35` and meow-rs `v0.33.1`. Across 48 tests covering 12 protocols in both directions, throughput averages about 106% of mihomo's. Hysteria2 is about 21–27% slower when sending, VMess is about 10–17% slower in some directions, and UDP loses slightly more packets at high packet rates. See the [benchmarks](docs/benchmark.md) for methods and raw data.

## What Works

| Area | Supported |
| --- | --- |
| **Common protocols** (outbound and inbound) | Shadowsocks, VMess, VLESS, Trojan, AnyTLS, Hysteria2, TUIC, Snell, SOCKS5, HTTP |
| **More protocols** (outbound and inbound) | TrustTunnel, ShadowQUIC, Sudoku, Mieru |
| **Outbound only** | ShadowsocksR, Hysteria v1, WireGuard (including AmneziaWG), OpenVPN, MASQUE, SSH, GOST Relay, EasyTier, ZeroTier, Tailscale |
| **Transports and camouflage** | TLS, REALITY, Vision, ECH, WebSocket, gRPC, XHTTP, ShadowTLS, ResTLS, JLS, and multiplexing. Available combinations depend on the protocol |
| **System integration** | Linux TUN, transparent proxying (REDIRECT and TPROXY), port forwarding |
| **Routing** | Domain, IP, GeoSite, GeoIP, ASN, process, rule-set, logical, and sub-rules, with manual, latency-tested, failover, and load-balancing proxy groups |
| **DNS** | UDP, TCP, DoT, DoH, and DoQ upstreams, domain-based routing, fake-IP, and redir-host |
| **Subscriptions and control** | Proxy subscriptions, YAML, text, and MRS rule sets, a REST and WebSocket controller, external dashboards, and live config reloads |

Main limitations today:

- Tailscale traffic goes through DERP relays. Direct connections are not available yet.
- TUN and transparent proxying work on Linux only, and some edge cases remain open.
- Some less common protocol options and transport combinations are not covered yet.

The [compatibility matrix](compat/README.md) lists tested combinations and remaining differences for each protocol. The [usage guide](docs/usage.md) shows how to configure them. Both are in Chinese.

## Install and Try

Download the Linux preview package matching `uname -m` and its `.sha256` file from the [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.7). Follow the [package instructions](packaging/linux/README.md) to verify, extract, and install it.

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
