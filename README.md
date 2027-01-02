<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/oxidepath-icon-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/oxidepath-icon-light.svg">
    <img src="docs/assets/oxidepath-icon-light.svg" alt="" width="88" height="88">
  </picture><br>
  <img src="docs/assets/oxidepath-wordmark.svg" alt="Oxidepath" width="260">
</h1>

<p align="center">
  简体中文 · <a href="README.en.md">English</a>
</p>

Oxidepath 是一个用 Rust 编写的开源代理内核，直接读取 mihomo 的配置文件，占用的内存约为 mihomo 的一半，吞吐与它相当。

<p align="center">
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14">试用下载</a> ·
  <a href="docs/usage.md">使用指南</a> ·
  <a href="compat/README.md">兼容性矩阵</a> ·
  <a href="docs/benchmark.md">性能基准</a> ·
  <a href="CONTRIBUTING.md">参与贡献</a>
</p>

> [!NOTE]
> Alpha 预览版提供 28 个平台的预编译包，包括 Linux glibc x86-64 / ARM64 优化包，以及覆盖 Windows、macOS、FreeBSD、Android 命令行和 Linux / OpenWrt 软路由架构的 [26 个多平台包](packaging/platforms/README.md)。换用前请先用自己的配置试运行，并保留原来的内核。

## 为什么用它

- **沿用现有配置。** 节点、代理组、规则、DNS、订阅和控制器接口都按 mihomo 的格式工作，现有的控制面板可以直接连接。
- **省内存。** 适合小内存 VPS、软路由和长期常驻的设备，大量连接断开后内存会归还给系统。
- **行为有据可查。** 以 mihomo `v1.19.36` 官方程序的实际行为为基准，用一万多个黑盒场景逐项对照，范围包括线路上的握手细节、连接收尾和伪装回退。
- **独立运行。** 单个可执行文件，运行时不依赖 Go 或 mihomo。

## 内存与性能

[最新性能实测](benchmarks/results/2026-12-31-linux-aarch64-mihomo-1.19.36/)使用 alpha.14 和 mihomo v1.19.36，涵盖 12 种协议、千连接内存、TUN 和隧道吞吐。下表保留早期 1 GiB 回环对照，单次负载不同。

内存（MiB）：

| 场景 | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| 最简配置，空闲 | 37.4 | **15.6** | 16.8 |
| 完整配置，空闲 | 74.6 | 49.0 | **29.5** |
| 完整配置，1,000 条连接下载期间的采样峰值 | 98.3 | 178.8 | **36.7** |
| 完整配置，1,000 条连接下载后 | 98.3 | 178.8 | **36.7** |
| 完整配置，连接全部断开后 | 98.9 | 40.4 | **31.5** |

单流下载吞吐（Gbit/s）：

| 协议 | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Shadowsocks 2022 | **5.25** | 4.47 | 4.87 |
| Trojan | 4.18 | 3.98 | **4.66** |
| AnyTLS | 3.69 | **3.97** | 3.70 |
| VLESS Vision | 3.94 | 4.52 | **4.59** |
| VMess | 3.39 | 2.90 | **4.31** |
| Hysteria2 | 1.59 | 1.66 | **1.87** |

加粗为每行最优值。在同一台四核 ARM64 主机上，使用 alpha.12 发布前的优化构建、mihomo `v1.19.35` 和 meow-rs `v0.33.1` 做回环对照。最简配置取 10 次启动的中位数，完整配置取 5 次测量的中位数。每次测峰值时，取 1,000 条连接下载期间最高的 RSS 采样值。

12 种协议共 48 项，相对 mihomo 的吞吐比值几何平均为 **110.2%**，47 项达到其 90% 以上。相对吞吐最低的是 TUIC 服务端下载，达到 87.2%。测试方法和原始数据见[性能基准](docs/benchmark.md)。

## 支持范围

| 类别 | 已支持 |
| --- | --- |
| **常用协议**（出站和入站） | Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria2、TUIC、Snell、SOCKS5、HTTP |
| **更多协议**（出站和入站） | TrustTunnel、ShadowQUIC、Sudoku v1 和 [v2](docs/usage.md#配置-sudoku-v2)、Mieru、[Naive](docs/usage.md#配置-naive-入站) |
| **仅出站** | ShadowsocksR、Hysteria v1、WireGuard（含 AmneziaWG）、OpenVPN、MASQUE、SSH、GOST Relay、EasyTier、ZeroTier、Tailscale |
| **传输与伪装** | TLS、REALITY、Vision、ECH、WebSocket、gRPC、XHTTP、ShadowTLS、ResTLS、JLS、多路复用，具体组合因协议而异 |
| **系统接入** | TUN、透明代理（REDIRECT、TPROXY）、端口转发，具体支持取决于系统 |
| **路由** | 域名、IP、GeoSite、GeoIP、ASN、进程、规则集、逻辑与子规则，支持手动选择、自动测速、故障转移、负载均衡和通过 `dialer-proxy` 串联出站节点，含 SOCKS5、Shadowsocks、ShadowsocksR 的 UDP 转发和 Hysteria2、TUIC、ShadowQUIC、TrustTunnel 的 QUIC 连接 |
| **DNS** | UDP、TCP、DoT、DoH、DoQ 上游，按域名分流，fake-IP 和 redir-host，通过控制器查询上游记录 |
| **订阅与管理** | 节点订阅、YAML、文本和 MRS 规则集、REST 与 WebSocket 控制器、外部面板、配置热重载 |

目前的主要限制：

- Windows、macOS、Linux 和 Android 均提供 TUN（FreeBSD 不提供 TUN）；TPROXY 仅适用于 Linux 和 Android。各平台的权限要求、内核要求和差异见[使用指南](docs/usage.md#其他平台的系统接入)。
- [`yq` 的 YAML 和 JSON 查询、数值运算、多键排序与去重、条件分支、动态表达式、可写引用、时区转换、拆分文档、源行列定位、数组合并、按路径批量修改及保留锚点和标签的原地编辑](docs/usage.md#查询与修改配置)、Naive、Sudoku v2、[SSH 复合密钥与两步认证](docs/usage.md#配置-ssh-出站)、Tailscale 的 `advertise-tags` 与已知 DNS 的 HTTPS 自动升级、TUN 回环地址、ICMP Echo 与 IPv4/IPv6 UDP 分片重组、Linux TUN 的端口排除、手动 IPv6 出口规则与外部描述符支持需要使用当前源码构建，alpha.14 未包含这些功能。部分协议的少见选项和传输组合尚未覆盖。

各协议验证过的组合与剩余差异见[兼容性矩阵](compat/README.md)，配置写法见[使用指南](docs/usage.md)。

## 安装和试用

从 [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14) 下载与系统和架构一致的预览包及 `.sha256` 文件。Linux glibc 主机可按[Linux 预览包说明](packaging/linux/README.md)校验、解压并安装；Windows、macOS、FreeBSD、Android 和 Linux / OpenWrt 静态包见[多平台安装包说明](packaging/platforms/README.md)。

已有 mihomo 配置时，先检查能否加载，再启动：

```sh
oxidepath -t -f config.yaml
oxidepath -f config.yaml
```

还没有配置时，可从[配置示例](docs/usage.md#本机运行)开始。规则集转换、密钥生成和配置加密等子命令见[使用指南](docs/usage.md#命令行解析启动脚本和密钥生成)。

## 开发和贡献

欢迎提交可复现的兼容性差异、补充协议和回归用例，或改进文档。从[贡献指南](CONTRIBUTING.md)开始，了解如何报告问题和提交 PR。

- [开发约定](AGENTS.md)说明行为基准、验证原则和文档维护方式。
- [架构与目录](docs/architecture.md)说明协议实现、路由、DNS 和兼容测试的代码位置。
- [文档导航](docs/README.md)汇总使用指南、兼容矩阵和性能基准。

项目采用 [GPL-3.0-only](LICENSE) 许可证。
