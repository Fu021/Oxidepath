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
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.11">试用下载</a> ·
  <a href="docs/usage.md">使用指南</a> ·
  <a href="compat/README.md">兼容性矩阵</a> ·
  <a href="docs/benchmark.md">性能基准</a> ·
  <a href="CONTRIBUTING.md">参与贡献</a>
</p>

> [!NOTE]
> 目前是 Alpha 预览版，只提供 Linux x86-64 和 ARM64 程序。换用前请先用自己的配置试运行，并保留原来的内核。

## 为什么用它

- **沿用现有配置。** 节点、代理组、规则、DNS、订阅和控制器接口都按 mihomo 的格式工作，现有的控制面板可以直接连接。
- **省内存。** 适合小内存 VPS、软路由和长期常驻的设备，大量连接断开后内存会归还给系统。
- **行为有据可查。** 以 mihomo `v1.19.35` 官方程序的实际行为为基准，用一万多个黑盒场景逐项对照，范围包括线路上的握手细节、连接收尾和伪装回退。
- **独立运行。** 单个可执行文件，运行时不依赖 Go 或 mihomo。

## 内存与性能

内存（MiB）：

| 场景 | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| 最简配置，空闲 | 37.2 | **15.4** | 16.0 |
| 完整配置，空闲 | 80.4 | 51.2 | **29.5** |
| 完整配置，1,000 条连接下载期间的采样峰值 | 101.1 | 178.2 | **36.9** |
| 完整配置，1,000 条连接下载后 | 101.1 | 178.3 | **36.9** |
| 完整配置，连接全部断开后 | 101.4 | 39.0 | **31.7** |

单流下载吞吐（Gbit/s）：

| 协议 | mihomo | meow-rs | Oxidepath |
| --- | ---: | ---: | ---: |
| Shadowsocks 2022 | **5.72** | 5.11 | 5.51 |
| Trojan | 4.23 | 3.93 | **4.68** |
| AnyTLS | 3.58 | 3.96 | **4.19** |
| VLESS Vision | 4.03 | **4.77** | 4.21 |
| VMess | 3.31 | 2.57 | **4.63** |
| Hysteria2 | 1.61 | 1.86 | **1.90** |

加粗为每行最优值。在同一台四核 ARM64 主机上，使用 alpha.11 发布前的优化构建、mihomo `v1.19.35` 和 meow-rs `v0.33.1` 做回环对照。最简配置取 10 次启动的中位数，完整配置取 5 次测量的中位数。每次测峰值时，取 1,000 条连接下载期间最高的 RSS 采样值。

12 种协议共 48 项，相对 mihomo 的吞吐比值几何平均为 **111%**，47 项达到其 90% 以上。Hysteria2 客户端上传为 85.4%。测试方法和原始数据见[性能基准](docs/benchmark.md)。

## 支持范围

| 类别 | 已支持 |
| --- | --- |
| **常用协议**（出站和入站） | Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria2、TUIC、Snell、SOCKS5、HTTP |
| **更多协议**（出站和入站） | TrustTunnel、ShadowQUIC、Sudoku、Mieru |
| **仅出站** | ShadowsocksR、Hysteria v1、WireGuard（含 AmneziaWG）、OpenVPN、MASQUE、SSH、GOST Relay、EasyTier、ZeroTier、Tailscale |
| **传输与伪装** | TLS、REALITY、Vision、ECH、WebSocket、gRPC、XHTTP、ShadowTLS、ResTLS、JLS、多路复用，具体组合因协议而异 |
| **系统接入** | Linux TUN、透明代理（REDIRECT、TPROXY）、端口转发 |
| **路由** | 域名、IP、GeoSite、GeoIP、ASN、进程、规则集、逻辑与子规则，支持手动选择、自动测速、故障转移、负载均衡和通过 `dialer-proxy` 串联出站节点，含 SOCKS5、Shadowsocks、ShadowsocksR 的 UDP 转发和 Hysteria2、TUIC、ShadowQUIC、TrustTunnel 的 QUIC 连接 |
| **DNS** | UDP、TCP、DoT、DoH、DoQ 上游，按域名分流，fake-IP 和 redir-host，通过控制器查询上游记录 |
| **订阅与管理** | 节点订阅、YAML、文本和 MRS 规则集、REST 与 WebSocket 控制器、外部面板、配置热重载 |

目前的主要限制：

- Tailscale 只经 DERP 中继转发，尚不能直连。
- TUN 和透明代理只支持 Linux，部分边界情况仍在补齐。
- 部分协议的少见选项和传输组合尚未覆盖。

各协议验证过的组合与剩余差异见[兼容性矩阵](compat/README.md)，配置写法见[使用指南](docs/usage.md)。

## 安装和试用

从 [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.11) 下载与 `uname -m` 一致的 Linux 预览包和 `.sha256` 文件，按[预览包说明](packaging/linux/README.md)校验、解压并安装。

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
