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

Oxidepath 是一个用 Rust 编写的开源代理内核。目前以 mihomo `v1.19.35` 为基准进行复刻。

<p align="center">
  <a href="https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.3">试用下载</a> ·
  <a href="docs/usage.md">使用指南</a> ·
  <a href="compat/README.md">兼容性矩阵</a> ·
  <a href="CONTRIBUTING.md">参与贡献</a>
</p>

## 当前兼容进度

| 类别 | 开发版的主要覆盖 |
| --- | --- |
| **出站协议** | AnyTLS、Shadowsocks（mihomo 的全部加密方法，以及 KcpTun 和 `gost-plugin`）、ShadowsocksR（TCP / UDP）、GOST Relay（TCP / UDP，支持 WebSocket 承载及 HTTP 和 SOCKS5 前置代理）、OpenVPN（TUN，TCP / UDP，服务端换钥与令牌更新）、MASQUE（HTTP/3 L4 和 HTTP/2、HTTP/3 CONNECT-IP）、ShadowQUIC（TCP / UDP、QUIC v1 / v2 版本协商与 0-RTT 重连、Brutal 带宽协商）、Hysteria v1、Hysteria2、TUIC v4/v5（含 QUIC 连接池与 `reduce-rtt` 0-RTT）、WireGuard（含双栈 UDP 源端口复用、AmneziaWG 旧版和 v3 转发）、EasyTier（IPv4 TCP / UDP、覆盖网络主机名与 `easytier://` DNS）、ZeroTier（自研节点，TCP / UDP、控制器下发的 DNS 与托管路由校验）、Tailscale（自研节点，经 DERP 中继的 TCP / UDP、MagicDNS 与 `tailscale://` DNS、子网路由与出口节点）、Snell、Trojan、TrustTunnel（HTTP/2 与 HTTP/3）、SSH、Sudoku（TCP 多路复用、sing-mux、WS / WSS、HTTP 流式与轮询）、Mieru（TCP / UDP，含 SOCKS5 拨号链）、VMess、VLESS、SOCKS5、HTTP CONNECT。部分协议支持 Reality、Vision、VLESS 加密、XHTTP、gRPC、WebSocket、ECH 或 ShadowTLS。Shadowsocks、Snell、AnyTLS、Trojan、VMess 和 VLESS 支持 TCP JLS 和 ResTLS。VMess 支持 Mekya（HTTP/1.1、HTTP/2）和 mKCP，后者可通过支持 UDP 的 SOCKS5 节点拨号。TCP、mKCP、WebSocket 和 gRPC 均可使用 VMess TLSMirror。支持内置 HTTP/1.1 与 HTTP/2 请求，以及 TCP、mKCP 和 WebSocket 连接登记。HTTP CONNECT、SOCKS5、Shadowsocks、Trojan、AnyTLS、Snell、TrustTunnel、VMess 和 VLESS 支持 `dialer-proxy` 串联。Hysteria2、TUIC 和 TrustTunnel HTTP/3 可通过支持 UDP 的 SOCKS5 节点拨号，Hysteria2 出站也支持 Realm 信令接入。`smux` 支持 h2mux、smux v1 和 yamux，可协商 TCP Brutal 带宽。顶层 `ntp` 可按 NTP 服务器校正 VMess、Shadowsocks 2022 和 TLS 证书检查等使用的时间。 |
| **入站协议** | HTTP 正向代理与 CONNECT、SOCKS4/4a、SOCKS5 TCP/UDP、AnyTLS（TLS / UoT）、Shadowsocks（AEAD / 流加密 / AEAD-2022 / UoT / simple-obfs / KcpTun）、Trojan、VLESS、VMess、Snell v1–v6、Hysteria2（含 sing-mux 和 UoT）、TUIC v4/v5、ShadowQUIC（TCP / UDP、JLS 回退选路、QUIC v1 / v2 早期数据、连接统计、Brutal 带宽协商）、TrustTunnel（HTTP/2、HTTP/1.1 与 HTTP/3）、Sudoku（TCP 多路复用 / sing-mux / UoT / WS / HTTP 流式与轮询）、Mieru（TCP / UDP）、TCP/UDP 端口转发、Linux IPv4/IPv6 透明代理（含 `redir-port` 上的 TPROXY UDP 和自动 `iptables` 规则），以及支持 IPv4/IPv6 自动路由和重定向、规则集标记、接口和 UID 筛选、出口接口探测和 DNS 劫持的 Linux TUN。Shadowsocks、Snell、AnyTLS、Trojan、VMess 和 VLESS 监听器支持 JLS 认证和回退选路，也支持 ShadowTLS v1–v3 和 ResTLS。VMess 监听器支持 Mekya（HTTP/1.1、HTTP/2）、mKCP 和 TLSMirror（TCP、mKCP、WebSocket 和 gRPC），可处理连接登记请求。部分命名监听器支持 TLS、客户端证书认证和 ECH（`ech-key`），VLESS 与 VMess 入站支持原生 Mux，VLESS 还支持 Vision、VLESS 加密、gRPC 和 HTTP/1.1、HTTP/2 上的 XHTTP。VLESS、Trojan、VMess、HTTP、SOCKS 和混合监听器可使用 Reality。Hysteria2 可在同一条 QUIC 连接提供 HTTP/3 站点和代理转发，并支持 Realm 入站注册和独立信令监听器。Shadowsocks、VMess 和 TUIC 也可用 mihomo 旧式的顶层 `ss-config`、`vmess-config` 和 `tuic-server` 启用。 |
| **路由与代理组** | 域名、CIDR、IP 后缀、端口、传输协议、入站类型与用户名、TPROXY UDP 的 DSCP、GeoSite、GeoIP、ASN、Linux 进程与 UID 和规则集匹配，地理数据库可自动下载和定时更新。支持子规则、逻辑条件、`rematch` 重选以及 `select`、`url-test`、`fallback`、`load-balance`。 |
| **DNS** | UDP/TCP 监听，UDP/TCP/DoT/DoH/DoQ 上游，域名分流、回退过滤、hosts、支持过期记录后台刷新的 TTL 缓存、内存/持久化 fake-IP 和 `redir-host`。 |
| **订阅和规则集** | 内联、本地文件和 HTTP(S) YAML 节点订阅，支持 SOCKS、HTTP(S)、Shadowsocks、ShadowsocksR、AnyTLS、Trojan、Hysteria v1、Hysteria2、VLESS、VMess、TUIC v4/v5 和 Mieru（`mierus://`）的明文与 Base64 链接、刷新和基础健康检查。规则集支持 YAML、文本和 MRS v1。主配置和文件或 HTTP(S) 订阅可使用 age 加密（X25519 及 ML-KEM-768 混合身份）。支持 `SAFE_PATHS` / `SKIP_SAFE_PATH_CHECK` 安全路径检查、跨重启 ETag 持久化，HTTP(S) 下载支持重定向与自定义 User-Agent。 |
| **控制器** | REST/WebSocket、Unix 套接字、HTTPS 和双向 TLS、控制器 DoH、外部 UI 下载和更新、启动参数覆盖控制器地址和认证密钥、浏览器 CORS 配置、运行配置和认证用户名、动态调整默认入站端口与局域网访问控制、按名称重载监听器、代理组切换、测速、连接和规则统计、Linux 内存与转发日志订阅、DNS 查询、缓存刷新，以及配置热重载。重载等待订阅时仍可通过 PATCH 调整运行设置。 |

TUN 的实网长测、透明代理的更多平台及边界，以及部分协议模式和订阅格式仍待补齐。各协议已验证的传输组合和剩余差异见[兼容性矩阵](compat/README.md)。

## 安装和试用

从 [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.3) 下载与 `uname -m` 一致的 Linux 预览包和 `.sha256` 文件。按[预览包说明](packaging/linux/README.md)校验、解压并安装，再用[配置示例](docs/usage.md#本机运行)启动本机 HTTP 或 SOCKS 代理。

开发版可用 `oxidepath -t --f=config.yaml` 检查配置。`oxidepath convert-ruleset` 可在文本、YAML 规则集与 MRS 之间转换，`oxidepath generate` 可生成 UUID、Shadowsocks 2022 密码以及 REALITY、WireGuard、ECH、VLESS 加密和 Sudoku 密钥，`oxidepath age` 可生成 age 密钥并加解密文件，`-post-up` 和 `-post-down` 可在启动后和退出前执行命令。

## 开发和贡献

欢迎提交可复现的兼容性差异、补充协议和回归用例，或改进文档。从[贡献指南](CONTRIBUTING.md)开始，了解如何报告问题和提交 PR。

- [开发约定](AGENTS.md)说明行为基准、验证原则和文档维护方式。
- [架构与目录](docs/architecture.md)说明协议实现、路由、DNS 和兼容测试的代码位置。
- [文档导航](docs/README.md)汇总使用指南、兼容矩阵和性能基准。

项目采用 [GPL-3.0-only](LICENSE) 许可证。
