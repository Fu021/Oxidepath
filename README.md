# Oxidepath

简体中文 · [English](README.en.md)

Oxidepath 是一个实验性的 Rust 代理内核，以 mihomo `v1.19.34` 为固定行为基准。

## 当前支持

| 范围 | 预览版 `0.1.0-alpha.2` |
| --- | --- |
| 入站 | HTTP 正向代理与 CONNECT、SOCKS4/4a CONNECT、SOCKS5 TCP/UDP、Trojan TCP/UDP，以及支持 XUDP/packetaddr 的 VLESS TCP、WebSocket、HTTP Upgrade 和 gRPC。HTTP、SOCKS、mixed、Trojan 和 VLESS 命名监听器支持双向 TLS。HTTP 和 SOCKS 支持 TCP 用户认证、局域网监听和来源限制 |
| 出站 | SOCKS5 TCP/UDP、HTTP CONNECT、Shadowsocks AEAD 和 AEAD-2022 TCP/UDP 与 UDP over TCP、AnyTLS TCP/UDP（会话复用、浏览器指纹、ECH、ShadowTLS v1–v3）、Hysteria2 QUIC TCP/UDP（Salamander、Gecko、端口跳跃、ECH）、TUIC v5 TCP/UDP。Snell 支持 v1–v6 TCP、v3–v6 UDP，以及 v1–v5 的 HTTP 和 TLS simple-obfs。Trojan 支持 TCP/UDP、WebSocket、HTTP Upgrade、gRPC 和 ECH。VMess 和 VLESS 支持 TCP、WebSocket early data、HTTP、HTTP Upgrade、HTTP/2、gRPC、XUDP/packetaddr 与 ECH。SOCKS5、HTTP CONNECT、Trojan、VMess 和 VLESS 支持 TLS。Trojan、VMess 和 VLESS 支持 TCP 和 gRPC 上的 Reality。VLESS 另支持 Vision 与 HTTP/1.1、HTTP/2、HTTP/3 上的 XHTTP，含 ECH、独立下载、HTTP/1.1 分包上传复用和 HTTP/2、HTTP/3 连接复用。Vision 和 HTTP/1.1、HTTP/2 上的 XHTTP 可与 Reality 组合 |
| 路由 | 域名、CIDR、端口范围、TCP/UDP、入站名称和规则集匹配，支持逻辑条件、嵌套子规则、`DIRECT`、`REJECT`、`PASS`、`PASS-RULE`、已配置的出站、`select`、`url-test`、`fallback`、`load-balance` 代理组和全局模式 |
| DNS | UDP/TCP 监听、UDP/TCP/DoT/DoH 上游、按域名和规则集选择上游、域名和 CIDR 回退过滤、静态 hosts、TTL 缓存、内存 fake-IP 和 `redir-host` |
| 规则集 | 内联、本地文件、HTTP(S)，支持 YAML、文本和 MRS v1、缓存与定时刷新 |
| 代理订阅 | 内联、本地文件和 HTTP(S) YAML 节点，支持代理组、名称筛选、缓存、刷新和基础健康检查 |
| 控制器 | 本机 REST/WebSocket、代理组切换与选择持久化、测速、规则和连接统计、规则启停、配置热重载 |

Hysteria2 支持配置 BBR 档位、QUIC 流和连接接收窗口的初始值及自动增长上限。其他入站和出站代理协议、其他订阅格式、TUN、透明代理、DoQ 和 fake-IP 持久化仍待实现。差分验证范围见[兼容性矩阵](compat/README.md)。

## 安装

Linux x86-64 和 ARM64 预览包及 SHA-256 校验文件可从 [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.2) 下载。安装步骤见[使用指南](docs/usage.md#安装)。

crates.io 上的 `0.1.0-alpha.1` 预览版支持本机 HTTP CONNECT、SOCKS5 TCP 和基础路由。

```sh
cargo install oxidepath --version '=0.1.0-alpha.1' --locked
```

[使用指南](docs/usage.md)包含开发版安装和配置示例。其他资料见[文档导航](docs/README.md)。

许可证为 GPL-3.0-only。
