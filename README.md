# Oxidepath

简体中文 · [English](README.en.md)

Oxidepath 是一个实验性的 Rust 代理内核，以 mihomo `v1.19.34` 为固定行为基准。运行内核无需 mihomo 或 Go。项目目前处于 Alpha 阶段。

## 当前支持

| 范围 | 开发版 `0.1.0-alpha.2` |
| --- | --- |
| 入站 | 本机 HTTP CONNECT、无认证 SOCKS5 TCP/UDP，支持混合或独立端口 |
| 路由 | 域名、CIDR、目的端口和规则集匹配，支持 `DIRECT` 和 `REJECT` |
| DNS | UDP/TCP 监听与上游、静态 hosts、TTL 缓存、内存 fake-IP 和 `redir-host` |
| 规则集 | 内联、本地文件、HTTP(S)，支持 YAML、文本和 MRS v1、缓存与定时刷新 |
| 控制器 | 本机 REST/WebSocket、规则和连接统计、规则启停、配置热重载 |

出站代理协议、代理组、代理订阅、TUN、透明代理、普通 HTTP 转发、入站认证、局域网监听、加密 DNS 和 fake-IP 持久化仍待实现。差分验证范围见[兼容性矩阵](compat/README.md)。

## 安装

crates.io 上的 `0.1.0-alpha.1` 预览版支持本机 HTTP CONNECT、SOCKS5 TCP 和基础路由。

```sh
cargo install oxidepath --version '=0.1.0-alpha.1' --locked
```

[使用指南](docs/usage.md)包含开发版安装和配置示例。其他资料见[文档导航](docs/README.md)。

许可证为 GPL-3.0-only。
