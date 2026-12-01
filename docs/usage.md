# 使用指南

简体中文 · [English](usage.en.md) · [文档首页](README.md)

## 安装

使用 Rust 1.89 或更高版本，从本仓库安装开发版。

```sh
cargo install --path . --locked
```

crates.io 已发布 `0.1.0-alpha.1` 预览版，支持本机 HTTP CONNECT、SOCKS5 TCP 转发和基础路由规则。

```sh
cargo install oxidepath --version '=0.1.0-alpha.1' --locked
```

## 本机运行

在当前目录保存 `config.yaml`。

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - DST-PORT,25,REJECT
  - DOMAIN-SUFFIX,internal.example,DIRECT
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,DIRECT
```

```sh
oxidepath -t -f config.yaml
oxidepath -f config.yaml
```

客户端可使用 `http://127.0.0.1:7890` 建立 HTTPS 隧道，或使用 `socks5h://127.0.0.1:7890` 转发 TCP。用 `port` 或 `socks-port` 分别启用独立监听端口，设为 `0` 则关闭对应监听。用 `-d .` 将规则文件和缓存放在当前目录。默认配置目录为 `$XDG_CONFIG_HOME/oxidepath`，未设置 `XDG_CONFIG_HOME` 时使用 `$HOME/.config/oxidepath`。

## 加载规则集

```yaml
rule-providers:
  local:
    type: file
    behavior: domain
    path: ./domains.yaml
rules:
  - RULE-SET,local,REJECT
  - MATCH,DIRECT
```

在配置目录下的 `domains.yaml` 中写入 YAML `payload` 列表。每行一条规则的文件可使用 `format: text`，也可用 `type: inline` 在主配置中直接填写 `payload`。支持 `domain`、`ipcidr` 和兼容性矩阵所列的 `classical` 规则类型。本地文件会自动刷新。`GET /providers/rules` 列出已加载的规则集，`PUT /providers/rules/local` 立即刷新示例中的规则集。

用 `format: mrs` 从本地文件或 HTTP(S) URL 加载二进制 `domain` 或 `ipcidr` 规则集。Oxidepath 读取 mihomo 生成的 MRS v1 文件，每个文件的解压上限是 128 MiB。刷新失败时保留活动规则和上一次有效下载。

远程规则集使用 `type: http` 和 `http://` 或 `https://` 的 `url`，可用 `interval` 指定刷新间隔（秒）。下载使用本地缓存、TLS 证书验证和 ETag 条件请求。`path` 指定配置目录下的缓存路径，`header` 设置请求头，`size-limit` 限制下载字节数。当前规则集下载走直连。

## 启用 DNS

```yaml
dns:
  enable: true
  listen: 127.0.0.1:1053
  use-system-hosts: false
  nameserver: ['udp://192.0.2.53:53']
```

将示例地址换成实际 DNS 服务器的 IP。监听端口接受 UDP 和 TCP，上游使用带 `udp://` 或 `tcp://` 的 IP 地址。省略 `dns.listen` 时，上游仍可用于代理路由和拨号解析。设置 `enhanced-mode: fake-ip` 后，可使用内存中的 IPv4 和可选 IPv6 虚假地址、TCP 路由反查，以及 `blacklist` 或 `whitelist` 模式的域名过滤。

## 启用控制器

```yaml
external-controller: 127.0.0.1:9090
secret: replace-with-a-secret
```

控制器监听本机回环地址，接受 `Authorization: Bearer <secret>`。可查询版本、部分运行配置、规则与命中统计、内置 `DIRECT` 和 `REJECT` 及默认代理列表。`PATCH /configs` 可修改 `mode`、`log-level` 和 `ipv6`，`PATCH /rules/disable` 按索引启停规则。

`GET /connections` 返回活动 TCP 和 UDP 连接及字节数，`DELETE /connections/{id}` 关闭单个连接，`DELETE /connections` 关闭全部连接。客户端可通过 WebSocket 订阅连接快照，也可通过 WebSocket 或逐行 JSON 的 HTTP 响应读取 `/traffic`。浏览器发起 WebSocket 连接时可通过 `?token=...` 传递控制器密钥。

`PUT /configs` 可从 JSON `payload` 字符串或配置目录内的绝对 `path` 重载 YAML，空 JSON 对象会重载启动时的配置文件。添加 `?force=true` 可应用部分入站端口变更。重载期间现有 TCP 流和控制器继续运行。DNS 会切换上游，地址范围未变时继续使用已分配的 fake IP。
