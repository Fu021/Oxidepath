# 架构与目录

[文档首页](README.md)

Oxidepath 当前以一个 Cargo 包构建独立的代理内核。`src/main.rs` 处理 CLI 及启动配置，下列模块分别负责监听、流量处理和控制面。

```text
Oxidepath/
├── Cargo.toml
├── src/
│   ├── main.rs                  CLI 入口和配置检查
│   ├── config.rs                YAML 解码、配置校验和运行设置
│   ├── runtime.rs               配置快照、服务启动、热重载和任务监督
│   ├── controller.rs            REST 和 WebSocket 控制器
│   ├── ranges.rs                端口和 HTTP 状态码范围语法
│   ├── inbound/
│   │   ├── mod.rs               入站类型
│   │   ├── access.rs            绑定地址、TCP 来源限制和凭据校验
│   │   ├── http.rs              HTTP 正向代理、CONNECT 和协议升级
│   │   ├── named.rs             命名监听器配置、端口与认证
│   │   ├── tcp.rs               HTTP/SOCKS 协议分流以及 SOCKS4/4a、SOCKS5 握手
│   │   ├── socks5_udp.rs        SOCKS5 UDP 封装与共享数据报会话中继
│   │   ├── tls.rs               入站 TLS 和客户端证书验证
│   │   ├── trojan.rs            Trojan 监听、密码校验和 UDP 分帧
│   │   ├── vless.rs             VLESS 监听、传输分流、认证与首包响应
│   │   ├── vless_udp.rs         VLESS 固定目标 UDP、XUDP 和 packetaddr 入站分帧
│   │   └── websocket.rs         服务端 WebSocket、HTTP Upgrade 和 early data
│   ├── outbound/
│   │   ├── anytls.rs           AnyTLS 出站认证、TLS 与 ShadowTLS 配置、UoT v2
│   │   ├── mod.rs               出站注册、选择解析和选择持久化
│   │   ├── grpc.rs              Trojan、VMess 和 VLESS 的 gRPC 出站参数、连接池与拨号
│   │   ├── group.rs             代理组配置、健康状态与成员选择
│   │   ├── health.rs            测速、健康历史与定时调度
│   │   ├── http.rs              HTTP CONNECT 出站与认证
│   │   ├── hysteria2.rs         Hysteria2 出站配置、TLS 和端点解析
│   │   ├── load_balance.rs     轮询、一致性哈希和会话黏性
│   │   ├── provider.rs          代理订阅、节点筛选及刷新
│   │   ├── reality.rs           Reality 客户端密钥交换与服务端认证
│   │   ├── scalar.rs            配置标量的整数与字符串转换
│   │   ├── shadowsocks.rs       Shadowsocks AEAD 密钥派生、TCP 分帧和 UDP 封装
│   │   ├── shadowsocks2022.rs   Shadowsocks AEAD-2022 密钥、TCP 与 UDP 会话
│   │   ├── snell.rs             Snell 出站选项与拨号
│   │   ├── socks5.rs            SOCKS5 上游认证、TCP 拨号握手与 UDP 关联
│   │   ├── tls.rs               上游 TLS、ECH、证书校验与客户端证书
│   │   ├── tls_fingerprint.rs   AnyTLS 和 Reality 使用的浏览器 ClientHello 配置
│   │   ├── trojan.rs            Trojan TLS、WebSocket、HTTP Upgrade、gRPC 和流式 UDP
│   │   ├── tuic.rs              TUIC v5 出站配置与 TLS 参数
│   │   ├── v2ray_h2.rs          VMess 和 VLESS 共用的原生 HTTP/2 出站传输
│   │   ├── v2ray_http.rs        VMess 和 VLESS 共用的 HTTP 出站传输
│   │   ├── vless.rs             VLESS 请求、Vision 出站及 UDP 封装
│   │   ├── vmess.rs             VMess 出站配置、传输选择和 UDP 会话
│   │   ├── websocket.rs         WebSocket 与 HTTP Upgrade 出站传输
│   │   ├── xhttp.rs             VLESS XHTTP 请求、流式上传及分包上传
│   │   └── xhttp/
│   │       ├── h3.rs            XHTTP 的 QUIC 连接及 HTTP/3 上传和下载
│   │       ├── http1_upload.rs   XHTTP 分包上传的 HTTP/1.1 空闲连接复用
│   │       ├── layout.rs        XHTTP 会话、序号、数据及填充请求布局
│   │       └── reuse.rs         XHTTP 的跨会话连接池与租用限额
│   ├── tunnel/
│   │   ├── mod.rs               目标归一化、路由和 TCP 拨号
│   │   ├── anytls/
│   │   │   ├── mod.rs           AnyTLS 会话、心跳和流复用
│   │   │   └── padding.rs       认证填充与服务端下发的填充方案
│   │   ├── grpc.rs              入站与出站共享的 gRPC 分帧与 HTTP/2 流
│   │   ├── grpc/
│   │   │   └── client.rs       HTTP/2 握手、流容量和 PING 保活
│   │   ├── http.rs              HTTP 请求头和响应头的有界读取
│   │   ├── hysteria2.rs         Hysteria2 QUIC 会话、HTTP/3 认证与数据报分片
│   │   ├── hysteria2/
│   │   │   ├── brutal.rs        Hysteria2 BBR 档位、初始窗口、上行限速与丢包估算
│   │   │   ├── hop.rs           QUIC 会话内的 UDP 目标端口跳跃
│   │   │   └── obfs.rs          Salamander 编解码与 Gecko 分片重组
│   │   ├── quic.rs              QUIC 拨号与 TCP 流适配
│   │   ├── shaped_tls.rs        TLS ClientHello 定制连接与证书校验
│   │   ├── shadowtls.rs         ShadowTLS v2 握手认证与记录分帧
│   │   ├── shadowtls/
│   │   │   └── v3.rs           ShadowTLS v3 ClientHello 与记录认证
│   │   ├── snell/
│   │   │   ├── mod.rs           Snell 请求、连接复用与 UDP 封装
│   │   │   ├── obfs.rs          HTTP 和 TLS simple-obfs
│   │   │   ├── profile.rs       Snell v6 默认模式的整形参数与填充
│   │   │   └── record.rs        Snell 记录分帧和加密
│   │   ├── statistics.rs        连接跟踪、计量及关闭
│   │   ├── tcp_relay.rs         双向 TCP 转发与 Linux 明文套接字数据搬运
│   │   ├── tuic.rs              TUIC v5 认证、TCP 流和两种 UDP 中继
│   │   ├── uot.rs               Shadowsocks 和 AnyTLS 共用的 UDP over TCP 分帧
│   │   ├── udp_fragments.rs     QUIC 代理的 UDP 分片重组
│   │   ├── vision.rs            VLESS Vision 填充、TLS 记录边界和直通切换
│   │   ├── vless.rs             VLESS 响应头、UUID 映射、目标地址和 packetaddr
│   │   ├── vmess.rs             VMess AEAD 与老式认证、密钥派生和数据帧
│   │   ├── websocket.rs         入站与出站共享的 WebSocket 数据帧转发
│   │   └── xudp.rs              VLESS 和 VMess 出站共用的 XUDP 分帧
│   ├── rules/
│   │   ├── mod.rs               规则解析、匹配和命中统计
│   │   ├── logical.rs           逻辑条件的解析、短路求值与描述
│   │   └── provider/
│   │       ├── mod.rs           规则集来源、缓存和刷新
│   │       ├── remote.rs        HTTP(S) 下载与条件请求
│   │       └── mrs.rs           MRS 二进制规则集
│   └── dns/
│       ├── mod.rs               DNS 监听、缓存及 fake-IP
│       ├── domain.rs            域名模式校验与大小写归一化
│       ├── hosts.rs             静态 hosts、别名和域名集合
│       ├── upstream.rs          DNS 上游转发与引导解析
│       └── upstream/
│           ├── fallback.rs      DNS 回退配置及响应过滤
│           ├── http.rs          HTTP(S) DNS 查询与响应校验
│           └── policy.rs        按域名和规则集匹配 DNS 上游策略
├── compat/
│   ├── run.py                   固定版二进制黑盒差分
│   ├── dns_fallback_cases.py    DNS 回退过滤、超时和拨号差分
│   ├── dns_policy_cases.py      DNS 域名策略和配置边界差分
│   ├── dns_rule_set_cases.py     DNS 规则集策略与刷新差分
│   ├── doh_cases.py             HTTP(S) DNS 报文、引导和失败差分
│   ├── dot_cases.py             DoT 上游、引导解析和证书差分
│   ├── fakeip_cache_cases.py    fake-IP 持久化、重载与缓存刷新差分
│   ├── grpc_pool_cases.py       gRPC 出站连接复用、流限额和保活差分
│   ├── group_cases.py           代理组、全局模式和选择持久化差分
│   ├── health_cases.py          测速、健康检查与故障切换差分
│   ├── http_inbound_cases.py    HTTP 正向代理、协议升级和源站 TLS 差分
│   ├── http_outbound_cases.py   HTTP CONNECT 出站和 TLS 差分
│   ├── inbound_cases.py         入站认证、局域网绑定和热重载差分
│   ├── linux_daily_cases.py     AnyTLS 节点重启、订阅刷新和 DNS 热重载差分
│   ├── linux_live.py            Linux 安装包的实际节点探测
│   ├── linux_soak.py            Linux 回环长测、恢复及资源采样
│   ├── load_balance_cases.py    轮询、域名与用户绑定、故障恢复差分
│   ├── logical_rule_cases.py    逻辑规则、嵌套子表和控制器差分
│   ├── named_listener_cases.py  命名监听器、出站选择和热重载差分
│   ├── named_listener_tls_cases.py 命名监听器 TLS、HTTP/SOCKS5 与 UDP 差分
│   ├── policy_cases.py          保留策略、代理组切换和 UDP 差分
│   ├── port_rule_cases.py       端口范围、TCP/UDP 类型和规则集组合差分
│   ├── proxy_provider_cases.py  代理订阅和动态组成员差分
│   ├── shadowsocks_cases.py    Shadowsocks AEAD TCP、UDP 和订阅节点差分
│   ├── shadowsocks2022_cases.py Shadowsocks AEAD-2022 密钥、TCP、UDP 和多用户差分
│   ├── shadowsocks_uot_cases.py Shadowsocks UDP over TCP 版本及多目标差分
│   ├── snell_cases.py          Snell 版本、模式、TCP 复用和 UDP 差分
│   ├── snell_obfs_cases.py      Snell simple-obfs 的握手与转发差分
│   ├── snell_profile_cases.py   Snell v6 多组 PSK 的整形差分
│   ├── trojan_cases.py         Trojan TCP、UDP 和 TLS 差分
│   ├── trojan_ech_cases.py     Trojan ECH 握手、转发和 DNS 差分
│   ├── trojan_transport_cases.py Trojan WebSocket、HTTP Upgrade 和 gRPC 出站差分
│   ├── trojan_inbound_cases.py Trojan 入站认证、TLS 和分块数据报差分
│   ├── anytls_cases.py         AnyTLS 转发、流复用与填充差分
│   ├── anytls_ech_cases.py     AnyTLS ECH、浏览器指纹组合与代理服务器 DNS 差分
│   ├── anytls_fingerprint_cases.py AnyTLS 浏览器握手和转发差分
│   ├── anytls_shadowtls_cases.py AnyTLS ShadowTLS v1–v3 握手和转发差分
│   ├── hysteria2_cases.py      Hysteria2 的 TCP、UDP、分片和 TLS 差分
│   ├── hysteria2_congestion_cases.py Hysteria2 BBR 配置、初始拥塞窗口和转发差分
│   ├── hysteria2_handshake_cases.py Hysteria2 握手期限和接收带宽协商差分
│   ├── hysteria2_hop_cases.py  Hysteria2 的端口集合和会话内端口跳跃差分
│   ├── hysteria2_obfs_cases.py Hysteria2 的 Salamander 与 Gecko 差分
│   ├── hysteria2_upload_cases.py Hysteria2 上行限速、自动模式和 UDP 差分
│   ├── hysteria2_window_cases.py Hysteria2 接收窗口、自动增长及并发丢包差分
│   ├── quic_ech_cases.py       Hysteria2 与 TUIC 的 ECH 行为差分
│   ├── reality_cases.py        Trojan、VMess 和 VLESS 的 Reality 差分
│   ├── tuic_cases.py           TUIC v5 TCP 与两种 UDP 中继模式差分
│   ├── tuic_uot_cases.py       TUIC v5 UDP over Stream v1/v2 差分
│   ├── v2ray_ech_cases.py      VMess 与 VLESS 出站 ECH、传输和 Vision 差分
│   ├── v2ray_h2_cases.py       VMess 和 VLESS 原生 HTTP/2 出站传输差分
│   ├── v2ray_http_cases.py     VMess 和 VLESS HTTP 出站传输差分
│   ├── vless_cases.py          VLESS 认证、TCP、UDP 和 TLS 差分
│   ├── vless_addons_inbound_cases.py VLESS 入站附加字段和编码边界差分
│   ├── vless_grpc_cases.py     VLESS gRPC 入站与出站双向互通差分
│   ├── vless_inbound_cases.py  VLESS TCP/TLS 入站与固定版客户端互通
│   ├── vless_mtls_inbound_cases.py VLESS 客户端证书与 TLS 版本差分
│   ├── vless_udp_inbound_cases.py VLESS UDP 入站、多目标和 WSS 互通
│   ├── vless_vision_cases.py   VLESS Vision TCP、TLS 直通和 XUDP 差分
│   ├── vless_websocket_cases.py VLESS WebSocket、WSS 和 HTTP Upgrade 出站差分
│   ├── vless_websocket_inbound_cases.py VLESS WebSocket 入站、升级与 early data 差分
│   ├── vless_xhttp_cases.py     VLESS XHTTP 出站互通、配置和 HTTP/1.1 报文差分
│   ├── vless_xhttp_ech_cases.py XHTTP 各 HTTP 版本及独立下载的 ECH 差分
│   ├── vless_xhttp_h3_cases.py  VLESS XHTTP 的 HTTP/3 互通与拒绝差分
│   ├── vless_xhttp_reuse_cases.py XHTTP 连接复用、限额和下载池差分
│   ├── vmess_cases.py          VMess AEAD 出站认证、分帧、UDP 和传输差分
│   ├── vmess_options_cases.py  VMess 老式认证、CFB、长度认证和传输选项差分
│   └── rust_anything/           固定版 Go 源码与生产 Rust 组件的回放入口和用例
├── examples/
│   ├── xhttp_h3_fixture.rs      HTTP/3 到 HTTP/1.1 的回环差分夹具
│   └── xhttp_h3_fixture/        QUIC 握手参数观测
├── vendor/quinn-proto/          固定版 Quinn 协议库与接收窗口、BBR 档位补丁
├── benchmarks/
│   ├── bench.py                 同机 TCP、UDP、DNS 和资源占用对比
│   ├── bench_dns.py             性能基准的回环 DNS 上游和查询客户端
│   └── results/                 性能基准原始报告
├── packaging/linux/             Linux 预览包、示例配置和安装验证
├── docs/                        文档导航、使用指南、架构和性能基准
└── .github/workflows/           Linux 双架构兼容性 CI 和预览包构建
```

## 与 mihomo 的对应关系

参考范围为 [mihomo v1.19.34 源码树](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8)。

| mihomo 目录 | 主要职责 | Oxidepath 对应模块 |
| --- | --- | --- |
| `config/`、`hub/executor/` | 解析配置并将配置应用到服务 | `config.rs`、`runtime.rs` |
| `listener/http/`、`listener/socks/`、`listener/mixed/` | 接受连接并协商入站协议 | `inbound/` |
| `listener/inbound/` | 按名称配置监听地址、端口和单独的接入设置 | `inbound/named.rs` |
| `listener/sing_vless/` | VLESS 入站握手与认证 | `inbound/vless.rs` |
| `listener/trojan/` | Trojan 入站握手与认证 | `inbound/trojan.rs` |
| `tunnel/`、`tunnel/statistic/` | 准备目标、执行路由和记录活跃连接 | `tunnel/` |
| `rules/`、`rules/provider/` | 匹配规则并加载、更新规则集 | `rules/`、`rules/provider/` |
| `dns/`、`component/resolver/`、`component/fakeip/` | 解析、缓存和地址映射 | `dns/` |
| `hub/route/` | 控制器 API | `controller.rs` |
| `adapter/outbound/`、`adapter/outboundgroup/`、`adapter/provider/` | 出站协议、代理组和代理订阅 | `outbound/`、`outbound/group.rs`、`outbound/provider.rs` |

进站流量经 `inbound/` 解码后，交给 `tunnel/` 处理目标和策略。隧道访问 `rules/` 执行匹配，按需调用 `dns/` 做解析。控制器通过 `runtime.rs` 读取当前快照或应用重载。规则集的文件 I/O、网络获取和格式解码由 `rules/provider/` 管理。

## QUIC 接收窗口

Hysteria2 和 TUIC 通过 `TransportConfig::receive_window_limits` 设置接收窗口上限。QUIC 协议层根据已消费字节与平滑 RTT 调整流和连接窗口，流增长时也会抬高连接窗口的目标下限。XHTTP 使用 Quinn 的默认窗口逻辑。

`vendor/quinn-proto/` 来自 `quinn-proto 0.11.19`，上游提交为 `8192ed399a26a6e8f0aba43d10ec8badaa5b905e`，crate 的 SHA-256 为 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`。仓库构建通过 Cargo 路径补丁使用该版本，并保留上游许可证。发布新版到 crates.io 前，需要将此 API 纳入可发布的依赖，供下游构建使用。
