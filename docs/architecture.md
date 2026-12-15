# 架构与目录

[文档首页](README.md)

Oxidepath 以一个 Cargo 包构建独立的 Rust 代理内核。`main.rs` 按 Go `flag` 语义处理命令行和配置检查，`cli_tools.rs` 实现 `generate` 子命令，`rules/provider/convert.rs` 实现 `convert-ruleset` 及规则文件的逐行解析。`runtime.rs` 负责监听器生命周期和配置快照，控制器经同一运行时读取状态和重载配置。

## 流量与配置边界

- `inbound/` 解析入站协议并提取目标，将流量交给 `tunnel/`。Linux REDIRECT 和 TPROXY 从内核取得原始目标。Linux TUN 将接口读入的 IP 包交给 Rust 用户态栈。命中 `dns-hijack` 的 TCP、UDP 查询交给 `dns/`，其余流量复用现有中继。`inbound/tun/route.rs` 管理策略路由，`inbound/tun/redirect.rs` 管理 nftables 自动重定向及规则集更新并复用 REDIRECT TCP 入站，`egress.rs` 为出站、DNS 和下载套接字提供出口选择和标记模式下的绕过标记。
- `tunnel/` 统一目标归一化、路由和连接统计。`rules/` 匹配规则并管理规则集，`dns/` 管理解析、缓存和 fake-IP 映射，`outbound/` 处理出站协议、代理组和节点订阅。
- 代理订阅、规则集和地理数据库共享下载实现。启动、刷新和重载按对应快照使用出站、规则与 DNS。完整重载与订阅刷新互斥。`runtime.rs` 在初始化订阅前发布新快照并释放监听器锁，允许 PATCH 更新刚发布的配置。新旧快照共享加载状态，以便对新建 TCP 转发和存量 UDP 会话执行相同的暂停策略。
- 行为差分放在 `compat/`，共用的回环服务夹具放在 `examples/`，基准脚本和逐轮原始结果分别放在 `benchmarks/` 和 `benchmarks/results/`。测试范围和入口见[兼容性矩阵](../compat/README.md)。

## 与 mihomo 的对应关系

参考范围为 [mihomo v1.19.34 源码树](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8)。

| mihomo 目录 | Oxidepath 对应模块 |
| --- | --- |
| `config/`、`hub/executor/` | `config.rs`、`runtime.rs` |
| `listener/http/`、`listener/socks/`、`listener/mixed/` | `inbound/` |
| `listener/inbound/`、`listener.PatchInboundListeners` | `inbound/named.rs` 解析命名监听器。`runtime.rs` 管理按名称替换和移除的顺序，配置快照按实际绑定的 TCP、UDP 地址检查回环。 |
| `listener/sing_vless/`、`listener/trojan/`、`transport/vless/encryption/` | `inbound/vless.rs`、`inbound/trojan.rs`，VLESS 出入站共用 `tunnel/vless_encryption.rs` 与 `tunnel/vision.rs` |
| `listener/sing_vmess/`、`listener/sing_shadowsocks/` | `inbound/vmess.rs`（握手在 `tunnel/vmess.rs`）、`inbound/shadowsocks.rs`。VMess 与 VLESS 共用 `inbound/v2ray_mux.rs`。 |
| `adapter/outbound/wireguard.go` | `outbound/wireguard.rs` 管理对端、路由和会话，`tunnel/ip_device.rs` 连接用户态 TCP/UDP 栈 |
| `adapter/outbound/hysteria.go`、`transport/hysteria/` | `outbound/hysteria.rs`、`tunnel/hysteria.rs` 与 `tunnel/hysteria/` |
| `listener/tuic/`、`transport/tuic/` | `inbound/tuic.rs`、`tunnel/tuic/`，与 Hysteria2 共用 `inbound/quic.rs` |
| `adapter/outbound/shadowquic.go`、`listener/shadowquic/`、`transport/shadowquic/` | `outbound/shadowquic.rs` 和 `inbound/shadowquic.rs` 通过 `quinn-jls` 建立认证连接，共用 `tunnel/shadowquic.rs` 的请求帧和 UDP 上下文。`vendor/quinn-proto-jls/` 的 `TransportConfig::shadowquic` 开关控制双向 Initial 填充、QUIC 固定位、突发发送、握手重传、往返时间采样和路径 MTU 探测间隔，默认关闭。开启时两端都不协商随机化固定位，避免有效短包进入回退路径。分包的 ClientHello 在认证完成前由 `connection/jls.rs` 按连接、来源 IP 和监听器限制缓存，成功后释放，认证失败时按原顺序回退。`tunnel/shadowquic/` 负责带宽协商和按连接切换拥塞控制器，和 Hysteria2 共用 `tunnel/brutal.rs` 的丢包补偿算法。`inbound/shadowquic/fallback.rs` 通过内部 UDP 会话转发版本探测和认证失败的流量 |
| `listener/sing_hysteria2/` | `inbound/hysteria2.rs`、`tunnel/hysteria2/server.rs` |
| `listener/hysteria2_realm/` | `inbound/hysteria2_realm.rs`、`inbound/hysteria2_realm/sessions.rs` |
| `transport/mekya/` | `outbound/vmess/mekya.rs` 轮询、合并请求并读取响应。`inbound/vmess/mekya.rs` 按 HTTP 会话标识分流。两端共用 `tunnel/mekya.rs` 的包长编码及 `tunnel/mkcp/` 的可靠传输。 |
| `transport/kcptun/` | `tunnel/kcptun/` 负责 KCP 会话、数据报加解密、纠删码、Snappy 压缩与 smux 子流。出站通过 `outbound/shadowsocks.rs` 选择 UDP 拨号路径，入站由 `inbound/shadowsocks.rs` 将子流交给 Shadowsocks 处理。 |
| `transport/mkcp/` | `tunnel/mkcp/` 解析数据报、维护会话、处理确认和重传。客户端从 `outbound/vmess.rs` 接入直接或 SOCKS5 拨号，服务端由 `inbound/vmess.rs` 按来源地址和会话编号分发到同一套 VMess 握手。 |
| `listener/tlsmirror/`、`transport/tlsmirror/` | `inbound/vmess.rs` 连接 TLS 目标，`outbound/vmess.rs` 负责 TLS 握手与内层传输。两端共用 `tunnel/tlsmirror/` 的记录分流、认证、填充和序列水印。`traffic.rs` 在外层 TLS 连接上执行 HTTP 步骤。`enrollment.rs` 管理握手登记和 HTTP/2 确认，VMess 认证通过后按控制域名和端口分流。 |
| `listener/shadowtls/`、`transport/shadowtls/` | `inbound/shadowtls.rs` 选择握手目标并处理回退，`tunnel/shadowtls/server.rs` 处理服务端记录和握手切换，`tunnel/shadowtls/v3.rs` 复用双向认证记录编解码。`inbound/tcp.rs` 将 JLS 和 ShadowTLS 的连接统一分发给内层协议。 |
| `listener/restls/`、`transport/restls/` | `inbound/restls.rs` 负责目标拨号与回退，`outbound/restls.rs` 解析各协议的选项，`tunnel/restls.rs` 和 `tunnel/restls/` 处理双向握手、记录认证和分片脚本 |
| `listener/jls/`、`transport/jls/` | `inbound/jls.rs` 处理 TCP 认证、用户名和回退，`outbound/jls.rs` 配置客户端。两端经 `tunnel/jls.rs` 复用 `tunnel/shaped_tls.rs` 的异步 TLS 读写 |
| `listener/snell/`、`transport/snell/` | `inbound/snell.rs`、`tunnel/snell/` |
| `listener/anytls/`、`transport/anytls/` | `inbound/anytls.rs`、`tunnel/anytls/` |
| `adapter/outbound/openvpn.go`、`transport/openvpn/` | `outbound/openvpn.rs` 解析内联配置、选择 TCP 或 UDP 并复用隧道。`outbound/openvpn/` 下的 `control.rs` 负责控制包确认、排序、重传和新旧数据密钥切换，`exchange.rs` 验证 TLS 证书并处理初次握手、地址下发、服务端软重置与令牌更新，`crypto.rs` 与 `data.rs` 分别处理控制保护和数据加解密。与 MASQUE CONNECT-IP 共用 `outbound/ip_session.rs` 的双栈会话、UDP 关联与 DNS 调度 |
| `adapter/outbound/masque.go`、`transport/masque/l4proxy.go` | `outbound/masque.rs` 负责 TLS 公钥验证、QUIC 连接复用与目标解析，和 TrustTunnel 共用 `outbound/http3_connect.rs`。CONNECT-IP 的 HTTP/2 胶囊和 IP 转发在 `outbound/masque/ip.rs`，HTTP/3 控制交换和 QUIC 数据报在 `outbound/masque/ip/quic.rs`。两个模式均和 WireGuard 共用 `tunnel/ip_device.rs` 的用户态 IP 设备和 `outbound/ip_dns.rs` 的隧道内 DNS。WireGuard、CONNECT-IP 和 OpenVPN 通过 `outbound/ip_udp.rs` 为每条隧道管理 UDP 源端口。两个地址族共用一个端口预留表，套接字释放后归还端口 |
| `transport/gost/websocket.go` | `outbound/v2ray_plugin.rs` 为 Shadowsocks 的 `gost-plugin` 建立 WebSocket 或 WSS 连接。与 GOST Relay 共用 `outbound/mux/smux.rs` 中的单流会话。 |
| `adapter/outbound/gost_relay.go`、`transport/gost/relay.go` | `outbound/gost_relay.rs` 复用 TLS 客户端、smux 和拨号选项，处理 Relay 请求及定长前缀 UDP 帧 |
| `adapter/outbound/shadowsocksr.go`、`transport/ssr/` | `outbound/ssr.rs` 负责节点拨号和 UDP 关联，`tunnel/ssr/` 负责流加密、混淆和认证帧 |
| `adapter/outbound/ssh.go` | `outbound/ssh.rs`（基于 russh） |
| `adapter/outbound/singmux.go`、`listener/inbound/mux.go` | `outbound/mux.rs` 管理复用会话和出站子流，`inbound/mux.rs` 解析入站子流并分发 TCP 与 UDP。两端共用 `outbound/mux/` 的填充和 smux v1 传输适配，等待读取时驱动底层缓冲区刷新。`outbound/mux/brutal.rs` 处理带宽交换子流和 TCP 套接字选项，协商参数与 QUIC 拥塞控制相互独立。 |
| `adapter/outbound/sudoku.go`、`listener/sudoku/`、`transport/sudoku/` | `outbound/sudoku.rs`、`inbound/sudoku.rs` 共用 `tunnel/sudoku/`。进程内复用与密钥无关的唯一题面，各表按密钥排列并按配置生成线缆字节。`tunnel/sudoku/mux.rs` 负责 KIP 复用帧和每条流的读写状态，出站维护共享会话，入站逐流分派目标。`tunnel/sudoku/websocket.rs` 将同一套握手消息放入 HTTP 升级请求与响应，升级后使用通用 WebSocket 字节流。`tunnel/sudoku/split/` 处理 HTTP 会话令牌、串行上传与分块下行。监听器按会话维护序号和下行读端，出站为每次请求沿用节点的拨号链 |
| `adapter/outbound/mieru.go`、`listener/mieru/`、mieru 协议库 | `outbound/mieru.rs`、`inbound/mieru.rs`，共用 `tunnel/mieru/`（流量模式、密钥与元数据、TCP 流和 UDP 可靠传输底层），入站在底层 TCP 读写处记录活动并回收空闲连接，出站 UDP 可复用 `outbound/socks5.rs` 的关联与逐跳计量 |
| `listener/trusttunnel/`、`transport/trusttunnel/` | `inbound/trusttunnel.rs`（HTTP/3 经 `inbound/quic.rs`）、`outbound/trusttunnel.rs`，共用 `tunnel/trusttunnel.rs` |
| `listener/redir/`、`listener/tproxy/` | `inbound/transparent.rs`；`tproxy_iptables.go` 的自动规则对应 `iptables.rs`，按相同顺序调用 `ip`、`sysctl` 和 `iptables` |
| `listener/sing_tun/` | `inbound/tun.rs` |
| `listener/tunnel/`、`listener/config/tunnel.go` | `inbound/tunnel.rs` |
| `tunnel/`、`tunnel/statistic/` | `tunnel/` |
| `rules/`、`rules/provider/` | `rules/`、`rules/provider/` |
| `dns/`、`component/resolver/`、`component/fakeip/` | `dns/` |
| `hub/route/` | `controller.rs` |
| `ntp/`、`ntp/ntp/` | `ntp.rs` 保存时钟偏差并运行同步任务，经 `dns::proxy_datagram_exchange` 走拨号代理。协议时间戳与 rustls 证书检查通过 `ntp::unix_seconds` 和 `ntp::time_provider` 读取校正后的时间 |
| `adapter/outbound/`、`adapter/outboundgroup/`、`adapter/provider/` | `outbound/` |

## WireGuard 设备启动与会话确认

`outbound/wireguard/bind.rs` 在设备配置完成后异步发起外层绑定。设备启动各对端任务后标记其就绪。若外层仍在等待代理应答，内层报文可先进入对端队列。启动任务继承拨号链的循环检查范围，拨号结束后释放配置引用。单对端使用已连接的传输。多对端共享双栈 UDP 套接字或 SOCKS5 UDP 关联，按报文来源分发给对端，未知来源的报文广播给活跃对端并在通过认证后漫游更新发送目标与路由索引。IPv4 映射地址和原生 IPv4 共用索引，多个公钥共用一个地址时由各隧道分别验证。对端地址刷新后注销旧映射，设备关闭时一并取消接收任务与对端任务。

`outbound/wireguard/relay.rs` 管理外层 SOCKS5 关联。单对端由已连接的传输持有并在解包最内层源地址变化时保持兼容，多对端由共享绑定持有。一个后台任务监视控制连接及收发错误，断开时撤回旧关联并按退避间隔持续重拨直至恢复或设备释放，收发任务等候同一份新关联。内层 IP 栈、各对端的握手状态和队列保持不变。重拨继承原拨号链，等待期间只保留配置和解析器的弱引用。释放传输时取消监视任务。

`outbound/wireguard/workers.rs` 为每台设备建立加密、解密和入站握手三条有界队列。对端先处理 AmneziaWG 外层格式，再按还原后的报文类型分发。对端把 BoringTun 实例和缓冲区移交给工作任务，等待结果后再处理下一包。工作任务取出报文后即释放接收锁，不等待网络读写。不同对端可并行，同一对端的计时、确认和计数器更新保持有序。会话负责回收全部工作任务。

`outbound/wireguard.rs` 在读取内层 IP 包时选择对端。每个对端独立保存等待握手或密钥刷新的报文，最多 128 个，满时淘汰最早的报文。队列同时保留 AmneziaWG v3 在读取前采样的前缀长度。收到已验证的握手应答后，先发送启动时已安排的持续保活，再处理 BoringTun 内部待发内容和对端队列。若没有待发内容，才单独发送空确认。首个传输包使用新密钥的计数器 0。AmneziaWG v3 的空确认和定时保活共用加密前的填充逻辑。

握手完成后可能同时收到整批 UDP 回包。外层直连 UDP 套接字请求 7 MiB 收发缓冲区。WireGuard 为每个内层 UDP 套接字设置 128 个接收槽，接收数据区按 `128 × min(mtu, 1408)` 字节分配，默认每个地址族 176 KiB。共享 `tunnel/ip_device.rs` 的其他协议仍使用原有缓冲区大小。虚拟接口按设备声明的批次上限交给 `tokio-smoltcp`，避免收满一批时额外消费下一批的首包。

`vendor/boringtun/` 来自 `boringtun 0.7.1`，上游提交为 `051c9d47dc9c5cb36e461b7d36dcd673820dc98b`，crate 的 SHA-256 为 `15dd6a8a89cbe8997f37ca0cf035e6ea4d64cd2ecea4aed83ffb9f99f7126939`。仓库通过 Cargo 路径补丁构建 Rust 库，保留上游许可证。新增的 `Tunn::defer_handshake_confirmation` 让调用方在分配计数器前选择确认内容，默认仍由 BoringTun 自动封装空包。发布到 crates.io 前需使用提供该接口的可发布依赖。

## QUIC 接收窗口

Hysteria2 和 TUIC 通过 `TransportConfig::receive_window_limits` 设置接收窗口上限。QUIC 协议层根据已消费字节与平滑 RTT 调整流和连接窗口，流增长时也会抬高连接窗口的目标下限。XHTTP 使用 Quinn 的默认窗口逻辑。

`vendor/quinn-proto/` 来自 `quinn-proto 0.11.19`，上游提交为 `8192ed399a26a6e8f0aba43d10ec8badaa5b905e`，crate 的 SHA-256 为 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`。仓库构建通过 Cargo 路径补丁使用该版本，并保留上游许可证。发布新版到 crates.io 前，需要将此 API 纳入可发布的依赖，供下游构建使用。

## 时钟校正

`vendor/shadowsocks/` 来自 `shadowsocks 1.24.0`，上游提交为 `bb276eda014a4717b1315e90462aeeda13e8ff5b`，crate 的 SHA-256 为 `482831bf9d55acf3c98e211b6c852c3dfdf1d1b0d23fdf1d887c5a4b2acad4e4`。仓库通过 Cargo 路径补丁构建，保留上游许可证。新增的 `clock` 模块保存 `ntp.rs` 写入的偏差，AEAD-2022 的 TCP 与 UDP 中继据此生成和校验时间戳，偏差为 0 时与系统时间一致。发布到 crates.io 前需使用提供该接口的可发布依赖。
