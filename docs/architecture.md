# 架构与目录

[文档首页](README.md)

Oxidepath 以一个 Cargo 包构建独立的 Rust 代理内核。`main.rs` 按 Go `flag` 语义处理命令行和配置检查，`cli_tools.rs` 实现 `generate` 和 `age`，`cli_tools/yq.rs` 和 `cli_tools/yq/` 实现独立的配置查询与编辑命令，`rules/provider/convert.rs` 实现 `convert-ruleset` 及规则文件的逐行解析。`runtime.rs` 负责监听器生命周期和配置快照，控制器经同一运行时读取状态和重载配置。

`yq` 直接处理有序的 YAML 事件或 JSON 输入，复用 `config/yaml.rs` 的标量解析规则和别名键处理。遇到 Go 输出的 `*key: value` 时，只在解析器报错的别名处补上冒号前的分隔空格。每个输入最多重试 16 次，防止反复解析过多。查询结果保留来源文档和路径。`input/location.rs` 计算 YAML 源行列，坐标放在共享节点内。替换字段时保留原位置，生成的新值默认没有位置。写入时先选出目标，再按路径修改共享节点。`del` 按路径逆序删除，避免较小下标引起偏移。`delpaths` 按给定顺序解释每个下标并限制所有路径的累计扩容。`eval/traversal.rs` 按来源路径读取别名和合并字段。`eval/paths.rs` 负责按路径赋值、键和极值的定位、按选区应用修改。临时集合有自己的键与下标，修改它们不会写回原树。`anchors.rs` 在修改后重连引用，在 `explode` 和 JSON 输出时展开模板。输入和修改后均限制展开深度、节点数和文本量。`eval/flow.rs` 处理条件分支、动态表达式和文档拆分。拆分后的编号与原始文件索引分开保存。动态表达式共用调用者的文件和环境变量开关，最多嵌套 8 层，按输入行数、选中表达式数量和重复次数累计工作量。`ops/pivot.rs` 在为稀疏列表分配整张表之前检查总单元格数，`ops/codec.rs` 处理字符串编码。`ops/merge.rs` 按合并标记处理映射和数组，保留注释、样式和显式标签。`metadata.rs` 处理标签、锚点名称、样式和注释，`strings.rs` 处理正则捕获和环境替换。`input.rs` 将 YAML 前置配置和正文分离。原地编辑先重新解析输出。YAML 逐项核对显式标签、锚点、别名指向和实际输出的注释，JSON 对照展开后的结构。使用 `-f process` 时再拼回未经解析的正文。文件操作和环境变量读取只在用户显式调用子命令时可用。`eval/references.rs` 用文档编号和路径跟踪可写引用，`eval/dates.rs` 在表达式作用域内解释日期格式与时区，不修改进程的时区。代理运行时的配置解析关闭注释事件，不持有这套编辑树。

`cli_tools/yq/numbers.rs` 按原标量文本进行数值运算。`eval/ordering.rs` 分别处理类型比较和按原始文本分组。混合数字和字符串时，数字之间比大小，跨类型比文本，这种关系可能不具传递性。实现按短段插入排序，再逐轮归并索引，避免把非全序比较交给要求全序的排序函数。

## 流量与配置边界

进程正常退出时，`runtime.rs` 在退出脚本之后同时取消各 QUIC 监听器的 UDP 任务。任务沿用重载时的端点关闭流程，先向客户端发出关闭通知，再回收连接。总等待时间包括取得服务表锁的时间，任务执行期间不持有这把锁。

- `inbound/` 解析入站协议并提取目标，将流量交给 `tunnel/`。Linux REDIRECT 和 TPROXY 从内核取得原始目标。Linux、Android、Windows 和 macOS 的 TUN 共享 Rust 用户态栈。`inbound/tun/{linux,windows,macos}.rs` 负责设备和系统配置，Linux、Android、macOS 的 `descriptor.rs` 负责校验并复制宿主传入的 TUN 描述符。Android 复用 Linux 路由模块并在 `android.rs` 中处理应用筛选。FreeBSD 用 `other.rs` 返回不支持 TUN 的错误。命中 `dns-hijack` 的 TCP、UDP 查询交给 `dns/`，其余流量复用现有中继。`inbound/tun/icmp.rs` 校验 Echo 请求、处理本地应答与有并发上限的真实转发，`inbound/tun/loopback.rs` 在进入协议栈前处理发往指定回环地址的 TCP 报文。`inbound/tun/route.rs` 管理策略路由。自动模式接管预留的优先级区间，手动模式仅为配置 IPv6 的设备安装出口规则。`netlink.rs` 编解码出入接口、源端口、目标端口区间及 UID 等选择器，供规则安装、恢复和清理共用。`inbound/tun/redirect.rs` 管理 nftables 自动重定向及规则集更新并复用 REDIRECT TCP 入站，`redirect/iptables.rs` 是没有 nftables 时的替代实现，`redirect/fw4.rs` 放行 OpenWrt 防火墙，`inbound/tun/resolved.rs` 配置 systemd-resolved，`egress.rs` 为出站、DNS 和下载套接字提供出口选择和标记模式下的绕过标记。`egress/` 和 `process/` 分别实现各系统的网卡绑定与进程查找。
- TCP 监听器把客户端和实际接收连接的本地地址一起交给 `RouteSource`。同一个临时端口可以连接多个目标，`process/` 用连接两端查进程，`outbound/loopback.rs` 按两端登记直连套接字，最后一条相同登记释放时才撤销。TUN、透明代理和在 UDP 上承载的 TCP 流无法确认客户端原本连接的监听地址，仍按来源防回环。UDP 的进程查找和防回环不使用 TCP 的监听地址。
- Linux 通过 `INET_DIAG` 查询套接字归属。只有内核返回 `EPROTONOSUPPORT` 且已知 TCP 两端时，才从 `/proc/net/tcp` 和 `tcp6` 查找唯一匹配的 UID 和 inode。用户态模拟下内核与程序的字节序可能不同，首次回退时绑定本机回环 UDP 套接字，用它的 inode 核对内核输出的字节序，不发送数据。Android 的查询和包名映射由 `process/android.rs`、`packages.rs` 处理。
- `tunnel/` 统一目标归一化、路由和连接统计。`rules/` 匹配规则并管理规则集，`dns/` 管理解析、缓存和 fake-IP 映射，`outbound/` 处理出站协议、代理组和节点订阅。
- 配置或订阅中首次出现需要进程随机源的指定出站类型时，`outbound/mod.rs` 的 `prepare_random_source` 在 Tokio 阻塞线程池中调用一次 AWS-LC 的随机数接口。调用只为提前完成库的首次初始化，监听器不会等待它返回。实际拨号仍向库请求新的随机数，并自行处理失败。HTTP、SOCKS5 和 VLESS 出站仅在使用 TLS 时预热。无插件的 Shadowsocks 2022 由上游库自行准备随机源，与同样没有插件的 `cipher: none` 一样，无需额外预热 AWS-LC。
- 代理订阅、规则集和地理数据库共享下载实现。启动、刷新和重载按对应快照使用出站、规则与 DNS。完整重载与订阅刷新互斥。`runtime.rs` 在初始化订阅前发布新快照并释放监听器锁，允许 PATCH 更新刚发布的配置。新旧快照共享加载状态，以便对新建 TCP 转发和存量 UDP 会话执行相同的暂停策略。
- 行为差分放在 `compat/`，共用的回环服务夹具放在 `examples/`，基准脚本和逐轮原始结果分别放在 `benchmarks/` 和 `benchmarks/results/`。测试范围和入口见[兼容性矩阵](../compat/README.md)。

## 与 mihomo 的对应关系

参考范围为 [mihomo v1.19.36 源码树](https://github.com/MetaCubeX/mihomo/tree/d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0)。

| mihomo 目录 | Oxidepath 对应模块 |
| --- | --- |
| `config/`、`hub/executor/` | `config.rs`、`runtime.rs` |
| `log/`（logrus 文本格式） | `logging.rs` 按 `log-level` 写标准输出，`fatal` 不受级别过滤，并把 Go 的 `syscall.Errno` 与监听失败的 `*net.OpError` 写成相同文本。启动、监听、订阅初始化和退出日志的文案与固定版一致。 |
| `common/yaml/`（go-yaml v3） | `config/yaml.rs`，在 YAML 事件流上按 go-yaml v3 的规则解析标量、映射、合并键与文档，配置文件、代理订阅文件和 YAML 规则集都经由它读取。 |
| Go `encoding/base64` | `go_base64.rs` 提供标准与 URL 字母表、有无填充四种解码，按 Go 非严格模式忽略换行并接受末位非零填充位，认证头、密钥、分享链接和传输载荷的解码都经由它。 |
| `github.com/dlclark/regexp2` | `regexp2/` 移植 .NET 风格正则的解析、语法树化简、字节码生成和回溯执行，以及替换串展开，供 `DOMAIN-REGEX`、`PROCESS-*-REGEX`、代理组与订阅的名称筛选和 `proxy-name` 改名使用。`regexp2/unicode_tables.rs` 由 `compat/regexp2_unicode.go` 用固定版构建所用的 Go 工具链（Unicode 15.0.0）生成。 |
| Go `regexp`（RE2） | `go_regexp/` 移植 Go 1.26 `regexp/syntax` 的解析器和 `ReplaceAllString`/`Expand`，按 Go 的规则校验语法、展开字符类与大小写折叠，再交给 `regex` crate 匹配，供 `override-expr` 的 `test`/`sub`、GeoSite 正则域名和 Hysteria2 Realm 名称模式使用。`go_regexp/tables.rs` 由 `compat/go_regexp_unicode.go` 生成，区间表与 `regexp2/` 共用。 |
| Go `strconv.FormatFloat` | `go_number.rs` 为 `yq` 和订阅覆写表达式共用，保留负零，最短十进制表示在等距时取偶数末位。 |
| Go `time.Time` | `go_time.rs` 统一控制器的 UTC 时间格式。代理与规则订阅、规则命中、连接和测速历史保留纳秒精度，省略小数末尾的零。 |
| Go `net/url` | `go_url.rs` 移植 Go 1.26 `url.Parse`、`Userinfo.String`、`EscapedPath`、`ParseQuery` 与 `PathUnescape`，代理订阅的分享链接按它解析主机、端口、用户信息、片段和查询参数。 |
| `common/structure/` | `config/structure.rs`。字段表 `config/structure/schema.rs` 由 `compat/structure_schema.py` 从固定版源码生成，节点、命名监听器、代理组和订阅在类型化解析前按它规范化键名与取值。 |
| `listener/http/`、`listener/socks/`、`listener/mixed/` | `inbound/`。`inbound/http/head.rs` 按 Go 请求读取器的规则检查每个 HTTP 请求头，并跟踪请求体边界后再交给 hyper。首批数据消费完后，已确定长度的正文和分块数据直接读入 HTTP 解析器的缓冲，读到边界就交回首部或分块检查。保活等待时释放已经用完的大缓冲。 |
| `listener/inbound/`、`listener.PatchInboundListeners` | `inbound/named.rs` 解析命名监听器。`runtime.rs` 管理按名称替换和移除的顺序，配置快照按实际绑定的 TCP、UDP 地址检查回环。 |
| `component/ca/`、`component/ech/` 的服务端部分 | `inbound/tls.rs` 构建监听器和 HTTPS 控制器的 TLS 配置，处理客户端证书认证，读取 `ech-key`，并在握手时按文件修改时间重新加载证书对与 ECH 密钥（至多每 400 毫秒检查一次） |
| `listener/sing_vless/`、`listener/trojan/`、`transport/vless/encryption/` | `inbound/vless.rs`、`inbound/trojan.rs`，VLESS 出入站共用 `tunnel/vless_encryption.rs` 与 `tunnel/vision.rs` |
| `listener/sing_vmess/`、`listener/sing_shadowsocks/` | `inbound/vmess.rs`（握手在 `tunnel/vmess.rs`）、`inbound/shadowsocks.rs`。VMess 与 VLESS 共用 `inbound/v2ray_mux.rs`。 |
| `sing-shadowsocks` 与 `sing-shadowsocks2` 的传统方法 | `tunnel/shadowaead.rs` 负责传统 AEAD、流加密和 `none` 的流与数据报，出入站共用。`tunnel/shadowaead/methods.rs` 列出方法并封装各原语，`aez.rs` 和 `lea.rs` 分别实现 AEZ v5 与 LEA。AEAD-2022 由 `vendor/shadowsocks/` 和 `vendor/shadowsocks-crypto/` 处理。 |
| `adapter/outbound/tailscale.go` | `outbound/tailscale/node.rs` 处理控制面更新、直连与中继选择。每轮最多处理 32 个已排队的包，复用原来的封装缓冲。Linux 直连套接字用 `outbound/tailscale/udp/offload.rs` 处理 UDP 分段与合并，分段发送失败时从队首按原始包边界重试。Linux Tailscale 直连 UDP 请求 4 MiB 接收缓冲区，系统可按内核上限缩小。为接住批量到达的包，Linux Tailscale 的每地址输入队列允许 4,096 包，按需分配。其他平台与其他隧道仍为 1,024 包。`outbound/tailscale/doh.rs` 按尾网快照整理已知解析器、HTTPS 优先级和普通 DNS 延迟，同一解析器的不同域名共用 HTTP 会话。Linux 和 Android 的直连 HTTP 解析器通过 `doh/quick_ack.rs` 在读完一批 TCP 数据并再次等待读取时请求立即确认，减少上游分开发送响应头和正文时的等待。每批只请求一次，系统不支持时仍按原结果读写。尾网内、前置代理和普通 TCP DNS 连接不经过这一层。控制面更新时，仅在节点密钥、本地地址、尾网路由、解析器及分域选择均未改变时沿用原会话。名称与地址记录始终来自新快照。 |
| `adapter/outbound/wireguard.go` | `outbound/wireguard.rs` 管理对端、路由和会话，`tunnel/ip_device.rs` 把 IP 包分给 `tunnel/ip_tcp/` 的 TCP 引擎和 smoltcp 的 UDP 套接字 |
| `adapter/outbound/hysteria.go`、`transport/hysteria/` | `outbound/hysteria.rs`、`tunnel/hysteria.rs` 与 `tunnel/hysteria/` |
| `listener/tuic/`、`transport/tuic/` | `inbound/tuic.rs`、`tunnel/tuic/`，与 Hysteria2 共用 `inbound/quic.rs` |
| `adapter/outbound/shadowquic.go`、`listener/shadowquic/`、`transport/shadowquic/` | `outbound/shadowquic.rs` 和 `inbound/shadowquic.rs` 通过 `quinn-jls` 建立认证连接，共用 `tunnel/shadowquic.rs` 的请求帧和 UDP 上下文。`vendor/quinn-proto-jls/` 的 `TransportConfig::shadowquic` 开关控制双向 Initial 填充、QUIC 固定位、突发发送、握手重传、往返时间采样和路径 MTU 探测间隔，默认关闭。开启时两端都不协商随机化固定位，避免有效短包进入回退路径。分包的 ClientHello 在认证完成前由 `connection/jls.rs` 按连接、来源 IP 和监听器限制缓存，成功后释放，认证失败时按原顺序回退。`tunnel/shadowquic/` 负责带宽协商和按连接切换拥塞控制器，和 Hysteria2 共用 `tunnel/brutal.rs` 的丢包补偿算法。`inbound/shadowquic/fallback.rs` 通过内部 UDP 会话转发版本探测和认证失败的流量 |
| `listener/sing_hysteria2/` | `inbound/hysteria2.rs`、`inbound/hysteria2/masquerade.rs`、`tunnel/hysteria2/server.rs` |
| quic-go 的 HTTP/3 服务端 | `tunnel/http3.rs` 逐流解析帧并写出应答，Hysteria2、Naive 与 TrustTunnel 入站共用，错误码和关闭原因与 quic-go 相同。`tunnel/http3/qpack.rs` 只使用静态表，`tunnel/http3/headers.rs` 按 Go 的规则检查请求首部。Huffman 编解码在 `tunnel/huffman.rs`，与 HPACK 共用 |
| `listener/hysteria2_realm/` | `inbound/hysteria2_realm.rs`、`inbound/hysteria2_realm/sessions.rs` |
| `transport/mekya/` | `outbound/vmess/mekya.rs` 轮询、合并请求并读取响应。`inbound/vmess/mekya.rs` 按 HTTP 会话标识分流。两端共用 `tunnel/mekya.rs` 的包长编码及 `tunnel/mkcp/` 的可靠传输。 |
| `transport/kcptun/` | `tunnel/kcptun/` 负责 KCP 会话、数据报加解密、纠删码、Snappy 压缩与 smux 子流。出站通过 `outbound/shadowsocks.rs` 选择 UDP 拨号路径，入站由 `inbound/shadowsocks.rs` 将子流交给 Shadowsocks 处理。 |
| `transport/mkcp/` | `tunnel/mkcp/` 解析数据报、维护会话、处理确认和重传。客户端从 `outbound/vmess.rs` 接入直接或 SOCKS5 拨号，服务端由 `inbound/vmess.rs` 按来源地址和会话编号分发到同一套 VMess 握手。 |
| `listener/tlsmirror/`、`transport/tlsmirror/` | `inbound/vmess.rs` 连接 TLS 目标，`outbound/vmess.rs` 负责 TLS 握手与内层传输。两端共用 `tunnel/tlsmirror/` 的记录分流、认证、填充和序列水印。`traffic.rs` 在外层 TLS 连接上执行 HTTP 步骤。`enrollment.rs` 管理握手登记和 HTTP/2 确认，VMess 认证通过后按控制域名和端口分流。 |
| `listener/shadowtls/`、`transport/shadowtls/` | `inbound/shadowtls.rs` 选择握手目标并处理回退，`tunnel/shadowtls/server.rs` 处理服务端记录和握手切换，`tunnel/shadowtls/v3.rs` 复用双向认证记录编解码。`inbound/tcp.rs` 将 JLS 和 ShadowTLS 的连接统一分发给内层协议。 |
| `listener/reality/` | `inbound/reality.rs` 与 `inbound/reality/handshake.rs` 认证客户端并把其余连接转给覆盖站点。VLESS 在 `inbound/vless.rs` 中直接调用以读取 Vision 记录，Trojan、VMess、HTTP、SOCKS 和混合监听器由 `inbound/tcp.rs` 先完成 Reality 握手再交给原协议。 |
| `listener/restls/`、`transport/restls/` | `inbound/restls.rs` 负责目标拨号与回退，`outbound/restls.rs` 解析各协议的选项，`tunnel/restls.rs` 和 `tunnel/restls/` 处理双向握手、记录认证和分片脚本 |
| `listener/jls/`、`transport/jls/` | `inbound/jls.rs` 处理 TCP 认证、用户名和回退，`outbound/jls.rs` 配置客户端。两端经 `tunnel/jls.rs` 复用 `tunnel/shaped_tls.rs` 的异步 TLS 读写 |
| `listener/snell/`、`transport/snell/` | `inbound/snell.rs`、`tunnel/snell/` |
| `listener/anytls/`、`transport/anytls/` | `inbound/anytls.rs`、`tunnel/anytls/` |
| `adapter/outbound/openvpn.go`、`transport/openvpn/` | `outbound/openvpn.rs` 解析内联配置、选择 TCP 或 UDP 并复用隧道。`outbound/openvpn/` 下的 `control.rs` 负责控制包确认、排序、重传和新旧数据密钥切换，`exchange.rs` 验证 TLS 证书并处理初次握手、地址下发、服务端软重置与令牌更新，`crypto.rs` 与 `data.rs` 分别处理控制保护和数据加解密。与 MASQUE CONNECT-IP 共用 `outbound/ip_session.rs` 的双栈会话、UDP 关联与 DNS 调度 |
| `adapter/outbound/masque.go`、`transport/masque/l4proxy.go` | `outbound/masque.rs` 负责 TLS 公钥验证、QUIC 连接复用与目标解析，和 TrustTunnel 共用 `outbound/http3_connect.rs`。CONNECT-IP 的 HTTP/2 胶囊和 IP 转发在 `outbound/masque/ip.rs`，HTTP/3 控制交换和 QUIC 数据报在 `outbound/masque/ip/quic.rs`。两个模式均和 WireGuard 共用 `tunnel/ip_device.rs` 的用户态 IP 设备和 `outbound/ip_dns.rs` 的隧道内 DNS。WireGuard、CONNECT-IP 和 OpenVPN 通过 `outbound/ip_udp.rs` 为每条隧道管理 UDP 源端口。两个地址族共用一个端口预留表，套接字释放后归还端口 |
| `transport/gost/websocket.go` | `outbound/v2ray_plugin.rs` 为 Shadowsocks 的 `gost-plugin` 建立 WebSocket 或 WSS 连接。与 GOST Relay 共用 `outbound/mux/smux.rs` 中的单流会话。 |
| `adapter/outbound/gost_relay.go`、`transport/gost/relay.go` | `outbound/gost_relay.rs` 复用 TLS 客户端、WebSocket 客户端、smux 和拨号选项，处理 Relay 请求及定长前缀 UDP 帧。`RelayStream` 在首次读取时解析中继回复，拨号只写出请求 |
| `adapter/outbound/shadowsocksr.go`、`transport/ssr/` | `outbound/ssr.rs` 负责节点拨号和 UDP 关联，`tunnel/ssr/` 负责流加密、混淆和认证帧 |
| `adapter/outbound/ssh.go` | `outbound/ssh.rs` 读取认证参数和主机公钥，交由 russh 协商并验证密钥。`examples/ssh_fixture.rs` 只在回环测试中使用一次性复合密钥 |
| `adapter/outbound/singmux.go`、`listener/inbound/mux.go` | `outbound/mux.rs` 管理复用会话和出站子流，`inbound/mux.rs` 解析入站子流并分发 TCP 与 UDP。两端共用 `outbound/mux/` 的填充和 smux v1 传输适配，等待读取时驱动底层缓冲区刷新。`outbound/mux/brutal.rs` 处理带宽交换子流和 TCP 套接字选项，协商参数与 QUIC 拥塞控制相互独立。 |
| `adapter/outbound/sudoku.go`、`listener/sudoku/`、`transport/sudoku/` | `outbound/sudoku.rs`、`inbound/sudoku.rs` 共用 `tunnel/sudoku/`。进程内复用与密钥无关的唯一题面，各表按密钥排列并按配置生成线缆字节。`tunnel/sudoku/mux.rs` 负责 KIP 复用帧和每条流的读写状态，出站维护共享会话，入站逐流分派目标。`tunnel/sudoku/websocket.rs` 将同一套握手消息放入 HTTP 升级请求与响应，升级后使用通用 WebSocket 字节流。`tunnel/sudoku/split/` 处理 HTTP 会话令牌、串行上传与分块下行。监听器按会话维护序号和下行读端，出站为每次请求沿用节点的拨号链 |
| `transport/sudoku/tsudoku/` | Sudoku v2 的 `tunnel/sudoku/v2/` 处理会话认证、编码、复用流、数据报、QUIC 套接字及 HTTP 请求标识。与 v1 共用只读题库。`outbound/sudoku/` 按需轮换复用会话，`inbound/sudoku/` 认证用户、合并 HTTP 上行并逐流分派 TCP 和 UDP。 |
| `adapter/outbound/mieru.go`、`listener/mieru/`、mieru 协议库 | `outbound/mieru.rs`、`inbound/mieru.rs`，共用 `tunnel/mieru/`（流量模式、密钥与元数据、TCP 流和 UDP 可靠传输底层），入站在底层 TCP 读写处记录活动并回收空闲连接，出站 UDP 可复用 `outbound/socks5.rs` 的关联与逐跳计量 |
| `listener/naive/`、`adapter/outbound/naive.go` | `inbound/naive.rs` 负责逐请求认证和入站分流，`outbound/naive.rs` 管理服务器身份验证、CONNECT 和复用连接。`tunnel/naive.rs` 处理帧填充，数据报共用 `tunnel/uot.rs`。 |
| `listener/trusttunnel/`、`transport/trusttunnel/` | `inbound/trusttunnel.rs`（HTTP/3 经 `inbound/quic.rs` 与 `tunnel/http3.rs`）、`outbound/trusttunnel.rs`，共用 `tunnel/trusttunnel.rs` |
| `listener/redir/`、`listener/tproxy/` | `inbound/transparent.rs`；`tproxy_iptables.go` 的自动规则对应 `iptables.rs`，按相同顺序调用 `ip`、`sysctl` 和 `iptables` |
| `listener/sing_tun/` | `inbound/tun.rs` |
| `listener/tunnel/`、`listener/config/tunnel.go` | `inbound/tunnel.rs` |
| `tunnel/`、`tunnel/statistic/` | `tunnel/` |
| `rules/`、`rules/provider/` | `rules/`、`rules/provider/` |
| `rules/bundle/`、`component/resource/` 的规则包回退 | `rules/provider/bundle.rs` 用 `sevenz-rust2` 读取 `BundleMRS.7z`，`rules/provider/mod.rs` 在本地缓存不可用时载入并写回缓存 |
| `component/loopback/` | `outbound/loopback.rs` 为每个直连实例记录本地地址和端口，`tunnel/mod.rs` 的 TCP 拨号与 `inbound/socks5_udp.rs` 的 UDP 会话据此拒绝环路，登记随连接记录或会话释放 |
| `dns/`、`component/resolver/`、`component/fakeip/` | `dns/legacy.rs` 在上游应答进入缓存前展开旧式记录内部的压缩域名，控制器与 DNS 监听器共用解析结果。`dns/mod.rs` 单独维护最多 4,096 项的真实地址反查表，按最近访问顺序淘汰。DNS 应答缓存的 TTL 和 fake-IP 池的清理不改变这张表。命名 DNS 出站通过运行实例的弱引用为每条消息取得当前快照，避免重载后沿用旧解析器。 |
| `hub/route/` | `controller.rs` 注册控制器路由。`controller/methods.rs` 处理未匹配的方法，`controller/names.rs` 还原路径中的资源名称。查看单个订阅成员和测速只取该节点的引用。`controller/dns_query.rs` 处理上游查询，`controller/dns_query/` 负责域名、资源记录和 EDNS 文本转换。控制器、DNS 调试日志与上游过滤器共用 `dns/qtype.rs` 的类型表。 |
| `component/profile/cachefile/` | `cachefile.rs` 只读解析 bbolt 和 MessagePack，启动时把 mihomo `cache.db` 导入尚不存在的 Oxidepath 状态文件 |
| `component/updater/update_core.go` | `controller/upgrade.rs` 查询 Oxidepath 发布、校验并替换可执行文件，下载经 `rules/provider/remote.rs` 走规则并只信任 `outbound/tls.rs` 内嵌的 Mozilla 根证书 |
| `ntp/`、`ntp/ntp/` | `ntp.rs` 保存时钟偏差并运行同步任务，经 `dns::proxy_datagram_exchange` 走拨号代理。协议时间戳与 rustls 证书检查通过 `ntp::unix_seconds` 和 `ntp::time_provider` 读取校正后的时间 |
| `adapter/outbound/`、`adapter/outboundgroup/`、`adapter/provider/` | `outbound/mod.rs` 解析出站选择，`group.rs`、`load_balance.rs` 实现组策略，`provider.rs` 管理订阅成员和附加测速地址，`health.rs` 限制后台检查的总并发并记录各地址的状态。每轮使用同一批成员，逐项生成任务，刷新后的下一轮使用新成员 |

## UDP 拨号链

`outbound/packet.rs` 为 SOCKS5、Shadowsocks、ShadowsocksR、Hysteria v1、Hysteria2、TUIC、ShadowQUIC、MASQUE、TrustTunnel HTTP/3 和 XHTTP HTTP/3 的 UDP 前置代理和 DNS 上游提供相同的节点收发接口。调用方负责协议特有的回包校验。`outbound/socks5.rs` 在建立控制连接后按协商出的中继地址选择拨号路径。连续的 SOCKS5 前置代理按层封装地址头，最靠近本机的一跳可以使用直连套接字，也可以使用其他节点的 UDP 关联。

`inbound/socks5_udp.rs` 持有应用会话、控制连接和各跳的统计记录。经过普通路由的 UDP 请求仍检查节点和代理组的 UDP 开关。显式指定的 SOCKS5、Shadowsocks 和 ShadowsocksR 出站拨号链按前置节点的实际协议能力建立关联。`outbound/datagram.rs` 中的固定目标连接校验回包来源和每层中继地址。Hysteria2 经前置代理跳端口时，`outbound/datagram/hopping.rs` 为 QUIC 保持单一逻辑对端，间隔到期后在下一次发包时重新选端口。`outbound/socks5/ports.rs` 只替换最内层地址的端口，回包必须匹配外层中继、目标 IP 和候选端口之一。允许上一个端口的回包晚到。SOCKS5 出站允许最内层中继改变回包源地址。Hysteria v1、Hysteria2、TUIC、ShadowQUIC、MASQUE 和 TrustTunnel 在进入会话池前检查当前拨号链，Hysteria2 的后台握手继承发起调用时的节点路径。这些协议只在指定拨号代理时才将报文通道包装成 QUIC 套接字。需要直接操作套接字的其他协议仍走单独的建链入口。

直连和基于 UDP 套接字的 SOCKS5 出站收到一条回复后，可以继续读取已经就绪的回复，每轮最多 16 条。每条回复仍检查地址、控制器取消状态和逐跳流量。接收队列空、外层来源不匹配或达到上限时，返回事件循环处理其他流量和控制连接。需要调用异步报文接口的其他前置代理保留原有读取方式。

同一 UDP 来源再次访问已解析目标时，监听任务可直接使用会话持有的直连或 SOCKS5 套接字发送。每个会话至多缓存 128 个目标供监听任务使用，端口取自当前报文。每次发送仍要检查重载、取消状态和 SOCKS5 目标端口，按实际经过的每跳报头计数。若有报文在排队、套接字暂不可写或目标不在缓存中，交回会话处理。控制连接和回复读取始终归会话所有，退出时撤回共享套接字。

## WireGuard 设备启动与会话确认

`outbound/wireguard/bind.rs` 在设备配置完成后异步发起外层绑定。设备启动各对端任务后标记其就绪。若外层仍在等待代理应答，内层报文可先进入对端队列。启动任务继承拨号链的循环检查范围，拨号结束后释放配置引用。单对端使用已连接的传输。多对端共享双栈 UDP 套接字或 SOCKS5 UDP 关联，按报文来源分发给对端，未知来源的报文广播给活跃对端并在通过认证后漫游更新发送目标与路由索引。IPv4 映射地址和原生 IPv4 共用索引，多个公钥共用一个地址时由各隧道分别验证。对端地址刷新后注销旧映射，设备关闭时一并取消接收任务与对端任务。

`outbound/wireguard/relay.rs` 管理外层 SOCKS5 关联。单对端由已连接的传输持有并在解包最内层源地址变化时保持兼容，多对端由共享绑定持有。一个后台任务监视控制连接及收发错误，断开时撤回旧关联并按退避间隔持续重拨直至恢复或设备释放，收发任务等候同一份新关联。内层 IP 栈、各对端的握手状态和队列保持不变。重拨继承原拨号链，等待期间只保留配置和解析器的弱引用。释放传输时取消监视任务。

`outbound/wireguard/workers.rs` 为每台设备建立加密、解密和入站握手三条有界队列。对端先处理 AmneziaWG 外层格式，再按还原后的报文类型分发。对端把 BoringTun 实例和缓冲区移交给工作任务，等待结果后再处理下一包。工作任务取出报文后即释放接收锁，不等待网络读写。不同对端可并行，同一对端的计时、确认和计数器更新保持有序。会话负责回收全部工作任务。

`outbound/wireguard.rs` 在读取内层 IP 包时选择对端。每个对端独立保存等待握手或密钥刷新的报文，最多 128 个，满时淘汰最早的报文。队列同时保留 AmneziaWG v3 在读取前采样的前缀长度。收到已验证的握手应答后，先发送启动时已安排的持续保活，再处理 BoringTun 内部待发内容和对端队列。若没有待发内容，才单独发送空确认。首个传输包使用新密钥的计数器 0。AmneziaWG v3 的空确认和定时保活共用加密前的填充逻辑。

握手完成后可能同时收到整批 UDP 回包。外层直连 UDP 套接字请求 7 MiB 收发缓冲区。WireGuard 为每个内层 UDP 套接字设置 128 个接收槽，接收数据区按 `128 × min(mtu, 1408)` 字节分配，默认每个地址族 176 KiB。共享 `tunnel/ip_device.rs` 的其他协议仍使用原有缓冲区大小。虚拟接口按设备声明的批次上限交给 `tokio-smoltcp`，避免收满一批时额外消费下一批的首包。

隧道内的 TCP 不经过 smoltcp。smoltcp 的收发窗口固定，没有拥塞控制，丢包后重发整个窗口，时延较高时吞吐很低。`tunnel/ip_tcp/` 只处理主动发起的连接，每个地址由一个任务管理定时器，隧道能接收下一个包时才向连接取一段数据，中间不排队。`connection.rs` 负责序号、SACK、RACK-TLP 判丢、虚假超时恢复和接收窗口调节，`congestion.rs` 与 `bbr3.rs` 实现 CUBIC、Reno 和 BBRv3，`bbr` 与 QUIC 协议共用 `tunnel/bbr.rs`。Tailscale 的内层 TCP 选择 BBRv3。其余可配置的隧道保持 CUBIC 默认值。CUBIC 在一次拥塞避免期间保持曲线的起点和峰值不变。快速收敛时，Reno 友好区仍以前次退让前的实际窗口为界。重传超时后，下一次拥塞避免从慢启动退出时的窗口重新起算，见 [RFC 9438 第 4 节](https://www.rfc-editor.org/rfc/rfc9438.html#section-4)。仅协商 SACK 时维护 RACK 发送顺序。按序确认时，RACK 优先检查队首，有部分确认时按报文末端判断未确认的剩余范围。尾包探测或路径 MTU 变小时，重传前移除 BBRv3 中被替换的采样，不重复计为交付或丢包。收到的数据留在原来的报文中，直到程序读走，缓冲区随实际数据增减。

同一轮收到多段乱序数据时，若最近的缺口不超过两倍 MSS，先单独发出最多三次确认，便于对端快速重传。连续接收位置前移后重新计数。更大的缺口仍合并确认。输出队列已满时保留累计确认和最新的 SACK 范围，待队列可写时发送。

`vendor/boringtun/` 来自 `boringtun 0.7.1`，上游提交为 `051c9d47dc9c5cb36e461b7d36dcd673820dc98b`，crate 的 SHA-256 为 `15dd6a8a89cbe8997f37ca0cf035e6ea4d64cd2ecea4aed83ffb9f99f7126939`。仓库通过 Cargo 路径补丁构建 Rust 库，保留上游许可证。新增的 `Tunn::defer_handshake_confirmation` 让调用方在分配计数器前选择确认内容，默认仍由 BoringTun 自动封装空包。发布到 crates.io 前需使用提供该接口的可发布依赖。

`vendor/shaped-rustls/` 来自 `shaped-rustls 0.23.4600`，上游提交为 `474a31b7cb158a681970d048734abc7d7b4d1adc`，crate 的 SHA-256 为 `bca996193e4d5b1769d8518203ab6b77d3d28599b42779a38778595dc2ab33cf`。Cargo 路径补丁为客户端新增 `ech_outer_alpn_protocols`。默认空列表沿用上游行为。出站 WebSocket 同时使用客户端指纹和 ECH 时，内层单独编码真实 ALPN，外层在 ECH 封装前使用指纹的 ALPN 列表。协议协商仍按内层列表校验。另有四处改动：证书校验器返回一般错误时发送 `bad_certificate` 告警，与 Go 一致；没有待处理字节的连接把读缓冲还给所在线程，供其他连接借用；ClientHello 编码后的最后一步除会话标识外还可改写随机数，并能观察 ServerHello 原文，供 JLS 认证使用；允许以原始字节附加 NPN 与 Channel ID 扩展，供 `360` 指纹使用。发布到 crates.io 前需改用包含该能力的可发布依赖。

`vendor/tokio_smux/` 来自 `tokio_smux 0.2.0`，crate 的 SHA-256 为 `0a5826746b94900340cfda9e18a29a75986992df653d5941b5e359ca3b667117`。仓库通过 Cargo 路径补丁构建并保留上游许可证。唯一改动是保活定时器在会话建立一个间隔后才首次发送 NOP，与 Go smux 一致，避免 NOP 先于首个 SYN 发出。发布到 crates.io 前需改用包含该行为的可发布依赖。

`vendor/tokio-rustls/` 来自 `tokio-rustls 0.26.6`，上游提交为 `8aebb7c9556ea8024c1b974b84a4a6f2e306889a`，crate 的 SHA-256 为 `c9cc2678c2cdd569ef8215e2afd7954ada2ae20b4fdd2c5fe6139a3b02d105db`。仓库通过 Cargo 路径补丁构建并保留上游许可证，未带测试。改动都为与 Go 的 `tls.Conn` 一致：握手完成的连接在丢弃前发送 `close_notify`，只在能立即写出时照做；`poll_shutdown` 只发送 `close_notify`，不结束底层连接的写方向；`drop_silently` 供 Vision 转入直传后关闭前一行为。`tunnel/shaped_tls.rs` 的流按同样规则收尾。

三份 rustls（`vendor/rustls/`、`vendor/rustls-jls/`、`vendor/shaped-rustls/`）共用一组记录层改动：`conn.rs` 的 `check_record_like_go` 按 Go 的顺序检查记录首部并选择告警，协商版本前的告警使用 0x0301；握手密钥生效后不再接受明文告警；TCP 在两条记录之间结束时视为正常的流结束。`vendor/rustls-jls/` 的服务端不做首部检查，由 JLS 的回退处理。

`vendor/h2/` 来自 `h2 0.4.21`，上游提交为 `ea0a5d529280a74f133f9b2ab7ca689f2e378820`，crate 的 SHA-256 为 `b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8`。仓库通过 Cargo 路径补丁构建并保留上游许可证，未带示例和基准。改动都为与 Go 的 HTTP/2 线路形态一致：首部编码把放得下的字段全部加入动态表，请求的伪头部按 `:authority`、`:method`、`:path`、`:scheme` 排列，客户端握手时随 SETTINGS 立即发出连接窗口更新，霍夫曼编码仅在更短时使用，收到对端的 `HEADER_TABLE_SIZE` 后总是发出一次表长更新；服务端 SETTINGS 按 Go 的顺序排列；接收窗口累计释放 4 KiB 后更新；服务端收齐连接前言后才判断内容，收到 GOAWAY 后立即回发 GOAWAY；服务端对帧、HPACK 和请求首部的校验范围，以及出错时重置流还是关闭连接、所用的错误码与末流编号，均按 Go 处理，`ext.rs` 向上层提供 Go 会自行应答的请求标记和请求路径解析。发布到 crates.io 前需改用包含这些行为的可发布依赖。

`tunnel/go_http1.rs` 按 Go `net/http` 校验 HTTP/1.x 请求，并给出 `ServeMux` 的路由与应答原文，WebSocket、gRPC 和 XHTTP 入站共用。`tunnel/go_http2.rs` 给出 HTTP/2 连接的参数，并把每个 HEADERS 和 DATA 帧单独写出，经 TLS 时与 Go 一样一帧起一条记录。服务端连接由其中的 `Server` 计时，空闲 30 秒后关闭；客户端由 `drive` 按各协议的 `Upkeep` 发 PING 或关闭。`tunnel/buffer.rs` 的转发缓冲按目的端各层登记的首部和填充长度缩小每次读入的长度，与 mihomo 预留缓冲头尾空间的结果相同，因此持续传输时每帧、每条记录的长度也相同。

## 内存占用

常驻内存以固定版 mihomo 为上限，由以下几处共同控制。

- **规则数据**：`dns/domain_set.rs` 把域名集合存成连续的名称区和开放寻址表。`rules/provider/classical.rs` 把相邻的同类规则合并成集合，规则文件逐条编译，不保留原文。MRS 保持压缩的位图形式查询。`go_regexp::Set` 把一组正则编译成一个自动机。GeoSite、GeoIP 和 MMDB 文件用 `mmap` 读取，只有实际访问的页占用内存。
- **连接**：`inbound::Transfer` 只持有转发需要的数据，握手和拨号用过的内存以及旧配置快照在转发开始前释放，出站节点由 `statistics::Guard` 保留到连接结束。`tunnel/buffer.rs` 为每个工作线程保留少量缓冲，转发方向只在有数据时借用，空闲连接不占用读写缓冲。
- **异步任务**：各协议的拨号、DNS 查询和 UDP 关联分别装箱，避免每次操作都按状态最大的协议分配内存，Clippy 的 `large_futures` 检查限制单个任务不超过 16 KiB。UDP 会话主循环经 `ReplySink` 回包，只编译一份，不随入站传输类型增多而变大。
- **分配器**：`memory.rs` 在启动时限制 glibc 的分配区数量并固定 `mmap` 阈值，减少重载后的碎片。启动、重载、规则集与地理数据库更新，一批连接关闭以及大流量传输停歇后，用 `malloc_trim` 把空闲内存还给系统。进程同时停用透明大页：系统设为 `always` 时，内核会把零散的小块内存补成 2 MiB 大页，空闲时的私有内存会从约 7 MiB 涨到 25 MiB。

## QUIC 接收窗口

Hysteria2、TUIC 和 ShadowQUIC 通过 `TransportConfig::receive_window_limits` 设置接收窗口上限，前两者由 `vendor/quinn-proto/` 提供，ShadowQUIC 由 `vendor/quinn-proto-jls/` 提供，两处的 `streams/window.rs` 相同。QUIC 协议层根据已消费字节与平滑 RTT 调整流和连接窗口，流增长时也会抬高连接窗口的目标下限。XHTTP 使用 Quinn 的默认窗口逻辑。

`vendor/maxminddb/` 来自 `maxminddb 0.34.1`，上游提交为 `cf5ba9ecbbec70a91788934cf48296c931a7c993`，crate 的 SHA-256 为 `50e2112ecc37812c977be0f9312bd570335b8b933497d2d6a1f35e51ffd63f0c`。仓库通过 Cargo 路径补丁构建并保留上游许可证，未带基准。唯一改动在 `metadata.rs`：元数据的无符号整数字段接受任意宽度，超出范围时报错。上游要求宽度与规范完全一致，固定版所用的 Go 库不作此要求，不放宽时这类数据库会被当作损坏文件重新下载。发布到 crates.io 前需改用包含该行为的可发布依赖。

`vendor/netstack-smoltcp/` 来自 `netstack-smoltcp 0.2.4`，上游提交为 `0ec8fde80c775110492e7498e3f5d31a287dbb89`，crate 的 SHA-256 为 `4c38f66cdd673ff0e760752f27c6d34a7e3a140f0b1eea9efae3c46d8867c83d`。仓库通过 Cargo 路径补丁构建并保留上游许可证，未带上游示例和测试。三次握手完成后才关闭连接，避免 smoltcp 在 SYN-RECEIVED 状态关闭时算错确认号、漏发 FIN，导致命中 `REJECT` 的 TUN 连接一直挂起。

协议栈按源地址、源端口、目标地址和目标端口登记连接。重传的 SYN 仍交给 TCP 处理，同一条活动连接只向代理层交付一次。握手期间收到 RST 时，先让协议栈处理已入队的报文，回收退回 `LISTEN` 的套接字，再处理下一个 SYN。虚拟网卡出口满时，首个 SYN 也可能仍在排队，须等输入队列清空后才能判定。

smoltcp 会线性扫描套接字。为减少空闲连接对传输的影响，TCP 入口按上述四元组的哈希把报文分给 16 个套接字集合。同一四元组始终进入同一组，新 SYN 等该组的在先报文处理完毕。各组共用一个异步任务、一个有容量限制的出口以及全栈的忙碌连接计数，按忙碌连接数选择新连接的接收窗口。应用读写只唤醒所属组，空组收到报文再唤醒。桥接层刚把数据写进套接字且协议栈可以立即发送时，当前组最多连续多轮询一次。出口没有空间时先让出执行权，避免阻塞其他组。ICMP 由第一组处理。

`vendor/smoltcp/` 来自 `smoltcp 0.12.0`，crate 的 SHA-256 为 `dad095989c1533c1c266d9b1e8d70a1329dd3723c3edac6d03bbd67e7bf6f4bb`，保留上游许可证和单元测试，未带示例与基准。改动在 `storage/ring_buffer.rs` 和 `socket/tcp.rs`，为环形缓冲增加弹性模式：对外的容量固定，底层内存在报文到达或应用写入时才分配，不足时按四倍扩到上限。扩容保留每个字节相对队首的位置，包括缺口之后先到的数据。

TUN 的 TCP 连接用弹性缓冲收发，接收窗口只是对端可以发送的上限。收发队列都为空且连续两次检查（间隔一秒）没有新数据时，连接转为空闲并归还两侧内存，有乱序数据尚未补齐时保留接收侧。窗口已经通告给对端，不会缩小，再次收到数据时重新分配。新连接先计为忙碌，以免短时间内大量建连时都拿到最大的窗口。大量空闲连接重新同时传输时，占用可能超过分档对应的总量。

TUN 输入先处理 UDP 分片，再按端口分派。完整的 UDP 报文直接解析。分片以源 IP、目标 IP 和标识组合查找，IPv4 偏移从字节数换算为 8 字节单位，IPv6 读取紧邻 UDP 的 Fragment 头。每个栈至多保留 32 个未完成报文，每个报文至多保留 64 段不连续的数据。重叠、末尾冲突或超出范围时丢弃对应报文。首片到达后 30 秒仍未收齐就清理，共用一个按需启动的计时器。尚未收齐或无法解析的包不影响其他会话，只有输入通道关闭才结束读取。

TUN 内的 UDP 按源地址和端口分配会话。每个会话保留原有的 128 个排队位置，突发时最多排到 1,024 个。超出常规位置的报文从当前设备的共享额度中扣除载荷容量，每包至少扣 1 KiB，合计最多 8 MiB。报文出队或整个接收端被销毁时立即返还额度。入队不等待，拥塞的单个会话不会堵住其他会话或 DNS。Windows 上经 TUN 使用普通 UDP 套接字连接 SOCKS5 中继时，如果系统接收缓冲小于 4 MiB，尝试将上限调到 4 MiB。

Windows 的 Wintun 每方向使用 4 MiB 环形缓冲。根据 TCP 表中已有的连接数量为新连接选择接收窗口，计入正在排空和等待关闭的连接。少于 32 条时使用 160 KiB，已有 32 至 191 条时使用 128 KiB，已有 192 条及以上时使用 40 KiB。前两档的应用读取暂存上限为 40 KiB，最后一档为 16 KiB。相对于始终使用最后一档，每个栈的接收窗口最多增加 17.5 MiB，读取暂存最多增加 4.5 MiB。已建立连接的窗口容量保持不变。其他系统保留 40 KiB 接收窗口和同样大小的读取暂存上限。

TCP 桥接层在每个方向首次有数据时才分配暂存。若待转移的数据不超过 1 KiB，该方向先分配至多 1 KiB。后续数据放不下时才一次扩至该方向的上限，并保留环形缓冲中尚未取走的数据。下载请求或上传确认只有少量字节时，小流量一侧无需反复分配完整的缓冲区。

读取暂存若连续两次间隔一秒的检查都为空，期间没有收到新数据，就归还这块内存。保留未读数据和等待读取的任务，下一批数据到达时重新分配并唤醒读端。

首次写入时分配发送缓冲区，最多暂存 16 KiB。队列写满后等协议栈取走数据再继续写入。未确认的字节由 smoltcp 的 40 KiB 发送窗口保管。桥接队列和协议栈的发送队列都已清空、没有等候写入的任务，且间隔一秒的两次检查之间没有新写入时，释放该缓冲区。重新写入时根据新数据量分配。发送端已关闭时，两级发送队列清空即可释放。所有套接字共用一个检查时间，协议栈的接收窗口和重传缓冲区保持不变。读取时只初始化待复制的字节。最后一次 ACK 使套接字进入 `CLOSED` 时，通知等待发送结束的任务。若接收队列仍有数据，等数据移入桥接层或读端释放后再移除套接字。此时若客户端复用相同地址和端口，旧流按套接字句柄保留，读端仍能取出旧数据。

`vendor/quinn-proto/` 来自 `quinn-proto 0.11.19`，上游提交为 `8192ed399a26a6e8f0aba43d10ec8badaa5b905e`，crate 的 SHA-256 为 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`。仓库构建通过 Cargo 路径补丁使用该版本，并保留上游许可证。握手第二次探测超时后，`connection/mod.rs` 将重传数据报限制到配置的最小 MTU，以适应本机路由表看不到的路径限制。

这两份 QUIC 库按 mihomo 所用 quic-go 的线路形态工作。`connection/client_hello.rs` 按 quic-go 的规则切分首个 ClientHello，避免域名完整出现在单个 CRYPTO 帧中，封包时随机排列同一数据报内的 CRYPTO 帧。`transport_parameters.rs` 按 quic-go 的顺序写出并校验传输参数。填充写入 Initial 包，包号至少占两个字节，客户端使用空连接标识，服务端使用 4 字节标识。取得往返时间样本前，重传间隔从 200 毫秒起翻倍。入站收到异常首包时按 quic-go 的层级、错误码和原因关闭，不发送无状态重置。`EndpointConfig::initial_mtu_limit` 让 `tunnel/quic.rs` 按到对端的路由 MTU 限制首包长度。流状态在对端实际打开流时才分配，因此可以公布与 mihomo 相同的极大流数上限。库自带的测试沿用上游默认值，其余默认值与 quic-go 一致。

XHTTP 通过前置节点建立 HTTP/3 会话时，`outbound/xhttp/h3.rs` 的会话和各跳转发任务共同管理控制器里的 UDP 内层记录。会话的最后一个使用者离开或底层任务先退出时撤销记录。QUIC 的关闭帧仍由转发任务送出，排空期间不再把已关闭的内层连接列为活动连接。连接池中的会话由池和各请求共同持有。

两份 QUIC 库在处理 ACK 时，用 `TinyVec` 暂存需要交给拥塞控制器的包号和长度。单次确认至多四个在途且需要确认的包时，记录直接放在当前调用的栈上。超过四个时自动扩展到堆，仍按包号顺序一次交给控制器。连接本身不保留这块空间。

两份 QUIC 库的 `connection/send_buffer.rs` 使用相同的发送缓冲实现。顺序确认且没有待合并的乱序区间时，直接释放队首已确认的字节。连续读取从上次命中的分段开始，回退重传时仍可从队首查找。分段出队或首段缩短后，相应更新索引和流偏移。每个发送缓冲额外保存一个索引和一个偏移，在 64 位主机上合计 16 字节。

`tunnel/bbr.rs` 按 mihomo 的 `transport/tuic/congestion_v2` 实现 BBR，Hysteria、Hysteria2、TUIC 和 ShadowQUIC 共用。每个数据报记录发出时的累计发送量和确认量，带宽由两次快照之间的速率得出，乱序、确认聚合和瓶颈变窄时的估计与固定版一致。上游 Quinn 的 BBR 按相邻两个包的间隔估计带宽，且估计值只升不降，线路稍有抖动就会发出数倍于实际带宽的数据。两份 QUIC 库为此在 `Controller` 上增加逐包接口 `on_packet_sent`、`on_packets` 和 `pacing_deadline`，自带的算法不受影响。接收端单条流允许的乱序缺口数从 1024 提高到与 quic-go 相同的 20000，超过上限的连接会被关闭。

`vendor/quinn-proto/` 与 `vendor/quinn-proto-jls/` 另增 `process_switches` 模块，对应 quic-go 的 `QUIC_GO_DISABLE_ECN` 与 `QUIC_GO_DISABLE_GSO` 环境变量。`config.rs` 在应用配置时按 `experimental` 设置，只会从启用改为禁用。新建路径据此决定是否标记 ECT(0)，发送时据此限制每次只发一个数据报。

## 时钟校正

`vendor/shadowsocks/` 来自 `shadowsocks 1.24.0`，上游提交为 `bb276eda014a4717b1315e90462aeeda13e8ff5b`，crate 的 SHA-256 为 `482831bf9d55acf3c98e211b6c852c3dfdf1d1b0d23fdf1d887c5a4b2acad4e4`。仓库通过 Cargo 路径补丁构建，保留上游许可证。新增的 `clock` 模块用 `portable-atomic` 兼容没有原生 64 位原子指令的处理器，保存 `ntp.rs` 写入的偏差，AEAD-2022 的 TCP 与 UDP 中继据此生成和校验时间戳，偏差为 0 时与系统时间一致。AEAD-2022 的 TCP 写端在写入受阻后只上报已加密的长度；上游按重试时的缓冲长度上报，转发层在等待期间读入的数据会因此丢失。发布到 crates.io 前需使用提供该接口的可发布依赖。

AEAD-2022 的 UDP 收发在 `vendor/shadowsocks/src/relay/udprelay/aead_2022.rs`。发送空数据报时与普通包一样写入长度为零的可选填充字段，保持固定版逐跳流量统计。接收时继续按包内的填充长度读取。TCP 首包仍按原逻辑填充。

AEAD-2022 的 TCP 读端在读取载荷时最多顺带接收下一条记录的长度字段和认证标签，共 18 字节。当前载荷一旦到齐就交付，下一条长度仍单独验证。载荷超过 1 KiB 且调用者的剩余空间足以容纳整条载荷和认证标签时，先直接读入该空间，验证成功后才推进已填充的位置。读到的载荷不完整时，先将收到的部分转入连接缓冲，再等待剩余数据。读端等待更多数据或遇到 EOF 时、写端刷新或关闭时，释放容量大于 1 KiB 的空缓冲。每个工作线程至多留一个容量不超过 65,569 字节的空缓冲供下一次读写复用。只收到部分字段、还有明文未交付或还有密文未写完时，缓冲仍归原连接。

`vendor/rustls/` 来自 `rustls 0.23.46`，上游提交为 `f04804fa13341a9b1dc02b5d1dd8a746f2c4b7fb`，crate 的 SHA-256 为 `48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`。新增服务端 ECH：`src/server/ech.rs` 依次试用 `ServerConfig.ech` 中的密钥解密外层 ClientHello 并重建内层 ClientHello，`hs.rs` 改用内层消息继续握手，`tls13.rs` 在 ServerHello 随机数和 HelloRetryRequest 扩展中写入接受确认，HelloRetryRequest 后的第二次 ClientHello 沿用同一 HPKE 上下文。行为参照 mihomo 所用 `metacubex/tls` 的 Go 服务端：不检查配置 ID，解密失败时回到外层握手且不发送重试配置。TCP TLS 与 QUIC 入站共用此实现。服务端另按 Go 的线路形态工作：`server/go.rs` 按 Go 的顺序选择套件、曲线和签名算法，编码固定长度的会话票据，并按 Go 的规则动态划分记录；握手消息逐条单独成记录，首个记录不是 TLS 时直接断开。`ServerConfig.go_tickets` 由 `inbound/tls_tickets.rs` 提供票据密钥；`ServerConfig.cover` 让 REALITY 入站沿用伪装站点的随机数，并把各条握手记录补齐到站点对应记录的长度。证书校验器返回一般错误时同样发送 `bad_certificate`。QUIC 客户端握手由 `client/go.rs` 按 Go 的顺序写出 ClientHello 扩展，不恢复会话。`vendor/rustls-jls/` 的客户端采用同样的写法，仅在 ShadowQUIC 开启 `zero-rtt` 时恢复会话。

`vendor/shadowsocks-crypto/` 来自 `shadowsocks-crypto 0.6.2`，上游提交为 `86dbc757e7c51c9d072aeabbcc758d50622f1db5`，crate 的 SHA-256 为 `3d038a3d17586f1c1ab3c1c3b9e4d5ef8fba98fb3890ad740c8487038b2e2ca5`。新增 `2022-blake3-aes-128-ccm` 与 `2022-blake3-aes-256-ccm`，UDP 分离头和身份头沿用 AES 路径。XChaCha8-Poly1305 改为与 sing-shadowsocks 相同，用 20 轮 HChaCha 派生子密钥。`vendor/shadowsocks/` 的 `aead-cipher-2022` 特性随之启用 `v2-extra`，发布到 crates.io 前同样需要可发布的依赖。
