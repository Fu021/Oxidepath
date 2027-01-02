# 兼容性矩阵

[文档导航](../docs/README.md)

同机 TCP/UDP 转发、短连接和 DNS 的吞吐、延迟、内存与 CPU 对比见[性能基准](../docs/benchmark.md)。

本页的大规模差分运行在 Linux x86-64 和 ARM64 上。其他系统和架构单独用 `compat/platform_smoke.py` 对照 `compat/platform_reference.json` 中的同平台固定版，覆盖情况见[多平台安装包](../packaging/platforms/README.md)。平台冒烟结果不计入 Linux 主基线。FreeBSD 与固定版一样不创建 TUN，32 位 FreeBSD 不查本机进程。

Windows 的同名设备用例（`compat/windows_guard.py`）在隔离的 x86-64 系统上创建独立、空闲的 Wintun 网卡。固定版会给原网卡改名，退出后原名没有恢复。旧开发包会接管原网卡，停用后仍留下新地址、MTU、DNS 和路由。oxidepath 创建 TUN 时使用临时名称，确认目标名空闲后只更改自己的接口。测试按 GUID 核对原接口，排除 Windows 自动分配的链路本地 IPv4 地址。

Android 的设备探针分别以 root 和 shell 身份建立 SOCKS5 长连接，核对控制器返回的源端口、UID、进程名和路径。在 API 30 的官方 x86_64 镜像上，固定版 i686 程序对两次连接都把启动名 `org.oxidepath.probe:worker` 写入 `processPath`。root 的 `process` 与启动名一致。shell 由单独的线程发起连接，`process` 为共享 UID 2000 的名称 `android.uid.shell`。不同镜像上的包名和包列表权限可能不同，测试逐台对照固定版。

若 Android 允许查询套接字归属，却禁止读取进程命令行，固定版会丢弃这次进程查询结果。oxidepath 保留已知 UID 和可用的包名，路径留空，并记录调试日志。套接字归属未知时不会推断 UID。

行为基准为 mihomo `v1.19.36`，提交 `d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`。`reference.json` 固定了官方 Linux x86-64 v1 和 AArch64 压缩包及其校验和。测试自行生成规则文件，无需外部规则或地理数据。新增外部测试数据时应固定版本及校验和。

使用 Python 3.11 或更高版本及 OpenSSL。ShadowsocksR 和 OpenVPN 回环夹具另需 Python 的 `cryptography`（Ubuntu 软件包 `python3-cryptography`）。运行 `cargo +1.95.0 build --locked --examples` 编译 Rust 回环夹具，并用 Go 1.23.1 或更高版本运行 `go -C compat/wireguard_fixture build -mod=readonly -o "$PWD/target/debug/wireguard_fixture" .` 编译 WireGuard、AmneziaWG 对端和 VMess Mux 客户端。再运行 `python3 compat/run.py` 检查官方二进制的行为是否符合 `expected.json`。传入 `--candidate target/debug/oxidepath`，可将 Rust 构建与同一版基准的实测结果比较。使用自定义构建目录时，可用 `--xhttp-h3-fixture`、`--doq-fixture`、`--doh-h2-fixture` 和 `--wireguard-fixture` 指定夹具路径；`trusttunnel_fixture`、`masque_ip_fixture`、`shadowquic_fixture` 和 `ssh_fixture` 需与 `doh_h2_fixture` 位于同一目录。SSH 用例需要 OpenSSH 的 `ssh-keygen` 和 `/usr/sbin/sshd`，以当前用户在回环端口启动无特权 sshd。传入 `--observe` 可输出基准观测结果。测试程序会先运行两次基准以检查结果是否稳定，再与记录的结果比较。

固定版扫描 `/proc` 时可能因宿主机上的进程退出而中止查找。CI 中的全量差分在独立 PID 命名空间中运行，保留当前用户 ID。本地可在同一测试命令前加上 `unshare --map-current-user --pid --fork --mount-proc --kill-child`。进程规则用例在连接前绑定专用回环源地址和独立端口，使套接字查找不受其他用例的临时端口复用影响。

`compat/behavior.py` 并发运行全部用例组和带 `--candidate` 参数的独立脚本，把观测与比较分开：

```sh
python3 compat/behavior.py record --candidate target/debug/oxidepath --output behavior.json
python3 compat/behavior.py compare behavior.json
```

`record` 的每个工作进程有独立的网络和进程命名空间，默认同时运行 CPU 核数两倍的用例组。`--shard 2/4` 只运行四份中的第二份，按 `durations.json` 中的耗时分配。加上 `--reference` 时另记录两轮固定版。与基线不符的组等其他进程结束后单独重跑一次，两轮中有一轮实际返回了基线值的项视为一致，缺项与返回 `null` 分开判断。`compare` 会对这些组给出警告。分片记录在 `first_differences` 中保留首次不同的值，在 `retry_differences` 中保留重跑时与首次已匹配项不同的值。`compare` 只读取记录。每个分片必须有候选记录，记录固定版时两个轮次都要齐全。漏跑、重复、多出计划之外的组、执行失败或与对应的预期值不同都会报错。JSON 对象的键序可以不同，列表顺序必须相同，布尔值与数字分开比较。改正基线后可用原来的记录重新比较。`--durations compat/durations.json` 可更新耗时。

`expected.json` 保存固定版的 17,787 项主对照结果。其中 17,750 项要求候选与固定版一致，另有 37 项按 `observations.py` 的 `DEVIATIONS` 检查。前置直连时的代理节点解析占 6 项，SOCKS5 拨号重试、统一延迟、DNS 规则集加载、清空 DNS 缓存、Hysteria2 Realm 客户端和控制器空值补丁各占 1 项，配置查询命令 `yq` 占 25 项。独立脚本在各自的 `KEPT` 中记录差异，单独计数。文中 `#` 加数字指 mihomo 仓库的 issue 或拉取请求。

本次升级新增 20 项主对照，覆盖 Mieru 半包读取期限、端口、UID 与 DSCP 的越界值、命名监听器数字端口、代理组测速的 `keep-fixed=true` 和无效参数、Sudoku v1 的 `padding-rate` 与 v2 专用选项校验，以及 v2 两个密钥生成命令。旧式 Shadowsocks 链接的 2 项和 Trojan 的 4 项已从主差异中移除，独立的 URL 用例也取消了 2 项例外。GeoSite 和 GeoIP 更新失败时，Go protobuf 在不同架构的 `proto:` 后可能使用普通空格或不换行空格，比较时仅统一该条报错中的这个字符。

随后新增 Naive 的 152 项主对照、Tailscale 的 14 项标签检查、Sudoku v2 的 188 项主对照和[尾网 DNS 的 34 项对照](tailscale_doh_cases.py)。`yq` 的 4,958 项主对照记录命令退出状态、标准输出和标准错误。原地编辑还检查写回内容与文件权限。

[文档引用与写回的 355 项对照](yq_references.py)覆盖 `root`、`ref` 与 `as`、同一文档内的多次修改、多文档输入、带空值的列表转映射、显式错误、读取 Base64 文件和清理注释。按完整文件与权限核对 `-i` 的成功与失败。[时间转换的 290 项对照](yq_dates.py)固定进程时区为 UTC，覆盖负数及小数 Unix 秒、日期、带偏移量的时间、夏令时跳变、指定格式、时区参数和错误。当前时间只断言类型、范围和格式，不记录会变的时间值。

[条件、动态路径和格式转换的 357 项对照](yq_streams.py)包括多值条件、嵌套分支、按计算出的路径更新和删除、`eval` 嵌套时禁用文件及环境变量、`split_doc` 的文档编号与原地写回、稀疏列表的 `pivot`、带括号的插值，以及 YAML、JSON、URL、Shell 单词和两种 Base64 表示。官方二进制的两轮结果一致。多行输入上的 `eval` 会重复计算整组输入，`if` 会为条件返回的每个布尔结果分别选择分支。无结果的条件按假处理。

[新增 217 项](yq_cases.py)检查源位置、父节点、路径删除与多文档结果。YAML 行列从 1 开始，标签、锚点、块标量和空值按其标记定位，JSON 输入及生成值的位置为零。数组在普通管道里逐项构造，`eval-all` 对根文档按输入顺序合并构造。`delpaths` 依次处理给定的路径，前一步删除会改变后一步的下标。对已有列表删除超出末尾的非负下标时，固定版可在末尾补 `null`，本项目限制单个下标和多路径累计增长。

另有 168 项对照锚点、别名和合并键，另 150 项检查锚点文档的原地编辑、行内集合、空值、别名键、创建属性和替换引用。后者含 86 项原地写回，覆盖同名模板、多文档、嵌套列表、保留注释以及按两种合并顺序转 JSON。默认模式下，读取合并列表和展开整张映射的顺序可能不同。按规范合并时，显式字段优先，多个来源中靠前的映射优先。两种模式都分别检查原文、字段查询、修改与删除、选中部分模板后展开和 JSON 输出。

另有 332 项检查递归合并和负下标、数组追加与按下标合并、仅更新已有键或仅补新键、显式标签的读写和带标签的锚点。其中 25 项检查原地编辑。

[数值运算的 1,029 项对照](yq_numbers.py)包括不同进制、带前导零的十进制、负数、浮点与指数、字段名中的斜杠、空值和缺失字段、字符串重复、运算顺序、比较及 JSON 输出。其中 13 项检查编辑后的文件和权限。以负数开头的表达式通过 `--expression` 传入，避免短选项解析干扰运算结果。

另有 [425 项精度和数值转换检查](yq_numbers.py)，包括十进制舍入、指数、负零、超出有符号整数范围的字符串、YAML 特有的小数写法转 JSON 和 6 次原地写回。[724 项列表与映射对照](yq_collections.py)检查多键排序、按首次出现顺序分组、去重、空值、别名和行内集合样式。

`yq` 有 4,933 项完全一致，另 25 项在 [YQ_DEVIATIONS](yq_cases.py) 中逐项固定候选的完整输出。两次官方回放始终使用 `expected.json` 的原始结果，只有数值替换和合并键警告中的时间戳统一为 `<time>`。

- 固定版将带自定义标签的 `false` 和 `"false"` 都转为 JSON 的 `true`。Oxidepath 在这 2 项中输出 `false`。
- 读、格式化或编辑带显式标签的块状映射时，固定版丢弃标签后的行注释。Oxidepath 在这 3 项中保留原注释。
- 用 `*n`、`*dn` 或 `*+n` 向列表补充映射中的新下标时，固定版把键 `'1'` 追加到列表。Oxidepath 在这 3 项中追加该键对应的值。
- `with(.nodes[]; .copy = parent)` 把父节点写入子字段。固定版会把尚未写完的字段以及前一项的副本再次复制进去，产生带 `!!null` 的嵌套数组。Oxidepath 对每一项使用修改前的父节点快照。
- 对块状映射和列表设置行注释或尾注释时，固定版会丢失行注释或将尾注释放在下一个键后。Oxidepath 在目标键同行或目标值下方保留注释，共 4 项。
- 对 `one`、含二进制前缀的字符串或超出浮点范围的值执行 `tonumber` 时，两边都报错。固定版在错误消息中包含原始值和路径，Oxidepath 只报告无法转换为数字，共 9 项。
- 当 `sort_by(.n[])` 遍历显式空值时，固定版会把原字段的 `null` 和 `~` 改为 `[]`。Oxidepath 保留原字段的空值，避免在按键排序时改变配置类型。
- `123 | envsubst` 两边都按类型错误退出。固定版额外打印输入值，Oxidepath 仅报告类型和修改提示。
- `"${OUTER:-${INNER}}" | envsubst` 在外层变量未设置时，固定版只输出 `}`。Oxidepath 保留字面量 `${INNER}`，不递归展开。

[CI](../.github/workflows/ci.yml) 按分片记录两种架构上的行为，再由 [Compat](../.github/workflows/compat.yml) 比较。固定版、用例或夹具有改动时，CI 同时记录两轮固定版，核对通过后不再重复，直到这些文件再次变化。

HTTP/3 观察脚本自身并发建立 12 条回环连接，分别预留 80 和 120 毫秒等待初始设置和连接关闭。同分片的其他工作进程结束后单独运行该脚本，避免并发负载使记录中缺少初始设置或多出空回复。首次差异、独立重跑和完整流状态的判定与其余脚本相同。

WireGuard 的会话确认和多对端保留字节两组也安排在同分片其他工作进程结束后依次执行。固定版在并发回放时偶尔会把相同的回包分到不同会话，或在启动时多记录一组保留字节。仍对候选和安排的每轮固定版逐项检查，不合并会话或忽略多出的观测。

复用测试需要区分已收到 EOF 和代理已归还底层连接。AnyTLS 拨号链和 Snell 的串行请求在控制器中等前一条流消失后再发，仍按中继实收的连接数判断复用。JLS 用独立的目标端口查当前流的元数据。DNS 过期缓存测试让上游暂缓回复第一次刷新，并发接收其他查询，在阻塞期间和刷新完成后分别统计实际请求数。

控制器路由标记和入站 TCP 选项用例使用 `unshare -rn` 创建临时网络命名空间，需要系统支持用户和网络命名空间及 iproute2。入站 TCP 选项用例还需要 Linux MPTCP 和 `pidfd_getfd`，用于读取测试进程的实际监听选项和验证内核回退。

`python3 compat/run.py --inbound-patch-only --candidate target/debug/oxidepath` 对照 PATCH、强制 PUT 与 SIGHUP 下的默认 HTTP、SOCKS 和混合端口。用例同时检查控制器报告、实际 TCP/UDP 绑定、既有连接、交换端口、重复提交、占用解除后的恢复、普通 PUT 保留设置和访问控制变化。混合端口的 UDP 绑定失败后仍报告端口，SOCKS 相同情况下报告零。信号重载时，先通过独立命名监听器确认已恢复转发，再核对端口。

`python3 compat/run.py --named-switch-only --candidate target/debug/oxidepath` 检查普通和强制 PUT、SIGHUP 下命名 HTTP 与默认混合端口的互换、同端口改名和协议切换、既有隧道、重复提交、启动冲突及失败后的配置。替换失败后，直接恢复原配置可能仍未监听，变更同名监听器的 `proxy` 可触发重新绑定。重复名称等配置错误返回 400，原监听仍可用。

该命令另行检查两处删除行为。固定版在多端口 HTTP 只绑定前几个端口或命名混合端口只绑定 TCP 时，删除配置后仍能通过残留端口建立新隧道。Oxidepath 会关闭这些端口，避免已撤销的代理继续接受连接。这两项差异独立验证，不计入一致项。

`python3 compat/run.py --reload-window-only --candidate target/debug/oxidepath` 在回环源站收到规则订阅请求后暂缓响应，分别对普通和强制 PUT 并发提交 PATCH 或另一次 PUT。用例在下载期间、第二次提交后和下载完成后检查配置、规则、TCP/UDP 端口、HTTP CONNECT 和 SOCKS5 握手及实际回显，另测既有 TCP 隧道、新旧 UDP 会话和转发恢复。测试用半秒观察第二个请求能否在订阅返回前完成。

透明代理使用独立的 Linux 差分：`python3 compat/transparent_cases.py --candidate target/debug/oxidepath`。它需要 `unshare -rn`、`ip`、`nft`、可用的用户和网络命名空间，以及宿主机加载相应的 TPROXY 和 REDIRECT 模块。测试只修改临时网络命名空间，监听端口避开内核的临时端口范围，固定结果保存在 `transparent_expected.json`。同样可使用 `--reference-archive` 指定已下载的官方压缩包，运行前会校验 SHA-256。

路径 MTU 为 1280 的链路（如 Tailscale）上，固定版的 QUIC 出站与入站无法完成握手：其 quic-go 首个 Initial 包的 UDP 载荷为 1280 字节，加上 IP/UDP 头后超出 MTU 且不允许分片。Oxidepath 平时同样发送 1280 字节，但会先查询到对端的路由，放不下时退回 1200 字节，因此可在这类链路上握手。实机对照中已复现，这项差异不予复刻。

瓶颈在更远处、本机路由看不到时（#3441、#3662），固定版反复重传 1280 字节的数据报，直到握手超时。Oxidepath 的首包和首次重传与固定版大小相同，从第二次超时重传（约 600 毫秒）起降到 1200 字节。握手完成后恢复原大小，持续丢包时由 Quinn 的 MTU 黑洞检测降低。这项行为由 `vendor/quinn-proto` 的单元测试验证，尚无差分用例。ShadowQUIC 的重传长度已与固定版对照，未作改动。

QUIC 出站使用 ECH 时，内层 ClientHello 的填充长度按 ECH 标准的建议计算，与固定版不同。内层经加密，旁观者只能看到外层密文长度。

服务端正常退出时，Oxidepath 给 QUIC 入站留出最多 250 毫秒发送关闭通知。`python3 compat/quic_shutdown_cases.py --observe-reference` 保留客户端、UDP 发送端口及中继地址，分别用 `SIGTERM`、`SIGINT` 和 `POST /restart` 重启固定版服务端。Hysteria2、TUIC v4 和 v5、TrustTunnel HTTP/3 与 ShadowQUIC 的旧流在 1 秒内均未结束，新流和原端口 UDP 的首次回显也分别在 2 秒内超时。改用 `--candidate target/debug/oxidepath` 后，脚本要求固定版客户端和 Oxidepath 客户端都能察觉旧连接结束，并在服务端重新就绪后首次 TCP 和 UDP 回显成功。这项改进单独检查，不写入固定版的预期结果。

给上述命令加上 `--udp-rtt-ms 260` 时，本地中继在两个方向各延迟 130 毫秒。五组连接并行建立，服务端退出前在每个原 TCP 流和 UDP 端口上再次收发，排除上游空闲超时。也可用 `--previous` 指定换装前的二进制。在相同配置和端口上用信号停止旧进程，再启动候选服务端。此时客户端保留固定版或旧版，跳过只会执行原程序的 `/restart`。

```sh
python3 compat/quic_shutdown_cases.py --candidate target/release/oxidepath \
    --previous /path/to/previous --udp-rtt-ms 260
```

[alpha.9 升到 alpha.10 的回环对照](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/quic-shutdown.json)分别加了 130、260 和 400 毫秒往返时延。两种客户端、两种信号、五种协议共 60 组都能结束旧流，并且重启后首次 TCP 和 UDP 回显都成功。仅模拟固定时延，不代表丢包或断网后的恢复时间。

`python3 compat/shadowsocks_udp_mtu_cases.py --candidate target/debug/oxidepath` 在 Linux 临时网络命名空间中连接 MTU 为 9000 和 1500 的两段链路。Shadowsocks 和 Shadowsocks 2022 各测三种场景，直连和经 SOCKS5 前级时的路径 MTU 更新，以及直连封装后的 UDP 长度超限。脚本在同一条关联上暂缓三个小包的回显，等大包和后续请求处理完再释放，核对内容及源端口是否保持不变。单独观测固定版可用 `--observe`。

控制器连接用例（`compat/connection_cases.py`）同时建立 64 条独立 UDP 会话。收到 `DELETE /connections` 的 204 后，源站立刻向所有旧端口回包。核对客户端没有收到这些数据、全局下载量不再增加、连接列表为空。

以下输出按设计使用各自的程序名，用例比较前统一换成中性记号：iptables 链前缀（固定版 `mihomo_`，Oxidepath `oxidepath_`，记为 `core_`），内部连接的进程名（`PROCESS-NAME` 规则与连接元数据，记为 `<core>`），以及退出提示（`Mihomo shutting down` 与 `Oxidepath shutting down`）。TrustTunnel 握手中的应用名、OpenVPN 的客户端标识也使用 `oxidepath`。订阅默认 User-Agent `clash.meta/v1.19.36` 以及 ShadowQUIC 线路上的扩展标识保持固定版原值，以免订阅服务端或对端按名称区别对待。

顶层 `iptables` 使用独立的 Linux 差分：`python3 compat/iptables_cases.py --candidate target/debug/oxidepath`。每个场景在新的 `unshare -rn` 命名空间中运行，需要 `ip`、`iptables`、`iptables-save` 和 `sysctl`。脚本比较去掉计数器的 `iptables-save` 输出、IPv4 策略规则、路由表 `0x2d0` 和 `net.ipv4.ip_forward`，并在 raw 表 OUTPUT 链用计数规则确认代理出站使用的标记。脚本还比较日志中与 iptables 有关的行（`-log` 键），链名同样换成 `core_`。固定版先运行两轮，固定结果保存在 `iptables_expected.json`。

`python3 compat/tun_cases.py --candidate target/debug/oxidepath` 在隔离的用户和网络命名空间中比较 Linux TUN，需要 `unshare -rn`、`nsenter`、`ip`、`nft`、`iptables`、`dummy`、`veth`、`tun` 和 nftables NAT、连接跟踪模块，以及可读写的 `/dev/net/tun`。默认比较四个 `stack` 配置的 158 项场景、357 项路由及重定向场景（含静态网段与动态规则集组合、规则集刷新、单地址前缀和网段末地址的网关选择、没有 nftables 时的 iptables 规则、`dns-mode`、仅有 IPv4 映射地址及停用网卡保留 IPv6 地址时的系统探测）、35 项命名 `type: tun` 监听器场景、33 项 `PATCH /configs` 动态启停场景和 356 项 DNS 劫持及大报文场景，共 939 项。首次 IPv4 和 IPv6 PTR 查询各等待最多 7 秒，以免延迟的上游记录归入下一项。固定版在 GitHub 的 ARM 主机上偶尔有一次反查未送达上游并返回 SERVFAIL，因此报文场景的固定版最多观测 5 轮，须有两轮与固化结果一致。候选首轮有差异时再运行一轮，只用第二轮结果复核首轮有差异的项。自动路由场景之后另对候选程序运行接管恢复检查，在普通、`auto-redirect` 加 `strict-route`、规则集标记三种配置下，依次清空策略规则、把 TUN 网卡 down 再 up、执行 `nft flush ruleset`，确认几秒内复原，并在恢复后用真实连接验证流量再次经过 TUN。另单独删除同一优先级下的 IPv4 源端口区间和 IPv6 目标端口规则，复核恢复后的选择器、TCP 与 UDP 实际路径及退出清理。固定版没有这项行为，因此不参与这批自动恢复断言。可用 `--stack` 选定一个配置，自动路由、重定向、命名监听器、动态启停和 DNS 劫持报文场景随 `gvisor` 运行，默认设备名和 TUN 启动日志的 6 项场景也随 `gvisor` 运行。固定结果保存在 `tun_expected.json`，可用 `--reference-archive` 指定已下载的官方压缩包。

在隔离网络里只删除 IPv4 同优先级的三条规则中匹配 `from 0.0.0.0/32 iif lo` 的一条，即使配置 `MATCH,REJECT`，固定版也会允许本机新连接直连。恢复检查覆盖单条和整组丢失、IPv4 和 IPv6 主路由表的规则顺序、标记模式的后备规则，以及同优先级被其他程序占用和释放。退出时额外检查带 `ipproto tcp` 的外来规则，避免按较宽条件误删。运行中的恢复存在短暂窗口，不能保证从规则丢失到恢复期间始终阻断直连。

Linux TUN 的系统 DNS 接管另由 `tun_system_dns_cases.py` 在隔离环境中检查。脚本用临时 `resolvectl` 记录参数，分别测试顶层 TUN、禁用接管和命名 TUN，以及解析器启用、重载、关闭、重新启用。固定版在没有内置解析器时也会把系统 DNS 指向 TUN，导致系统查询收到 `SERVFAIL`。Oxidepath 此时保留原有的系统 DNS 设置，命名 TUN 退出时也会显式执行 `revert`。直接交给 TUN 的 DNS 请求仍保留固定版的报文行为。

`python3 -B compat/dns_scope_cases.py --candidate target/debug/oxidepath --reference-archive 官方压缩包路径` 使用独立 Linux 网络中的虚拟网卡 `wan0` 在 `fe80::53` 提供 UDP、TCP 解析，覆盖 [上游 #1921](https://github.com/MetaCubeX/mihomo/issues/1921) 涉及的链路本地地址。30 项检查包括 URL 中的 `%25` 转义、网卡名和编号、UDP 截断改用 TCP、`#RULES`、`#DIRECT`、命名直连和选择组保留网卡，以及直接或经选择组拒绝时不发查询。固定版将不存在的网卡名 `2x` 当作编号 2，oxidepath 只把纯数字当作编号，找不到完整网卡名时返回 SERVFAIL。这是 Linux 隔离环境的观测，未在 Android 真机复验。

在安装了 `systemd-resolved`、`dbus-daemon`、`resolvectl` 和 `busctl` 的 Linux 上，可另运行 `python3 -B compat/tun_resolved_smoke.py --candidate target/debug/oxidepath --reference-archive 官方压缩包路径`。脚本隔离用户、进程、挂载和网络命名空间，启动私有服务和两台测试 DNS，分别检查 `system`、`system://`、`dhcp://system`，每种写法 15 项。仅 TUN 接管根域时，固定版把普通查询交回本机存根，每组有 4 项超时。候选程序要求全部得到预期回答，并检查企业域名、动态添加的路由域和另一网卡的 `~.` 只到达指定上游。显式的 `~.` 即使搭配 `DefaultRoute=no` 也必须生效。CI 在 Linux 两种架构各自的第 4 个分片里对候选运行该专项，不计入主对照数量。

端口筛选的 54 项对照覆盖顶层和命名 TUN、本机与转发的 IPv4/IPv6 TCP/UDP、单值、闭区间及边界外端口、进制前缀、与接口及 UID 规则组合、重载与清理。通过 `ip route get` 检查选路，用隔离网段回显服务返回的源地址核对实际路径。运行中只修改顶层端口列表时，固定版与 oxidepath 都保留原列表，重建设备后才应用新配置。端口区间的两端按无符号 32 位整数解析，再取低 16 位。自动路由下拒绝内核不接受的 0、65535 和倒序区间。若旧内核忽略端口选择器，oxidepath 撤回这批规则，避免所有流量绕过 TUN。

ICMP 与 UDP 超时的 50 项对照覆盖四种协议栈、命名监听器、本机和局域网转发、IPv4/IPv6 的可达与不可达目标、TUN 自身网段、未分配的 fake-IP、`disable-icmp-forwarding` 和不同长度的 Echo 数据。使用隔离网络命名空间中的 ping 套接字核对标识、序号和回显正文。即使把 `udp-timeout` 设为 1 秒，空闲 2 秒后固定版仍复用同一条出站 UDP 会话。这里只核实短时间行为。oxidepath 按单次 Echo 等待上限处理 `icmp-timeout`，没有复用固定版的底层 ICMP 映射。

在命名 TUN 开启自动路由时，固定版收到 SIGTERM 后仍留有 IPv4 和 IPv6 策略规则。下一次手动 TUN 复用表 2022 时，未绑定出口的流量也可能被这些规则送进 TUN。共享的 ICMP 场景结束前会先用控制器移除该监听器，检查路由表和规则优先级复原。另对 oxidepath 单独验证直接退出后两种地址族的路由、策略规则和 nftables 表都回到启动前的状态。

`loopback-address` 的 64 项对照覆盖四种协议栈、命名监听器、单栈与双栈地址列表、自动重定向、规则集标记、iptables 回退、PATCH 和完整重载。分别在本机和转发客户端启动 TCP 监听器，核对地址、源端口、半关闭后的应答及 UDP 不受影响。只改回环地址列表时，顶层 TUN 继续使用已生效的旧列表。

外部 TUN 描述符的 29 项对照使用宿主预设的地址、MTU 和独立路由表，分别验证自动路由开关和命名监听器的 IPv4/IPv6 TCP/UDP 转发、非阻塞状态、设备名、控制器回显和退出清理。固定版停用设备时会关闭收到的描述符。oxidepath 校验并复制描述符，保留宿主原件，另测停用后再次启用的四种转发路径。

Linux 手动路由的 35 项对照覆盖默认配置、网段筛选、单地址前缀、纯 IPv4 和命名监听器。关闭 `auto-route` 后，带 IPv6 地址的 TUN 仍会安装 IPv6 路由和仅匹配该出口网卡的策略规则。规则排在已有最小正优先级之前，不使用自动路由的优先级区间。用例核对普通查询、指定出口时的路由选择、停用清理和相邻规则的保留。由宿主传入文件描述符时，路由仍交给宿主管理。另外两项单独检查退出清理。命名监听器直接退出或新规则与内核本地表同为优先级 0 时，固定版可能留下出口规则。oxidepath 核对出口和其余条件，仅移除自己的规则。

| 范围 | 开发版已验证的行为 | 待补齐 |
| --- | --- | --- |
| 全局连接与测速选项 | `tcp-concurrent` 并发拨号，可通过 `PATCH /configs` 切换。双栈测试覆盖默认地址族并发及偏好地址族卡住时的约 300 毫秒回退。代理节点解析使用静态 `hosts`。Linux TCP 入站和出站保活、默认出口网卡及路由标记的回环例外、控制器回显及 PATCH 生效范围。Linux mixed、命名 HTTP、DNS 和端口转发监听的 `inbound-tfo`、`inbound-mptcp`、内核禁用回退及重载后的套接字选项。`unified-delay` 在同一 HTTP/1.1 连接发送第二次 HEAD，连接关闭时沿用首次结果。第二次请求一直没有应答时，固定版报告超时，把可用节点记为失效（#3612），Oxidepath 沿用首次结果，总时限不变。`experimental.dialer-ip4p-convert` 对直连 IP4P 字面量、DNS AAAA 结果和 HTTP 代理节点地址的转换及关闭时不转换，`experimental` 其余字段的配置校验。`tls.custom-certifactes` 的有效与无效条目校验，自定义 CA 用于 DoH、DoT 与 HTTPS 规则集下载，重载移除后立即撤销信任。直连测速覆盖 HTTPS 证书信任与名称校验、状态码不符、TLS 或明文连接中断和重定向。 | 双栈拨号的更多失败顺序、保活包间隔及其他入站、非回环网卡绑定与路由标记组合、其他平台的套接字选项、测速经代理节点的 HTTPS 与更多连接异常 |
| 命名直连出站 | `type: direct` 经选择组转发 TCP 和 UDP。覆盖 IPv4/IPv6 地址族限制、Linux 节点级 TCP Fast Open、MPTCP 和内核回退、非回环套接字的出接口与路由标记、控制器回显、经命名直连的 TCP/UDP DNS 上游，内置和命名直连拨号失败后的重试与不重试的解析错误。 | 多地址偏好与并发拨号组合、macOS 和 iOS 上 UDP 出站端口与客户端源端口冲突时的重绑、跨平台选项及更多拨号链组合 |
| 命名 DNS 和拒绝出站 | `type: dns` 和 `type: reject` 可经选择组应用。覆盖 TCP DNS 帧、UDP 应答源、DNS 禁用时的 `SERVFAIL`、拒绝后关闭 TCP、丢弃 UDP，以及控制器字段。既有 DNS 出站 TCP 连接和 UDP 会话在更换上游、禁用、重新启用、恢复配置后与新连接逐一对照，核对两个上游实际收到的查询。另测大批同名记录的压缩与截断、TCP 查询上限、连续分帧和报文内容。 | 混合所有者名称的大型应答和更多错误恢复边界 |
| HTTP CONNECT 和 SOCKS5 节点拨号 | 节点地址族、Linux TCP Fast Open、MPTCP 和禁用时回退、出口网卡与路由标记。覆盖内联订阅、SOCKS5 UDP 中继，以及 `dialer-proxy` 使用内置或命名直连时的套接字选项。 | 多地址并发及更多拨号链和平台组合 |
| Trojan 和 AnyTLS 节点拨号 | Linux 节点级 TCP Fast Open、MPTCP、网卡和路由标记，覆盖 Trojan 的原生 TLS、WebSocket、gRPC、两种协议的 UDP 承载，以及通过内置直连拨号时的选项继承，端口拒绝连接和握手中被关闭时的拨号重试。 | 其他传输、平台及更多拨号链组合 |
| VMess 和 VLESS 节点拨号 | Linux 节点级 TCP Fast Open、MPTCP、网卡和路由标记，覆盖原生 TLS、WebSocket、gRPC、VLESS XHTTP HTTP/1.1、HTTP/2 和 HTTP/3、UDP 承载及内置直连拨号，HTTP/3 验证实际 QUIC 套接字的网卡与标记，端口拒绝连接和握手中被关闭时的拨号重试。 | 其他平台及更多拨号链组合 |
| Snell 节点拨号 | Linux 节点级 TCP Fast Open、MPTCP、网卡和路由标记，覆盖 v3 的 TCP 与 UDP 承载，以及通过内置直连拨号时沿用全局路由标记。 | 混淆与 ShadowTLS 组合、其他版本、平台及更多拨号链组合 |
| Hysteria、Hysteria2、TUIC 和 WireGuard 节点拨号 | Linux 节点级网卡和路由标记作用于外层 UDP 套接字，控制器对这些节点的 `tfo` 与 `mptcp` 始终显示 `false`。通过内置直连拨号时沿用全局路由标记。 | 跳端口、Realm、WireGuard 多节点刷新及其他平台 |
| 流量域名探测 | `sniffer` 对 HTTP/1、HTTP/2 与 TLS TCP 流量提取域名，可为域名规则提供匹配依据或改写目标。覆盖默认与自定义端口、旧字段、源与目标地址和域名过滤、规则订阅、`PATCH /configs` 和 `sniffHost` 元数据，另覆盖 VMess、VLESS、Trojan 与 Shadowsocks 命名 TCP 入站。QUIC UDP 用例覆盖 Initial 数据报乱序、合并、目标改写与以原目标地址回包。TCP 探测按目标 IP 和端口统计连续失败，超过 5 次后跳过探测，成功后清零，未发数据计为失败，`force-domain` 不受影响，失败表只保留最近 128 个目标，失败计数的 10 分钟期限从最近一次失败重新计算、跳过探测不延长期限。未知嗅探器名称、域名与地址列表中的无效域名、CIDR（按 Go `netip.ParsePrefix` 报错）和规则集引用按固定版次序报告配置错误。`debug` 级日志覆盖 TCP 与 QUIC 的改写目标、域名被 `skip-domain` 跳过、全部探测失败以及客户端未发数据就关闭时的 `EOF`，源与目标按 Go 的地址写法显示。报文判定与读取错误文案另由独立用例逐项比较。 [Linux TUN 对照](tun_sniff_cases.py)在 gvisor、system、mixed 和 mips 下各核对 58 项，覆盖 HTTP/1.1、HTTP/2、TLS、跨报文 QUIC、纯 IP、fake-IP 和 redir-host，检查原始载荷、实际源站、回复地址和控制器记录。另在短 TTL 到期和强制重载后用新 TCP 与 UDP 流验证域名规则，四种栈各计 4 项，已包含在 58 项内。 | 正在探测时切换配置或更新同地址映射的竞争时序 |
| 流量复用 | `smux` 支持 `h2mux`、`smux` v1 与 `yamux`。Shadowsocks 双向差分覆盖 TCP、带地址的 UDP、IPv6、空数据报、连接上限和流数限制、填充、`only-tcp`、半关闭和控制器字段。VMess、VLESS、Trojan、AnyTLS、TrustTunnel、Hysteria2、TUIC v5 和 ShadowQUIC 双向验证三种复用协议在启用和关闭填充时的 TCP 与 UDP。监听器要求填充时，AnyTLS 和 TrustTunnel 仍接受无填充连接，另外六种拒绝。Sudoku 双向覆盖三种复用协议、WebSocket 上的填充、HTTP 流式与轮询传输以及与 KIP 复用叠加。 TCP Brutal 覆盖速率协商、禁用和缺少内核模块时的错误响应，以及三种复用协议的 TCP 拒绝重试。 | 已加载 tcp-brutal 模块的限速与拥塞窗口、嵌套传输错误详情、UDP 协商重试、统计细节、其他底层协议以及高负载和重连边界 |
| 出站拨号链 | HTTP CONNECT 和 SOCKS5 的多级 `dialer-proxy`，覆盖选择组切换、TLS SOCKS5、节点引用校验和控制器回显。Shadowsocks 的 TCP 与 UoT 覆盖传统 AEAD 和 AEAD-2022 的无插件及 HTTP/TLS simple-obfs，还覆盖 ShadowTLS v1–v3 和 `v2ray-plugin` 的 WebSocket mux、WSS、HTTP Upgrade Fast Open。SOCKS5 的 UDP 中继可经 SOCKS5、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Snell、Mieru、Hysteria2、TUIC 和 TrustTunnel 出站，覆盖多级拨号、空数据报、回环 IPv4/IPv6 和前一跳拒绝 UDP。Shadowsocks 经 SOCKS5 转发原生 UDP，覆盖传统 AEAD、AEAD-2022 AES-GCM 和 ChaCha8-Poly1305 的 IPv6 与空数据报。Trojan 的 TCP 与 UDP 覆盖 TLS、带 Chrome 指纹的 WSS 和 gRPC，并核对 gRPC 共用拨号连接。AnyTLS 覆盖普通 TLS 与 Chrome 指纹的 TCP/UoT，以及前一条流结束后的会话复用和 `disable-reuse`。Snell 覆盖 v2 与 HTTP 混淆 v4 的半关闭和 TCP 连接复用，以及 v4/v6 UDP。VMess 与 VLESS 覆盖明文 TCP、带 Chrome 指纹的 WSS 和 gRPC 的 TCP/UDP 转发，并核对 gRPC 共用拨号连接。HTTP 和 TLS HTTP/2 传输覆盖 TCP 和 UDP。VLESS 原生 HTTP/2 的 UDP 回包另行检查。VLESS Vision 经 HTTP CONNECT 转发普通 TCP、可切换直传的内层 TLS 1.3 和 UDP。VLESS XHTTP 覆盖 HTTP/1.1 和 HTTP/2 经 CONNECT、HTTP/3 经 SOCKS5、Shadowsocks UoT v2、VLESS Vision、Trojan、AnyTLS、Hysteria2 或 TUIC、分离下载及带复用的连接。Hysteria2、TUIC、ShadowQUIC 和 TrustTunnel HTTP/3 经 SOCKS5、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria2 或 TUIC 转发 QUIC 流量，覆盖 Hysteria2 的 Salamander 和 Gecko、TUIC v4 与 v5 的原生数据报、QUIC 单向流和 UoT。TCP 与 SOCKS5 UDP 的内部连接独立计数，关闭内层连接会结束对应会话。支持内联和文件订阅的节点级及订阅级拨号选项和覆写。 | Shadowsocks 多插件和 UDP 拨号组合、Hysteria2 跳端口与更多 UDP 拨号组合、其他协议经拨号代理建连、直接拨号链与其他统计边界 |
| AnyTLS 出站 | 必填字段与空值、数字转换、端口回绕、设置帧长度边界、TLS 证书和密码认证、TCP IPv4/IPv6/域名、UoT v2 的 UDP 多目标和空载荷、会话复用与 `disable-reuse`、空闲检查周期、最小保留数与重载前后的复用、v2 心跳与开流确认超时、握手错误、拒绝反向开流、服务端下发填充方案、Chrome（含 `chrome120`、`chrome_psk_shuffle`、`chrome_pq`）、Firefox、Safari、iOS、Android、Edge、360、QQ、`random` 及 `randomized` 客户端指纹（及弃用 PSK 指纹配置检查）、ECH 内联或 DNS HTTPS 记录、Chrome 和 Firefox 指纹与 ECH 的转发、ShadowTLS v1–v3 的 TCP 和 UDP 转发、ShadowTLS v2/v3 与 Chrome 和 Firefox 指纹组合、v3 的握手重试线缆和连接结果、控制器列表 | 服务端选中 RSA 密钥交换或 AES-256-CBC-SHA384 套件、v3 握手重试的更多指纹和线缆细节、ECH 外层扩展排列和完整线缆差分、ECH 重试及更多握手和 DNS 边界、空闲回收与开流竞争、重载后旧连接实际释放时机 |
| Naive 出入站 | `compat/run.py --naive-only` 对照明文 HTTP、HTTPS 和 QUIC，分别用固定版作客户端与服务端。覆盖 IPv4、IPv6、域名、并发、UoT v1/v2、8 KiB 数据报、入站规则与身份、证书名称及密码错误。独立的 HTTP/1.1 服务核对 TLS 回落、Basic 认证、附加头和填充协商。入站还检查认证头重复、错误目标、预连接和前八帧边界。 | 未逐字节复现 Chromium 客户端的 TLS、HTTP/2 和 QUIC 指纹，默认根证书集也有区别。 |
| TrustTunnel 出站 | HTTP/2 与 HTTP/3 上的 `CONNECT`，Basic 认证与密码、证书名称错误时拒绝，TCP 域名、IPv4/IPv6，UDP 经 `_udp2` 流的 IPv4/IPv6、空数据报、同一会话与客户端隔离，半关闭时关闭整条隧道，`alpn`、`quic` 与 `udp` 配置校验，HTTP/3 的 `congestion-controller`、`cwnd` 与 `bbr-profile` 首轮窗口，HTTP/2 经 HTTP CONNECT、HTTP/3 经支持 UDP 的 SOCKS5 拨号代理，以及控制器字段。记录夹具核对 HTTP/2 与 HTTP/3 请求的权威名、User-Agent、`accept-encoding` 与认证头，以及 `health-check` 空闲 7 秒后在同一连接发送的 `_check` | 帧切分细节、ICMP、连接池扩展时序、ECH 与浏览器指纹 |
| SSH 出站 | `type: ssh` 共用一条 SSH 连接、为每条 TCP 打开 `direct-tcpip` 通道，域名与 IPv4/IPv6 目标、半关闭和并行连接；随机 `SSH-2.0-OpenSSH_7.x`/`8.x` 客户端标识；内联与配置目录内文件私钥，Ed25519、`ssh-mldsa44-ed25519` 复合密钥、PEM RSA、ECDSA、PKCS#8 RSA 与带口令私钥，免认证、密码、公钥、两种顺序的两步认证、拒绝公钥后按服务端列表继续，未授权私钥和仅密码被拒时连接失败；`host-key` 匹配与不匹配、默认优先 RSA 主机密钥、`host-key-algorithms`；无效私钥、缺失私钥文件、口令错误和无效 `host-key` 时配置检查失败，未配置认证时通过；UDP 不支持时按规则回落，以及控制器字段；`dialer-proxy` 经选择组使用 HTTP CONNECT 或 SOCKS5，检查共享连接、控制器链路及流量计数，分别由本机和前置代理关闭传输后重新连接 | 系统账号与 PAM 认证、故障瞬间的在途请求与重连时序、键盘交互认证、独立 ML-DSA-44/65/87 和复合证书 |
| Sudoku v2 出入站 | 出站配置 `server-key`，入站配置服务端私钥与多用户 `users`。以 `udp-mode` 切换 TCP 复用、TCP 与 QUIC 并用或全 QUIC。支持 `conns`、两种表布局、填充、按用户路由与 `httpmask`，流式 HTTP 后端可放在 HTTPS 反向代理后。[v2 对照](sudoku_v2_cases.py)覆盖双向 TCP、UDP、IPv6、多用户、半关闭、认证失败与回退。TLS 在前端终止，HTTP/3 前端配合仅监听 TCP 的 HTTP 后端。与固定版一致，部分有误的入站参数可以通过配置检查，启动时仍可能无法监听。 | 多层反向代理、网络切换后的重连、长时间空闲及拥塞下的多流公平性 |
| Sudoku v1 出站 | `type: sudoku` 的 PSK 与 Ed25519 分割私钥，`chacha20-poly1305`、`aes-128-gcm` 与 `none` 记录层，`prefer_entropy`、`prefer_ascii`、上下行不同的 `table-type`、`custom-table` 与 `custom-tables` 轮换（单元测试核对与 mihomo 逐字节一致的混淆表），纯 Sudoku 与 packed 下行、填充比例、legacy HTTP 伪装头与 `path-root`；TCP 域名与 IPv4/IPv6、半关闭，UoT 的 IPv4/IPv6、空数据报、同一会话与客户端隔离；密钥、记录层、伪装头、下行模式或表不一致时拒绝；线缆观测核对伪装头与 ASCII 方向的可打印字节；各项配置校验与控制器字段；`multiplex: "on"`、扁平别名与嵌套配置、TCP 并发复用、UoT 独立连接、HTTP 与 SOCKS5 前置代理、断开共享连接后主动重建；WS 连接、路径和 Host 覆盖、提前握手、UoT、复用、多表、分割密钥、WSS 信任链及 SNI；`stream`、`poll`、`auto` 的提前握手、自动回退、HTTPS、拨号链、复用、半关闭、分批上传与重传；通用 sing-mux 与 KIP 复用叠加 | HTTP 预连接与连接池时序、长时间空闲与多次退避、32 MiB 换钥时序 |
| Mieru 出站 | `type: mieru` 的 TCP 与 UDP 传输，`port` 或 `port-range`，`multiplexing` 各级别下的底层连接复用，`handshake-mode` 的 `HANDSHAKE_STANDARD` 与 `HANDSHAKE_NO_WAIT`，`traffic-pattern` 的随机 nonce、固定 nonce、低熵编码、填充与 UDP nonce 选项；TCP 域名与 IPv4/IPv6，UDP 关联的同一会话、空数据报与关闭复用时的隔离；密码或用户名错误时拒绝；线缆观测核对可打印 nonce 前缀、固定 nonce 与用户提示；配置校验与控制器字段；TCP 经 HTTP 或 SOCKS5、UDP 经一至两层 SOCKS5 拨号，逐跳核对目标端口，删除 UDP 内层连接后重新拨号 | 其他 UDP 前置协议、未显式给出种子时的隐式模式与 mihomo 逐字节一致、长连接的空闲回收时序 |
| Hysteria v1 出站 | `type: hysteria`，QUIC 二进制协商，普通 UDP、XPlus 和 WeChat UDP 封装，`auth-str` 和 Base64 `auth`、TLS 名称验证、TCP IPv4/IPv6/域名、并行流和 Fast Open、UDP IPv6、会话隔离、分片上行和空载荷、普通 UDP 与 XPlus 的本地及服务端端口跳跃、经 IPv4 与 IPv6 的 FakeTCP | 下载分片差分、测速节奏、ECH、经代理的端口跳跃和更多拨号组合 |
| Hysteria2 出站 | QUIC 与 HTTP/3 密码认证、流和连接的初始接收窗口及自动增长上限、低窗口下的双流丢包恢复、`cwnd` 初始拥塞窗口、三档 `bbr-profile` 的配置与转发、`up`/`down` 带宽协商与上行节奏控制、`handshake-timeout` 共享握手和超时重试、IPv4/IPv6 和 TCP 域名、并发流、证书名称与指纹校验、客户端证书、内联和 DNS HTTPS 记录配置的 ECH、Salamander 与 Gecko、端口跳跃、Realm 出站的 HTTP/HTTPS 信令及 IPv4/IPv6 STUN、UDP 多目标与会话隔离、空载荷及双向分片和重组、控制器列表 | 极小 `cwnd` 下的初始发包细节、Realm 经 UDP 拨号代理及实网 NAT 差分、多流争用时的窗口调整、更多重连边界 |
| WireGuard 出站 | IPv4/IPv6 TCP 和 UDP、并行 TCP 和半关闭、静态 `hosts` 目标、空 UDP、双栈 UDP 源端口复用和客户端隔离、预共享密钥、握手确认包与传输计数器、握手队列溢出和集中 UDP 回显、设备级 `workers` 数量和双对端收发、外层双栈源端口共享、SOCKS5 应答前的内层 UDP 计数、控制连接关闭及超过 10 秒离线后持续重拨并保留内层会话、首次拨号失败延迟恢复、`select` 组切换与控制器关闭内层连接重拨、两级 SOCKS5 串联、多对端直连及 SOCKS5 对端漫游与伪造包免疫、单对端 SOCKS5 源地址变更兼容、单对端与多对端的保留字节（Base64 或数组）、多对端最长前缀路由、经 SOCKS5 拨号的内层 TCP/UDP、`remote-dns-resolve` 的 UDP、TCP、DoT、DoQ、HTTP/2 与 HTTP/3 DoH、隧道内 DNS 缓存及外层 SOCKS5 断连重连期间未过期缓存保留与离线刷新失败恢复、按 `ip-version` 和全局 `ipv6` 选择解析地址族与外层对端地址、`refresh-server-ip-interval` 域名对端迁移及已有 TCP/UDP 会话保留、AmneziaWG 旧版固定或范围头、填充、随机杂包、握手模板与 Cookie 应答、AmneziaWG v3 头保护、Cookie 挑战（含头保护、随机尾部、`disable-cookies` 与等长包头）、内容填充、随机尾部、I 模板、定时保活包填充、双栈多对端读取时的 `s4` 采样、握手重试和重协商计时、密钥过期、UDP 开关及配置校验 | 普通 WireGuard 和 AmneziaWG v3 未预热时的首包时序、单对端并行度与高负载调度、头保护模式冷启动时的 `s4` 前缀（Oxidepath 保留完整随机 nonce）、实网 NAT 复杂切换、UDP 分片和更多拨号路径 |
| EasyTier 出站 | 配置检查（必填网络名、监听与对端组合、对端 URI 按 Go `net/url` 校验与 `peer-public-key` 提取、安全模式密钥、`state-dir` 安全路径、弱类型开关与整数）、经官方 easytier-core v2.7.1 对端的 IPv4 TCP 与 UDP（子网代理、覆盖网络地址、主机名与 `.et.net` 后缀名、大小写和末尾点、后缀内未知名称、IPv6 字面目标）、`easytier://` 与 `et://` DNS 的 A、PTR、NXDOMAIN 与其他类型、控制器类型显示、经 `dialer-proxy` 的 UDP 外层套接字（固定版不可用，单独检查） | 监听端口入站、出口节点、安全模式实际握手、实网 NAT 打洞与对端重启后的实例重建 |
| ZeroTier 出站 | 配置检查（网络 ID 与 Go `encoding/hex` 报错、身份私钥与地址工作量证明、MTU 与物理 MTU 范围、`planet` 文件与安全路径、`orbit`、TCP 回退模式与中继地址、主备端口、`ip-stack`、远程跟踪参数、`remote-dns-resolve` 名称服务器、`state-dir` 安全路径）、经官方 zerotier-one 1.16.2 根节点兼控制器的私有网络：IPv4 TCP 与 UDP、控制器下发 DNS 的远程解析与 NXDOMAIN、托管路由外目标与 IPv6 字面目标的拒绝重试、不存在主机的拨号超时、配置身份与自动生成身份（`identity.secret`/`identity.public` 权限与格式）、网络配置缓存文件、未授权与不存在网络的访问拒绝、控制器类型显示、主副端口与占用后的退让、TCP 回退中继的强制与自动模式、与其他成员的直连、自建 moon 的更新与中继、远程跟踪事件、网络规则及标签、能力和归属凭据 | `low-bandwidth` 与 `encrypted-hello` 的线上差异、网桥对端、抄送与转向规则的线上报文、凭据撤销、网络配置推送更新、身份冲突后的轮换与实网 NAT 打洞 |
| Tailscale 节点标签 | `advertise-tags` 的 12 项配置检查覆盖缺前缀、首字符、大小写、连字符、重复和空值。另在独立的 Headscale 上交互登录，核对实际授予的标签以及 `tailscaled.state` 中的原始顺序。 | 授权策略变更与登录后标签撤销 |
| Tailscale 出站 | 配置检查（`state-dir` 安全路径、`accept-routes` 与 `exit-node-allow-lan-access` 的空值、`exit-node` 的 IP、名称与 `auto:` 形式、未知选项）、`tailscale://` 与 `ts://` 名称服务器（缺少节点名的报错、未知节点名在加载时接受）；经官方 headscale 0.29.8 控制面与内嵌 DERP、官方 tailscaled 1.106.4 对端的私有尾网：预授权密钥登录与临时节点、不填密钥时经日志中的链接认证并自动完成登录、IPv4 与 IPv6 对端 TCP、MagicDNS 全名与短名拨号、不存在名称的快速失败、`accept-routes` 子网路由、路由外目标与不存在主机的拨号超时、出口节点的 IP、名称与 `auto:any` 选择、UDP 回显与源地址、MagicDNS 的 A / AAAA / NXDOMAIN 与 TTL、尾网外名称的 SERVFAIL、状态目录文件与权限、`tailscaled.state` 键与偏好、重启后沿用登录、错误密钥与无密钥及控制面不可达时的拨号超时、`tls.custom-certificates` 不作用于控制面、控制器类型显示；经 STUN 与 disco 建立的 UDP 直连、NAT 与有状态防火墙后的打洞、经 `dialer-proxy` 的直连、UDP 中断后转经 DERP 与恢复后重新直连、`auto:` 按归属区域时延选择出口、路由器按目标更换端口时经 NAT-PMP、PCP 或 UPnP 映射直连、两端都无法直连时经尾网节点提供的 UDP 中继互通（由任一端申请）、尾网路由内的 DNS 解析器经尾网查询及 UDP 截断后改用 TCP、已知公共 IP 自动升级 DoH 与失败回退、NextDNS 配置和 Control D、HTTP 对端、HTTP/1.1 与 HTTP/2 POST 的路径、报文和连接复用、第二条连接暂停 TLS 握手时第一条连接仍返回应答并接手下一条查询、[同一上游多条连接同时归还时的并发交接](../docs/benchmark.md#tailscale-加密-dns-的复用和回收)、对端改名后验证新名称并复用原连接、拒绝未知 HTTPS 地址、TLS 1.2、证书名称不符、错误状态与类型。请求的 User-Agent 将双方自己的名称和版本统一记作 `<agent>` | 为其他节点提供 UDP 中继、其他公共解析器的逐项联网验证、Tailscale SSH、Taildrop、Funnel 与网络锁签名 |
| TUIC 出站 | TUIC v4（`token` 认证、`request-timeout`）与 v5（UUID 和密码认证），QUIC/TLS、`ip` 覆盖拨号地址、证书名称校验、流与连接接收窗口、`max-open-streams` QUIC 连接池与复用（含流关闭延迟归还）、`reduce-rtt` 0-RTT 与拒绝回退、服务端重启重连、`cwnd`/`bbr-profile`/`max-datagram-frame-size`、TCP IPv4/IPv6/域名和并发流、UDP `native` 数据报、`quic` 单向流及 UDP over Stream v1/v2、UDP 多目标与会话隔离、空载荷和大数据报、`ech-opts` 内联配置与 DNS HTTPS 记录握手、控制器列表 | 证书和长空闲重连边界 |
| VMess 出站 | AEAD 与老式 `alterId` 认证、UUID 映射，`auto`、`aes-128-gcm`、`chacha20-poly1305`、`aes-128-cfb`、`none`、`zero`，帧填充和长度认证，TCP/TLS、WebSocket/WSS 与 early data、HTTP、HTTP Upgrade Fast Open、原生 HTTP/2 和 gRPC 明文与 TLS，普通 TLS 浏览器指纹及其与 ECH 的组合，ECH 内联配置和 DNS HTTPS 记录，TCP/WebSocket/gRPC 的 ShadowTLS v1–v3（含浏览器指纹），TCP 和 gRPC 的 Reality，固定目标 UDP、packetaddr 和 XUDP 多目标 UDP、按源地址与端口生成的 XUDP 新建帧标识，控制器列表 | Reality 的其他传输与指纹边界、其他传输及 TLS 扩展 |
| Snell 出站 | v1–v6，v6 默认整形、`unshaped` 和 `unsafe-raw`，IPv4、IPv6 和 TCP 域名，v3 起支持 UDP 多目标，非复用连接关闭、v2、v4 及 v6 `reuse` 的半关闭与连接复用，v4 的 HTTP 和 TLS simple-obfs、默认及自定义主机名，v4 和 v6 的 ShadowTLS v1–v3（含浏览器指纹和连接复用），JLS（v4）、控制器列表，v6 `userkey` 作为客户端标识被固定版服务端的 `IN-USER` 识别，超长或用于其他版本时配置检查失败 | v6 `reuse` 与连接池异常和过期边界 |
| `yq` 配置查询与编辑 | [黑盒用例](yq_cases.py)覆盖 YAML、JSON、标准输入、多文档、动态键与切片、条件分支、动态表达式、数值运算、根节点和可写引用、日期与时区转换、拆分文档与行列转置、源行列、父路径、按路径数组删除、筛选、多键排序、去重和分组、带组合标记的递归合并、显式标签、乱序删除、排序去重、正则捕获、编码转换、环境替换、禁用环境与文件操作、原地编辑、样式、常用注释、锚点和别名。另测 `with`、`setpath`、键的递归遍历与改名、极值、文档头和 Markdown 前置配置。用法见[查询与修改配置](../docs/usage.md#查询与修改配置)。 | 尚未覆盖全部表达式、日期布局、编码和复杂 YAML 样式。命名时区使用 `jiff-tzdb` 1.0.0 内置的 IANA 2026f 规则，固定版使用的系统时区库版本不同时，少数地区的偏移可能不同。`-i` 只允许将含显式标签的输入写回 YAML。回读时发现标签不符、别名丢失或别名改指向同名模板会拒绝写回。只读时未知的 `-f` 模式与固定版一样提取头部，写回时会报错，避免因拼写错误删除正文。帮助与版本标识使用本程序的信息。 |
| CLI 和 YAML | `-t` 检查配置，`-d` 和 `-f` 支持双短横线及等号写法，覆盖 `CLASH_HOME_DIR` 和 `CLASH_CONFIG_FILE`，空值恢复默认路径，支持相对文件及标准输入，`-config` 和 `CLASH_CONFIG_STRING` 读取标准 Base64 YAML 及优先级，`-ext-ctl` 和 `-secret` 覆盖启动时的控制器地址和认证密钥，Go `flag` 的解析停止点、帮助与错误退出码，`-post-up`/`-post-down` 及对应环境变量的执行时机、失败退出与检查模式，`generate` 各子命令的输出格式、种子与私钥推导和错误退出，`age` 子命令与 `-age-secret-key`、`CLASH_AGE_SECRET_KEY` 及订阅 `age-secret-key` 解密，缺省配置的创建和权限、空文件校验、空标准输入的回退、无效 YAML、无效模式及未知规则目标，顶层与各嵌套段（DNS、TUN、代理组、订阅、规则集、监听器与用户、各类传输选项）中的未知键，节点、命名监听器、代理组、代理与规则订阅按 mihomo 结构解码器读取：键名大小写与下划线写法、数字字符串和进制前缀、数字转字符串、null 与列表中的 null、缺少必填字段时报错，按 go-yaml v3 规则读取 YAML：类型化布尔字段的 `yes`/`on`/`y` 写法、无类型位置只认 `true`/`false` 的大小写形式、整数进制前缀与前导零八进制、整数字段截断浮点数、引号数字不能写给整数、字符串字段保留原文、日期解析为时间戳、null 保持默认值、重复键报错、合并键不覆盖显式键、只读第一个文档、拒绝 `%YAML 1.2` 指令、BOM 与 CRLF，以及模式与日志级别等枚举不区分大小写，`-t` 的结论行（文件的清理后绝对路径、标准输入与 `-config` 的 `config.yaml`）与 `level=error` 日志，规则与子规则的序号、原文及目标检查、代理组成员与订阅缺失、空代理组、重名节点与监听器、模式与日志级别枚举、YAML 整数字段、DNS 上游序号与方案、结构解码器的未设置字段、类型不符、整数解析与列表映射错误，以及 Snell 入站校验的错误文案 | `-v` 与 `-h` 的输出文本（显示本项目的名称、版本与自有子命令）、YAML 解析器层面的语法错误文案与嵌套超过 512 层的文档（固定版上限为 10000 层）、YAML 列表与结构字段的 Go 类型名、多个相互独立的代理组出错时的序号（固定版按随机的拓扑顺序编号）、更多代理组与代理订阅配置、各系统路径、其余错误文案 |
| TCP 入站 | 独立和混合端口，HTTP 正向代理、HTTP/1.0 和 HTTP/1.1 CONNECT、Basic 认证与同连接重试，SOCKS4/4a CONNECT 及用户 ID、SOCKS5 用户名密码认证及 IPv4、IPv6 和域名连接，来源限制与免认证网段，局域网 IPv4/IPv6 监听，握手后紧随的载荷，客户端半关闭，首个请求头逐行等待、畸形请求头静默断开及本地 `400` 响应的原始字节，保活连接上后续请求头的同样处理，按 Go 请求读取器拒绝的重复 Host、非法 Content-Length 与 Transfer-Encoding、非法目标 URI 及控制字符，以及其接受的 HTTP/1.x 以外版本号、HTTP/1.0 忽略 Transfer-Encoding、头名含空格时的 `502`，转发给源站的请求逐字节一致，复用连接失效后的重发和 90 秒空闲回收。认证边界覆盖 `Basic` 前缀大小写、缺空格或改用制表符、首尾空白、多个 `Proxy-Authorization` 头只取首个、空用户名、空密码、重复用户名以后者为准、无冒号记录被忽略，SOCKS5 不校验子协商版本号、不论客户端提供哪些方法都要求密码认证、拒绝空用户名或空密码，请求不校验版本号与保留字节，BIND 与未知命令不回复即断开 | 更多协议边界、绑定地址的更多组合 |
| 命名监听器 | `http`、`socks`、`mixed`、`anytls`、`hysteria2`、`tuic`、`trusttunnel`、`sudoku`、`mieru`、`shadowsocks`、`snell`、`trojan`、`vless`、`vmess`、`tunnel`、`redir`、`tproxy`、`tun`，多端口，显式或继承认证，TCP TLS 和客户端证书验证、`IN-NAME`、指定出站、`rule` 选择子规则表、连接元数据、SOCKS5 UDP 开关、普通 PUT 热重载、同端口改名与协议切换、多端口 HTTP 和命名混合端口部分绑定，Trojan、VMess、HTTP、SOCKS 和混合监听器的 Reality 包装与互斥选项，无服务端证书时客户端证书认证的启动结果，`ech-key` 加密 ClientHello，证书与 ECH 密钥文件更新后的自动加载，证书与私钥缺失、只填一项、文件不存在或内容错误时的 `-t` 结果和启动结果，按类型忽略其他类型字段及顶层键名的大小写与下划线写法，Hysteria2 与 TUIC 两项均为空时的随机自签证书，同端口监听器启动时只有一个占用端口，重载时同名保留、改名、换类型、换端口及失败后不登记的结果 | 部分启动后删除的差异见上文、HTTP/SOCKS/混合入站的 ECH 差分（固定版 HTTP 和 SOCKS 出站没有 ECH）、HTTP/SOCKS/混合入站 Reality 认证后的差分（固定版出站缺少对应 Reality）、多个新名称在同一次重载中争用端口时的胜出者（固定版随 Go map 遍历顺序变化，Oxidepath 按配置顺序处理） |
| 顶层旧式入站 | `ss-config` URL 启动的 Shadowsocks TCP/UDP、`vmess-config` URL 启动的 VMess（AEAD 与 `alterId` 1 认证、UDP）、`tuic-server` 的 v4 令牌与 v5 用户 TCP/UDP，`DEFAULT-SHADOWSOCKS`/`DEFAULT-VMESS`/`DEFAULT-TUIC` 入站名称、`IN-TYPE` 规则和连接元数据，`GET /configs` 的 mihomo 格式回显（含 TUIC 运行时补全的 `cwnd` 与 `max-udp-relay-packet-size`），`PATCH /configs` 迁移与关闭、普通重载保持、强制重载重建与移除；URL、证书无效时配置检查仍通过；`clash-for-android`、`external-controller-pipe` 的配置校验，逗号分隔且 IP 各不相同的多地址监听及控制器回显，`localhost` 按 `127.0.0.1` 监听、其他主机名启动失败，后一个地址被占用时前序地址继续转发、控制器回显为空，`PATCH /configs` 换地址后前序地址仍在转发、换回时启动失败 | 固定版 VMess 留下的前序地址收到连接时进程崩溃（空指针），用例不连该地址，Oxidepath 照常转发 |
| NTP 时间同步 | `ntp` 的配置检查与整数端口，SNTP 请求格式（48 字节、首字节 `0xE3`、随机发送时间戳），启动即同步、5 秒超时后重试、`interval` 为 0 与关闭时不查询，重载移除后偏差清零；偏差对 VMess 与 Shadowsocks 2022 出站时间戳、Shadowsocks 2022 入站校验、DoT 证书有效期的影响，VMess AEAD 入站沿用系统时间；`dialer-proxy` 经 `direct` 节点查询，名称不存在或为 `REJECT` 时不查询；服务启停、偏差方向与 Go 时长格式、写入系统时间失败、名称不存在、`REJECT`、读超时的日志文本，以及每次重载先停后启的日志顺序 | `write-to-system` 成功写入系统时间（需要 `CAP_SYS_TIME`，回环用例只覆盖无权限时偏差照常生效）、经 SOCKS5 与 Shadowsocks 中继的查询结果、SSR、simple-obfs、REALITY、JLS 与 ShadowQUIC 的时间字段 |
| Linux 透明代理 | `redir-port`、`tproxy-port` 和命名监听器，IPv4/IPv6 REDIRECT TCP、TPROXY TCP/UDP、默认 `redir-port` 的 TPROXY UDP、PATCH 交换与恢复端口、规则拒绝、fake-IP 域名还原、连接元数据、UDP DSCP 选路、空数据报、UDP 多目标和回包源地址、热重载。IPv4 另覆盖指定出站，`lan-disallowed-ips` 不作用于默认和命名的 redir、tproxy 入站（TCP 与 UDP），只拒绝 mixed 端口的来源 | TPROXY UDP 的回包套接字数量和期限与固定版不同，见下文。更多路由组合、长连接和高负载 |
| `iptables` 自动规则 | 默认 `lo` 与非 `lo` 入站网卡下 mangle、nat、filter 三表的规则顺序、策略路由与路由表 `0x2d0`、`net.ipv4.ip_forward`，`bypass` 的有效、无效与 IPv6 网段，`dns-redirect` 开关，默认路由标记 2158 与显式 `routing-mark` 对代理出站标记和控制器回显的影响，经 TPROXY 截获并转交上游的 TCP 回显；重载更换、移除与恢复，正常退出清理，强制终止后的遗留与重复追加，配置检查不改规则；TUN 同时启用、`tproxy-port` 为 0、DNS 未启用或监听地址无效、缺少 `iptables` 命令时以状态 2 退出；每条命令的 debug 日志、失败命令的 warning 文本（如 `exit status 1, iptables: Chain already exists.`）、清理与无效网段警告、完成与失败日志 | IPv6 规则（固定版不安装）、真实网卡的转发和 NAT 流量、iptables-legacy 后端 |
| Linux TUN | IPv4/IPv6 TCP/UDP、ICMP Echo 直连与本地应答、fake-IP 域名及回包地址还原、TCP/UDP DNS 劫持、TCP 半关闭、空 UDP 数据报、控制器字段和重载。命名 `type: tun` 监听器覆盖配置校验、无效 `dns-mode` 时设备仍能启动、自定义 IPv4/IPv6 地址与无地址启动、`IN-NAME`/`IN-TYPE`/子规则与指定出站、连接元数据及普通 PUT 增删改重载。`PATCH /configs` 覆盖顶层 TUN 的启用、关闭、省略 `enable`、更换设备与协议栈及 MTU、无效 `stack` 的 400 回退、改模式不重建，以及配置未写 `tun` 时的动态启用。自动路由覆盖默认及自定义表和优先级、网段和接口包含与排除、源端口和目标端口的单值与闭区间排除、UID 和 UID 范围筛选、出口探测及切换、DNS 上游绕过 TUN、重载及退出清理。nftables 自动重定向覆盖本机和转发的 IPv4/IPv6 TCP、转发 DNS、规则集标记模式的双栈 TCP/UDP、规则集更新和清理，以及本机经重定向发出的 TCP DNS 查询劫持。进程被强制结束后再次启动时，清除优先级区间内的全部旧规则和遗留的 nftables 表，恢复双栈路由与转发。另一个 TUN 因路由表已被占用而启动失败时，运行中的 TUN 不受影响。命中 `REJECT` 的 TCP 连接在握手完成后立即关闭。运行中策略规则被其他程序整体清空、TUN 网卡被关闭后重新启用，或整个 nftables 规则集被清空时，固定版不再接管流量，流量改为直接外发；Oxidepath 会自动补回并记录警告，这是有意保留的差异。未写 `device` 时设备名为 `Meta` 并接管同名的空闲设备，运行中控制器回显实际设备名与补全的 `gso-max-size`（65536）；启动日志覆盖监听地址、出口探测、无效 `dns-mode` 与命名监听器。`gvisor`、`system`、`mixed` 和 `mips` 共用 Rust 用户态栈，`system` 丢弃空 UDP 数据报。主机防火墙默认拒绝入站时（如 ufw），固定版 `system`、`mixed` 栈的 TCP 回程会被 INPUT 链拦下而无法连接，Oxidepath 的用户态栈不受影响，这是有意保留的差异。 | 自动重定向的更多规则集组合与重载边界、各模式的协议栈差异、复杂主机路由、多 UID 实机验证、实网长测及其他平台 |
| 端口转发 | 顶层 `tunnels` 的字符串和映射写法及其配置校验，`type: tunnel` 监听器的必填项，TCP 和 UDP 转发到 IP 或 hosts 域名目标，指定出站或代理组绕过规则、未指定时按规则选路及拒绝，UDP 多客户端会话、空数据报与回包源地址，连接类型、入站名称、指定出站和子规则元数据，`IN-PORT` 与 `IN-NAME`，无需 `force` 的热重载保留、修改和关闭转发，空主机、`localhost` 与其他主机名的监听地址，同一客户端地址在转发端口之间及与混合端口 SOCKS5 UDP 之间共用首个会话的出站与连接记录、回包从最近一次收包的入站发出，监听成功与失败的日志文案 | TProxy、Shadowsocks、VMess 等其他 UDP 入站与之共用会话（固定版的 NAT 表为全局，Oxidepath 按入站分别建会话），超时与高负载边界 |
| AnyTLS 入站 | `type: anytls` 命名监听器，TLS 与客户端证书验证、`allow-insecure` 明文模式、密码映射、`IN-USER`/`IN-NAME`/`IN-TYPE`、连接元数据、v1/v2 会话设置、复用、心跳、填充方案协商、开流期间更新版本、握手错误与流号复用、首帧及末段与 FIN 连写、连接释放，IPv4/IPv6/域名 TCP，UDP over TCP v1/v2、固定与多个目标、IPv6 及空数据报，`ech-key` 加密 ClientHello | 配置诊断边界 |
| Hysteria2 入站 | `type: hysteria2` 命名 QUIC/UDP 监听器，HTTP/3 密码认证（含 UTF-8）、TLS 和客户端证书、三种 sing-mux 协议及填充、UoT v1 与 v2 的多目标和 v2 固定目标、TCP 域名及 IPv4/IPv6、并发流、UDP 多目标与会话隔离、分片和空数据报、Salamander 与 Gecko 混淆、`IN-USER`/`IN-NAME`/`IN-TYPE` 及连接元数据，`masquerade` 支持文件索引、列表、条件请求、单范围与多范围响应、HTTP(S) 反代和认证失败回退，认证后同一连接可处理 HTTP/3 页面、重复认证和 TCP 代理流。使用 `realm-opts` 注册信令，并在同一 UDP 端口处理 STUN、Realm 与普通 QUIC，`ech-key` 加密 ClientHello | 固定版要等目标发出首段数据才回复 TCP 请求，先等应答再发数据的客户端（如关闭 Fast Open 的官方 Hysteria2 客户端）在由客户端先发数据的协议上会一直等待（#3706）。Oxidepath 拨通目标后立即回复成功；域名探测需要读取客户端数据时，在拨号前就回复，此后拨号失败或命中 `REJECT` 表现为连接关闭。该差异由单元测试验证，尚无差分用例。Realm 实网 NAT 与重连边界、更多文件类型和反代传输边界、复用连接的高并发与重连、带宽节奏和窗口边界 |
| Hysteria2 Realm 信令 | `type: hysteria2-realm` 的 HTTP/TLS 监听、Bearer 鉴权、注册、注销、限额、心跳、SSE 和连接请求应答。相同配置热重载保留会话，设定新令牌后使用新的会话状态。固定版的客户端和服务端通过 Rust 信令监听器及回环 STUN 成功转发 TCP/UDP。 | 跨网络 NAT、TLS ECH 和更多超时、重载边界 |
| TUIC 入站 | `type: tuic` 命名 QUIC/UDP 监听器，同端口接入 v4 令牌及 v5 UUID/密码，支持 0-RTT 早期连接接入与认证，TCP IPv4/IPv6/域名、并发流与拒绝，原生数据报、QUIC 单向流、UoT v1/v2、UDP 多目标、会话隔离、分片和空载荷、入站类型和 UUID 选路及连接元数据、ECH 握手与错误密钥拒绝 | 旧版 BBR、其他配置和重连边界 |
| TrustTunnel 入站 | `type: trusttunnel` 命名监听器，TLS 上的 HTTP/2 与 HTTP/1.1（不协商 ALPN，按 HTTP/2 前言识别），`network` 含 `udp` 时同端口提供 HTTP/3，仅 `udp` 时不监听 TCP；Basic 认证先于方法检查（407、405），`_check` 返回 200、`_icmp` 返回 501，未配置用户时全部拒绝；HTTP/1.1 的 `CONNECT` 请求体立即结束、回包以分块编码返回并保持长连接；TCP 域名及 IPv4/IPv6、问候数据、半关闭、`IN-TYPE`/`IN-NAME` 与连接元数据，`_udp2` 的 IPv4/IPv6、空数据报、同一会话与客户端隔离；缺少证书时配置检查通过、监听启动失败，`ech-key` 加密 ClientHello，HTTP/2 与 HTTP/3 连接空闲 30 秒后的 GOAWAY 与关闭 | ICMP 处理、0-RTT、sing-mux 子流 |
| Sudoku v1 入站 | `type: sudoku` 命名监听器，与出站相同的密钥、记录层、表、下行与填充组合，多表时按握手探测并按客户端提示切换下行表；legacy 伪装头可有可无，关闭伪装后拒绝带头的客户端；TCP 与 UoT、KIP 会话内并行 TCP 流与半关闭、`IN-TYPE`/`IN-NAME` 与连接元数据；握手失败时把已读字节转发给 `fallback`（经规则选路），未配置时断开；仅缺少 `key` 时配置检查失败，表配置错误时监听启动失败，其余选项错误时监听照常启动、逐个拒绝连接；`ws` 和 `auto` 监听器的 WebSocket 升级、认证头和查询参数、提前握手、拒绝响应及回退转发；HTTP 流式与轮询隧道的会话授权、分块读写、重复上传、序号跳跃、下行替换、FIN、关闭与回退转发；sing-mux 及带填充的 h2mux | 无令牌单连接 POST 的完整双向传输、长时间空闲与回收、外部 TLS 终止器互通、`handshake-timeout` 超时时序 |
| Mieru 入站 | `type: mieru` 命名监听器的 TCP 与 UDP 传输、多用户、`traffic-pattern` 与 `user-hint-is-mandatory`；TCP 与 UDP 关联、`IN-TYPE`/`IN-NAME`、`IN-USER` 与连接元数据；完整重放无应答且不再拨号，单独重放首部或发送无效首部至少静默 1 秒。完整重放的关闭时机会随随机读取长度变化。TCP 空闲超时回收未握手连接和已建立的静默会话，收到半包或写出数据时刷新计时 | 多条复用会话共享空闲计时的边界、流量配额、UDP 关联的地址映射按关联而非按底层连接 |
| Snell 入站 | `type: snell` 命名监听器，v1–v6，缺省 v4，v6 整形、`unshaped` 和 `unsafe-raw`，HTTP/TLS simple-obfs、连接复用、Ping/Pong、连接失败回包、TCP 域名及 IPv4/IPv6、UDP 多目标与空数据报、客户端标识（含固定版 v6 客户端的 `userkey`）及 `IN-USER`/`IN-NAME`/`IN-TYPE`、JLS（v4），`-t` 只检查版本范围及其错误文案、`mode` 等其余设置有误时检查通过，启动时按固定版文案记录监听失败 | 超时与负载边界 |
| Shadowsocks 入站 | `type: shadowsocks` 命名监听器，支持与出站相同的 22 种 AEAD、10 种流加密、`none` 和 6 种 AEAD-2022 方法，以及大写、`AEAD_` 与 `dummy` 别名。无法识别的方法和过短的 AEAD-2022 密钥通过 `-t` 后不启动，超长密钥按 SHA-256 截取。传统 AEAD 与 AEAD-2022 AES-GCM/CCM `users` 多用户识别与 `IN-USER` 路由（传统 AEAD 配置 `users` 且同时设置 `password` 时 `-t` 通过、运行期跳过绑定），原生 UDP（未写 `udp` 时默认开启）、UDP over TCP v1/v2、`simple-obfs`（HTTP/TLS），IPv4/IPv6、半关闭、`IN-NAME`/`IN-TYPE` 与连接元数据、TCP JLS；未知方法、AEAD-2022 服务端与用户密钥（缺失、Base64 无效及出错位置、过短、超长）、多用户与方法不兼容或同时设置 `password` 时，按 sing-shadowsocks 的检查顺序输出启动失败的日志文案 | 更多重载与边界组合；多个用户密钥同时无效时，固定版按 Go 映射的随机顺序报告其中一个，Oxidepath 固定报告按名称排序的第一个 |
| Trojan 入站 | TCP/TLS、WebSocket/WSS、HTTP Upgrade 和 Fast Open、接收 `Sec-WebSocket-Protocol` 中的 early data、gRPC（含与 WebSocket 共用监听端口）、`ss-option`（Trojan-Go Shadowsocks AEAD 加密层及无证书监听）、密码认证和客户端证书、IPv4/IPv6 及 TCP 域名目标、`IN-NAME`、连接元数据、同一连接转发多个 UDP 目标、空数据报和大数据报回包分块，TCP 和 gRPC 的 Reality，`ech-key` 加密 ClientHello | 更多重载边界 |
| VMess 入站 | `type: vmess` 命名监听器，AEAD 认证与 `alterId` 老式认证，`auto`、`aes-128-gcm`、`chacha20-poly1305`、`aes-128-cfb`、`none`、`zero`，`global-padding` 与 `authenticated-length`，UUID 与名称映射、`IN-USER`/`IN-TYPE`/`IN-NAME` 与连接元数据，AEAD 重放拒绝与老式请求可重放，TCP/TLS、WebSocket/WSS、HTTP Upgrade 和 Fast Open、early data、gRPC 明文与 TLS（含与 WebSocket 共用端口）、错误路径和服务名拒绝，IPv4/IPv6 及 TCP 域名目标、TCP 半关闭（gRPC 与固定版一致不传递），固定目标 UDP、packetaddr 与 XUDP 的多目标、IPv6、大数据报和空数据报，原生 Mux 多条 TCP 与 UDP 子流及各子流的关闭通知；客户端时钟偏差 ±5 至 ±130 秒时 AEAD（按系统时间，±120 秒）、`alterId` 1（服务启动 10 秒后过去方向只保留约 10 秒，未来方向 120 秒）与 Shadowsocks 2022（±30 秒）的接受边界，入站和出站两个方向，TCP 和 gRPC 的 Reality，`ech-key` 加密 ClientHello，TCP 与 WebSocket 上六种客户端证书认证模式 | 更多重载边界、处在 10 秒刷新相位边缘的 `alterId` 时间戳 |
| VLESS 入站 | TCP/TLS、WebSocket/WSS、HTTP Upgrade 和 Fast Open、gRPC 明文与 TLS，接收 `Sec-WebSocket-Protocol` 中的 early data，固定目标 UDP 的域名选路与拒绝、原生 Mux 多条 TCP 与 UDP 子流、XUDP 和 packetaddr，UUID 与名称映射、IPv4/IPv6 和 TCP 域名目标、`IN-NAME`、连接元数据、首包头和 TCP 半关闭、非法 UUID 与版本拒绝、TLS 1.2 和 1.3 客户端证书认证、Vision 用户流模式、外层 TCP/TLS 上的内层 TLS 1.3 双向记录直传及 XUDP，明文与 TLS 下通过 HTTP/1.1、HTTP/2 的 XHTTP 单流和分离模式 TCP/UDP，以及 XHTTP、gRPC、WebSocket 和 HTTP Upgrade 共用监听端口，Reality 在 TCP、Vision、gRPC 和 XHTTP 上的认证、TCP/UDP 和普通 TLS 回退、伪装站点的握手线缆、ClientHello 未收齐时的逐段转发与回退限速，VLESS 加密（`decryption` 的 `mlkem768x25519plus`，X25519、ML-KEM-768 与多密钥串联、`native`/`xorpub`/`random`、0-RTT 会话票据、自定义填充、无效配置跳过绑定、无证书直接监听、与 TLS/WebSocket/gRPC/XHTTP 及无 TLS 的 Vision 直传组合），`ech-key` 加密 ClientHello | 更多 UDP 域名和路由组合、Mux 会话生命周期和 XUDP 跨连接恢复、gRPC 连接生命周期和异常帧边界、XHTTP 更多会话生命周期、Vision 与其他外层传输的组合、更多路径、配置和重载边界 |
| SOCKS5 出站 | TCP CONNECT 和 UDP ASSOCIATE、用户名密码认证、IPv4/IPv6 及域名目标、跨目标复用 UDP 关联、显式和未指定的中继地址、控制连接关闭、代理列表与配置重载、TLS 信任链与名称校验、证书指纹和双向 TLS（含客户端证书文件更新后的自动加载）、TCP 和 UDP 握手中断与无效地址类型后的重试、方法协商异常的重试、CONNECT 回复不检查版本号、首次拨号与重试共用 5 秒及其退避间隔，UDP ASSOCIATE 回复的版本号、IPv4/IPv6 未指定地址、域名与未知地址类型、零端口，中继回包的保留字段、分片号、地址类型、域名地址、IPv6 地址与其他来源，以及畸形回包结束会话后由下一个数据报重建关联，双栈服务器名回复未指定中继地址时按 IPv4 优先重新解析 | 固定版不检查 CONNECT 与 UDP ASSOCIATE 回复的状态码，把拒绝当作成功（#3671），Oxidepath 视为握手失败并重试。内嵌根证书列表与固定版的版本差异、短于 5 字节的中继回包（固定版用复用缓冲区中的旧内容拼出一个回包并保留会话，Oxidepath 结束会话） |
| HTTP CONNECT 出站 | IPv4/IPv6 和域名目标、静态 hosts、Basic 认证、自定义请求头、HTTP/1.0 和 1.1 应答、响应头后首包、非 200 和畸形应答处理、非 200、畸形应答与提前断开时的重试及退避间隔、首次拨号与重试共用 5 秒、TLS/SNI、证书指纹和双向 TLS（含客户端证书文件更新后的自动加载）、代理组和连接链，403、405、407、502 及保留原因短语的 503 拨号失败日志与固定版一致 | 内嵌根证书列表与固定版的版本差异、上游代理链 |
| Trojan 出站 | TCP/TLS、WebSocket early data、HTTP Upgrade 与 Fast Open、gRPC、`ss-opts`（Trojan-Go Shadowsocks AEAD 加密层），支持 IPv4/IPv6/域名目标、密码认证、SNI/ALPN、证书信任链、名称校验与固定指纹，Chrome、Firefox、Safari、iOS、Edge、QQ 客户端指纹及 `random`，TCP/TLS、WebSocket 和 gRPC 的 ECH 及其与浏览器指纹组合，TCP/WebSocket/gRPC 的 ShadowTLS v1–v3（含浏览器指纹），TCP 和 gRPC 的 Reality，`udp: true` 时同一会话承载多个目标、空数据报与大数据报分块，`select` 组和控制器列表 | Reality 的更多指纹边界、复用扩展和更多证书校验用例 |
| VMess Mekya | 双向 TCP/UDP 回显、HTTP/1.1、HTTP/2、明文、普通 TLS、JLS、TLSMirror、DIRECT 拨号、嵌套 KCP 参数、请求路径与 Host、会话标识复用、分包及截断错误响应 | 省略 `polling-interval-initial` 时两边默认使用 200 毫秒。连接池跨会话复用、断链恢复、精确轮询时序和高并发写入。Rust 每个会话单独建池，HTTP/2 最多 16 条连接，轮询间隔至少 1 毫秒，服务端单次请求最多 16 MiB |
| VMess mKCP | `mkcp` 与 `kcp`、监听器 UDP 绑定、双向 TCP/UDP 回显、默认校验及带 `seed` 的 AES-GCM、错误密钥、五种包头和未知值、普通 TLS、TLSMirror、DIRECT 和 SOCKS5 拨号链、四路并发。双向丢包、乱序和重复包下验证回显与最大载荷 | 极端 MTU 和缓冲区、拥塞控制时序、长时间丢包、关闭重传和重载边界。Rust 对接收队列、窗口和并发连接数设有上限 |
| ShadowTLS 入站 | Shadowsocks、Snell、AnyTLS、Trojan、VMess、VLESS 的 v1–v3，TLS 1.2 与 1.3 握手、域名选路、指定代理、回退、多用户身份、严格模式、错误密码、UDP over TCP、WebSocket 与 gRPC、连接复用及握手重试 | 未验证通配服务名的外部拨号、跨记录 ClientHello、长连接半关闭和高并发时序 |
| VMess TLSMirror | TCP、WebSocket、gRPC 两个方向的 TCP 和 UDP 回显，填充、序列水印、大载荷、首写延迟、出站及监听器指定 DIRECT 拨号、证书指纹、拒绝不受信任的证书和错误指纹、Chrome 握手，普通 TLS 透传和密钥错误时的目标端记录认证失败。HTTP/1.1 与 HTTP/2 内置请求、就绪和跳转、提前读取响应头、TCP / WebSocket / mKCP 连接登记，单端启用、gRPC、Mekya 和指定出口的登记结果。VLESS 忽略对应字段，无安全层且未允许明文时通过配置检查但无法回显 | 登记控制消息上限为 64 KiB。未验证异常确认报文的错误正文、gRPC 和 Mekya 登记失败的具体时序、复杂权重分布、TLS 1.2 显式 nonce、跨记录的 Hello、精确写入时序、长连接和半关闭 |
| Shadowsocks gost-plugin | WS/WSS、路径与自定义头、Host 覆盖 SNI、ALPN、smux v1 开关、AEAD 和 AEAD-2022、TCP、UoT、原生 UDP、HTTP CONNECT 拨号链、证书指纹、双向 TLS、ECH 外层握手与分享链接行为 | ECH 服务端解密、动态 DNS ECH、复杂拨号链及长连接关闭时序 |
| Shadowsocks KcpTun | 出站 `plugin: kcptun` 和命名监听器 `kcp-tun`，AEAD 与 AEAD-2022 双向 TCP、UoT v1/v2、连接复用、默认及自定义分片、丢包与乱序、MTU、IPv4 DSCP、限速初始突发、Snappy 开关、smux v1/v2、小窗口大载荷、会话轮换与到期、DIRECT 和 SOCKS5 拨号、错误密钥和参数 | 长时间拥塞与重传时序、持续限速、缓存耗尽和慢子流并发、旧会话清理时刻、IPv6、叠加包装与热重载 |
| ResTLS 出入站 | Shadowsocks、Snell、AnyTLS、Trojan、VMess、VLESS 双向 TCP 和 UDP，TLS 1.2 和 1.3、P-384、会话票据、认证和证书失败、脚本分片与回应顺序、原生 TCP 半关闭、回退、DIRECT 拨号链，另测 SS2022、WebSocket 和 gRPC | VMess WebSocket 直连和默认脚本叠加 WebSocket 或 gRPC 的时序波动、会话恢复、非默认曲线与完整浏览器握手差分和长时间背压下的关闭 |
| TCP JLS | Shadowsocks AES-128-GCM、AEAD-2022 AES-128-GCM、Snell v4、AnyTLS、Trojan、VMess、VLESS 双向互通，验证双用户、SNI 和 ALPN、凭据错误、控制器用户名、原生 UDP 与 UoT、明文与普通 TLS 前缀回放、回退选路、无效配置的监听行为、经 `DIRECT` 拨号。Trojan、VMess 和 VLESS 的 WebSocket 互通，gRPC 在默认指纹下失败，使用 Chrome 指纹时成功。出站按 `client-fingerprint` 发出 Go 或对应浏览器的 ClientHello | 入站与 ShadowQUIC 的握手指纹、长握手、Vision、XHTTP 及多级拨号链 |
| ShadowQUIC 出入站 | QUIC v1 和 v2 的 JLS 认证、v2 密钥更新、双向版本切换、v1 空闲重连的 0-RTT 开关组合、v1/v2 的双向 Initial 与重传长度、QUIC 固定位、首次回显期间的路径 MTU 探测、首批 TCP 载荷提前发送与转发、切换票据存储或关闭 0-RTT 后的拒绝与后续重连、首轮握手回包延迟 30 或 280 毫秒时的短空闲超时及旧连接复用、无共同版本和上游静默、无效版本列表、JLS 回退上游的规则与 `proxy` 选路、`Inner` 统计、按连接 ID 隔离与重发复用、未知短包的路径验证、双向限速、连接统计扩展、Brutal 带宽帧与协商失败后的连接复用、双向发送上限和自动模式、出站 `cwnd` 解析、未知操作与截断请求、禁用 MTU 探测时的初始 MTU、自定义 ALPN、双栈 TCP/UDP、域名目标、并行 TCP、半关闭后关闭整条流、空 UDP、原生数据报和 UDP 经流转发、`max-datagram-frame-size` 的帧长边界和仅发送模式、超限回复后重建目标侧 UDP 会话、会话隔离、ClientHello 分包时的认证与原始数据报回退、`IN-NAME`/`IN-TYPE`/`IN-USER` 及经多种 UDP 节点拨号。 | 票据自然过期、拒绝后立即重试的时序、UDP 早期数据、多轮丢包和不同延迟下的空闲超时边界、回退连接迁移与容量边界、长时间空闲后的端口复用、统计数值随丢包和时延变化的差分、长时吞吐、握手指纹、各配置档位的发包时序 |
| OpenVPN 出站 | `dev: tun`，UDP、TCP 承载。配置检查与控制器，用户名密码和客户端证书，TLS 1.2/1.3、错误 CA 和证书用途，`tls-auth` 两个方向与无方向、`tls-crypt`、`tls-crypt-v2`，密钥方法 2、协商与回退、七种数据算法、P_DATA_V1/V2、`comp-lzo` 无压缩帧及 LZO1X 压缩回包。IPv4、IPv6、TCP 问候与半关闭、空 UDP、远程 DNS 截断回退、HTTP 和 SOCKS5 前置代理。覆盖丢失首个重置包、控制包乱序及重复、数据包篡改和重放。验证服务端软重置、连续两次换钥、令牌和用户名更新、换钥握手丢包、握手期间传输、零过渡窗口、过渡期结束后暂缓发送，以及对端未主动切换时第 58 秒与第 62 秒的发送密钥 | 延迟认证与长过渡窗口未做黑盒对照。未对照真实服务、长时间保活、复杂多地址和重连时序 |
| MASQUE 出站 | `network: h3-l4proxy`，覆盖 HTTP/3 CONNECT、客户端证书、公钥校验与跳过、目标域名解析、IPv4/IPv6 TCP、QUIC 连接复用、控制器字段及配置校验。HTTP/2 胶囊和 HTTP/3 QUIC 数据报模式均覆盖 IPv4、IPv6、TCP 半关闭、空 UDP、本地源地址、隧道复用，以及对端关闭后的断线重连与既有 UDP 会话复用持久化用户态 IP 栈恢复。HTTP/3 另验证默认模式、扩展 CONNECT 请求、标准及旧版 Datagram 设置、IPv4/IPv6 路由通告。CONNECT-IP 的远端 DNS 覆盖 UDP、TCP、IPv6 解析器、截断后回退 TCP、静态 hosts、NXDOMAIN，以及 DoT、DoH（H2/IPv6）、DoQ、DoH3 加密解析、证书校验拒绝与 `#skip-cert-verify=true`。`dialer-proxy` 覆盖经选择组用 HTTP CONNECT 或 SOCKS5 拨 HTTP/2、用 UDP SOCKS5 拨 HTTP/3，并检查控制器字段和内外层协议。 | 动态地址与路由胶囊处理、其他拨号链和拥塞控制差分 |
| GOST Relay 出站 | `type: gost-relay`、明文/TLS 与 smux v1 组合、域名 TCP 目标、IPv6 与空 UDP 数据报、`forward` 省略目标、认证拒绝、控制器字段及配置校验。`ws`、`ws-opts` 的路径与请求头、WSS 及 WebSocket 内的 smux。用例检查请求 TLV 顺序、命令和网络类型、WebSocket 升级请求，以及 smux 会话的首帧为 SYN 而非保活帧。与固定版相同，写完请求即完成拨号，回复在首次读取时处理：服务端等客户端数据后才回复时仍能转发，TCP 和 UDP 的拒绝或中断只结束当前连接，UDP 的下一个数据报重新建立关联，经 HTTP CONNECT 或 SOCKS5 拨号时同样如此。验证 UDP 跨目标丢包、不同来源独立关联。代理组切换后检查新旧 UDP 关联和控制器关闭后的路径。 | 长期不回复的中继、其他 TLS 证书和指纹组合、UDP 关联的并发切换与超时竞争 |
| ShadowsocksR 出站 | `type: ssr` 的十种流加密、`none` 与 `dummy`，六种认证选项，HTTP GET/POST、随机头及 TLS 票据混淆。回环差分覆盖 IPv4/IPv6、TCP 域名、服务端先发、半关闭、原生 UDP、错误认证和配置校验，并观测 HTTP 头、TLS 扩展和认证元数据。验证明文和 Base64 订阅的 `ssr://` 链接、重名、协议参数及 TCP/UDP 转发。`auth_aes128` 与 `auth_chain` 系列的 `protocol-param` 用户 ID 不是十进制数字时按固定版告警。通过 SOCKS5 拨号链验证 TCP 和原生 UDP 转发。 | 更多拨号链组合、更多认证和混淆边界、失败握手的时序 |
| Shadowsocks 出站 | `type: ss`，覆盖 Linux 节点级 TCP Fast Open、MPTCP、网卡和路由标记，以及原生 UDP、UoT 和拨号链的选项继承。支持 22 种 AEAD（含 AES-CCM、AES-GCM-SIV、AEGIS、AEZ、Deoxys-II、LEA-GCM、Ascon 和 Rabbit）、10 种流加密、`none`，以及 AEAD-2022 AES-128/256-GCM、AES-128/256-CCM、ChaCha20 和 ChaCha8 的 TCP 和原生 UDP，并支持 UDP over TCP v1/v2、`simple-obfs`（HTTP/TLS）、`v2ray-plugin`（WebSocket/WSS、HTTP Upgrade/Fast Open、ECH、TLS 校验及 Mux）、JLS 与 ShadowTLS v1–v3 插件（含浏览器指纹）。覆盖 IPv4/IPv6、TCP 域名、AES-GCM 与 AES-CCM 多用户身份头、内联订阅、`select` 组与控制器列表 | 插件与拨号链的更多组合 |
| VLESS 出站 | TCP、WebSocket 与 early data、HTTP、HTTP Upgrade、原生 HTTP/2 的 TCP、gRPC、HTTP/1.1、HTTP/2 和 HTTP/3 上的 XHTTP TCP/UDP 和独立下载端点、XHTTP 自定义请求布局与连接池（HTTP/1.1 分包上传及 HTTP/2、HTTP/3）、XHTTP 浏览器请求头（默认 Chrome、按 `User-Agent` 取值切换 Edge、Firefox、Safari、curl 与 Go，自定义值原样发送，版本号按进程掩码比较），外层 TLS 1.3 的 Vision、普通 TLS 浏览器指纹及其与 ECH 和 Vision 的组合、ECH 内联配置和 DNS HTTPS 记录、Vision 与 ECH 组合、三种 HTTP 版本的 XHTTP ECH（含 HTTP/3 独立下载）、TCP/WebSocket/gRPC 的 ShadowTLS v1–v3（含浏览器指纹）、TCP/Vision/gRPC/XHTTP（HTTP/1.1 和 HTTP/2）的 Reality 认证与 TCP/UDP、VLESS 加密（`encryption` 的 `mlkem768x25519plus`，X25519、ML-KEM-768 与多密钥串联、`native`/`xorpub`/`random`、1-RTT/0-RTT 与票据失效恢复、自定义填充、与 TLS/WebSocket/gRPC/XHTTP 及无 TLS 的 Vision 直传组合、`vless://` 分享链接 `encryption` 参数）、UUID 与名称映射、IPv4/IPv6 及域名目标、TCP 传输半关闭、TLS 信任链和 SNI/ALPN、XUDP 与 packetaddr 的 UDP 中继及按源地址与端口生成的 XUDP 首帧标识、关闭 UDP 后规则回退、内联订阅和控制器列表 | Reality 的其他指纹、更多传输和失败回退边界，原生 HTTP/2 的 UDP 差分、XHTTP 自定义布局线缆细节、独立下载的 Reality 和其他 ECH 组合、其他实现的 XUDP 会话恢复、更多 TLS 及分帧边界 |
| gRPC 出站传输 | VLESS、VMess、Trojan 的连接复用，TCP 流与 UDP 会话共用连接，`max-connections`、`min-streams`、`max-streams`、服务端单连接流数上限、空闲 PING、断线后重建连接、GOAWAY 后保留既有流并为新流建连 | 流拒绝、异常 GOAWAY 和配置热重载的更多边界 |
| 路由 | 按配置顺序执行 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`GEOSITE`、`GEOIP`、`SRC-GEOIP`、`IP-ASN`、`SRC-IP-ASN`、`PROCESS-NAME`、`PROCESS-PATH` 及其通配和正则形式、`UID`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`IP-SUFFIX`、`SRC-IP-SUFFIX`、`DST-PORT`、`SRC-PORT`、`IN-PORT`、`NETWORK`、`IN-NAME`、`IN-TYPE`、`IN-USER`、`RULE-SET` 和 `MATCH`，支持端口范围、`AND`、`OR`、`NOT` 和嵌套 `SUB-RULE`，以及 `DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`PASS-RULE`、命名出站和已实现的代理组，`REJECT-DROP` 满 60 秒后按客户端是否发过数据完全关闭或半关闭 | 更多规则类型和参数、其他平台的进程查找、远程来源及 TIME_WAIT 套接字的进程回退、`REJECT-DROP` 期间客户端连续发送大量数据时的 RST 与 FIN 差异 |
| 代理组 | `select` 组、嵌套和环路检查、静态及订阅成员、名称正则筛选和排序、`default-selected`、`disable-udp`、`include-all`、`exclude-type`、`empty-fallback`、`GLOBAL`、TCP/UDP 切换与会话保留，`fallback` 定期探测、故障切换与恢复、固定选择失效自动清空与 `PUT` 固定不存活节点时同步探测，`url-test` 基础测速选择、`tolerance` 容差（含当前节点或第一个成员不可用及全部不可用）与 10 秒选择缓存、嵌套 `url-test` 和 `fallback` 组经内层组当前节点测速、固定选择保留与 `DELETE` 解绑，`load-balance` 的 TCP/UDP 轮询、域名一致性哈希、会话黏性和 `hash-key: in-user`，订阅替换、重排、移除、恢复、缩至单个成员时的选择、轮询和黏性下标，以及三类自动代理组的拨号失败触发健康检查（`connection refused` 立即触发、其他失败按 `max-failed-times` 阈值触发、1 秒冷却与单次重试切换）及 `routing-mark`/`interface-name` 废弃字段告警兼容 | 固定版的当前节点是第一个成员时不适用 `tolerance`（#2945），Oxidepath 对任何位置的成员都适用。固定版的 `url-test` 在 10 秒缓存期内仍能拨到已从订阅撤销的地址，Oxidepath 仅缓存名称，使用当前订阅中的地址。测速期间并发拨号的切换时序、订阅成员的自动选路边界、负载均衡的缓存淘汰、公共后缀数据版本差异、更多内置策略边界 |
| 代理订阅 | 内联、本地文件和 HTTP(S) YAML。文件与 HTTP(S) 也可导入明文或 Base64 编码的 SOCKS、HTTP(S)、Shadowsocks（含 `obfs` 与 `v2ray-plugin` 插件参数）、ShadowsocksR、AnyTLS、Trojan、Hysteria2（含 Realm 分享链接）、VLESS、VMess、TUIC v4/v5 和 Mieru（`mierus://`）链接。下载可指定节点、代理组或走规则，支持备用 `payload`、去重和名称筛选、ETag、缓存、文件监听、手动与定时刷新、选择器动态更新、连接链及无效更新保留；用量响应头、控制器输出及离线缓存；节点名称正则替换和前后缀、UDP、Shadowsocks UDP over TCP、节点 TLS 校验、Hysteria2 带宽与拨号选项（`tfo`、`mptcp`、`interface-name`、`routing-mark`、`ip-version`）覆写，以及 `override-expr` 表达式覆写（赋值、更新、复合赋值、删除、条件路径、管道、字符串插值、正则与集合函数、顶层过滤及刷新失败保留旧节点）；分享链接按 Go `net/url` 解析（跳过解析失败的行、端口按字符串交给节点解码）、Shadowsocks 用户信息的 Base64 截断、VMess JSON 链接 WebSocket 路径的 `ed`/`eh` 改写；订阅文件中非映射元素、缺少或非字符串类型的条目与 `exclude-type` 的组合；无名称、空服务器、弱类型端口及无效证书指纹节点的加载与拨号时失败；健康检查 URL、定时、懒检查、预期状态码、手动触发、主地址与附加地址共享 10 个并发名额、共用地址的筛选合并、空项与空白、订阅刷新前后 1 秒冷却 | 分享链接自动编号的名称与显式名称冲突时有差异（#2931）。更多协议链接、Shadowsocks 其他链接插件及其他订阅格式、XHTTP 链接 Reality 与更多传输线缆差分、依赖其他订阅时的启动顺序、同一附加测速地址配置不同预期状态码时，固定版按不稳定的遍历顺序采用其中一组，Oxidepath 采用配置中第一组的设置。检查未完成时的订阅刷新、mihomo `cache.db` 中 ETag 的迁移、文件缺失及网络重试边界 |
| 规则集 | 内联、本地文件和 HTTP(S)，下载可走规则或指定代理、直连使用配置内 DNS，`SAFE_PATHS` 目录白名单与 `SKIP_SAFE_PATH_CHECK` 安全路径检查（含代理订阅），跨进程重启 ETag 持久化（含缓存哈希校验、`304` 复用与 `etag-support: false`，含代理订阅）及 HTTP 301/302/307/308 重定向链、同主机换端口保留敏感头、跨主机剥离敏感头与超 10 跳拒绝，域名和 CIDR、已实现的 `classical` 规则、YAML/文本/MRS v1、按行读取 YAML 的块列表与单行写法、读取乱序 IP 范围的 MRS、`convert-ruleset` 双向转换的 MRS 解压内容、文本导出、警告日志和错误退出、备用 `payload`、重启与重载时复用缓存、gzip、ETag、字节限制、手动与自动刷新、过期缓存启动时的两次下载、下载失败后从 10 秒起翻倍且不超过 `interval` 的重试间隔（与代理订阅相同）、`path-in-bundle` 规则包、控制器列表，定时与文件刷新、强制刷新、规则包载入的 `[Provider]` 日志与缓存文件、目录权限（`compat/provider_log_cases.py`），`classical` 规则集内的 AND/OR/NOT 与含逗号的正则、逐条解析告警（与顶层规则共用固定版的错误文案）及在 DNS、嗅探选项中引用时的告警 | MRS 压缩字节、规则包的重复条目与 BCJ2/加密归档、更多 `classical` 规则、YAML 解析与文件监听边界 |
| DNS | UDP/TCP 的本机、指定 IP 和双栈监听、Linux `listen-routing-mark`、单个传输绑定失败时另一个仍可用，以及地址别名切换与重载、默认或显式配置的 UDP/TCP/DoT/DoH/DoQ 上游、Linux `dhcp://网卡` 上游、上游 URL 片段 `#ecs` / `#ecs-override`（IPv4/IPv6 CIDR 与单 IP 注入、保留原客户端 ECS 或覆写、非法值忽略）与 `#disable-ipv4` / `#disable-ipv6` / `#disable-qtype-<N>`（请求直接返回空权威 NOERROR 应答、响应剔除屏蔽记录类型、含 `rcode://` 组合）、DoT 直连及经代理连接复用与关闭复用、DoH HTTP/1.1、HTTP/2（含经代理复用与断连重拨）和显式 HTTP/3 的 GET、HTTP 301/302/303/307/308 重定向跟随（最多 10 跳，覆盖直连、代理与 HTTP/3）及错误处理、`dns.prefer-h3` 并行探测 HTTP/3 与自动回退 HTTP/2 或 HTTP/1.1、TLS 证书校验与名称覆写、DNS 上游指定代理或按规则选路、普通 UDP DNS 经 AnyTLS、SOCKS5、Shadowsocks（含 UoT）、Trojan、VLESS、VMess、Snell、Hysteria2 和 TUIC 转发、DoQ 和 HTTP/3 DoH 的代理转发及连接复用、`respect-rules` 与 `#DIRECT` 覆写、`rcode://` 本地响应、`default-nameserver` 引导解析（含 `system`/`system://` 及 UDP/TCP/DoT/DoH/DoQ/HTTP/3 经指定代理、代理组与 `REJECT`）、`nameserver-policy` 精确域名、通配符、域名规则集和 GeoSite、代理节点与直连出站独立上游及策略、`fallback` 并发及延迟查询、域名、GeoSite、GeoIP 和 IPv4/IPv6 CIDR 过滤、上游响应截断后重试、A/AAAA/CNAME/NXDOMAIN、配置与系统 hosts 和别名、查询与引导解析的 TTL 缓存、查询命中过期缓存时返回 TTL 1 并合并后台刷新、路由和拨号解析、内存与 `profile.store-fake-ip` 持久化 IPv4/IPv6 fake-IP 分配、重启与网段切换恢复、名单和规则模式中的规则集与 GeoSite 过滤、根据 fake IP 和 `redir-host` 静态响应做 TCP 路由，监听器的报头筛查、宽松解码、NOTIFY、标志位与 OPT 回显、UDP 逐条截断、按问题共享缓存、并发的相同查询只发一次、无人共用时失败后台重试，未启用 `dns` 时对系统服务器的查询、缓存与默认服务器，DNS 与嗅探选项载入 GeoSite、GeoIP 列表的 `Finished initial …` 日志与无效 hosts 条目告警，主机名形式的 UDP/TCP 上游经 `default-nameserver` 或 hosts 解析（含截断后改用 TCP），上游主机名含空标签时照常载入，fake-ip 黑白名单模式下无法加入过滤集的 `fallback` 地址告警，`dns.listen` 缺端口或端口越界时每次应用配置的启动错误日志，`nameserver-policy` 按展开序号报告无效域名，DNS 配置检查与固定版相同的先后次序和错误文案，`fake-ip-filter` 规则模式的动作、规则集与规则类型检查、名单模式与 `fallback-filter` 的无效域名、CIDR 和规则集报错，名单模式收录可插入的 `fallback` 地址，`debug` 级的上游查询、应答摘要（含 HTTPS 记录的 ALPN、ECH 公开名称与地址提示）、缓存命中及到期时间、UDP 截断改用 TCP 日志、`_acme-challenge` 的 TXT 应答不进缓存的日志，监听器查询失败日志，解析失败的原因按固定版文案写入连接告警、规则按需解析日志和 `/dns/query` 的错误，各类上游按固定版的地址写法显示，上游 `#ecs` 选项在每次应用配置时的调试日志与无效值告警 | 上游列表含 `rcode://` 时固定版会先向其前面的上游发出查询再取消，Oxidepath 直接返回状态码、不发出这些查询；更多 QUIC 代理组合及断线恢复差分、默认网卡切换后新查询与切换前未完成查询的隔离、网卡路由差分、DoH 的 0-RTT、跨源 HTTP/3 重定向与附加参数、TUN 劫持 DNS 的报头边界 |
| UDP 入站 | SOCKS5 UDP ASSOCIATE、直连与拒绝、IPv4/IPv6/域名目标、同一会话直连 IPv4 与 IPv6 目标共用一个双栈本地端口、fake-IP 源地址还原、空载荷、拒绝错误报文、多个目标、客户端相互隔离、数据报独立于 TCP 认证及控制连接，直连、SOCKS5、Shadowsocks、Trojan、AnyTLS、VLESS、Mieru、TrustTunnel、TUIC 与 Hysteria2 出站会话的 60 秒空闲期限（发送成功或收到回包时刷新，发送失败不刷新） | UDP 生命周期边界与高负载测试 |
| 控制器与存储 | REST 的 IPv4、IPv6、主机名和双栈监听、Unix 套接字、HTTPS 的 HTTP/1.1 与 HTTP/2、双向 TLS、自签名证书和文件证书自动更新、CLI 和环境变量覆写、TCP 与 Unix 共享控制器状态、Linux 控制器路由标记和重绑、Bearer 与 WebSocket 令牌认证、CORS 来源和通配匹配、浏览器预检与私有网络选项、独立于 Bearer 认证的控制器 DoH GET/POST、共享内置 DNS、EDNS 报文截断、路径重载及错误响应、外部 UI 静态文件、重定向、目录索引、条件和范围请求、路径覆写、ZIP 和 tar.gz 自动下载与手动更新、损坏归档保留旧内容、运行配置与规则统计、出站及代理组列表、代理组切换和重载/重启后恢复、代理及组测速、订阅和单节点健康检查、测速历史、代理订阅列表和刷新、TCP/UDP 连接链和流量统计、连接关闭、`/storage/{key}` 的 JSON 原文、并行写入、容量淘汰和跨重启持久化，超长键与淘汰的 `[CacheFile]` 日志（非 UTF-8 键按 Go 的 `\xHH` 转义）、`/connections` 和 `/traffic` 订阅、Linux `/memory` 订阅和连接快照内存字段、`/logs` 转发与 TCP、UDP 拨号失败订阅、重载配置的提示日志订阅，`bind-address` 不是 IP 时默认端口的启动错误日志，标准输出日志的级别、格式、着色与运行中改级别、`POST /cache/fakeip/flush` 与 `POST /cache/dns/flush` 缓存刷新、内联和文件配置重载、更新 TCP 认证凭据、PATCH 更换默认端口和局域网访问规则、强制更换端口和绑定地址、命名 HTTP 与默认混合端口互换、规则订阅加载期间的并发 PATCH 和串行 PUT、保持已有 TCP 流、暂停新转发及 UDP 并在加载后恢复、切换 DNS 上游并保留/切换 fake-IP 持久化、SIGHUP 重读文件或恢复启动时的标准输入及 Base64 配置、重新绑定和关闭 TCP、HTTPS 及 Unix 控制器、更新密钥和 CORS、保留已有代理连接及无效配置回退、`POST /upgrade/geo` 与配置接口共享地理数据库刷新、`POST /upgrade` 的认证、方法、版本查询失败、规则转发和只信任内嵌根证书、从 mihomo `cache.db` 导入代理组选择、存储、fake-IP 和订阅流量信息、`POST /restart` 应答排空、文件和 Base64 重启、Unix PID 保留、重启前的退出提示与 `restarting` 日志，测速接口参数校验的状态码与错误正文、实际拨号失败和超时时的测速状态码与错误正文、`GET /configs` 的完整回显（含 TUN 回显型选项与 geodata 字段）及各类节点和代理组的完整视图 | 更多日志事件及错误文案、其他平台的内存采样、更多元数据和速率统计、控制器 ECH 差分（固定版没有可发起 ECH 的 HTTPS 客户端）、信号与控制器同时重载、高并发下的端口竞争 |
| 协议与平台 | 已固定 Linux x86-64 和 AArch64 行为基准 | 其他出站协议及传输互通、其他平台的透明代理和 TUN |
| Linux 日用场景 | 同一客户端进程经订阅加载 AnyTLS，用 HTTP 正向代理、CONNECT、SOCKS5 TCP 和 UDP 转发。上游连续重启十轮，每轮核对停机时 TCP 失败、恢复后四种转发均成功。随后刷新订阅切换到另一服务端，热重载 DNS 上游，再核对转发及解析结果。AArch64 发布构建已连续运行约 3 小时、重启上游 36 轮，常驻内存保持在 35.9 至 38.9 MiB，文件描述符 16 至 18 个，线程 5 至 6 个，原始采样见 `benchmarks/results/2026-12-21-linux-aarch64-soak-3h.jsonl` | x86-64 的多小时运行、不同网络和真实节点的验证 |

命令行用例中，`generate` 的随机输出按格式、长度和公私钥关系校验，指定种子或私钥及参数错误时比较完整输出和退出码。参数解析用例比较兼容参数、未知参数、缺少取值、遇到非参数时停止解析等情况的退出码。启动脚本用例在 `post-up` 和 `post-down` 中探测回环代理端口，记录脚本执行时端口是否仍在监听，以及失败退出和检查模式下是否执行脚本。`-v` 和 `-h` 打印 Oxidepath 自己的版本与用法文本。age 用例共 99 项。`age` 子命令比较密钥生成格式、私钥转公钥、多行密钥与注释、参考生成的 X25519 及 ML-KEM-768 混合密文解密、CRLF 与空白容忍、封装和负载损坏、密钥不匹配及参数缺失时的输出、退出码和 `panic:` 首行。加密输出用测试内独立实现的 age X25519 解开，并比较节和行宽结构，混合身份加密由同一程序解回。配置用例覆盖参数、环境变量及其优先级、标准输入、`-config`、`CLASH_CONFIG_STRING`、错误或无效私钥，以及 `PUT /configs` 的加密 `payload` 和 `path`。订阅用例比较订阅自己的私钥、全局私钥、私钥错误、未加密文件、加密的分享链接，以及全局私钥无效时加密订阅解密失败、明文订阅不受影响。

用 `python3 compat/linux_soak.py --candidate /path/to/oxidepath` 对安装后的 Linux 内核运行长测。默认保持同一客户端进程运行约一小时，分十二轮重启固定版 AnyTLS 上游，每轮恢复后每十秒检查四种转发。脚本逐行输出 JSON，记录进程常驻内存、峰值常驻内存、文件描述符和线程数，最后输出汇总。用 `--reference-archive` 指定已有的官方压缩包。短跑可设 `--restarts 2 --hold-seconds 3 --probe-seconds 1`。手动运行 `Linux Packages` 工作流时，可通过 `soak-minutes` 在两种架构的安装包上跑十五分钟或一小时，并下载采样数据。

测试检查退出码、握手响应、端到端载荷和目的端是否收到连接。SOCKS5 测试比较握手返回的绑定端口与配置的监听端口。由于 mihomo 可能在内部转发就绪前开始监听，测试用一次实际转发确认服务就绪。DNS 测试服务器记录每次上游查询的协议、名称和类型，并检查响应标志、ID、记录、TTL，以及规则或缓存是否避免了上游查询。

透明 UDP 多目标用例记录了固定版的一个边界：同一客户端先访问真实地址，再访问映射到相同目标的 fake IP 时，回包源地址可能是该真实地址。

`rematch` 出站差分覆盖 `REMATCH-NAME`、子规则表切换、连续重选、代理组内的 TCP 和 UDP 重选、循环及显式指定出站时的转发结果。连接列表显示重选名称、有效子规则表和最终出站。调试日志按 mihomo 输出每轮选表的 `[Rule] use … rules`、`match Rematch rule`、`rematch proxy … update metadata` 和循环告警，其中 `rematch-name` 取的是入站名。

IPv6 命名透明监听器的实测中，mihomo 仍接收 `lan-disallowed-ips` 中列出的来源。Oxidepath 的透明 TCP 仍执行现有 LAN 来源限制。

订阅选路用例记录 HTTP CONNECT 目标和配置内 DNS 查询，验证按规则下载规则集、通过指定代理组下载 HTTPS 节点、`DIRECT` 覆写、重定向、ETag 及 gzip。代理组切换到 `REJECT` 后保留旧节点，未知代理或拒绝规则下源站不收到请求。热重载用例在订阅下载暂停时切换代理组，确认重载完成后仍采用最新选择。

代理订阅和规则集的 User-Agent 差分覆盖 `global-ua` 的默认值、自定义值、空值、配置重载和逐订阅请求头覆盖，并在回环源站核对真实请求。

DNS 拨号链用例（`compat/dns_quic_route_cases.py`）将上游经 SOCKS5 转发。UDP 查询覆盖十种首跳，另用 TCP 查询作对照。分别核对首跳是否收到 TCP 和 UDP、末跳是否转发给 DNS 服务及查询答案。

XHTTP 的 HTTP/3 拨号链（`compat/xhttp_dialer_cases.py`）在前置代理上确认 QUIC 流量的目标端口，在客户端确认内部 UDP 连接的出站链与双向流量。测试在 TCP 回显完成且流仍打开时记录内部连接的数量和 ID，等外层 TCP 关闭再发两次 UDP，核对内部连接是否复用。启用连接池时两次传输共用同一条内部连接，HTTP/3 服务端只接受一次连接。不配置连接池时内部连接的 ID 改变，服务端共接受两次连接。Shadowsocks UoT v2 和 Trojan 还分别测了只上传使用 HTTP/3 和只下载使用 HTTP/3，另一侧用明文 HTTP/1.1。固定版经原生 Shadowsocks UDP 或 VMess 前置时，在本机转发夹具上偶尔中断连接，这两种组合暂未列入稳定基线。

Hysteria v1 拨号用例（`compat/hysteria_v1_dialer_cases.py`）用独立的 v1.3.5 上游检查 9 组组合。前置节点为 Shadowsocks、VMess 或 SOCKS5，传输为普通 UDP、带端口列表的 XPlus 或 WeChat 封装。分别核对首跳控制器记录、TCP 和 UDP 回显，以及客户端的代理组名称。

MASQUE 拨号用例（`compat/masque_dialer_cases.py`）在 HTTP CONNECT 和 SOCKS5 之外，检查 HTTP/3 CONNECT-IP 和 L4 经 Shadowsocks UDP over TCP v2、Trojan、AnyTLS、TUIC 和 Hysteria2 建连。新增 35 项，含首跳目标端口、业务回显和选择组回显。固定版在使用普通 Shadowsocks 或 VMess 作为首跳时有过转发失败，未计入这组可重复的对照。

端口跳跃与前置代理（`compat/quic_hop_cases.py`）分两组对照。32 项首包测试将 `port` 和 `ports` 指向不同的回环端口，或只填写 `ports`。同时核对两个接收端和首跳控制器，区分 Hysteria v1 经普通 VMess 时使用固定端口的行为。另有 32 项检查 Hysteria2 在同一条 TCP 流和 UDP 会话内多次回显、改变目标端口和保留源端口。双向中继丢弃 UDP 载荷超过 1,350 字节的包，以隔离路径探测包对前置协议的影响。普通 VMess 在 13 秒观察期内保持初始目标端口，命名直连、Shadowsocks、SOCKS5（带 Salamander）、Trojan、VMess XUDP、VMess PacketAddr 和经 Shadowsocks 转发的 SOCKS5 可以换目标端口。

QUIC 拨号链用例（`compat/datagram_chain_cases.py`）覆盖 74 种 Hysteria2、TUIC、ShadowQUIC 和 TrustTunnel HTTP/3 拨号组合。每组都连接 TCP 回显端，用同一 UDP 关联轮流访问 IPv4 和 IPv6，检查空报文和 768 字节回包。前置节点的控制器须见到预期的目标端口，客户端须列出对应的内部 UDP 连接。QUIC 握手和确认报文长度随时序变化，只检查每条内部连接的上传和下载计数都为正值。标准 TUIC 将 TCP 和原生 UDP 的会话池分开，TUIC 的 UDP over Stream 与 TCP 共用会话。测试中继双向转发不超过 1,350 字节的 UDP 报文，按来源分别转发不同的 QUIC 会话。这样可以在首跳带额外封装的条件下比较业务转发，避免回环上的大包探测时机影响结果。此限制只用于测试，实际的路径 MTU 探测另有专门用例。

Shadowsocks 2022 UDP 包长用例（`compat/ss2022_datagram_cases.py`）覆盖 AES-128、AES-256 和 ChaCha20 两个方向的 IPv4、IPv6 目标，共 12 项。固定服务端测客户端，再固定客户端测服务端。回环中继对每个方向记录 UDP 载荷长度，源站依次原样回显 1 字节、两个空数据报和 768 字节。每次核对回包地址及载荷，同一轮还核对客户端和目标所见的源端口是否保持不变。固定版的空数据报只含协议要求的字段，和 1 字节包正好相差 1 字节。

原生 UDP 拨号链用例（`compat/datagram_chain_cases.py`）让 Shadowsocks 或 ShadowsocksR 节点通过显式前置代理连接回环中继。51 组对照覆盖 20 种前置协议或传输组合、两层与三层代理、主机名、IPv6 中继、选择组和拒绝规则。客户端从同一源端口交替向两个目标发送数据，校验回包、空载荷和关联复用。另在前置代理上核对中继目标，在本地控制器上逐跳核对选路和字节计数，关闭首跳后等待所有相关 UDP 连接消失。最后的 768 字节载荷大于前三个报文连同封装的总量，用于确认各层计数已经记入最后一包。ShadowsocksR 的回环互通只测 `origin` 和 `plain`，使用与其 UDP 报文格式相同的 Shadowsocks 流加密入站。

SOCKS5 拨号链用例（`compat/socks5_dialer_cases.py`）让固定版运行首跳服务，最后一跳用回环 SOCKS5 服务记录协商与中继。上游写出中继地址后再登记控制连接，测试分别读取请求和登记结果，避免在登记之前就按空队列判为未连接。38 项检查覆盖同一关联交替发送 IPv4、IPv6 空载荷与 IPv4、回复源端口变化、选择组和三层中继。控制器需要分别显示内层与全局计数，删除内层记录会结束整条 UDP 链。自 v1.19.36 起，Shadowsocks 的 UoT v1 与 v2 内层上传均只计载荷。显式首跳为 Shadowsocks 或 SOCKS5 时，禁用该节点或选择组的 UDP 不会阻止拨号链使用它的 UDP 能力。前一跳按规则拒绝 UDP 时，只能建立控制连接。

另有 4 项突发回复对照。首跳分别使用 SOCKS5 或 Shadowsocks，再选择是否增加一跳 SOCKS5。末端在同一 UDP 会话连续发回 37 条报文，交替使用 IPv4、IPv6 源地址，逐包改变端口和载荷长度，含一条空载荷。核对客户端收到的完整报文集合、代理端口、每跳上传与下载字节数，以及控制器关闭会话后的清理。

8 项突发请求对照将同样的四种链路各测两次，一次使用 IP，一次混用 IP 和静态域名。客户端在同一关联中连续发送 37 个变长数据报，每个都换端口，交替使用 IPv4 和 IPv6。检查末跳收到的地址、来源和请求顺序，再核对所有回包、每跳流量和关闭后的清理。连同上面的 38 项常规和 4 项突发回复，共 50 项。

节点宽松性用例对 18 种出站类型分别检查空名称、空服务器、端口 0、超出范围、负数、字符串、空字符串和缺省端口的配置检查结果。与固定版一致，空名称和空服务器可以加载（Mieru 除外，Sudoku 要求服务器），端口按弱类型读取，范围到拨号时才检查；缺省或空字符串端口报错，Hysteria 与 Hysteria2 的端口可省略。空名称节点出现在控制器列表中，可被代理组引用并转发。空服务器在解析时失败。经记录请求的 HTTP CONNECT 拨号代理连接时，13 种出站对 0、65535、65536、70000 和 -1 端口的请求与固定版一致：超出范围或负数的端口按 0 端口发起 CONNECT，AnyTLS 按 16 位回绕（70000 为 4464，-1 为 65535），Mieru 与 Sudoku 在配置检查时拒绝 0 及超出范围的端口。不经拨号代理时，固定版对超出范围的端口报告无效端口，Oxidepath 向 0 端口拨号，两者都不建立连接。证书指纹无效（含浏览器名称）时，HTTP、SOCKS5 的 TLS、Hysteria、Hysteria2、TUIC 和 Restls 插件在配置检查时报错，Trojan、VLESS、VMess、AnyTLS、TrustTunnel、GOST Relay 及 Shadowsocks 的 v2ray-plugin、shadow-tls 插件照常加载，连接时与固定版一样在 TCP 连通后、发出 ClientHello 前断开；格式有效但不匹配的指纹照常握手，不走 TLS 的节点忽略该字段。

节点宽松性用例还将 82 条分享链接逐条作为文件订阅加载，比较控制器给出的节点名称、类型及 UDP、UoT 等字段。82 条均要求与固定版一致，覆盖无名称链接的空名称与 `-01` 序号、Trojan 恒报告 UoT 等情况。`leniency-share-01` 和 `leniency-share-77` 是整段 Base64 带填充的旧式 Shadowsocks 链接。两边均能导入，除节点名外的字段均须与无填充的 `leniency-share-76` 一致（[上游修复 #3649](https://github.com/MetaCubeX/mihomo/pull/3649)）。

Trojan 订阅链接用例从明文和 Base64 文件加载节点，验证百分号编码的密码和名称、控制器列表，以及 TCP、WebSocket、HTTP Upgrade 和 gRPC 各自的 TCP 与 UDP 转发。

WebSocket 握手请求头差分覆盖 VLESS、VMess 和 Trojan 的直连配置与分享链接：VLESS 明文 WebSocket 和 HTTP Upgrade 未设 `Host` 时逐连接生成随机 CDN `Host`，并在未设或为空时填充随机浏览器 `User-Agent`；Trojan、VLESS 和 URL 形式 VMess 分享链接在导入时固定写入随机浏览器 `User-Agent`，Base64 JSON 形式 VMess 分享链接与其余默认场景发送 `Go-http-client/1.1`。

Hysteria2 订阅链接用例覆盖明文与 Base64、认证字段的百分号编码、IPv6 地址、省略端口时的节点加载、IPv4 端口范围与列表、Salamander、证书指纹匹配与拒绝，以及 TCP 和 UDP 转发。

VLESS 订阅链接用例覆盖明文和 Base64、Base64 主机端口、证书指纹、WebSocket 早期数据与 HTTP Upgrade Fast Open 参数、无效参数跳过、`packetEncoding`，以及 TCP、WebSocket、HTTP Upgrade、gRPC 和 XHTTP 的非空 TCP/UDP 载荷转发。

VLESS 加密用例双向验证出站 `encryption` 与入站 `decryption`（`mlkem768x25519plus`）：覆盖 X25519、ML-KEM-768 及两者串联多密钥、`native`/`xorpub`/`random` 三种外观模式与线缆记录头观测、1-RTT/0-RTT 握手及服务端重启后旧票据失效回退 1-RTT 恢复、`0s` 禁用 0-RTT、自定义与默认填充、错误密钥和模式不匹配拒绝、入站无效配置在 `-t` 通过且运行期跳过绑定、无证书直接监听、与 TLS/WebSocket/gRPC/XHTTP 及无外层 TLS 的 Vision 内层 TLS 1.3 直传组合，以及 `vless://` 订阅链接的 `encryption` 参数导入转发。

XHTTP 链接的 `extra` 差分验证自定义填充、会话和序列位置、上行数据位置、连接池和独立下载端点；上下行使用不同 TLS 监听器，并核对各自的 HTTP 方法、Host 和请求头。

VMess 订阅链接用例覆盖 Base64 JSON 和 Xray AEAD 格式、整份 Base64 订阅、旧式 `alterId`、密码套件、TLS、早期数据和 XUDP/packetaddr，以及 TCP、WebSocket、HTTP Upgrade 和 gRPC 的 TCP/UDP 载荷转发。

TUIC 订阅链接用例覆盖 v5（`UUID:密码`）与 v4（`token`）认证信息编码、拥塞控制、SNI 与 `disable_sni`、native 和 QUIC 两种 UDP 中继模式，以及跨 IPv4/IPv6 目标的 TCP/UDP 转发。

`compat/provider_text_cases.py` 逐条检查内联订阅的 `override-expr`。对配置有效的条目，从控制器读取最终节点名。覆盖空分隔符与连续分隔符、组合字符、大小写映射、字节长度、数值类型、数值边界和输出格式。`tostring` 对标量、列表和映射的 YAML 输出与字符串插值、`join` 分开比较，包括引号的选择、折行、多行文本、特殊字符和易与其他类型混淆的字符串。固定版会先把内联节点写成 YAML 再读回，`<<` 键、行首换行加空格的文本和 `-0.0` 等内容因此在求值前已经改变，这几种不在用例内。

在仅接受 `h2` 的回环测试中，Oxidepath 经指定代理下载了规则集。固定版的下载在 TLS 协商后以 EOF 结束。

测试为子进程设置 `SKIP_SYSTEM_IPV6_CHECK=true`，使仅有 IPv6 回环地址的环境也能验证 fake-IPv6 分配。差分和长测只在固定版 mihomo 测试进程关闭回环检测，避免其把同机回显服务误判为代理环路。未设置该变量且各网卡都没有公网 IPv6 地址时，双方都不给 TUN 分配 IPv6 地址，也不使用 `fake-ip-range6`，由 TUN 的自动路由场景验证。

`python3 compat/loopback_cases.py --candidate target/debug/oxidepath` 单独比较回环检测，两端分别以默认设置和 `DISABLE_LOOPBACK_DETECTOR=true` 运行，结果固定在 `loopback_expected.json`。配置含混合端口、SOCKS 端口和命名直连 `second`，按 `IN-PORT` 将 SOCKS 端口的流量交给 `second`，其余走 `DIRECT`。TCP 用例经 HTTP CONNECT 或 SOCKS5 先连到本进程的监听端口，再在隧道内发起下一跳，比较是否到达回显源站；UDP 用例让 SOCKS5 数据报的目标是本进程的 UDP 中继，内层再指向回显源站。固定版开启检测时，同一直连实例的第二跳被拒，跨实例（`DIRECT` 到 `second` 或反向）照常转发；关闭检测后全部转发。被拒的一跳可能先回复成功再断开，回复受时序影响，用例只比较回显结果、源站是否收到连接，以及是否在 2 秒内结束。

`python3 -B compat/loopback_reuse_cases.py --candidate target/debug/oxidepath --reference-archive 官方压缩包路径` 复现 FreeBSD 并发下载时的 TCP 端口复用。用例在 Linux 6.3 及以上用 `IP_LOCAL_PORT_RANGE` 为单个客户端指定代理出站正在使用的源端口，分别让两条连接的目标只差端口或只差 IP。固定版默认误拒这两种连接，关闭检测后能转发，但 `/connections` 有时把客户端进程识别为代理自身。oxidepath 对能确认监听地址的 TCP 入站核对连接两端，要求两种连接都能转发，进程名和路径都属于实际客户端，同时默认仍拒绝真正连回代理的嵌套请求。透明入站等无法确认监听地址时，回环检测保留按来源判断的行为。脚本由兼容性测试自动发现，内核不支持该套接字选项时明确报错。

同一脚本还让双栈客户端用 IPv6 套接字连接 `::ffff:127.0.0.1`。监听端看到 IPv4 来源，而 Linux 将客户端套接字列在 IPv6 表中。v1.19.36 与 oxidepath 都能识别出实际客户端的进程名和路径，脚本对双方作相同要求。

在 QEMU 用户态运行 MIPS 程序时，内核套接字诊断接口可能返回 `EPROTONOSUPPORT`，固定版在此环境下未识别出测试客户端。oxidepath 仅在这个错误下尝试按 TCP 两端从 `/proc/net` 识别进程。读取失败、来源不唯一或缺少另一端地址时不猜测进程。平台测试直接核对控制器返回的进程和 UID。

Linux 还允许两张网卡上的 TCP 连接具有完全相同的两端地址和端口。用两对虚拟网卡隔离复现时，一条绑定网卡的 IPv4 映射连接和一条未绑定网卡的 IPv4 连接也可以同时建立。已知 TCP 两端时，oxidepath 在同一个网络命名空间内核对 IPv4 和映射 IPv6 记录，发现不同的 UID 或 inode 就把进程视为未知。内核不支持 IPv6 诊断时保留精确的 IPv4 结果。

DNS 过期缓存用例阻塞上游刷新响应，检查 UDP 和 TCP 查询继续得到 TTL 为 1 的旧记录，随后读取后台刷新写入的新记录。

命名 DNS 出站用例（`compat/local_node_cases.py`）通过同一 TCP 连接和 UDP 源端口查询 12 条 TXT、300 条 TXT 和 180 条 A 记录。分别省略 OPT 和通告 512、1232、2048、4096 字节，核对报文 ID、长度、记录数、标志、每条记录的内容与次序。记录与问题同名且大小写一致时，A、AAAA 和 TXT 应答可直接引用问题名称。UDP 上限为 2048 字节时，180 条 A 记录中能保留 125 条。TCP 连发 16,384 字节和 512 字节查询，两次应答都必须可读。命名出站和 TUN 劫持会关闭发送 16,385 字节查询的 TCP 连接，独立 DNS 监听器可继续接收 32 KiB 查询。

`compat/tun_dns_wire_cases.py` 另在 1500 MTU 的 `gvisor` 配置中，通过真实网卡路由验证 IPv4 和 IPv6 的分片重组。每种地址各比较 6 种长度的 TCP 和 UDP DNS 查询及 6 组直连数据报，核对 20,000 字节的完整上行、至多 16,384 字节的回包及后续小报文。两轮固定版观察中，`system` 没有收到跨 MTU 的 IPv4 和 IPv6 UDP 报文，`mixed` 只收到 IPv4。oxidepath 的各栈配置共用重组实现。固定版直连回包超过 16 KiB 时本机观察到截短，oxidepath 保留完整数据，超过该长度的回包不计入一致项。

DNS 报文用例在 `redir-host` 与 `fake-ip` 模式下，以 UDP 和 TCP 向监听器发送 80 种报文，记录应答和上游实际收到的查询。监听器沿用 miekg/dns 的默认接收规则：QR 置位的报文不回应；QUERY 和 NOTIFY 以外的 opcode 回 NOTIMP，问题数不为 1、回答或授权记录超过 1 条、附加记录超过 2 条时回 FORMERR，这两种拒绝只回带请求 RD、TC、RA、AD、CD 位的报头。NOTIFY 按普通查询转发上游。问题段在名称后截断时，缺少的类型或类按 0 处理，各段记录数多于实际记录时按实际数量处理；只有报头时回 SERVFAIL。应答的 RD、CD 仅在 QUERY 时沿用请求；hosts 与 fake-IP 应答另保留请求的 AD、TC 位和 OPT 记录。新鲜的上游应答原样带回上游的 OPT，缓存后不再带。缓存只按问题的名称、类型和类区分，带 DO、CD 位或 Cookie 等 EDNS 选项的查询与普通查询共用缓存。上游返回 SERVFAIL 或 REFUSED 时客户端收到 SERVFAIL，后台再重试一次，重试成功的应答写入缓存。上游应答只按报文 ID 匹配。UDP 应答超过客户端缓冲区（无 OPT 时 512 字节）时按压缩后的长度逐条保留能放下的记录并置 TC 位。客户端通告的 EDNS 缓冲区小于 512 字节（含 0）时，hosts、fake-IP 应答回显的 OPT 和转发上游的查询都保留原值，截断仍按 512 字节计算，上游应答和缓存应答的 OPT 不受影响。TUN 劫持的 DNS 用同样 80 种报文对照：不经过上述接收规则，QR 置位的报文和任意 opcode 都按查询转发并保留 opcode，RD、CD 仅在 QUERY 时沿用请求（hosts 与 fake-IP 应答始终沿用）；没有问题时回 SERVFAIL，多个问题按第一个应答并把全部问题以不压缩的名称转发上游；记录数多于实际时按实际数量处理，声明的问题缺失或报文无法解码时不回应。TCP 用例另让服务端先关闭的 `q-badptr` 与后续 `https-ad` 复用同一客户端源端口，验证 `TIME_WAIT` 期间立即重连不超时。

DNS 回退用例以不同地址响应区分主上游和回退上游，记录实际查询路径。覆盖策略优先、仅回退域名、IPv4 映射地址、CNAME、主上游静默和错误响应，以及通过回退解析发起的代理连接。启用回退需显式设置 `fallback-filter.geoip: false`。

直连 DNS 用例比较 `direct-nameserver` 对 TCP 和 UDP 拨号的影响、`direct-nameserver-follow-policy`、IP-CIDR 先匹配再解析、hosts 优先及直连上游返回 NXDOMAIN 时的行为。规则解析用例另比较 IP 类规则按需解析域名目标时的 `debug` 日志：解析成功的 `[DNS] 域名 --> IP` 与查不到地址时的 `couldn't find ip`，hosts 中的名称在匹配前已有地址，不再解析。用例还检查主查询、代理节点和直连目标使用各自的上游，控制器可以清理直连缓存，并核对 `system` 与 `system://` 的配置接受情况。

`compat/dns_direct_cases.py` 另有 8 项前置拨号检查。`dialer-proxy` 指向 `DIRECT`、选中 `DIRECT` 的代理组或命名直连节点时，固定版把代理服务器的域名交给 `direct-nameserver`，未配置时交给普通解析器。普通解析器如果还要经过同一代理，连接可能无法建立（[上游问题 #2578](https://github.com/MetaCubeX/mihomo/issues/2578)）。Oxidepath 在这三种路径的 TCP 和 SOCKS5 UDP 控制连接上都按代理服务器解析，使用配置的 `proxy-server-nameserver`。用例分别统计三个回环 DNS 上游的请求次数，并检查实际转发。其余两项要求与固定版一致。命中静态 `hosts` 时不查询上游，前置为远端 HTTP 代理时把域名原样交给它。

fake-IP 规则用例检查混合大小写查询在精确、后缀、关键字、通配符、显式区分大小写的正则和 classical 规则集中的匹配结果，以及域名条件的优先级、IPv4 与 IPv6、真实地址是否触发上游查询、默认动作、hosts 优先级和规则集刷新。`RULE-SET` 覆盖域名及 classical 规则集，配置校验覆盖无效动作、无效正则、未知规则集及不适用的 IP 条件。

DNS 上游路由用例记录 HTTP CONNECT 的目标、引导 DNS 查询和代理节点 DNS 查询。覆盖显式代理及含空格的代理组、域名及 IP 规则、主上游、策略和回退、直连覆写与拒绝，以及回环地址跳过网卡绑定。AnyTLS 和 SOCKS5 用例通过固定版上游验证 UDP DNS，另检查 SOCKS5 截断后改走 TCP，以及 AnyTLS 鉴权失败时源站收到的查询数为零。

QUIC DNS 路由用例通过固定版的九种入站验证普通 UDP DNS。DoQ 和 HTTP/3 DoH 使用 AnyTLS、SOCKS5、Hysteria2 和 VLESS 上游，覆盖指定节点、代理组、规则、IPv6、连接复用、拒绝及认证失败，并检查数据确实经代理到达 DNS 上游。普通 UDP DNS 路由失败时，日志显示测试前是否已记录中继监听、路由匹配次数、上游实际收包次数、DNS 响应标志和用时。

DoQ 用例使用基于 Quinn 的回环夹具（ALPN `doq`），覆盖默认端口、IPv4/IPv6 与域名上游、IP 地址的 DoQ 引导上游、引导缓存、连接复用与重连、RFC 9250 线缆零消息 ID 与响应 ID 还原、`#DIRECT` 及证书校验选项。

DoT 用例覆盖 IPv4/IPv6、引导解析、复用与禁用复用、连接失效后重试以及证书选项。

DoH 用例分别使用只协商 `h2` 的 TLS 回环服务和只接收 QUIC 的 HTTP/3 回环服务，比较 HTTP/1.1、HTTP/2 和 HTTP/3 的引导解析、GET 报文、非 200 响应、无效 DNS 报文，以及证书校验跳过和名称覆写。HTTP/3 另验证多次查询复用同一连接，并用数字地址的 DoH 上游引导域名上游。

系统 hosts 用例从本机 `/etc/hosts` 选取一个非 `localhost` 的回环地址别名，比较默认启用、禁用、配置覆写、fake-IP、代理拨号及 DoT/DoQ 域名上游的引导解析；独立单元测试检查文件解析和缓存到期后的刷新。CI 会添加专用别名 `oxidepath-system-host.test`，本地没有其他合适别名时也需要先添加该回环别名。

`rcode://` 上游用例覆盖六种本地响应、UDP/TCP 和 EDNS、多上游优先级、域名策略、回退以及禁止作为引导上游。

`python3 compat/dhcp_cases.py --candidate target/debug/oxidepath` 单独比较 `dhcp://` 上游，结果固定在 `dhcp_expected.json`。脚本在 `unshare -rn` 中用 veth 连接两个网络命名空间，对端运行 DHCP 和 DNS 夹具。场景覆盖单个和多个 DNS 服务器、OFFER 不含 DNS 选项、先收到不匹配事务号的干扰报文、DHCP 服务器无应答、网卡不存在和网卡没有 IPv4 地址，并比较配置检查。用例记录 DISCOVER 的报文字段、DNS 查询的源地址、两次连续查询的应答与耗时：无应答时两次查询各等待约 5 秒，期间只发出一次 DISCOVER。

`python3 compat/quic_ecn_cases.py --candidate target/debug/oxidepath` 在 `unshare -rn` 中抓取回环网卡上 Hysteria2 外层 UDP 报文的 ECN 位，结果固定在 `quic_ecn_expected.json`。被测程序分别作为客户端和服务端，另一端为固定版，比较默认、`quic-go-disable-ecn: true` 和 `false` 时是否出现 ECT(0)，以及 `QUIC_GO_DISABLE_ECN=true` 环境变量和重载后的粘滞效果：默认配置禁用后，再次加载 `false` 也不再标记。启用 ECN 时，固定版的部分报文仍不标记，quinn 从首个报文起标记，用例只比较各方向是否出现标记。GSO 不改变线上报文，未单独比较。

`python3 compat/cachefile_cases.py --candidate target/debug/oxidepath` 比较从 mihomo `cache.db` 继承状态，结果固定在 `cachefile_expected.json`。每个场景先用固定版在同一目录中切换代理组、写入两条 `/storage`、分配两个 fake-IP 并加载带 `subscription-userinfo` 的代理订阅，再关闭订阅服务，用被测程序在该目录启动。场景包括正常退出、强制结束、`cache.db` 损坏和没有 `cache.db`，比较代理组选择、存储内容、按倒序查询的已有和新域名 fake-IP，以及订阅流量信息。强制结束时固定版未保存 fake-IP 分配位置，两边都会从头分配。

`python3 compat/shadowsocks_cipher_cases.py --candidate target/debug/oxidepath` 比较 Shadowsocks 各加密方法，结果固定在 `shadowsocks_cipher_expected.json`。每种传统 AEAD、流加密、`none` 和 AEAD-2022 方法各跑两轮：被测程序作出站连接固定版入站，以及固定版出站连接被测程序的入站。每轮比较双方的配置检查、经混合端口回显约 24 KiB 的 TCP 数据和一次 UDP 往返。另比较入站的大写、`AEAD_` 和 `dummy` 别名，无密码的 `none`，非 AEAD 方法配置 `users` 时监听器不启动，AEAD-2022 AES-GCM、AES-CCM 与 ChaCha8 的多用户身份头，以及过长和过短的 AEAD-2022 密钥。AEZ、LEA、Rabbit 和 XChaCha8 另有 Rust 单元测试，按 Go 实现生成的向量逐字节核对。其中 Rabbit 沿用 `rabbitio` 不同于 RFC 4503 的计数器更新，XChaCha8 用 20 轮 HChaCha 派生子密钥。

`python3 compat/upgrade_cases.py --candidate target/debug/oxidepath` 单独比较 `POST /upgrade`，结果固定在 `upgrade_expected.json`。固定版升级时只信任内嵌的 Mozilla 根证书，离线夹具无法走通成功路径。脚本在 `unshare -rnm` 中用配置 `hosts` 把 GitHub 域名指向本机 443 端口的 TLS 夹具，并用 `SSL_CERT_FILE` 让系统信任夹具 CA，再比较 GET 和未认证请求、夹具未监听、系统信任的证书、`channel=Release` 以及按规则 `REJECT` 时的状态码、错误前缀、可执行文件和工作目录是否保持不变、程序是否继续运行，以及夹具是否收到连接、完成握手或收到 HTTP 请求。两者的升级源不同：固定版读取 mihomo 的 `version.txt` 和 `.gz` 包，本程序读取 Oxidepath 发布 API、`.tar.gz` 包和 `.sha256`。下载、校验、备份、替换和失败回退由 Rust 单元测试覆盖。

`python3 compat/bundle_cases.py --candidate target/debug/oxidepath` 单独比较规则包，结果固定在 `bundle_expected.json`。`compat/sevenzip.py` 按 7z 格式生成 `BundleMRS.7z`，每个文件单独成块，分别使用 LZMA2 和 Copy 编码，后者另将头部经 LZMA2 编码；另测小写文件名、缺少归档和损坏归档。每轮在同一配置中比较十个规则集：缓存缺失、缓存无效、已有有效缓存、包内路径不存在、包内内容无效、`format: text`、默认哈希缓存路径、`type: file`、`type: inline`，以及包内条目早于 `interval` 时的强制刷新。用例记录规则数、更新时间是否取自包内条目、远程请求次数、缓存文件内容和 `[Provider]` 日志，并比较配置检查的退出码。固定版过期时启动即连续下载两次。

MRS 样本由固定版 mihomo 的 `convert-ruleset` 生成。`convert-ruleset` 用例比较解压后的 MRS 内容、反向导出的文本、告警级别与消息、错误文案和目标文件状态。两边的 zstd 编码器不同，压缩后的字节不一致，但解压结果相同，彼此可以读取。mihomo 合并网段时把 IPv4 映射的 IPv6 网段排在 IPv6 一侧，读回时又转换为 IPv4，生成的 MRS 因此可能乱序。Oxidepath 按原顺序读取，并用与 Go `sort.Search` 相同的二分查找匹配。`classical` 规则集含有条目时 mihomo 会解引用空指针并崩溃，Oxidepath 改为报告 `invalid format`，两者都以状态 `2` 退出。用例覆盖精确域名、通配符、Unicode、IPv4 范围边界、IPv6、控制器列表、缓存字节一致性，以及更新无效时保留当前规则和缓存。

逻辑规则用例覆盖嵌套 `AND`、`OR`、`NOT`、多层 `SUB-RULE`、空子表和未命中的回退、UDP 遇到仅支持 TCP 的出站时继续外层匹配，以及 `/rules` 与 `/connections` 中的规则类型和表达式。配置检查覆盖畸形条件、未知规则集和子表，以及直接和间接的子表循环。

保留策略用例覆盖 `PASS` 和 `PASS-RULE` 在顶层规则、嵌套调用和监听器直选子表中的行为，验证 `select` 组切换、HTTP 和 UDP 的转发或终止，以及控制器显示的策略类型。调试日志覆盖 `PASS match Pass rule`，以及规则命中但出站不支持 UDP 时跳过该规则的 `UDP is not supported`。

SOCKS5 TLS 测试使用临时 CA、代理服务器证书及客户端证书，验证证书失败时代理服务器未收到 SOCKS5 请求，同时覆盖指纹固定和双向 TLS 下的 TCP 转发及 UDP 中继。

命名 TLS 监听器用例比较 HTTP 正向代理和 CONNECT、SOCKS5 认证与 CONNECT，以及通过 TLS 控制连接建立 UDP ASSOCIATE 后的数据报转发。用例还验证缺少客户端证书和明文连接时的拒绝行为。

HTTP CONNECT 出站复用 TLS 验证器。套件比较 CONNECT 目标、认证和请求头，并验证响应头后紧随的数据完整到达客户端。传入 `--candidate` 时，也会让 Oxidepath 与固定版 mihomo 互相作为 CONNECT 上游。规则模式遇到 HTTP 出站时继续匹配 UDP 规则。全局模式选中 HTTP 出站时，会丢弃新到的 IPv4 和 IPv6 UDP 会话。Oxidepath 将上游响应头限制在 64 KiB 和 128 个字段。

Shadowsocks 用例以固定版 mihomo 的 Shadowsocks 入站作为真实上游，两种内核都连接同一版本的上游。用例覆盖四种密码套件、跨多个加密块的 TCP 载荷、与 CONNECT 同批到达的首包、由上游解析的 TCP 域名、UDP 多目标与空数据报，以及关闭 UDP 后继续匹配规则。

运行 `python3 compat/run.py --dial-retry-only --candidate target/debug/oxidepath` 复验 16 项 TCP 拨号、5 项 SOCKS5 UDP 关联和 14 项握手时限用例。HTTP CONNECT、SOCKS5 和 GOST Relay 回环服务记录握手请求和应用数据的接收次数，覆盖提前断开、第 10 次握手才成功、用尽重试次数，以及收到应用数据后关闭。上游发送完整的 SOCKS5 拒绝回复并关闭连接时，固定版仅拨号一次。SOCKS5 UDP 另检查协商中断、回复截断和无效地址类型后的恢复，以及 IPv4 与 IPv6 目标共用关联。测试没有比较每次退避的精确时长，也未验证 SOCKS5 拒绝回复后上游保持连接时的行为。

时限用例让回环上游保持沉默，或先等待 1.5 秒断开再保持沉默。HTTP CONNECT 和 SOCKS5 从收到首次握手请求到连接关闭均约 5 秒，测试接受 4.25 秒到不足 5.9 秒。GOST Relay 在第 6.25 或 11.5 秒收到拒绝时不再重拨，重试中收到成功回复时仍可回显 TCP 和 UDP 载荷。未比较持续沉默的中继、嵌套代理或 DNS 上游的等待时间。

运行 `python3 compat/run.py --smux-only --candidate target/debug/oxidepath` 复验 176 项通用复用行为。用例覆盖 14 种监听器的 `mux-option` 校验、出站开关和连接数的类型转换、字段名大小写优先级，以及 TCP Brutal 参数的配置校验。两端互通时通过回环中继统计外层连接数，并检查控制器的 UDP 与 UoT 字段。VLESS 入站承载 UDP 的回归用例使用默认线程栈，VMess 和带填充的 smux v1 测试在首条 TCP 数据发出后立即等回显，检查缓冲区能否及时刷新。

另运行 `python3 -B compat/smux_recovery_cases.py --candidate target/debug/oxidepath --reference-archive 官方压缩包路径` 复验 [上游 #3568](https://github.com/MetaCubeX/mihomo/issues/3568)。回环中继先延迟一个目标的响应，其他流仍能传输时应继续共用连接。随后暂停整条连接，两端都不发关闭信号。固定版在 `max-connections: 1` 下继续复用无响应的连接，候选应改用新连接。恢复转发后，原来的流仍应能读写，源站不能重复收到任何请求。

TCP Brutal 用例通过独立的 smux v1 回环对端检查带宽交换子流、速率单位和协商后的请求。服务端未启用时，通过带填充的 Shadowsocks 连接分别验证三种复用协议。两端在 HTTP CONNECT 失败前都发起了 20 次协商请求。本机未加载 `tcp-brutal` 模块，服务端启用路径只核对了内核拒绝时的响应。客户端成功路径由回环对端模拟同意协商。

运行 `python3 compat/run.py --hysteria2-inbound-only --candidate target/debug/oxidepath` 复验 39 项 Hysteria2 入站相关行为，其中包含双向 UTF-8 密码认证、UoT v1 和 v2、IPv4 与 IPv6、空数据报和 8192 字节载荷。测试经固定版客户端将 UoT 帧写入 TCP 流，与原生 QUIC 数据报分别验证。

先构建 `cargo build --locked --example xhttp_h3_fixture`，再运行 `python3 compat/run.py --sudoku-only --candidate target/debug/oxidepath` 可复验 701 项 Sudoku 行为。夹具路径可用 `--xhttp-h3-fixture` 指定。v2 的 188 项包含 41 项配置检查、106 项双向数据传输和路由检查、12 项 SOCKS5 和 HTTP 前置代理检查、21 项先发数据、半关闭、回退和 HTTP 响应检查，以及 8 项独立 HTTP/2 与 HTTP/3 反向代理检查。每个方向都让另一端运行固定版。UDP 覆盖空数据报、8 KiB 数据报、相同来源的复用与不同来源的隔离。

v1 的 94 项 sing-mux 观测覆盖双向 TCP 并发、半关闭、IPv4 与 IPv6 UDP、空数据报及控制器字段。使用 `smux` v1 的两端半关闭用例都未收到回显，固定版和 Rust 表现相同。145 项 HTTP 流式与轮询观测包含两端与固定版的互通、控制请求、折行与无冒号请求头处理和本地 HTTPS 中继。故障测试先让下行返回一次 503，再丢弃首批上传的成功响应，检查重试使用相同序号和内容，并确认后续回显没有重复。78 项 WebSocket 观测覆盖双向互通、升级校验、重复握手、回退转发和使用临时 CA 签发证书的本地 TLS 中继。106 项复用相关观测同时覆盖出站和入站，包括服务端先发问候的场景。回环中继记录底层连接数，控制器主动断开共享连接后，先确认出现新的连接，再发起下一次请求。

运行 `python3 compat/run.py --ssh-only --candidate target/debug/oxidepath` 可复验 72 项 SSH 行为。38 项使用本机 OpenSSH 的 `ssh-keygen` 和 `/usr/sbin/sshd`，按客户端标识行计数已建立的 SSH 传输。另 21 项用 [ssh_fixture](../examples/ssh_fixture.rs) 在回环上为主机和用户分别生成一次性 `ssh-mldsa44-ed25519` 密钥，验证文件和内联私钥、带引号的前置选项、制表符、注释、每项只采用首个有效密钥、类型不匹配和未闭合引号。对端在验证用户签名后仅回显通道数据。默认协商和显式算法均能传输，主机公钥不匹配或只允许 Ed25519 时拒绝连接。

还有 13 项使用同一回环夹具的 `--methods` 模式，另生成一次性 Ed25519 密钥。每项同时检查回显和每条 SSH 连接的认证请求顺序，仅合并拨号重试中的相同序列。先发 `none`，接受免认证时直接打开通道。否则只使用服务端声明的方法。两种方法都可用时公钥优先，公钥被拒后按返回列表决定是否继续。还覆盖先公钥后密码、先密码后公钥、缺少第二步凭据以及只提供键盘交互的服务端。测试只在回环服务内验证预置的测试字符串，不访问系统账号。

另用 `python3 -B compat/ssh_redir_cases.py --candidate target/debug/oxidepath --reference-archive 官方压缩包路径` 检查 [上游 #3600](https://github.com/MetaCubeX/mihomo/issues/3600)。脚本在隔离网络的回环网卡上配置 IPv4、IPv6 文档地址，临时 OpenSSH 只允许向指定数字地址和端口转发。固定版在 `redir-host` 查询后把原先可用的两个数字目标都换成了域名，服务器拒绝连接。oxidepath 继续按还原的域名选组、匹配规则，实际 SSH 转发保留真实 IP。客户端直接指定域名或访问 fake-IP 时，仍需遵守服务端对域名的限制。

运行 `python3 compat/run.py --mieru-only --candidate target/debug/oxidepath` 可复验 126 项 Mieru 行为，包括 29 项拨号链和 11 项 TCP 超时观测。空闲测试通过 `unshare -ru` 在独立 UTS 命名空间中分别设置主机名 `oxidepath-compat` 和 `oxidepath-compat-timeout`。在 Mieru 3.41.0 下，单段读取期限分别是 64 秒和 108 秒。第 31 秒发送一个字节，第 68 秒只有短期限的半包连接关闭。每轮约 68 秒，使用独立连接核对超时前后、默认配置、单字节读取、双向收发、服务端单向下发与重连。关闭复用时，直连和经 SOCKS5 两组各新建六条 UDP 关联，检查首包回显和对端隔离。每一跳都用固定版转发，并通过该跳控制器确认传输协议和目标端口。

OpenVPN 可用 `python3 compat/run.py --openvpn-only --candidate target/debug/oxidepath` 复验 248 项。每轮包含一组持续 62 秒的换钥验证。Python 对端用内存 TLS 读写控制通道，独立校验和解密数据包。解出的 IP 包经回环交给 `masque_ip_fixture --ip-peer` 的隔离 TCP、UDP、DNS 服务。使用更新后的夹具，编译命令为 `cargo +1.89.0 build --locked --example masque_ip_fixture`。不需要 OpenVPN 守护进程或系统 TUN 权限。

MASQUE L4 可单独使用 `python3 compat/run.py --masque-l4-only --candidate target/debug/oxidepath` 复验，依赖 `trusttunnel_fixture` 的 HTTP/3 回环服务。其中 13 项检查 L4 的隧道内 DNS。夹具把发往 `192.0.2.53:53` 的 CONNECT 当作 TCP DNS 服务器并记录查询。固定版经节点自身的 CONNECT 访问 `tcp://` 解析器，A 应答按 TTL 缓存，空的 AAAA 应答每次重查。`udp://` 解析器不发出连接，域名解析失败。静态 `hosts` 和 IP 目标不查询。`ip-version: ipv4` 时只查询 A，并拒绝 IPv6 字面目标。HTTP/2 和 HTTP/3 CONNECT-IP 共用 `masque_ip_fixture`，分别使用 `python3 compat/run.py --masque-ip-only --candidate target/debug/oxidepath` 和 `python3 compat/run.py --masque-quic-only --candidate target/debug/oxidepath` 复验，并均包含服务端优雅关闭隧道后的断线重连及既有 UDP 会话恢复用例。隧道内 DNS 使用 `python3 compat/run.py --masque-dns-only --candidate target/debug/oxidepath`，其中新增 14 项加密 DNS 用例覆盖 HTTP/2 与 HTTP/3 隧道内的 DoT、DoH、DoQ、DoH3、不可信证书拒绝与 `#skip-cert-verify=true`。

`--masque-dns-only` 另含 21 项隧道内 DNS 缓存用例，`--wireguard-only` 另含 24 项（含 8 项外层 SOCKS5 断连重连期间未过期缓存保留、离线期间过期后台刷新失败及恢复后重新刷新的缓存边界用例）。夹具按名称返回 TTL 60、3、0 的应答，以及不带或带 SOA 的 NXDOMAIN，并逐条记录查询。固定版为每个节点的 `dns` 建立独立解析器，默认缓存 4096 条。TTL 内重复的 TCP 和 UDP 解析只查询一次，截断后改走 TCP 的应答也会缓存。TTL 为 0、空应答和不带 SOA 的 NXDOMAIN 不缓存，带 SOA 的否定应答按 SOA 的 TTL 缓存。过期后先返回旧应答，再在后台重新查询。`POST /cache/dns/flush` 不清空节点内的缓存，配置重载后重新查询。WireGuard 用例在只配置隧道 IPv4 地址时仍查询 AAAA，可确认查询地址族只取决于 `ip-version` 和全局 `ipv6`。`ip-version: ipv4`、全局 `ipv6: false` 时，启用隧道 DNS 的 TCP 拒绝 IPv6 字面目标，UDP 和未启用隧道 DNS 的 TCP 仍转发。`ip-version: ipv6` 时，IPv4 的 `server` 无法解析，隧道不可用。`--masque-dns-only` 另含 5 项 MASQUE 地址族用例，使用仅有 IPv6 地址的 CONNECT-IP 隧道。启用隧道 DNS 时，全局 `ipv6: false` 或 `ip-version: ipv4` 会拒绝 TCP 的 IPv6 字面目标。未启用隧道 DNS 时，TCP 字面目标不受这两项限制。UDP 字面目标均直接发送。OpenVPN 与 MASQUE 共用这段解析逻辑，未单独实测。

`--wireguard-only` 另含 8 项对端地址用例。两个对端中，第二个分别缺少 `server`、`server` 为空、缺少 `port` 或域名无法解析。固定版启动设备时须解析每个对端的地址，前两种和无法解析时整台设备不可用，第一个对端也无法转发，配置检查仍通过。缺少 `port` 时设备可用。固定版不支持未配置初始地址、等待对端连入后再漫游的用法，Oxidepath 行为相同。拨号链使用 `python3 compat/run.py --masque-dialer-only --candidate target/debug/oxidepath`，需要两种回环夹具。

运行 `python3 compat/run.py --mekya-only --candidate target/debug/oxidepath` 可复验 66 项 VMess Mekya 场景，包括 23 项配置、9 项监听器 HTTP 响应、6 项客户端请求和 28 项双向互通。

运行 `python3 compat/run.py --mkcp-only --candidate target/debug/oxidepath` 可复验 99 项 VMess mKCP 场景。SOCKS5 拨号链通过中继控制器核对 UDP 连接，丢包重传场景由回环中继分别在两个方向丢弃、乱序和复制数据报。

运行 `python3 compat/run.py --shadowtls-inbound-only --candidate target/debug/oxidepath` 可复验 264 项 ShadowTLS 入站行为。其中 84 项检查六种监听器的配置，32 项比较关闭或缺少安全层时的配置检查与端口状态，19 项检查监听与回退，12 项检查用户身份与严格模式，103 项使用固定客户端反向验证互通，另有 14 项确认 HTTP、Mixed、SOCKS 忽略该字段。握手目标和内层服务均在本机回环地址。

运行 `python3 compat/run.py --tlsmirror-only --candidate target/debug/oxidepath` 可复验 VMess TLSMirror。共 170 项，含 62 项配置、16 项监听器校验与启动观测、92 项互通和请求观测。VLESS 无证书时固定版可能在启动期间短暂绑定端口，用完整请求的回显判断服务是否可用。

运行 `python3 compat/run.py --ss-early-only --candidate target/debug/oxidepath` 可复验 Shadowsocks 的 18 项首包行为。使用 AES-128-GCM，分别搭配 JLS、ShadowTLS v1 至 v3、ResTLS 的 TLS 1.2 和 1.3。回环中继检查目标地址是否与 CONNECT 中已到达的 5 字节或 1024 字节数据一起加密。等待服务端问候时先单独发送目标地址。ShadowTLS v1 统计握手后的字节总数，其余组合检查对应的 TLS 记录长度。AEAD-2022 和大首包分片时序尚未纳入这组观测。

运行 `python3 compat/run.py --gost-plugin-only --candidate target/debug/oxidepath` 可复验 53 项 Shadowsocks `gost-plugin` 行为。回环中继记录 HTTP 请求和 TLS 握手，校验默认 smux v1 的首条子流编号为 3，并将解封后的字节交给固定版 Shadowsocks 监听器。原生 UDP 与分享链接另接普通 Shadowsocks 监听器验证。

运行 `python3 compat/run.py --kcptun-only --candidate target/debug/oxidepath` 可复验 260 项 KcpTun 行为。双向用例分别让候选端连接固定版、让固定版连接候选端。覆盖 `aes`、`aes-128`、`aes-192`、`aes-128-gcm`、`cast5`、`blowfish`、`twofish`、`3des`、`tea`、`xtea`、`salsa20`、`xor`、`none`、`null` 和未知名称。回环中继记录源端口变化，在 Linux 上读取双向 IPv4 TOS。配置校验和实际建连分别验证，例如超大 `framesize` 通过配置检查后仍无法传输。

运行 `python3 compat/run.py --restls-only --candidate target/debug/oxidepath` 可复验 372 项 ResTLS 行为。固定版先跑两轮，候选版分别与固定版的客户端和服务端互通。Shadowsocks 基础用例使用默认脚本，另测短分片、零长度项和多次回应。回环中继记录 TLS 1.2 和 1.3 的客户端记录长度，在对端请求零次、一次和两次回应时，检查中断的长地址是否先于填充记录发出。其余协议的基础用例以及传输和拨号链组合使用 `250?100,350~100,600~100,300~200,300~100`，保留默认长度分布并去掉前两项的回应请求。

客户端脚本的 `64<0` 会中断当前写入。用例让源站暂缓回写，确认放行前只发出一个分片，放行后收到全部数据。省略 `<0` 或只在服务端配置时，放行前已发出两个分片。半关闭用例先确认双向连通，再发送 128 字节并关闭写端。源站读到 EOF 后才回复 `done`。六种协议的两种 TLS 版本和两个方向均完整交付了末段。只有 TLS 1.2 下的 Shadowsocks、Trojan、VMess 和 VLESS 能收到这条回复。Snell 在这里使用非复用的 v4。

Trojan、VMess 和 VLESS 的 WebSocket 常规用例均通过本机 TCP 中继转发，保留原始载荷和握手，不加延迟或重试。运行 `python3 compat/run.py --restls-only --restls-direct-ws --candidate target/debug/oxidepath` 复验原来的直连路径。加上 `--restls-default-script` 可用默认回应请求复测各组合，此时 WebSocket 也走直连。早先只有 VMess 走中继；`4fae3b1` 的全量回放中，Rust 客户端连接固定版服务端的 `restls-vless-ws-out-tcp` 失败一次，单独复跑三次均通过，固定版两端互通也出现过 Trojan 与 VLESS WebSocket 的同类失败，符合下文固定版服务端读取错位的特征。三者统一走中继后，固定版两轮及 Rust 三轮的 372 项均一致。固定版在 Trojan、VMess 和 VLESS 的 WebSocket 或 gRPC 组合中出现过回显超时。两个排查选项和常规用例使用同一份基线。

在 Linux arm64 上用固定版两端互通两轮，再用 `db497d8` 与固定版双向互通一轮。每轮对 VMess WebSocket 直连、普通 TCP 中继和推迟 25 毫秒转发 HTTP 101 响应的中继各测 30 组，每组检查两个方向的 TCP 与 UDP。直连共 360 次检查，固定版两轮各有 2 次失败，互通轮也有 2 次失败。两种中继各 360 次均通过。固定分片长度时仍观察到直连失败，原因未确认。上述计数用于记录波动，不作为通过阈值。

另对固定版直连分两轮各测 24 组，共 192 次检查，TCP 和 UDP 各失败 3 次。六次均已完成外层 TLS 握手，客户端日志能找到回显端口的规则匹配，服务端没有相应记录，回显端未观察到连接或报文。失败时用例会输出这些阶段和耗时，尚未确认具体中断点。

另在 Linux arm64 上用 `strace` 统计回环服务端读取 TCP 数据时请求和实际返回的字节数。每种路径跑两轮，每轮连续建立 48 条连接。固定版作为服务端时，固定版直连、固定分片直连、回环中继、Rust 客户端直连分别失败 13、19、11、8 次。51 次失败都在 WebSocket 升级响应后连续两次请求并读到 5 字节，333 次成功均未出现该序列。固定分片脚本 `300,400,650,400,350` 下，正常读取 5 字节头后应读取 412 字节正文。固定版客户端直连 Rust 服务端的 96 次均通过。跟踪会改变时序，以上计数仅供定位。Rust 单测 `cancelled_read_preserves_record_boundaries` 在记录头和正文不同位置取消读取，验证恢复后连续两条记录仍完整。

按固定版 `go.sum` 核验 `metacubex/http v0.1.8` 和 `restls-client-go v0.1.9` 的源码。HTTP 接管连接时，`abortPendingRead` 将读取截止时间设为过去，等待后台读取结束后清除。ResTLS 的 `readTLSRecord` 分开读取头和正文，服务端 `Read` 在读取出错时丢弃未完成的记录。隔离实验在内存管道上使用这两处读取消和读记录的代码，以 412 字节合成正文代替加密数据。每个位置两轮各 100 次，读头前和整条记录读完后取消均能恢复。恰好读完 5 字节头时取消，两轮都复现了连续两次读取 5 字节的序列，第二次把正文当成头。实验说明这种时序足以导致错位，未直接观测到官方进程内部的截止时间设置。

运行 `python3 compat/run.py --jls-only --candidate target/debug/oxidepath` 可复验 TCP JLS。两轮固定版观测后，分别让候选端充当客户端和监听器。AnyTLS、Trojan、VMess 和 VLESS 保留内层认证的用户名，Shadowsocks 和 Snell 在没有内层用户名时记录 JLS 用户。回退用回环回显服务核对首包与后续数据，选路分别覆盖规则、显式 `DIRECT` 和 `REJECT`。

ShadowQUIC 双向互通可使用 `python3 compat/run.py --shadowquic-only --candidate target/debug/oxidepath` 单独复验。只测扩展请求时使用 `--shadowquic-extension-only`。两者均需构建 `shadowquic_fixture`，它在一条回环 JLS 连接的不同流上发送原始请求，也可作为服务端记录出站的带宽协商帧。中继检查双向数据报的 QUIC 固定位，统计字段按编码、单位、取值范围和重复查询的计数变化核对。另将客户端的第二个 Initial 数据报延后 80 毫秒，检查正确凭据的回显和错误凭据的回退顺序、报文内容与本地静默。完整子集还分别限制客户端和服务端的发送速率，预热连接后用 192 KiB 回显区分 1 Mbps 限速与自动模式。该检查只判定是否触发限速。

`compat/quic_window_cases.py` 让固定版在对端收发，分别检查 ShadowQUIC 与 TUIC 的监听器下载和客户端上传。双向各延迟 50 毫秒，命名监听器与出站显式关闭路径 MTU 探测。先在同一条流上收取 16 字节，再传输 128 KiB。从首个至少 1,000 字节的正文方向数据报开始，累计一个往返内同方向的大包字节数，记录达到的 4、20、32、56 和 96 KiB 各档，并校验正文摘要和总发送量。两端分别覆盖省略、空字符串、`null`、未知名称及 `cwnd` 的作用范围。旧算法 `bbr_meta_v1` 另行实现，起始窗口和 `cwnd` 的作用与固定版一致。TrustTunnel HTTP/3 出站的 12 项检查同一组选项。

TUIC v5 的命名监听器与出站各有 14 项，v4 两端及两种版本的顶层 `tuic-server` 各有 6 项。`cwnd` 为 8 和 64 时，固定版命名监听器省略算法与显式写 `bbr` 一样，首轮分别约 11 和 81 KiB。顶层监听器和出站均约 40 KiB。旧版 `bbr_meta_v1` 也在其中。

用 `python3 compat/run.py --shadowquic-resumption-only --candidate target/debug/oxidepath` 单独复验初始握手与空闲重连。首次握手暂缓服务端回包 150 毫秒，分别打开和关闭路径 MTU 探测，比较客户端首批数据报的长度及 8 KiB 回显期间的最大报文。另一次握手将回包暂缓 420 毫秒，100 毫秒后暂时丢弃客户端重传，分别观察两端主动重传的报文大小，再放行回包验证回显。回环中继按客户端源端口隔离回包，识别 QUIC v1/v2 的 Initial 和 0-RTT 包。监听器空闲超时设为 450 毫秒，首批回包分别延迟 30 和 280 毫秒，随后分别空闲 1.15 和 2.1 秒再请求。280 毫秒延迟下的 1.15 秒采样在官方双轮中结果不一致，未作为固定断言。重连时暂缓服务端回包，记录 8 KiB 测试载荷中是否有超过 4 KiB 的早期包数据以及目标端是否已收到首字节。保持客户端地址与 SNI 不变，切换到独立的监听器后检查请求是否被拒、目标是否收到重发，以及等待新票据后的下一次请求。该子集无需额外编译回环夹具。

运行 `python3 compat/run.py --gost-relay-only --candidate target/debug/oxidepath` 复验 GOST Relay 的 105 项用例。回环服务记录每次握手的请求与响应状态，并检查前置代理收到的目标和连接次数。UDP 覆盖提前断开、连续拒绝 9 次后成功，以及通过 HTTP CONNECT 或 SOCKS5 重拨后连续转发 3 个数据报。跨目标用例对照中继实际收到的数据及两个前置代理的连接记录，检查同一来源切换目标后原关联仍可用、不同来源可访问各自的目标。切换节点和切换前置代理时，检查控制器的连接 ID、链信息、实际转发路径以及单条 UDP 关联关闭后的重建。

SSR 可单独使用 `python3 compat/run.py --ssr-only --candidate target/debug/oxidepath` 复验。加密、认证或混淆包装关闭连接时同时结束两个方向。`plain` 与 `origin` 同时使用且关闭加密时保留 TCP 半关闭。

Shadowsocks AEAD-2022 差分覆盖四种密码套件的 Base64 密钥校验、跨多个加密块的 TCP 转发、分段到达的 TCP 响应头、IPv6、错误密钥、同一会话内的 UDP 多目标与空数据报，以及 AES-GCM 多用户认证。

Shadowsocks UDP over TCP 用例关闭上游的原生 UDP 监听，以传统 AEAD 和 AEAD-2022 分别验证默认版本、显式 v1/v2、控制器 `uot` 标记、IPv6 目标、8 KiB 与空数据报以及客户端会话隔离。

Shadowsocks 入站用例以固定版 Shadowsocks 出站作为客户端，验证传统 AEAD 与 AEAD-2022 的 IPv4/IPv6 TCP 转发和半关闭、原生 UDP、UDP over TCP v1/v2、传统 AEAD 四种算法与 AEAD-2022 AES-GCM 的 `users` 多用户身份识别与 `IN-USER` 拦截（含传统 AEAD 同时设置 `password` 与 `users` 时 `-t` 通过、运行期跳过绑定）、`simple-obfs`（HTTP/TLS）、`IN-NAME`/`IN-TYPE` 规则，以及 `/connections` 中的 `ShadowSocks`、`inboundName` 和 `inboundUser` 元数据。

Shadowsocks 插件用例连接固定版 `simple-obfs` 和 ShadowTLS 上游，覆盖 `plugin: obfs` 的 HTTP/TLS 默认与自定义主机名线缆核对、传统 AEAD 与 AEAD-2022 的 TCP/UoT 转发、`ss://` 分享链接的 `obfs-local`/`simple-obfs` 插件导入，以及 `plugin: shadow-tls` 的 v1、v2（含缺省版本、Chrome 指纹与错误密码拒绝）和 v3（含 Firefox 指纹、AEAD-2022、UoT 与错误密码拒绝）。`v2ray-plugin` 用例经回环 WebSocket/HTTP Upgrade 中继连接固定版 Shadowsocks 上游，覆盖默认 `bing.com` 主机名与自定义路径/请求头、`mux` 开启与关闭的线缆核对、HTTP Upgrade 与 Fast Open 提前发包、TLS SNI/`Host` 覆盖、证书指纹与双向 TLS、ECH 外层 ClientHello、AEAD-2022 与 UoT 转发，以及 `ss://` 分享链接导入。

XUDP 首帧用例（`compat/xudp_global_cases.py`）在回环上使用固定版的 VLESS 和 VMess 服务端。VMess 的载荷用 `cipher: zero` 观测。14 项检查分别核对新建帧和后继帧、相同地址不同端口、不同地址相同端口、保持源套接字跨连接改换目标，以及仅作为 Shadowsocks 前置拨号代理时的标识省略。首帧按源地址与端口生成 8 字节非零 ID，只比较长度和相等关系。

XUDP 入站用例（`compat/v2ray_mux_inbound_cases.py`）在 VLESS、VMess 的明文和 TLS 连接上各复用同一 8 字节标识和相同的 Mux 流号。固定版与 oxidepath 都让两条并发连接各用自己的 UDP 源端口，后发的连接先收到回包也不影响先前的连接。关闭第二条后，第一条仍复用原来的端口。固定版会保留已关闭连接的 UDP 端口，实测等待 5 秒仍未释放，收到迟到的回包后才提前回收。oxidepath 会随连接关闭释放端口。用例在端口仍占用时补发迟到回包，确认原端口可重绑，并占住它再次连接，验证相同标识仍能建立独立的会话。

VLESS 用例使用固定版 mihomo 的 VLESS 入站验证 UUID 认证、TCP 半关闭和 UDP 多目标转发，并在 TLS 上重复验证 XUDP 和 packetaddr。独立的 TLS 夹具记录 SNI、ALPN 和请求头，分段发送 VLESS 响应头及附加数据，验证客户端能完整收到应用载荷。

VLESS Vision 出站用例覆盖普通 TCP 目标、内层 TLS 1.2 与 1.3、`-udp443` 后缀和 XUDP 多目标转发。内层 TLS 1.3 还验证先下载 2 MiB、再上传 1 MiB 并核对摘要，覆盖非对称流量切换。用例检查固定版服务端编解码日志，确认内层 TLS 1.3 的读写两侧均切换至直通，以及内层 TLS 1.2 继续经外层 TLS 转发。

VLESS Reality 出站用例连接固定版服务端，覆盖 TCP、Vision 和 gRPC 的 TCP/UDP 转发、Chrome 和 Firefox 指纹、X25519 和可选 X25519MLKEM768、错误公钥和 Short ID、覆盖站点认证失败，以及 Vision 内层 TLS 1.2/1.3。线缆探针比较 SNI、会话 ID、ALPN 和密钥交换组。

VMess 和 VLESS ECH 用例检查外层 ClientHello 的公开名称、加密扩展及各传输的 ALPN。TCP、WebSocket、HTTP Upgrade（含 Fast Open）、gRPC 和 VLESS Vision 与固定版服务端比较 TCP、UDP 转发及错误密钥拒绝。HTTP 和原生 HTTP/2 的 ECH 用例比较握手报文。用例还覆盖默认和自定义 DNS HTTPS 查询名称、明文节点配置及 Vision 内层 TLS 1.2 和 1.3 的直通行为。mihomo v1.19.36 在 WebSocket 同时启用 ECH 和客户端指纹时，外层 ClientHello 保留指纹自带的 `h2`、`http/1.1`，只在内层发送 `http/1.1`。Oxidepath 通过 `vendor/shaped-rustls/` 的外层 ALPN 补丁复现这一行为。线缆用例核对 Trojan、VMess 和 VLESS 的外层 ALPN，内层 `http/1.1` 由固定版服务端的 WebSocket 转发验证。

临时 ECH 终结中继的端到端观测中，VMess 的 HTTP 和原生 HTTP/2 以及 VLESS 的 HTTP 均通过 TCP 和 UDP 转发。VLESS 原生 HTTP/2 的 TCP 也通过。

原生 HTTP/2 的 VLESS UDP 另用支持多流的回环中继验证。运行 `python3 compat/vless_h2_udp_cases.py --observe-reference`，每个流独立连接固定版 VLESS 入站。明文和 TLS 各测直连与经 HTTP CONNECT 拨号，分别启用 XUDP 或 packetaddr。固定版两轮共 16 组均为一个 UDP 关联打开两条流，只有一条流双向传输。源站收到首包并回复，客户端一秒内没有收到回包。运行 `python3 compat/vless_h2_udp_cases.py --candidate target/release/oxidepath`，要求每组在一条流内依次往返两个目标再回到第一个目标，校验数据、回包地址和会话复用。这项差异单独测试，不计入一致项。此次复测未启用 ECH。

VMess 和 Trojan Reality 用例在 TCP 和 gRPC 上比较跨帧 TCP 载荷与 UDP 回包，覆盖 Chrome、Firefox 和 gRPC 上的混合密钥交换配置，并核对缺少 `client-fingerprint`、错误 Short ID 及畸形公钥的处理。

VLESS XHTTP 出站用例在 HTTP/1.1 和 HTTP/2 上分别验证明文、TLS、Reality 及 `auto`、`stream-one`、`stream-up`、`packet-up`。两种内核都连接固定版服务端，用超过单次 POST 大小的载荷验证 TCP，并在同一 UDP 关联中往返两个目标。夹具只在固定版服务端进程中关闭回环检测，避免服务端将本机回显目标误判为代理环路。HTTP/1.1 夹具比较 GET 与 POST 的路径、会话字段、内容类型、填充长度及分块或固定长度编码。自定义布局用例以不同请求头、Cookie 和查询参数承载会话、序号、上行载荷和填充，验证 `repeat-x`、`tokenish` 填充及自定义会话字符表。用例也核对错误路径和 Host 的拒绝，以及模式、会话字符表、POST 限制与间隔的配置校验。

HTTP/3 用例通过 QUIC 回环夹具将请求转给固定版 XHTTP 服务端，比较四种模式的跨分包 TCP 载荷、同一关联内的 UDP 多目标，以及明文、Reality、错误证书名称和不受信任证书的配置及连接结果。独立下载用例在 `stream-up` 和 `packet-up` 下验证双端 HTTP/3，以及上下行分别选用 HTTP/3 和 HTTP/1.1 或 HTTP/2 的组合。上下行夹具各自只接收对应的请求，并验证下载端点禁用 TLS 或证书名称错误时连接失败。

XHTTP 连接池用例统计上游接受的物理连接数，验证缺省与空配置、会话并发、池条目数和使用次数限额、过期后仍有活动流时新会话另建连接，以及独立下载端点继承或覆盖池参数的行为。HTTP/1.1 用例验证明文与 TLS 的分包上传复用、流式上传的物理连接数，以及 HTTP/1.1 上传和独立 HTTP/2 下载的组合。HTTP/3 用例另验证首次并发建立。

XHTTP ECH 用例验证三种 HTTP 版本的 TCP 和 UDP 转发、内联配置和 DNS HTTPS 记录、错误密钥拒绝，以及 HTTP/2 上行搭配启用 ECH 的独立 HTTP/3 下载端点。HTTP/3 用例由固定版的 Hysteria2 监听器终结带 ECH 的 QUIC，再反向代理到独立的固定版 XHTTP 服务端。

独立下载夹具将明文上传和 TLS 下载送到不同端点，观察两端的方法、Host、自定义头和 TLS 状态，同时比较 TCP、UDP、错误下载路径和证书名称的行为。另有上传或下载单侧使用 HTTP/2 的混合传输用例。

Snell 入站用例用固定版客户端覆盖 v1 至 v6，核对域名和 IPv6 转发、PSK、HTTP/TLS simple-obfs、TCP 连接复用、UDP 多目标及空数据报。原始帧验证 Ping/Pong、客户端标识及拒绝命令，与固定版的 `unsafe-raw` 行为对照。

Snell 出站用例验证各版本和三种 v6 模式的 TCP 和 UDP，以及加密模式拒绝错误 PSK。TCP 探针在收到目标首包后发送载荷，以同步固定版服务端的连接预读阶段。九种配置都检查关闭写端前的 128 字节是否交付。源站读到 EOF 后回写的内容只有 v2 和开启复用的 v4 能收到。复用用例检查两次半关闭的独立请求在固定版服务端使用相同的 TCP 源端口。simple-obfs 用例验证 HTTP `Host` 和 TLS SNI，并通过固定版 Snell v4 入站转发 TCP 和 UDP。ShadowTLS 用例连接固定版 Snell v4 和 v6 的 ShadowTLS 上游，覆盖 v1、v2（缺省版本、Chrome 指纹与错误密码拒绝）和 v3（Firefox 指纹、v4/v6 连接复用、UDP 与错误密码拒绝）。v6 整形用例用 12 组 PSK 分别验证 TCP 和 UDP 往返。

Snell 复用连接恢复用例（`compat/snell_recovery_cases.py`）在 v2、开启 `reuse` 的 v4 和 v6 上，先用同一连接完成两次请求，再重启上游并发起两次请求。中继拆开发送应答首字节和其余数据，记录连接数，目标端逐次记录收到的请求。固定版在重启后仍尝试使用已经关闭的连接，首次请求丢失，第二次才成功。候选在写入新请求前检查池中连接，已收到 EOF、报错或有旧数据时另取连接。四次请求各送达一次，重启前后各用一条底层连接。此检查无法提前识别没有任何关闭信号的断网。

VLESS WebSocket 用例验证路径与查询参数、`Host` 和自定义头、握手拒绝、WSS 证书校验、TCP 转发和 UDP 多目标。early data 用例检查路径后缀、自定义头及 `ed` 查询参数。HTTP Upgrade Fast Open 用例观察上游发送 `101` 前能否收到 VLESS 请求头。

VLESS gRPC 用例分别验证 Oxidepath 出站和入站与固定版互通。明文 HTTP/2 和 TLS 均覆盖默认及自定义服务路径、错误服务名拒绝、共用监听端口的 WebSocket、跨多个 HTTP/2 帧的 TCP 载荷、IPv6，以及 XUDP 和 packetaddr 的多目标转发。

gRPC 出站连接池用例统计固定版服务端接受的物理连接数。VLESS 和 VMess 覆盖明文与 TLS，Trojan 覆盖 TLS，三者均验证 TCP 与 UDP 共用连接。明文 VLESS 还覆盖首次并发转发、带引号的整数与池参数组合、流关闭后复用、服务端流数限制、空闲 PING、漏回 PING 后重连，以及 GOAWAY 后新旧连接同时转发。配置差分验证空值、整数文本及无效类型。

VLESS 入站用例以固定版 mihomo 为客户端，分别连接固定版与 Oxidepath 的监听器。TCP/TLS 用例比较目标地址解析、用户和监听器名称、回包前缀与半关闭行为，并检查 TLS 监听器拒绝明文请求。WebSocket/WSS 用例覆盖路径匹配、查询参数、HTTP Upgrade、Fast Open，以及 VLESS 请求头分布在 early data 与后续 WebSocket 帧中的情况。

VLESS 客户端证书用例分别使用 TLS 1.2 和 TLS 1.3，比较无证书、受信任证书和不受信任证书在各认证模式下能否建立连接并转发数据。

VLESS 附加字段用例验证 Seed、空 Flow、未知 Protobuf 字段、重复 Flow、截断和畸形编码。非空 Flow 仍需对应的流控实现。

Trojan 入站用例使用固定版出站与 TLS 监听器互通，并以回环明文客户端验证认证、命令和握手分隔符。数据报用例比较单条 TCP 会话的多目标转发、会话隔离、IPv6、空载荷及大回包分块。双向 TLS 用例比较有无受信任客户端证书的转发结果。WebSocket 与 gRPC 入站用例覆盖路径匹配与查询参数、WSS、HTTP Upgrade、Fast Open、完整和跨帧拆分的 early data、默认与自定义 gRPC 服务路径、错误服务名拒绝、同端口共用 WebSocket 和 gRPC，以及各自上的 IPv4/IPv6 TCP 与多目标 UDP 转发和连接元数据。Trojan-Go Shadowsocks 扩展用例双向互通验证出站 `ss-opts` 与入站 `ss-option`（默认 `AES-128-GCM`、`AES-256-GCM`、`CHACHA20-IETF-POLY1305` 及 `AEAD_*` 别名），覆盖 TCP/TLS、WebSocket、HTTP Upgrade Fast Open、gRPC 的 TCP 与 UDP 转发、无证书 `ss-option` 配置校验，以及错误密码或未启用扩展的连接拒绝；TCP 探针在收到目标端首包后发送载荷，以同步固定版入站对 `shadowaead` 流的连接预读阶段。

Trojan ECH 用例在 TCP/TLS、WebSocket 和 gRPC 上检查 ClientHello 的掩护名称和 ECH 密文，并使用固定版服务端比较 TCP/UDP 转发及错误密钥拒绝。TCP/TLS 用例另覆盖 DNS HTTPS 记录、查询名覆盖和无效配置。

Trojan、VMess 和 VLESS 的普通 TLS 客户端指纹用例在线缆上核对九种浏览器指纹在 TCP、WebSocket 和 gRPC 上的密码套件、密钥交换、扩展、ALPN（WebSocket 固定 `http/1.1`，其余发送 `h2` 和 `http/1.1`）和证书压缩，并通过固定版服务端验证 TCP、Vision、WebSocket 和 gRPC 的转发与 UDP 中继，以及 Chrome 和 Firefox 与 ECH 组合的成功转发和 Safari 组合的连接拒绝。WSS 配合 ECH 时，分别捕获 Trojan、VMess 和 VLESS 的外层 ALPN，并在同时提供 gRPC 和 WebSocket 的固定版服务端验证 Chrome 和 Firefox 指纹的 WebSocket 转发。

Trojan、VMess 和 VLESS 的 ShadowTLS 用例连接固定版 ShadowTLS 上游，验证 `shadow-tls-opts` 与 `reality-opts` 互斥及 VMess/VLESS 的 `tls: true` 要求，并覆盖 v1、v2（缺省版本、Chrome 指纹与错误密码拒绝）和 v3（Firefox 指纹、WebSocket、gRPC、UDP 与错误密码拒绝）。

UDP 入站用例检查固定目标数据报的长度前缀和连接元数据，并通过固定版客户端验证 XUDP 与 packetaddr 的多目标、IPv6、客户端会话隔离，以及带 early data 的 WSS 转发。

健康检查用例使用本机 HEAD 源站和真正转发的 HTTP CONNECT 上游，验证测速历史、预期状态码、重定向不跟随、超时、订阅懒检查、组注册测试 URL，以及 `fallback` 的故障切换、恢复、固定选择和两条路径上的端到端载荷。`url-test` 覆盖基本选择与组测速。代理组韧性与固定选择用例另覆盖 `max-failed-times` 与已废弃 `routing-mark`/`interface-name` 字段配置校验、`fallback` 固定选择在节点失效时清空且恢复后不自动跳回、`PUT /proxies/{group}` 固定不存活节点时同步探测复活、`url-test` 失效时保留 `fixed` 直到 `DELETE /proxies/{group}`，以及 `fallback`/`url-test`/`load-balance` 在 1 秒冷却后遇到 `connection refused` 或累计失败达到 `max-failed-times` 时异步触发健康检查并切换至存活节点。超出这些用例的容差时序仍待差分。健康检查日志用例（`compat/health_log_cases.py`）比较 `url-test` 组与内联代理集定时检查时每轮开始与结束、每个成员检查前后的 `debug` 日志（检查编号与成功延迟归一化），以及懒惰模式无人使用时跳过检查的提示。组注册测速地址时的“忽略”“已存在”提示在解析配置时输出，固定版启动时尚未应用日志级别，只有重载时可见，用例未覆盖重载。

DNS 代理组故障切换（`compat/dns_group_failover_cases.py`，[上游 #1044](https://github.com/MetaCubeX/mihomo/issues/1044)）让 TCP DNS、DoT、DoH 及 `#RULES` 经选择组转入 `fallback`。主节点停止监听后，首次查询返回 `SERVFAIL`，代理组复查后下一次查询由备用节点完成。并发失败只触发一轮检查，HTTP CONNECT 返回 502 时按 `max-failed-times` 累计。DoH 上游返回 503、直接指定节点及重载前发起的旧拨号都不会触发当前组的额外检查。候选只上报 TCP 代理拨号失败，解析代理服务器自身地址时跳过通知，避免检查反复触发自身。

代理组复查与重载（`compat/health_reload_cases.py`）让 `fallback` 的首个节点拒绝连接，其余 12 个节点中有 10 个已开始探测，2 个仍在排队。重载失败时，两端均完成全部 12 次探测。成功删除代理组后，固定版仍发出余下 2 次探测，oxidepath 等待在途的 10 个请求完成并停止发起新探测。

自定义 CA 配置用例（`compat/tls_config_key_cases.py`）用回环 DoT 服务验证 [上游 #3351](https://github.com/MetaCubeX/mihomo/issues/3351)。14 组配置覆盖 `-t`、启动、`PUT /configs`、证书撤销、两种键顺序和无效值。双方只使用[官方示例](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/docs/config.yaml)中的 `tls.custom-certifactes`。即使该项为空、为 `null` 或证书无效，也不会信任 `tls.custom-certificates` 中的证书。固定版静默忽略后者，oxidepath 在检查和加载时提示使用官方拼写，告警不输出该字段的内容。

测速失败用例（`compat/delay_failure_cases.py`）比较控制器测速在真实拨号失败时的状态码与正文。节点端口拒绝连接、源站拒绝连接、源站读完请求后断开、测速 URL 无法解析或主机名不存在时，`GET /proxies/{name}/delay` 返回 503 和 `An error occurred in the delay test`；源站不应答直到超时返回 504 和 `Timeout`；组内成员全部失败时 `GET /group/{name}/delay` 返回 504 和 `get delay: all proxies timeout`，部分失败时只列出成功的成员。状态码不符合 `expected` 时固定版仍返回 200 和延迟。代理节点可以指向本进程自己的混合端口，再由规则直连到源站，测速照常成功；固定版对代理出站不做环路拦截。信任池用例（`compat/ca_pool_cases.py`）让 Trojan 节点以本进程的 Trojan 入站为服务器、入站证书由临时 CA 签发，比较 `SSL_CERT_FILE`、`SSL_CERT_DIR`、`DISABLE_SYSTEM_CA`（含 `1`、`T`、`yes`、`false` 等取值）、`DISABLE_EMBED_CA` 与 `tls.custom-certifactes` 组合下能否连通。内嵌根证书本身需要公网证书，离线用例无法区分，Oxidepath 使用 `webpki-roots` 提供的 Mozilla 根证书列表，与固定版内嵌的 `ca-certificates.crt` 版本可能略有差异。本进程入站用例（`compat/self_listener_cases.py`）让 Shadowsocks、Hysteria2、TUIC 和 SOCKS5 节点分别以本进程的同协议入站为服务器，经命名混合入站的 `proxy` 选中后按 `IN-NAME` 直连到回显源站，比较 TCP 与 UDP 是否到达。

控制器路由用例（`compat/controller_route_cases.py`）的 69 项对照覆盖 `HEAD`、不带预检头的 `OPTIONS`、`Allow` 方法集合、末尾斜杠、已知和未知资源，以及切换选择组、修改配置和刷新规则订阅。固定版只对部分路径同时接受有无尾斜杠的两种拼写。先检查资源是否存在，再判断方法。未找到资源时返回 JSON，未匹配路由时返回纯文本。组列表按组名对齐，组内成员保持原顺序。方法集合排序后逐项比较。普通请求与跨域预检分开测试。

控制器 JSON 请求体用例（`compat/controller_body_cases.py`）用 145 项请求对照状态码、错误信息和更新后的实际值。覆盖 `PATCH /configs`、`PUT /configs`、选择组成员更新、按编号启停规则。检查字段名大小写、重复字段顺序、关闭状态下的 TUN 字段合并、字符串与整数列表重复时的缩短、清空和空元素、旧字段 `tcptun-config` 和 `udptun-config` 的类型、整次拒绝格式错误的更新，以及未启用域名探测时的开关回显。同一请求内，列表中的 `null` 沿用该位置先前的值，首次出现时按空字符串或零处理。空列表或整项 `null` 会清空该请求中可复用的元素。IP 地址和网段列表仍要求每个元素都是有效地址或网段，认证用户映射仍要求值是字符串。

控制器资源名称用例（`compat/controller_name_cases.py`）对照 59 项节点、组、订阅、订阅成员的查询与选择操作。名称含有空格、中文、斜杠、加号和百分号。路径采用 Go 默认转义时，参数里仍有效的百分号转义会再次被解释。路径保留了转义斜杠等原始拼写时，整条路径的名称只解码一次。组成员通过 JSON 传入时直接按原文匹配。

控制器时间另有 15 项对照。对代理订阅和规则集文件设置六个固定的修改时间，在 UTC 下原样比较列表和代理订阅详情中的 `updatedAt`。动态的规则命中与未命中、连接起始、测速历史只检查 RFC 3339 格式、小数位和末尾零的处理。

控制器列表用例（`compat/controller_list_cases.py`）对照 26 项节点、代理组、订阅和健康历史。用同一进程的单项接口核对各个列表中的字段、顺序与标识。节点标识跨进程只比较能否读到非空字符串，动态测试地址统一替换成回环标记。选择、测速、故障转移与负载均衡组以及隐式 `GLOBAL` 组都不返回 `id`。

配置回显用例（`compat/configs_echo_cases.py`）比较 `GET /configs` 的完整正文和 `GET /proxies` 中 24 种节点及 `select`、`url-test`、`fallback`、`load-balance` 组的完整视图（去掉随机 `id`，历史记录只比较延迟是否为正）。固定版在应用配置前就启动控制器，用例等到最后写入的 `geo-update-interval` 生效后再读取。顶层 `tun` 不读取 `inet4-address`，IPv4 地址总是 fake-IP 地址池首个地址的 `/30`，DNS 未启用时同样取 `fake-ip-range`；`ipv6: false` 时不回显 `inet6-address`。`dns-mode`、`file-descriptor` 总是回显；`gso`、端口排除、Android 用户与应用、MAC 地址、超时、拥塞控制、`recvmsgx`（默认开启）、`sendmsgx` 和 `processors-per-channel`（默认 1）只在非零时回显，Oxidepath 在 Linux 上只校验并回显这些选项，不改变转发。`dns-hijack`、地址与路由网段、地址集、应用和 MAC 列表回显前排序，端口排除列表保持原序；`inet4-route-address` 等四项与 `route-address` 分开回显，转发时合并。`PATCH /configs` 整体替换给出的列表，但不更新端口排除列表和 `disable-icmp-forwarding`。`geodata-loader` 把 `memc` 换成 `memconservative`，其他值（含空串和数字）原样回显；`geosite-matcher` 的 `mph` 和 `hybrid` 显示为 `mph`，其余为 `succinct`。字段类型错误时配置检查失败，布尔字段接受 `yes` 等 YAML 1.1 写法。

负载均衡用例覆盖嵌套选择组中的 TCP 轮询、独立 UDP 会话轮询、`disable-udp` 规则回退、同一可注册域名的子域名归组，以及两种哈希策略下认证用户访问不同目标时的节点稳定性。轮询与一致性哈希验证了跳过故障节点，轮询还验证了恢复后重新加入。两种内核分别在进程内初始化哈希种子，差分比较分配是否稳定和失效时的行为。Oxidepath 将 `psl` 的公共后缀数据编入二进制。

HTTP 正向代理差分覆盖 GET、POST、HEAD、分块请求和响应、重定向透传、Host 路由、逐跳请求头和响应头过滤、保活、上游主动关闭、101 升级、两类出站、HTTPS 源站证书校验及控制器断连。Oxidepath 使用 HTTP/1.1 连接源站。HTTP/2 源站协商、自动重试和完整的 HTTP/1.0 转发边界仍待差分。

GeoSite 夹具用自建 `geosite.dat` 验证精确域名、后缀、子串和正则、属性交集与取反，覆盖路由、classical 规则集刷新、DNS 策略、回退和三种 fake-IP 过滤模式。启动日志用例另外比较属性选择器为空（`empty attribute list`）和筛不出条目（`attribute match no rule`）的告警，同一匹配器只在首次建立时告警。DNS 用例分别检查查询大小写对匹配和缓存的影响。

DNS 规则集用例另在规则集下载期间查询一次域名，放行下载后再查一次。启动时规则集尚未载入，`nameserver-policy` 的 `rule-set:` 条件不匹配，应答来自默认上游并进入缓存。固定版在加载后继续使用这条缓存，直到 TTL 到期（#2780、#3293）。Oxidepath 在规则集首次加载完成后清空 DNS 缓存，尚在进行的查询也不写入缓存，下一次查询按规则集选择上游。另用 `POST /cache/dns/flush` 在上游应答前清缓存，固定版仍会合并清理前后的同名请求。oxidepath 只把旧应答交给原请求，清理后发起的请求独立查询并缓存新结果。

GeoIP 差分使用固定的 `GeoIP.dat` 和 MMDB 夹具。覆盖 IPv4/IPv6 目标、IPv4 来源、按需解析、`no-resolve`、classical 与逻辑条件，以及 DNS 回退中地区取反、IPv4 映射、LAN 例外及 CIDR 叠加。MMDB 夹具分别验证 `Meta-geoip0` 的国家代码列表、`sing-geoip` 的字符串记录和 MaxMind 的 `country.iso_code`。已加载的地区在普通配置重载后保持缓存。

ASN 差分覆盖 IPv4/IPv6 目标和 IPv4 来源、按需解析与 `no-resolve`、classical 与逻辑条件、不同数据库格式，以及 TCP/UDP 控制器连接元数据。

地理数据库更新用例由回环 HTTP 服务提供 GeoSite、`GeoIP.dat`、MMDB 和 ASN 文件，覆盖 `-t` 与启动时的缺失和损坏修复、`geox-url`、`POST /configs/geo` 在未引用数据库、内容相同、下载失败、内容无效和并发请求时的结果、下载期间旧数据继续生效、替换后新连接立即采用新数据，以及 `geo-auto-update` 和 `geo-update-interval` 的启动更新与控制器字段。每个场景还比较 `[GEO]` 更新日志与数据库加载日志：缺失时的下载提示、首次校验加载的 `cn` 列表、按名称只记录一次的 `Load GeoSite rule` 与 `Load GeoIP rule`（属性按书写顺序组成名称，更新后重新记录）、首次查询时的 `Load MMDB file` 与 `Load ASN file`、规则建立时的 `Finished initial … records` 条数（逻辑规则与规则集条目的策略为空），以及更新失败、并发跳过与自动更新的文案。最后修改时间按 Go `time.Time` 格式核对后记为 `<time>`，服务目录记为 `<dir>`。

进程规则用例以测试进程自身为客户端，进程名、路径、UID 和规则载荷在结果中替换为占位符，使基线不依赖主机解释器和用户。覆盖名称、路径、通配、正则、大小写、UID 单值、范围和列表，以及查不到套接字所属进程时的 TCP 和 UDP 调试日志，逻辑条件与 classical 规则集，SOCKS5 UDP，配置错误，`find-process-mode` 的 `strict`、`always`、`off` 在规则、直连模式和指定出站监听器下的查找时机、控制器热更新以及连接元数据。

`REJECT-DROP` 用例与 `REJECT` 对照，记录 SOCKS5 和 HTTP CONNECT 的握手应答、发送数据后连接是否保持、源站是否被连接、`/connections` 中的链和规则，以及 SOCKS5 UDP 丢弃、代理组成员与切换、`/proxies` 中的类型字段和配置校验。

TPROXY UDP 的回包须从原目标地址发出，每个目标地址各需一个绑定该地址的套接字。固定版不限制数量，要等整个会话结束才关闭，目标很多时会占用大量文件描述符（同类问题见 #3343）。Oxidepath 为每个客户端地址最多保留 128 个，超出时关闭最久未用的一个。P2P 客户端的同一端口通常与一百个左右的对端通信，不会频繁轮换；扫描或 DHT 爬取的占用也有上限。套接字空闲 60 秒后关闭，与会话期限一致，接收缓冲区只在有数据时分配。客户端端口暂时不可达引起的 ICMP 错误不会中断接收。套接字被关闭后，客户端继续发往该目标的数据报回到监听套接字，会话不中断。这些行为由单元测试验证。

SOCKS5 UDP 入站之间共用客户端会话，UDP 端口转发按转发分别建立。每个监听套接字最多建立 1,024 个并存的会话，每个会话的接收队列容量为 128 个数据报。`compat/udp_dual_stack_cases.py` 验证了同一客户端经 DIRECT 依次发往 IPv4、IPv6 和原 IPv4 目标时沿用同一源端口。下文的会话期限和会话共用用例还覆盖了 60 秒空闲过期及跨端口转发。负载达到资源上限时的行为仍待差分测试。

同一脚本另有 4 项命名直连节点的 `ip-version` 检查。同一个 SOCKS5 UDP 客户端依次访问三个双栈域名，再回访第一个域名。固定版对每个域名都沿用首包选中节点的地址族设置。`ipv4` 和 `ipv6` 分别使用 IPv4 和 IPv6，`ipv4-prefer` 与 `ipv6-prefer` 还要在目标仅有另一地址族时回退。用例在同一端口监听两个回环地址，记录实际收到数据报的地址族，并核对回包源地址和内容。

控制器返回 Oxidepath 的版本和标识。代理组通过 `/group` 或 `/proxies` 列出，经 `PUT /proxies/{name}` 切换。连接链先列出最终出站，再由内向外列出代理组。选择持久化与 fake-IP 持久化使用 Oxidepath 自己的 JSON 文件。固定版每分配一个 fake-IP 就提交一次数据库，Oxidepath 在后台合并写入，被强制结束时可能丢失最近的映射。`POST /cache/fakeip/flush` 清空 fake-IP 映射并重置分配指针，`POST /cache/dns/flush` 清空主 DNS、代理服务器解析及引导解析缓存。配置补丁忽略未知字段，已知字段的错误类型会让整次更新失败。

控制器查询参数按 `&` 分隔，逐项跳过含未转义分号或百分号转义不完整、无效的键值对。重复参数取第一个成功解码的值，空值也计入。30 项新增主对照中，6 项检查重载，7 项检查 [DoH 查询](controller_doh_cases.py)，另 17 项检查[连接快照、日志级别与 WebSocket 参数](connection_cases.py)。连接快照的 `interval=` 与省略参数一样使用 1,000 毫秒间隔。

[控制器请求体](controller_body_cases.py)的 174 项实测包括 14 项文档根值、小配置和超过 2 MiB 的配置回放，既检查 HTTP 应答，也回读运行模式。另用 15 项检查重载参数 `force`，读取当前端口，向启用的端口发起 SOCKS5 握手并确认另一端口已关闭。参数重复时以解码成功的首个值为准。仅 `PUT /configs`、`PATCH /configs` 接受最大 32 MiB 的 JSON 请求体。完整重载时 `null` 与空对象都会重载启动配置。固定版遇到根值为 `null` 的补丁会在发送响应前断开，Oxidepath 返回 400，两者均保留当前模式。

`/configs` 差分覆盖认证用户名和 `etag-support` 的默认值、配置重载及清空。认证列表只返回用户名，保留原配置的顺序和重复项。

`GET /dns/query` 差分覆盖默认 A、AAAA、CNAME、NXDOMAIN、非法类型、DNS 关闭和 Bearer 认证。该接口返回上游答复，可在配置 hosts 和 fake-IP 模式时查询上游记录。

运行 `python3 compat/run.py --controller-dns-only --candidate target/debug/oxidepath` 可单独复验控制器 DNS 查询，无需额外编译协议夹具。`compat/controller_dns_cases.py` 在同一个回环上游逐一查询 87 个类型名，记录应答中的类型编号，再将这些编号全部配置为 `disable-qtype`。其中 79 种得到空的 NOERROR，其余 8 种仍收到上游的 NXDOMAIN。另测参数重复、百分号转义、分号、根域、UTF-8、十进制转义和名称长度。混合应答覆盖多段 TXT、HINFO、HTTPS、SVCB、MX、SPF、URI、AVC、SOA、DS、DNSKEY、SSHFP、TLSA、DNAME、EUI48 和 EUI64 的记录文本。还检查 RRSIG、NSEC、NSEC3、NSEC3PARAM、ZONEMD、CDS、CDNSKEY、KEY、TA 和 DLV 的文本转换，不验证签名。

旧式记录用例检查邮件、指针、定位、用户和组编号等 29 条记录的文本，含两个未知类型。另测 15 种旧式记录指向问题的压缩域名。UDP 首次查询和 TCP 缓存命中还检查 AFSDB、RP 和 DNAME 中连续引用的压缩指针、空的 NXNAME 与普通记录共存、非空 NXNAME 被拒绝。控制器另测 CAA、URI 与 NAPTR 的转义、CERT 的类型和算法名、DHCID、RKEY、ATMA、UNSPEC、LOC、APL、IPSECKEY、AMTRELAY、HIP。AMTRELAY 同时设置发现位并携带中继地址时，固定版会报 `dns: bad rdlength`。

OPT 用例检查 EDNS 版本、DO 与保留标志、NSID、IPv4 和 IPv6 ECS、Cookie、Padding、扩展错误、本地选项、LLQ、UPDATE LEASE、DAU、DHU、N3U、EXPIRE、KEEPALIVE 和类型过滤。UPDATE LEASE 的短格式显示零密钥租期，长格式分别显示两个无符号租期。另测多选项的顺序、非整字节前缀与扩展错误码 0 到 31 及两个私有值。固定版按普通记录头长度截取 OPT 文本，可能保留 `ON:` 前缀。其他较少使用的记录和 EDNS 选项尚未逐项验证。调试日志另核对类型 0、23 和 65535 对应的 `None`、`NSAP-PTR`、`Reserved`。

AnyTLS 用例连接固定版服务端验证 TCP、UoT v2、错误密码和错误证书名称。独立 TLS 夹具记录流 ID、认证填充长度和方案校验和，验证复用、禁用复用、心跳及跨会话使用新下发的填充方案。

运行 `python3 compat/run.py --anytls-options-only --candidate target/debug/oxidepath` 可复验 82 项配置检查和 8 项回环用例。配置检查区分字段缺失、空值、数字、字符串和列表。回环服务核对密码摘要、元数据、ALPN、流号及回显，控制器核对 UDP 标记。正负越界端口按低 16 位连接，带小数的数值先向零取整。端口使用十六进制字符串时也能转发。空服务器地址通过配置检查，实际转发失败。

设置帧的长度字段为 16 位。当前客户端的固定字段占 56 字节，65,479 字节的 `client-metadata` 可完成握手并转发。另用固定版服务端分别接入固定版和候选客户端，各跑两轮。元数据为 0、65,471、65,479 字节时均收到回显，65,480 和 65,536 字节时均未在两秒内收到回显，随后重试不带元数据的请求仍成功。候选端在发送超长设置帧前返回错误，尚未比对两端在这种情况下的实际写入和断开时机。

运行 `python3 compat/run.py --anytls-wire-only --candidate target/debug/oxidepath` 可单独复验 23 项 AnyTLS 出站会话行为。固定版先跑两轮，再换候选客户端。握手确认携带错误时，客户端发 FIN 结束当前流。允许复用时原连接仍响应心跳，下一条流使用新编号。禁用复用时仍先发送 FIN。收到远端 FIN 时不回发 FIN，收到会话告警时关闭连接。活动和空闲期间收到对端发起的新流均用 FIN 拒绝。

服务端版本设置按字节分行，重复的 `v` 取最后一项，整数转换为单字节。独立 TLS 服务将第二次回显或第三次请求推迟到 3.6 秒，检查版本 2 的三秒确认计时。缺少确认时，即使流已结束并进入空闲状态，连接也会超时。相同或其他流号的确认均取消计时。用例核对回显、FIN 和心跳的顺序，以及下一次请求是否在同一连接继续递增流号。尚未验证精确到期瞬间的并发竞争。

运行 `python3 compat/run.py --anytls-idle-only --candidate target/debug/oxidepath` 可复验 16 项空闲会话和重载行为。回环服务按节点记录 TLS 连接序号和流号，在 FIN 后用心跳确认连接已归池。检查周期从节点创建起算，覆盖首次检查前后才建连、跨两轮才过期、5 秒阈值和极大正负秒数按有符号 64 位纳秒回绕的情况。三个并发连接逆序归池，最小保留数为 2 时先后复用创建较晚的两条。活动流在清理期间继续传输。

控制器拒绝无效配置后，原节点仍复用旧连接。重新加载相同配置成功后，纯空闲节点和仍有活动流的节点均为新请求建立新连接，原活动流继续回显。用例不限定旧连接被最终释放的时间。

TUIC 入站用例让固定版客户端分别使用 v4 和 v5 的原生数据报、QUIC 单向流与 UoT，覆盖错误凭据、并发 TCP、UDP 会话隔离以及同端口接入两版客户端。v5 UUID 出现在入站元数据中，可用于 `IN-USER`。

Hysteria2 入站用例使用固定版客户端验证仅 UDP 的 QUIC 监听、HTTP/3 密码认证、客户端证书、IP 和域名转发、并发连接、UDP 分片与会话隔离、混淆，以及入站名称、类型和用户选路。

AnyTLS 入站用例使用原始 AnyTLS 帧检查密码、v1/v2 协商、填充更新、心跳、并行子流和关闭，并使用固定版 AnyTLS 客户端验证 TLS、域名转发和 UoT v2。另测客户端证书、`IN-USER` 与 `IN-TYPE` 拦截，以及 UoT v1 和带固定目标的 v2。同一会话依次测试 128、512、8192、32768、65535 字节的 PUSH 与 FIN 连写，核对源站收到的完整末段、FIN 后旧流数据被忽略和会话心跳。首条流让源站保持连接，确认控制器中的对应连接两秒内消失。

AnyTLS 入站还在目标地址的两个 PUSH 帧之间发送设置帧，检查开流确认采用读完地址时的版本。由 v1 更新为 v2 后会发送确认，重复 v2 或随后发送 v1 仍保留确认。版本 256 会收到服务端 v2 设置，但按单字节转换后不发送开流确认。带错误信息的 SYN_ACK 会使已建立或仍在等地址的对应子流返回 FIN，空确认、未知流号及已关闭流号不会触发关闭。用例继续检查另一个流的回显、旧流数据被忽略和原流号重新开流。另将 SYN、含 IPv4 目标的首个 PUSH 和 FIN 一次写入，核对 1、512、32768、65528 字节全部到达源站，以及源站读到 EOF 后的确认和心跳顺序。

AnyTLS ECH 用例使用固定版生成密钥并启动 ECH 服务端，验证内联配置、DNS HTTPS 记录和代理服务器独立上游及策略、TCP/UDP 转发、错误密钥和畸形配置的拒绝行为。与浏览器指纹组合时，覆盖 Chrome 和 Firefox 各两个版本的外层 SNI、ECH 密文、密钥交换、ALPN、证书压缩及实际转发，同时验证 Safari、iOS、Edge 和 QQ 组合的连接失败行为。

AnyTLS 客户端指纹用例检查九种浏览器 ClientHello 的密码套件、密钥交换组、扩展、GREASE 位置、ALPN 和证书压缩选项，并核对固定顺序的扩展。转发差分覆盖跨记录 TCP 载荷、UDP、错误证书名称、TLS 1.2 及 TLS 1.3 握手重试。`random` 用例核对同一进程内多次连接使用同一个已支持的指纹。

AnyTLS ShadowTLS 用例以固定版 AnyTLS 服务端和独立的 TLS 握手源验证 v1 上的 TLS 1.2，以及 v2、v3 上的 TLS 1.2 和 1.3。用例覆盖跨记录 TCP 载荷、UDP、错误证书名称、缺省版本，以及 v2、v3 拒绝错误外层密码的行为。v2 的 TLS 1.3 握手源关闭会话票据，使固定版的握手与转发切换时序稳定。v3 的标准 TLS 用例验证 P-384 `HelloRetryRequest` 和会话票据。Chrome 和 Firefox 指纹用例核对 v2 的支持组、密钥交换、证书压缩和 HTTP/1.1 ALPN，以及 v3 的扩展顺序、密钥交换和 HTTP/1.1 ALPN。v1 用例验证忽略指纹后继续转发。

ShadowTLS 日志用例（`compat/shadowtls_log_cases.py`）让被测程序同时作 AnyTLS over ShadowTLS 的客户端和服务端，比较 v1、v2、v3 在 TLS 1.2 与 1.3 下双方的握手日志，v2 服务端的哈希匹配与不符，v3 外层密码错误、`strict-mode` 遇到 TLS 1.2 时的回退告警，直接连入的标准 TLS 客户端因会话 ID 长度不符或 HMAC 不符的告警，以及客户端收到服务端填充方案更新后的 `[Update padding succeed]`。服务端随机数记为 `<random>`。

TLS 日志用例（`compat/tls_log_cases.py`）比较每个 `client-fingerprint` 取值在拨号时的日志与转发结果、REALITY 的认证结果日志，以及 IP4P 地址在 TCP、直连和 Shadowsocks UDP 拨号时的转换日志。固定版的 REALITY 服务端会在调试日志中逐条输出握手细节和会话密钥，客户端另有一条服务器地址与密钥交换的日志，Oxidepath 不输出这些内容。

会话日志用例（`compat/session_log_cases.py`）比较 fake-IP 地址没有对应记录时 TCP 连接、UDP 首包和后续包的日志，以及同一 UDP 会话后续数据报的目标域名解析失败时的告警。这些数据报被丢弃，会话继续可用。另比较 Sudoku 入站在正常连接、密钥不符、随机内容、连上即断开与握手超时时的日志，分单表和多表两种配置。

节点失败用例（`compat/node_failure_cases.py`）比较节点建连失败时写入日志的告警。服务端拒绝连接、直接断开、复位、回明文 HTTP、回 TLS 告警、出示不受信任或名称不符的证书、一直不回应，覆盖 Trojan、VLESS、VMess、HTTP、SOCKS5 和 AnyTLS 的主要传输，Hysteria2、TUIC 与 TrustTunnel 另含密码错误。用例还对照过期、自签名、只含地址或不含名称的证书在默认校验、`name-cert-verify`、`fingerprint` 和 `skip-cert-verify` 下的结果。固定版在信任池中有同名 CA 但签名不符时，会在 `certificate signed by unknown authority` 后追加候选 CA 的说明，Oxidepath 不输出这段说明。拨号次数部分让 Hysteria、Hysteria2、TUIC、ShadowQUIC、VLESS REALITY、AnyTLS（含 JLS 与流量复用）、Shadowsocks 流量复用（含 Brutal）和 GOST Relay 节点因证书、认证、协议不符或拒绝连接而失败，统计 TCP 连接和 UDP 会话各写了多少条告警。固定版的隧道对所有节点同样重试，每次失败写一条，共 10 条；等到 5 秒期限的只有一条。

JLS 线路用例（`compat/jls_wire_cases.py`）由脚本扮演伪装站点。第一部分按 `client-fingerprint` 和 ALPN 比较 JLS 出站的 ClientHello，覆盖 Trojan、VLESS、AnyTLS 和 Shadowsocks 插件。第二部分让站点用真实证书完成握手但不认证 JLS：未设指纹时客户端直接断开，设了浏览器指纹时先按协商的 HTTP 版本请求一次首页再断开，证书不匹配时中止握手，并比较各自的告警日志。

ShadowTLS v3 握手重试用例检查首次会话 ID 的认证、重试后随机值和会话 ID 的变化，并使用 P-384 握手源验证实际结果。标准 TLS 重试后可转发；启用 `chrome` 或 `firefox` 指纹后，客户端更换会话 ID，固定版和 Oxidepath 均拒绝连接。

Hysteria2 用例以固定版作为 QUIC 上游，验证密码和证书拒绝、上游目标拒绝、TCP 并发流以及 UDP 会话隔离。用例将客户端 `udp-mtu` 设为 600 字节并双向传输约 3 KB 的数据报，以触发分片和重组。Salamander 和 Gecko 用例另外检查配置校验、TCP、分片 UDP 与错误混淆密码。

Hysteria v1 用例让固定 mihomo 连接 Hysteria v1.3.5 的回环服务端。可用 `--hysteria-v1-server` 指定已下载的官方资产。用例覆盖普通 UDP、XPlus、WeChat、TLS 和密码校验、TCP Fast Open 与并发，以及 UDP 分片上行、IPv6 和空载荷。端口跳跃用例检查普通 UDP 与 XPlus 的一秒本地及服务端端口轮换、同一 TCP 流和 UDP 关联持续可用，以及 WeChat 封装仍使用单端口。明文与 Base64 分享链接用例覆盖 `peer`、`auth`、带宽字段别名、XPlus 和 WeChat，以及密码和证书名称拒绝。[官方发行版](https://github.com/HyNetworks/hysteria/releases/tag/v1.3.5) · [资产和 SHA-256](hysteria_v1_reference.json)

VLESS XHTTP 入站用例使用固定版客户端，验证明文和 TLS 下 HTTP/1.1 与 HTTP/2 的 `stream-one` TCP、UDP，同时比较 Host 与路径校验、HTTP 方法、填充、CORS 预检和配置检查结果。分离模式用例交叉使用 HTTP/1.1 和 HTTP/2 上下行，检查 `stream-up`、`packet-up` 和 `auto`，覆盖路径、请求头、查询和 Cookie 布局、重复上传、分包重排、队列溢出及超长请求。同端口的组合用例验证明文与 TLS 下的 XHTTP、gRPC、WebSocket 和 HTTP Upgrade，并核对路径重叠时 XHTTP 优先的行为。

VLESS 与 VMess 原生 Mux 入站用例覆盖明文与 TLS，同一连接承载两条 TCP 和两条 UDP 子流，并比较缺省 UDP 目标、IPv6 改发、未知 ID 拒绝、目标关闭和其他子流的连续转发。

Reality 入站用例（`compat/reality_inbound_cases.py`）由固定版出站连接被测入站，在 TCP 和 gRPC 上比较 Trojan 与 VMess 的 TCP 回显、UDP 往返及错误 Short ID 的拒绝；HTTP、SOCKS 和混合监听器比较普通 TLS 客户端转交覆盖站点的结果。用例还比较 Reality 与证书、客户端证书认证同时配置，以及私钥无效时的 `-t` 结果和监听器是否启动，并比较六种监听器在无服务端证书时设置客户端证书认证的结果。

ECH 入站用例（`compat/ech_inbound_cases.py`）由带 `ech-opts` 的固定版出站连接被测入站。ECH 配置的公开名称与服务端证书名称不同，只有服务端接受 ECH 时客户端才能按内层名称完成证书校验。Trojan、VLESS、VMess、AnyTLS、TrustTunnel、Hysteria2 和 TUIC 比较正确密钥、错误密钥、未配置 ECH 的客户端，以及服务端缺少 `ech-key` 时的结果。Trojan、VMess 和 Hysteria2 另比较密钥文件路径、缺失文件、非 PEM 文本、空的 `ECH KEYS` 块、其他类型的 PEM 块以及缺少证书时的 `-t` 结果和监听器是否启动。HelloRetryRequest 之后的接受确认由 `inbound/tls.rs` 的单元测试用 rustls 客户端验证。

旧式入站多地址用例（`compat/legacy_addresses_cases.py`）把 `ss-config`、`vmess-config` 和 `tuic-server.listen` 写成 IP 各不相同的地址列表，由固定版出站经每个地址转发 TCP，并检查未列出的地址与端口组合保持关闭，以及控制器回显的 `Listen`。旧式写法只含地址、方法、密码与用户，固定版没有可附加的 TLS 或传输选项。

监听主机名用例（`compat/listen_hostname_cases.py`）比较 `bind-address`、`external-controller`、命名监听器 `listen`、`ss-config`、`vmess-config` 与顶层 `tunnels` 写成 `localhost`、`ip6-localhost`、无法解析的主机名或空主机时的配置检查结果、IPv4/IPv6 回环上的实际监听和控制器回显。固定版在监听前只把 `localhost` 换成 `127.0.0.1`，其他主机名配置检查通过但对应监听失败；命名监听器的 `listen` 要求 IP，配置检查即失败。

HTTP 请求头用例（`compat/http_request_head_cases.py`）在默认 HTTP 端口和混合端口发送残缺、畸形、分段到达和只用 LF 换行的首个请求头，以及带后续负载的 CONNECT，比较收到的原始字节和连接是否仍在等待。固定版一行未读完时继续等待（包括 TLS 记录开头这类非 HTTP 字节），读完的一行无法解析时直接断开、不回响应；本地生成的 `400` 使用 `Connection`、`Content-Length` 这样的规范大小写头名。源站返回的响应只比较状态行。

HTTP 认证重试用例（`compat/http_auth_retry_cases.py`）在混合端口复现 [上游 #3446](https://github.com/MetaCubeX/mihomo/issues/3446)。12 个场景均先收到 `407`。固定版承诺保活，空正文可以在同一连接重试，4 字节和 16 KiB 正文重试时收到 `501`，分块正文重试时断开。对恰好 64 KiB 的正文和含尾部字段的分块正文，脚本记录固定版的重试结果，不限定错误码。oxidepath 读完上限以内的正文后允许同连接重试，回环源站只收到一次完整的重试正文。正文超过 64 KiB（包括只多 1 字节）、带 `Expect: 100-continue`、未发送或未发完时，oxidepath 明确回复关闭连接，不要求客户端继续上传。

HTTP 保活请求头用例（`compat/http_keepalive_head_cases.py`）用一个对每个请求都返回带两字节正文 `200` 并保持连接的源站，先发带 `Proxy-Connection: keep-alive` 的请求，再在同一连接上发送合法、畸形、残缺或紧随 `Content-Length` 与分块请求体的后续请求，并把一组 Go 请求读取器会拒绝或接受的请求头分别作为首个和第二个请求发送，比较各响应的状态码以及连接最后是被关闭还是仍在等待。固定版对每个请求头都使用 Go 的请求读取器：重复 Host、多个不同或无法解析的 Content-Length、`chunked` 以外或重复的 Transfer-Encoding、无法解析的目标 URI、值里的控制字符和请求行中多余的空格都会静默断开；HTTP/1.0 请求忽略 Transfer-Encoding，`HTTP/1.2` 这类版本号按 HTTP/1.1 处理，头名含空格或目标为不透明 URI 时回 `502`；请求体读完后才开始解析下一个请求头。是否保持连接只看首个 `Proxy-Connection` 是否为 `keep-alive`（不区分大小写），`Connection: close` 不会让连接关闭，只有 `Connection: keep-alive` 也不会保持连接，HTTP/1.0 请求同样如此。

命名监听器端口争用用例（`compat/named_port_contention_cases.py`）让多个命名监听器使用同一端口，分别用强制和普通 `PUT /configs` 重载。固定版逐个处理新配置中的监听器：名称和配置未变时保留，配置变化时先关闭同名旧监听器再绑定，绑定失败的监听器不登记，下次重载会重新尝试；不再出现的名称最后才关闭，所以改名后的新名称第一次绑定会失败。处理顺序来自 Go map 遍历，用例只记录与顺序无关的结果。

`REJECT-DROP` 保持用例（`compat/reject_drop_hold_cases.py`）经 SOCKS5 和 HTTP CONNECT 并行建立空闲、立即发数据、30 秒后发数据和先关闭写端的连接，记录收到结束的时刻，以及之后每隔 0.3 秒写入直到失败前成功的次数。固定版的读取挂起 60 秒，写入立即失败但只结束上传方向：发过数据或关闭写端的连接到期完全关闭，空闲连接到期只半关闭，之后收到的第一段数据会使连接关闭。固定版刚启动、尚未加载完成时会直接关闭新连接，用例先经一条 `DIRECT` 规则确认转发可用。

直连重试用例（`compat/direct_dial_retry_cases.py`）经 HTTP 正向代理、HTTP CONNECT 和 SOCKS5 访问已关闭的回环端口和无法解析的域名，出站分别为内置 `DIRECT` 与命名直连节点，记录应答和耗时区间。固定版对拒绝连接重试到 10 次后放弃，约需 2.5 到 3.6 秒；找不到 IP 时立即失败。用例以 0.5 秒和 5.5 秒为界区分未重试、重试后放弃和超出期限，不比较每次退避的精确时长。

代理重试用例（`compat/proxy_dial_retry_cases.py`）让 Shadowsocks、ShadowsocksR、Trojan、VMess、VLESS（明文与 TLS）、Snell、AnyTLS、SOCKS5、HTTP、Mieru、Sudoku、TrustTunnel 和 SSH 节点分别指向已关闭的回环端口和接受后立即关闭的回环服务，经 HTTP 正向代理和 HTTP CONNECT 访问，记录应答与耗时区间。固定版的隧道对每个代理节点的拨号都按直连的方式重试：端口拒绝连接时各协议都在 5 秒内重试后才失败；对端立即关闭时，拨号阶段就要握手的 Trojan、AnyTLS、TLS VLESS、SOCKS5、HTTP、Sudoku、TrustTunnel 和 SSH 同样重试，延迟发送请求的 Shadowsocks、ShadowsocksR、VMess 和明文 VLESS 立即失败。对端立即关闭时 Mieru 持续重拨到接近 5 秒、Snell 的失败耗时不固定，这两种组合没有纳入对照。

代理握手回复用例（`compat/proxy_handshake_reply_cases.py`）为每种回复各起一个回环 SOCKS5 或 HTTP 上游，经 HTTP 正向代理访问，记录应答、耗时区间和上游收到的连接数。固定版的 SOCKS5 客户端只检查方法协商：版本不是 5、选择了未配置的用户名密码认证或其他方法、地址类型无法识别或回复被截断时握手失败并重试 10 次；CONNECT 回复的版本号、状态码和保留字节不被检查，拒绝回复也算握手成功，连接在使用时才失败。Oxidepath 收到非零状态码时同样重试（#3671），因此能避开偶发拒绝，重试用尽后 HTTP 正向代理返回 `502`；版本号和保留字节仍不检查。HTTP 上游返回 `200` 以外的状态（包括 `100` 后跟 `200`）或无法解析的回复都会重试，HTTP/1.0 的 `200` 视为成功。

代理 UDP 重试用例（`compat/proxy_udp_dial_retry_cases.py`）让以 TCP 承载 UDP 的 Trojan、VLESS（明文与 TLS）、VMess（明文与 TLS）、AnyTLS、SOCKS5 和 Shadowsocks UDP over TCP 节点指向接受后立即关闭的回环服务，经 SOCKS5 UDP ASSOCIATE 发出一个数据报，统计上游 6 秒内收到的连接数。固定版对 UDP 会话的拨号同样重试：拨号阶段就要握手的协议连接 10 次，明文 VLESS、VMess 与 UDP over TCP 拨号已经成功，只连接一次。

[测速参数的 37 项独立对照](delay_query_cases.py)向 `/proxies/{name}/delay` 和 `/group/{name}/delay` 发送缺少、无法解析或超出范围的 `timeout`、无法解析的 `expected` 以及不存在的名称，另测重复参数、空值、转义错误和分号，比较状态码与 JSON 正文。参数错误时返回 `Body invalid`。节点与代理组的 `timeout` 分别按 16 位和 32 位有符号整数解析。单个节点的 `timeout` 不大于 0 时立即返回 `504 Timeout`。

未知字段用例（`compat/unknown_fields_cases.py`）在顶层、`experimental`、`profile`、DNS 与 `fallback-filter`、`geox-url`、TUN、代理组、代理与规则订阅、REALITY 和 ECH 选项、Shadowsocks 插件、命名监听器及其用户等位置加入未知键，比较 `-t` 的退出码。固定版在所有位置都忽略未知键，Oxidepath 同样只解析已知字段。

监听器字段范围用例（`compat/listener_field_scope_cases.py`）在各类命名监听器上加入属于其他类型且取值类型错误的字段，比较 `-t` 的退出码，并以同类型字段取值错误作对照；随后运行一份使用 `PORT`、`pOrT`、`USERS`、`Certificate` 与 `private_key` 写法，以及同时写 `port` 和 `PORT` 的配置，检查端口是否监听、是否要求认证和是否启用 TLS。固定版按类型选用各自的选项结构，其他类型的字段一律忽略；键名没有精确匹配时，忽略大小写并把 `_` 视为 `-` 再匹配，精确键优先。Oxidepath 对命名监听器的顶层键和嵌套选项采用相同规则。

[结构解码用例](structure_decode_cases.py)的 173 项检查中，新增 72 项对照内联订阅与备用 `payload`、Shadowsocks 的 `plugin-opts`、Snell 的 `obfs-opts` 和请求头映射。任意类型映射的直接成员不能为 `null`，值中的列表和对象可以含 `null`。在节点筛选前检查 `payload` 的映射和键值类型。

其余结构解码用例比较节点、命名监听器、代理组、代理与规则订阅在不同键名写法和取值类型下的 `-t` 退出码，包括大写或下划线键名、`0x`/`0o`/`0b`/前导零/下划线写法的数字字符串、浮点数端口、整数布尔值、数字密码、`alterId` 的大小写、`ws-opts` 内的键名与请求头取值、列表中的 null、写成 null 或缺少的必填字段，以及 `obfs-opts` 这类没有键名标签的选项。随后运行一份同样写法的配置，从控制器读取节点、代理组和订阅的类型、UDP、TFO、成员、隐藏与图标、测速地址和规则数，并用写成数字的 SOCKS5 用户名和密码认证。固定版对这些段使用 `common/structure` 解码：键名没有精确匹配时忽略大小写，节点和监听器还把 `_` 视为 `-`，代理组和订阅不做替换；节点和监听器的 `type` 只认精确键，代理组和订阅的 `type` 也参与模糊匹配；整数可转布尔，字符串按 Go `ParseInt` 的进制前缀转整数，数字转字符串时浮点数写成 `1.5E+00`；值为 null 的字段保持默认值，缺少的非 `omitempty` 字段报告 `has unset fields`。Oxidepath 用 `compat/structure_schema.py` 从固定版源码生成各结构的字段表（`src/config/structure/schema.rs`），在类型化解析前按同一规则规范化。

YAML 边界用例（`compat/yaml_boundary_cases.py`，184 项）写入同一段 YAML 文本，比较 `-t` 的退出码，通过检查后再启动进程，从 `/configs` 和 `/proxies` 读回解析结果。用例覆盖写给布尔字段的 `yes`/`on`/`y`/`True`/`1` 与带引号或标签的写法，十六进制、`0o`、前导零八进制、二进制、下划线、正号、浮点、指数、超范围、`.inf` 和 null 写给整数字段，数字、布尔、null、转义、折叠与字面块标量、`#` 注释、冒号、日期、版本号和 `!!binary` 写给字符串字段，锚点、别名、合并键（含覆盖与列表），未定义别名，作为映射键的 `*key: value` 与 `*key : value`，引号、块标量和注释中相同文字的保留，顶层和节点内的重复键，多文档、`---`/`...`、BOM、CRLF、单独 CR、制表符缩进、流式顶层、顶层列表或标量、非字符串键、`%YAML 1.1`/`1.2` 指令，大写的模式和日志级别，以及节点内 `udp: yes`、八进制端口、带标签的端口、浮点或日期写成的密码。固定版用 go-yaml v3 读取：类型化布尔字段额外接受 YAML 1.1 的 `y`/`yes`/`on` 等写法，但 `map[string]any` 中的这些写法仍是字符串，节点因此读不到 `udp: yes`；整数按 Go `ParseInt` 的进制前缀解析，`017` 是八进制；字符串字段取源文本，`1.50` 保持原样；无类型位置的日期解析为时间，写给节点字符串字段会失败；结构体字段写成 null 时保持默认值；同一映射内重复的键报错；合并键不覆盖显式键，列表中靠前的来源优先；只读第一个文档，`%YAML 1.2` 指令报错。Oxidepath 在 `src/config/yaml.rs` 中基于 YAML 事件流按 go-yaml v3 的 `resolve` 与 `decode` 规则解码，配置文件、代理订阅文件和 YAML 规则集都经由它读取。

`compat/provider_link_fields.py` 用 144 条文件订阅链接比较 `override-expr` 实际读到的字段，全部要求与固定版一致。先把指定字段的 `tostring` 结果写入临时节点名，再切换节点类型并从控制器读取，分别保留缺少字段、空字符串、空列表、`false` 和零。覆盖 AnyTLS 用户信息、TUIC 的 `disable_sni`、Hysteria v1 的 `auth_str`、Hysteria2 与 Realm 默认值、Shadowsocks 插件和 Trojan、VLESS、VMess 的传输选项。含无效 `ed` 的四条 URI 在转换时被跳过。VMess JSON 的同类路径会保留原查询串。Trojan 链接在 `type=ws` 和 `type=httpupgrade` 时可带 `host`，两边均将该参数写入 `ws-opts.headers.Host`，四条相关链接按此比较。这组检查只验证链接转换，不能据此推断某种插件或传输能否拨通。

分享链接 URL 用例（`compat/share_link_url_cases.py`）把 41 条链接分别放进单独的文件订阅，比较控制器列出的节点名和类型。41 条均要求与固定版一致，其中 2 条验证旧式 Shadowsocks 链接的 Base64 写法。固定版用 Go 的 `net/url` 解析链接并跳过解析失败的行：主机名里的非 ASCII 字符原样保留，只允许用百分号转义非 ASCII 字节，`%61` 这类 ASCII 转义使链接无效；端口只要求是数字，前导零和超过 65535 的值原样进入节点名；`http`/`https` 以外的方案在多个冒号时按最后一个冒号拆分端口；IPv6 字面量和区域标识去掉方括号；用户信息含 `^` 等字符、片段或路径含无效转义、链接含制表符等控制字符时整行被跳过，片段中的 `+` 不转为空格。Oxidepath 的 `go_url.rs` 按同样规则解析，端口按字符串交给节点解码器，SOCKS 和 HTTP 链接的凭据取转义后的用户信息再尝试 Base64 解码，SSR 链接的查询串有 `;` 或无效转义时跳过。XHTTP 链接的 `extra` 嵌套 200 层时节点仍可加载，进程不会因栈溢出退出。整段 Base64 编码的旧式 Shadowsocks 链接，两边都接受标准字母表、带填充和 URL 安全字母表的样例。TLS 节点的服务名不是有效 DNS 名称（如非 ASCII 主机名）时，两边都在加载时接受节点；固定版把原始字节写进 SNI，跳过证书验证时仍可握手，Oxidepath 的 rustls 不接受这类名称，拨号总是失败。

分享链接命名用例（`compat/share_link_name_cases.py`）比较同名节点的 `-01`、`-02` 后缀。19 项中有 18 项要求与固定版一致，另 1 项验证自动编号与显式名称冲突时的处理。固定版的计数只记原始名称：Shadowsocks、VLESS 和 Xray 格式的 VMess 链接在取名后才检查服务器、端口、早期数据长度和用户信息，失败的链接也占用一次计数，之后的同名节点从 `-01` 起编号；SOCKS、HTTP 和 AnyTLS 先检查再取名，URL 解析失败的行也不占用；Mieru 链接的无效端口在取名后跳过。生成的 `A-01` 与后来显式命名的 `A-01` 冲突时，固定版的订阅只保留第一个，再出现时得到 `A-01-01`。这会丢掉一个节点（#2931），Oxidepath 继续编号直到名称未被占用，所有节点都保留。VMess JSON 链接只读第一个 JSON 值，其后的内容被忽略。

VMess JSON 链接路径用例（`compat/vmess_link_path_cases.py`）用录制服务端记下 WebSocket 升级请求的请求目标、`Host` 和早期数据头。固定版先用 Go `url.Parse` 改写链接里的 `path`：`ed` 是整数时删除它，其余查询参数按键排序重新编码（空格写成 `+`，含 `;` 或无效转义的参数被丢弃），`eh` 不论 `ed` 是否有效都改写早期数据头名。拨号时再解析一次路径，只发送解码后重新转义的路径和查询串，相对路径补上前导 `/`，片段、权威部分和不透明 URL 的内容被丢弃；路径含无效转义时不发送升级请求。`ed=+16` 中的 `+` 被解码成空格，不算整数；`ed=-1` 被删除但不启用早期数据。这套拨号规则同样作用于 VMess、VLESS、Trojan 和 `v2ray-plugin` 配置中的 `ws-opts.path`。

Shadowsocks 链接用户信息用例（`compat/ss_link_userinfo_cases.py`）把每条链接放进单独的文件订阅，由固定版 Shadowsocks 监听器按原始方法和密码接收连接。固定版先按无填充 URL 安全 Base64 解码用户信息，失败后按带填充标准 Base64 解码并忽略错误，只保留出错前的完整分组；方法与密码通不过 sing-shadowsocks 的校验（未知或大写的方法名、空密码、AEAD-2022 密钥无效或过短）时，再按无填充标准 Base64 解码一次。因此长度不是 4 的倍数且含 `+` 或 `/` 的无填充标准编码会丢掉密码末尾的 1–2 个字节，节点能加载但连接失败；含 `-` 或 `_` 的带填充 URL 安全编码若截得空密码，整个订阅加载失败。AEAD-2022 的 Base64 密钥经外层编码不会产生这些字符，不受影响。Oxidepath 的 `go_base64.rs` 按 Go `DecodeString` 返回出错前的字节，转换器照此截断。

订阅条目用例（`compat/provider_entry_cases.py`）比较 YAML 订阅中异常条目的处理。`proxies` 的元素不是映射或空值（整数、字符串、列表）时，整份 YAML 解码失败，内容改按分享链接解析，订阅因没有链接而加载失败；`name` 缺失或不是字符串的条目、空值条目被跳过。只有设置了 `exclude-type` 时才先检查 `type`，缺失或不是字符串的条目被跳过；否则类型缺失、不是字符串、大小写不符或未知时，只要条目通过名称筛选，整个订阅就加载失败。顶层 `proxies` 中类型缺失、不是字符串或大小写不符的节点使 `-t` 失败（Oxidepath 此前把整数类型当作枚举序号读成其他协议）。`exclude-type` 不区分大小写，为空时不排除任何类型，`vmess|` 这类末尾带 `|` 的写法会额外排除空类型。

正则语法用例（`compat/regex_syntax_cases.py`）对比固定版 regexp2 的 .NET 风格语法。用大小写不同的 `(?-i)` 模式验证传给正则的域名已统一转为小写。`DOMAIN-REGEX` 部分逐条检查只含一条规则的配置能否通过 `-t`，通过时启动进程按域名连接，覆盖 Unicode 的 `\d`、`\w` 与大小写折叠、`(?-i)`、占有量词与原子组、定长与变长后行断言、命名组写法、平衡组与条件分组、字符类减法、POSIX 字符类写法、脚本名与区块名、各种转义与锚点、注释组、`(?x)`、`(?n)`、`{,n}` 与 `\K`。订阅部分比较 `proxy-name` 替换串的 `$n`、`${name}`、`$&`、`` $` ``、`$'`、`$+`、`$_`、`$$`、不存在的分组、空匹配、平衡组和超出范围的编号，以及策略组与订阅 `filter`/`exclude-filter` 的后行断言、大小写、Unicode 数字、脚本名和反引号分隔。Oxidepath 移植了 regexp2 的解析器、字节码和回溯执行器，Unicode 表按固定版构建所用的 Go 工具链生成。固定版的策略组筛选用 `MustCompile`，正则无效时进程崩溃；Oxidepath 报告配置错误并退出。`override-expr` 的正则函数、GeoSite 正则和 Hysteria2 Realm 名称模式在固定版中使用 Go 标准库的 RE2 语法。

Go 正则用例（`compat/go_regexp_cases.py`）经 `override-expr` 的 `test` 与 `sub` 对比这套语法：ASCII 的 `\d`、`\w`、`\s`、`\b`，Unicode 类别、脚本名与别名，POSIX 字符类，字符类中字面的 `[` 与 `&&`，`\Q…\E`、八进制与十六进制转义，拒绝反向引用、环视、原子组、占有量词、`(?x)`、`\Z`、未知转义、未知属性、连续量词以及超过 1000 的重复次数（含嵌套乘积），`(?U)`、分组内联选项、两种命名组写法、简单大小写折叠（`ſ`、开尔文符号）、`.` 与 `$` 对换行的处理和 `{,n}` 字面量；替换部分覆盖 `$n`、`${n}`、取最长名称的 `$1x`、命名组、`$$`、无效的 `$`、未闭合的 `${`、`$0`、不存在的组，以及空匹配紧跟在上一次匹配之后不替换的规则。Oxidepath 移植了 Go 1.26 `regexp/syntax` 的解析器与 `Expand`，把解析结果展开为显式字符区间后交给 `regex` crate 匹配，Unicode 表与大小写折叠表由 `compat/go_regexp_unicode.go` 从同一 Go 工具链生成。

入站握手边界用例（`compat/inbound_handshake_edge_cases.py`）在混合端口配置含冒号密码、空用户名、重复用户名、空密码和无冒号的认证记录，经 HTTP CONNECT 与 SOCKS5 比较应答码，成功时再经隧道收发数据。SOCKS5 请求与固定版一样不校验版本号和保留字节，先读完地址再检查命令，BIND 与未知命令不回复直接断开，未知地址类型直接断开，空域名照常回复成功、拨号时才失败；问候、凭据和请求一次写入时逐段应答。固定版的 base64 解码不启用严格模式，末位填充位非零的凭据照样通过，Oxidepath 的各处 base64 解码（认证头、密钥、分享链接与传输载荷）按 Go 非严格模式实现：接受末位非零填充位并忽略换行，填充要求与对应编码一致。缺少填充或使用 URL 字母表的 `Basic` 凭据被拒绝。

SOCKS5 UDP 回复用例（`compat/socks5_udp_reply_cases.py`）让 SOCKS5 节点指向回环上的伪服务端，按用例回复 UDP ASSOCIATE：正常 IPv4 地址、IPv4 与 IPv6 未指定地址、非零 REP、版本号 4、域名地址、未知地址类型和零端口。客户端经被测进程的 SOCKS5 UDP ASSOCIATE 先后发出两个数据报，记录服务端收到的 TCP 连接数、中继收到的数据报和客户端收到的回包。随后在正常关联下，中继先发回保留字段非零、分片号非零、地址类型未知、域名地址的回包，或从另一个端口发回回包，再发一个正常回包。固定版不检查回复的版本号和 REP；Oxidepath 也不检查版本号，但 REP 非零时视为握手失败并重试（#3671）；未指定地址换成服务器地址，服务器名同时有 IPv4 与 IPv6 地址时按 IPv4 优先重新解析，与控制连接使用的地址族无关；域名或未知地址类型视为握手失败并按隧道规则重试；零端口的关联建立后发送失败但不重试。中继回包用未连接的套接字接收，任何来源都接受；保留字段、分片号或地址类型不合法，或者源地址是域名时，读取报错并结束会话，后续正常回包不再送达，下一个数据报重新建立关联。

另用 8 组回显对照固定版的中继选择。服务端在同一端口分别监听控制连接所在的 IPv4、另一个 IPv4 和 IPv6 回环地址。无论控制连接使用 IPv4 还是经双栈域名优先连接 IPv6，显式 IPv4、映射到该 IPv4 的 IPv6 地址和显式 IPv6 都发往指定地址。`::ffff:0.0.0.0` 与未指定 IPv4 的处理相同。每条关联连续检查两次回显。服务端给出客户端不可达的明确中继地址时，应调整服务端公布的地址或通往中继的路由。

UDP 会话期限用例（`compat/udp_session_timeout_cases.py`）为每个用例单独启动被测进程，经 SOCKS5 UDP ASSOCIATE 按时间表向同一目标发送数据报，各用例并行运行，每轮约 90 秒。直连和 Shadowsocks 出站（`cipher: none`，节点指向回环中继）时记录源站或中继看到的来源端口，SOCKS5 与 Trojan 出站时记录每次发送前伪服务端已接受和已关闭的 TCP 连接数（Trojan 伪服务端在 TLS 上解析 UDP 帧，会话结束即关闭连接）。固定版的会话在最后一次成功发送或收到回包后 60 秒结束：间隔 50 秒的两个数据报共用一个会话，间隔 70 秒时换用新的本地套接字、重新建立 SOCKS5 关联或新的 Trojan 连接，并关闭旧连接；每 40 秒发送一次或源站与中继在 30 秒后回包时，第 80 秒仍沿用原会话。中继端口为 0 时发送失败，会话保持但期限不刷新，第 70 秒的数据报重新建立关联。

以 TCP 承载 UDP 的会话期限用例（`compat/udp_session_timeout_tcp_cases.py`）让 VMess、Snell 和 Shadowsocks UDP over TCP 节点经计数转发器连到本进程的同协议入站，比较 50 秒与 70 秒空闲及每 40 秒持续发送时承载连接是否重建：50 秒内复用原连接，超过 60 秒后下一个数据报新建连接。AnyTLS 与 Mieru 复用会话池，承载连接数受预热连接影响，改由下述会话池用例覆盖；明文 VLESS 节点连本进程 VLESS 入站时，无论 `packet-encoding` 取何值，两端的 UDP 都收不到回包且每个数据报新建连接，也未纳入。

会话池与 QUIC 出站的会话期限用例（`compat/udp_session_pool_cases.py`）让 AnyTLS、Trojan、VLESS、Mieru、TrustTunnel、TUIC 和 Hysteria2 节点连到本进程的同协议入站，由控制器的 `/connections` 统计入口与服务端先后登记的 UDP 会话。空闲 50 秒沿用原会话，空闲 70 秒重新登记，期限过后两端都不再登记。

探测失败期限用例（`compat/sniffer_failure_age_cases.py`，约 11 分钟）让一个端口先失败 6 次，在第 300 秒与第 610 秒检查是否仍跳过探测；另一个端口先失败 5 次，第 300 秒再失败 1 次，第 610 秒检查期限是否从最近一次失败重新计算。

配置检查输出用例（`compat/check_output_cases.py`）对 42 份配置运行 `-t`，比较退出码、`level=error` 日志正文和结论行，覆盖通过与失败的文件、相对路径、标准输入与 `-config`，以及规则、代理组、节点、监听器、DNS 和枚举字段的常见错误。节点构造错误带 `proxy 序号:` 前缀，另覆盖 Snell `userkey` 的长度与版本限制、XHTTP 接收窗口的取值范围，以及 TUN 无效 `dns-mode` 能通过配置检查。启动阶段的 `level=info` 提示行未对齐，不作比较。

标准输出日志用例（`compat/stdout_log_cases.py`）在非终端下比较 `log-level` 为 `info`、`warning`、`silent`，以 `PATCH /configs` 从 `debug` 改为 `warning`、从 `silent` 改为 `info`，以及 `CLICOLOR_FORCE=1` 和 `CLICOLOR=0` 时的输出。另比较全局与直连模式。连接经 SOCKS5 依次访问回环源站、拒绝连接的端口和 HTTP CONNECT 返回 403、405、407、502 和带自定义原因短语的 503 的节点，SOCKS5、Trojan 与 VMess 节点的 UDP 拨号被拒绝，按域名规则选中的节点 TCP 拨号被拒、UDP 目标域名无法解析，只比较 `[TCP]`、`[UDP]` 开头的连接与拨号失败日志，时间戳归一化。启动、监听和配置加载日志见下一段。客户端提前断开时 Oxidepath 取消拨号，mihomo 继续拨号并按退避重试，每次失败都记一行日志，用例因此等待代理关闭连接。

启动日志用例（`compat/startup_log_cases.py`）在配置目录中启动被测进程，数秒后发送 `SIGTERM`（重载用例先改写配置再发 `SIGHUP`），比较输出中的级别与正文，端口与配置目录按名称归一化、耗时归一化，按排序后的行比较，因为固定版在多个 goroutine 中启动监听器；另外比较解析完成、首条 DNS 监听提示、`default` 兼容订阅初始化与退出提示的先后次序。覆盖配置解析的开始、`Geodata Loader mode`、`Geosite Matcher implementation` 与完成耗时，认证、嗅探、`tcp-concurrent` 与 `routing-mark`，DNS、控制器、顶层 HTTP/SOCKS/混合/redir/tproxy 端口、旧式 `ss-config`/`vmess-config`/`tuic-server`、顶层与命名端口转发及 17 类命名监听器的监听地址（多端口时逐个列出，Shadowsocks 与 TrustTunnel 在 TCP 之后再列 UDP，端口转发写成 `tcp://`、`udp://`），`default` 兼容订阅、各代理组自带的兼容订阅与各订阅的初始化，以及退出提示 `<名称> shutting down`。另覆盖代理组上已移除的 `routing-mark`、`interface-name` 与不允许的 `dialer-proxy` 提示，`tls.custom-certifactes` 中空条目与无效条目在启动和重载时的 `add error` 告警（`-t` 不输出），命名端口转发监听器的未知网络告警与无效目标的 `listen err`。失败场景覆盖各类端口被占用（HTTP 端口的错误按固定版记两次）、非 root 无法设置透明代理套接字（redir 端口的 UDP 失败先告警再记监听与错误）、缺少证书的 VLESS/Trojan/AnyTLS、证书或 ECH 密钥文件不存在、REALITY 私钥与 short-id 无效、Snell v6 模式与密钥、client-auth 缺少证书、未知 Shadowsocks 方法及 16 种 AEAD-2022 密钥与多用户设置，启动时配置解析失败的 `level=fatal` 日志与退出码 1，`warning` 级别只保留解析阶段与告警，SIGHUP 重载成功与解析失败。用例假定以非 root 用户运行。

[Sudoku](sudoku_cases.py)、[Mieru](mieru_cases.py) 与 [ShadowsocksR](ssr_cases.py) 的回环对照按节点分配独立的 UDP 源端口，再从控制器核对实际转发链。单个节点内仍复用同一源端口验证会话保持。三组分别覆盖 6、7 和 29 种选项，另核对 ShadowsocksR 两种订阅格式的 UDP 路由。UDP 与 TCP 可能分到相同的目标端口号，按传输协议和地址族区分测试流量。

UDP 会话共用用例（`compat/udp_nat_shared_cases.py`）配置一个直连和一个拒绝的 UDP 端口转发，同一客户端套接字先后发往两个转发端口，或在混合端口的 SOCKS5 UDP 与转发端口之间交替发送，比较每个数据报的回包端口、格式与内容，以及控制器中的 UDP 连接。固定版的端口转发沿用同一客户端地址已有会话的出站，先发往直连转发、再发往 `REJECT` 转发的数据报也会送出（#3052）。Oxidepath 为每个端口转发单独建立会话，各自的 `proxy` 始终生效；SOCKS5 与混合入站之间仍与固定版一样共用。首个会话选中拒绝时会话随即结束，下一个数据报重新选路；不同客户端地址各自建会话。两条命名混合入站分别指定不同的直连节点时，复用同一个本地 UDP 源端口会沿用先前的出站，回包仍从最近使用的入站发出。为每条线路分配不同的源端口后，控制器可观测到两条独立的连接记录。

订阅变更用例（`compat/provider_group_cases.py`）逐次替换和重排成员，再移除并恢复手动固定的节点。每一步核对控制器和回环中继实际收到的请求。固定节点在 10 秒内回来时，`url-test` 继续使用它。若到期时仍缺席，新选择再缓存 10 秒，之后才切回已恢复的固定节点。固定版缓存期间可能继续拨已撤销的地址，差分在这一阶段只比较固定名称，Oxidepath 只拨当前订阅中的有效地址。

`url-test` 容差用例（`compat/url_test_tolerance_cases.py`）让三个 HTTP 节点指向回环伪代理，伪代理收到 CONNECT 后按设定延迟回复，或直接断开表示不可用。容差为 300 毫秒与默认值的两个组各轮先经 `GET /group/{name}/delay` 测速，再读取当前节点。固定版的最快节点在容差内时保持原节点，超出容差时切换；当前节点是第一个成员时不适用容差，延迟稍有起伏就会切走（#2945），Oxidepath 此时同样保持原节点；第一个成员不可用时仍以它为初始候选，再从其余可用成员中取更快者；全部不可用时测速返回 504 和 `get delay: all proxies timeout`，组回到第一个成员。随后只经 `GET /proxies/{name}/delay` 测单个节点，组的选择在上次计算后缓存 10 秒，期间读取不延长缓存，过期后才按新延迟切换。固定版控制器先于配置加载开始监听，用例等待代理组出现后再测速。

嵌套组用例（`compat/nested_group_cases.py`）沿用上述伪代理，内层 `url-test` 组包含 A、B，外层 `url-test` 与 `fallback` 组包含内层组和 C。固定版测外层组时经内层组当前选中的节点拨号：内层组未测速时停在第一个成员 A，外层 `url-test` 因此选 C；先测内层组后它选 B，外层改选内层组。内层成员全部不可用时内层测速返回 504，外层只剩 C 可用；恢复后若只测外层组，内层仍停在 A。手动固定内层组的成员后，外层测速经该成员进行。

内层组恢复后，外层 `fallback` 仍按上次经内层组探测的结果选路（[上游 #2588](https://github.com/MetaCubeX/mihomo/issues/2588)）。回环实测中，内层 `url-test` 已能经 B 转发，外层仍用备用 C。两者各用自己的检查记录，单独对内层测速不会更新外层结果。外层重新检查成功后才恢复走 B。

报文探测用例（`compat/sniffer_payload_cases.py`）经 HTTP CONNECT 发送 HTTP/1、HTTP/2 和 TLS 首包，经 SOCKS5 UDP 发送自行加密的 QUIC Initial，共 231 项，比较探测出的域名、命中的规则与嗅探日志。覆盖分段与截断、非法方法、主机名和扩展、HPACK 与哈夫曼编码、QUIC 各版本、连接标识长度、合并包、乱序与重复的 CRYPTO 帧、认证失败的数据报，以及读取超时和对端关闭时的错误文案。另一组改写目标并设置 `skip-domain`，覆盖混合大小写域名。客户端使用 `127.0.0.2`，避免源端口与代理出站端口相同而触发固定版的回环检测。

启动窗口用例（`compat/reload_window_cases.py` 的 `startup-window-*`）让规则订阅停在下载中，比较此时的监听端口、控制器、HTTP CONNECT、SOCKS5、命名监听器和 UDP，以及并发重载、停止信号和加载完成后的恢复。

TLS 线路用例（`compat/tls_wire_cases.py`）在被测客户端与固定版服务端之间记录密文，AnyTLS、Trojan、VLESS、VMess、HTTP 和 SOCKS5 出站各建立两条连接并上传 300,000 字节。未设置 `client-fingerprint` 时，固定版使用 Go 的 TLS 客户端，用例据此比较 ClientHello 的套件、曲线、签名算法、版本、密钥份额、扩展顺序与长度，确认第二条连接不携带会话恢复标识，应用数据记录按 Go 的动态分段从一个 TCP 段增长到 16 KiB，关闭前发送 close_notify。入站方向由下一段的主动探测用例覆盖。

TLS 主动探测用例（`compat/tls_probe_cases.py`）以原始字节探测 AnyTLS、Trojan、VLESS 和 HTTP 入站的 TLS。ClientHello 部分变换套件顺序、曲线、密钥份额、签名算法、ALPN、会话票据和版本，比较 ServerHello 的套件、曲线、扩展顺序、会话标识，以及握手消息在记录中的切分和告警。非正常输入部分发送明文 HTTP、随机数据、SSLv2 头、超长记录和残缺握手，比较回应的原始字节与连接是否关闭。其余检查会话票据的长度、有效期与恢复，以及下行记录按 Go 的动态分段增长。入站与固定版仍有以下差异：固定版接受 TLS 1.0 和 1.1，Oxidepath 回协议版本告警；Oxidepath 不支持 P-521 和 SecP384r1MLKEM1024 曲线。QUIC 入站的会话票据仍由 rustls 生成。

QUIC 出站线路用例（`compat/quic_client_cases.py`）在回环上接收 Hysteria、Hysteria2、TUIC、TrustTunnel、MASQUE、ShadowQUIC 和 VLESS XHTTP（HTTP/3）出站以及 DoQ、HTTP/3 DoH 上游的首批数据报。Initial 包的密钥可由报文中的连接标识推出，任何旁观者都能解开。用例因此逐项比较 ClientHello 的扩展顺序与内容、传输参数的顺序与取值、CRYPTO 帧的切分、包号长度、填充位置和数据报长度，共 18 项。

QUIC 主动探测用例（`compat/quic_probe_cases.py`）以自行构造的 Initial 包探测 Hysteria2、TUIC 和 TrustTunnel 入站，共 147 项。ClientHello 部分变换套件、曲线、密钥份额、ALPN、传输参数和帧布局，比较 ServerHello、握手消息、各层级 CONNECTION_CLOSE 的错误码与原因、包布局与长度。其余部分发送过短数据报、未知版本、非法连接标识、未置固定位的报文、短包和非 QUIC 数据，比较版本协商与静默丢弃。

HTTP/3 主动探测用例（`compat/http3_probe_cases.py`，465 项）完成 QUIC 握手后，以原始字节探测 Hysteria2（有无 `masquerade`）和 TrustTunnel 入站。控制流部分发送错误的首帧、重复的流、残缺或非法的 SETTINGS，请求部分变换帧顺序、QPACK 编码、伪首部、首部名称与取值、超长首部和残缺正文，逐项比较应答首部的顺序与编码方式、正文长度、流的重置与停止码，以及连接关闭码与原因。坏请求只影响所在的流，连接上的其他流照常处理。认证部分比较重复认证、认证后的普通请求，以及 Hysteria2 转发应答的时机：固定版等目标发来首段数据才应答，未开启 Fast Open 的客户端若也在等应答就会互相等待（#3706）。oxidepath 拨通后立即应答，普通入站遇到拨号失败或规则拒绝时不发成功应答。嗅探需要先读取客户端数据时，以及 UoT 和多路复用握手时，会先应答再处理后续请求。

HTTP/2 主动探测用例（`compat/http2_probe_cases.py`，537 项）以原始字节探测明文 gRPC、XHTTP 和经 TLS 的 TrustTunnel 入站，每种 179 个场景。连接部分发送错误的首帧、残缺或超长的各类帧、非法与重复的 SETTINGS、越界的窗口更新，请求部分变换伪首部、首部名称与取值、HPACK 编码、CONTINUATION 切分、正文长度和尾部字段，并在流结束后继续发帧。逐帧比较应答首部的取值与编码方式、`RST_STREAM` 与 GOAWAY 的错误码和末流编号，以及连接是否关闭、何时关闭。

首包合并用例（`compat/first_flight_cases.py`）比较请求头与首段数据在线路上的分段。固定版的 VLESS（含 Vision 和加密）、sing-mux、Hysteria2、启用早期数据的 WebSocket 和 Shadowsocks 的 TLS 类插件在建立连接后不立即发请求头。拨号期间最多用 200 毫秒预读客户端数据，拨通时与请求头一次写出，没有数据才单独发请求头。UDP 关联、延迟测试和 `dialer-proxy` 不经过隧道，请求头随首次写出发送。用例在每种传输上分别让数据随 CONNECT 到达、在拨号期间到达和始终不到达，比较 TLS 记录的条数与长度，含随机填充的只比较条数。WebSocket 的请求头帧由固定版分两次写出，帧首部单独成为一条 TLS 记录，候选程序相同。Hysteria2 的分段在 QUIC 加密之内，未作线路比较。

HTTP/2 开头用例（`compat/h2_preface_cases.py`）比较 HTTP/2 连接开头的字节，共 21 项。客户端覆盖 VMess、VLESS 和 Trojan 的 HTTP/2 与 gRPC 传输、XHTTP、h2mux、TrustTunnel、MASQUE 和 DoH，前三个帧的类型、SETTINGS 的顺序与取值、连接窗口增量均与固定版相同。服务端覆盖 gRPC、XHTTP、h2mux、Naive、TrustTunnel 和控制器，SETTINGS 的顺序与取值也相同。v1.19.36 的 h2mux 服务端在末尾发送 `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`。规则下载不发送 ALPN，使用 HTTP/1.1。REALITY 认证失败后不发送数据，直接断开。

伪装回退用例（`compat/camouflage_fallback_cases.py`）对 ShadowTLS 三个版本、ResTLS 与 JLS 入站做同样的比较，共 67 项，包括残缺的 ClientHello、完整的普通 ClientHello、明文请求、任一方关闭，以及 ResTLS 与 JLS 的 `rate-limit` 传输耗时。转交站点后客户端只关闭发送方向时，固定版除 ResTLS 的 ClientHello 一例外都断开两个方向，Oxidepath 只传递半关闭，站点其余回包仍会送达；ShadowTLS v2 的站点先关闭时，固定版仍留着客户端连接，Oxidepath 随之关闭。这两处与直接访问站点相同，用例不比较。

系统解析用例（`compat/system_dns_cases.py`）在独立的用户、网络和挂载命名空间里替换 `/etc/resolv.conf` 与 `/etc/hosts`，比较未启用 `dns` 和使用 `system` 上游时各台服务器收到的问题与次数，共 35 项。覆盖没有可用服务器时改用 `114.114.114.114` 与 `8.8.8.8`、带网卡名的链路本地服务器、不附加 `search` 后缀、不读取 `/etc/hosts`、缓存在重载后保留与控制器清空、并发查询合并、`ipv6: false`，以及重载关闭 `dns` 后沿用此前的 `use-system-hosts`。固定版每五分钟重读一次 `/etc/resolv.conf`，Oxidepath 每次查询都读取，改动立即生效。

DNS 查询合并用例（`compat/dns_sharing_cases.py`）经 UDP 与 TCP 监听并发发送相同、不同类型和不同大小写的查询，比较应答与上游收到的次数，共 13 项。覆盖等待期间加入、上游失败时只有无人共用的查询才重试一次、客户端提前断开后应答仍进入缓存，以及过期缓存只触发一次刷新。

转发线路用例（`compat/http_forward_wire_cases.py`）逐字节对比 HTTP 代理发给源站的请求和发给客户端的应答，共 124 项。请求覆盖标头次序与大小写、缺少或重复的 `User-Agent`、逐跳标头、正文长度与分块、尾部标头、URL 中的转义与凭据，以及 HTTP/1.0 和 HTTP/1.1 的保活切换。应答覆盖自定义原因短语、非常见状态码、204 与 304、尾部标头、1xx、HTTP/1.0 源站和升级请求。另将请求头与正文分开发送，观察源站保持沉默、发出 `100`、依次发出 `103` 和 `100`、提前返回 `200` 或 `417` 时的应答和上游连接状态。源站先回一部分正文时，再上传请求体并接收剩余的应答，检查两侧的字节与上游复用。

其中 16 项在同一次写入中结束 POST 正文并发送后续请求。按长度和分块两种方式，分别上传 8,191、8,192、8,193 和 65,537 字节的二进制数据，最后一字节延后发送。源站校验完整内容，再切换到另一个源站收取 GET 或升级为 CONNECT。升级请求在同一次写入中携带 8,196 字节的隧道数据，逐字节核对回显。

其中 7 项只比较源站一侧。对于没有给出长度的 HTTP/1.1 源站应答，Oxidepath 改用分块编码并保持连接。拒绝升级时声明 `Connection: close`，状态行缺少原因短语时不重复状态码，HEAD 应答不带分块标头。查询串中的 `"`、`<`、`>` 会转义后再发送，固定版原样发送。

另有 4 项保活检查只对 Oxidepath 执行。源站在请求体发完前返回完整的 417 应答并断开。客户端再补齐请求体，在同一连接继续发 GET。固定版在这种时序下可能直接断开或未能完整转发下一次请求。Oxidepath 按原先声明的长度或分块边界读完并丢弃余下正文，下一次请求使用新的上游连接。用例检查带 `Expect`、普通定长、已部分上传和分块上传四种情况。

源站重发用例（`compat/http_origin_retry_cases.py`）让源站在复用的连接上收到请求后关闭、复位或只应答一部分，比较是否换一条连接重发，共 19 项。只有连接曾用过、请求没有正文、尚未收到任何应答，且方法为 GET、HEAD、OPTIONS、TRACE 或带有 `Idempotency-Key` 时才重发一次。

源站空闲用例（`compat/http_origin_idle_cases.py`）比较 HTTP 代理客户端保持连接时到源站的连接何时关闭，共 4 项。应答发完 90 秒后关闭，期间再次请求会重新计时，正文没有发完时不关闭。

沉默客户端用例（`compat/silent_client_cases.py`）比较入站等待客户端多久，共 208 项。连接后不发数据或只发出 ClientHello 的开头时，18 类监听器都一直等待，ShadowTLS、ResTLS 与 JLS 的伪装站点也不会提前收到或看到断开。TLS 之后的 HTTP/1.1 请求头不限时，两个请求之间空闲 30 秒才断开，下一个请求的前四个字节到达后不再计时；协商出 HTTP/2 的连接在 10 秒内没有收齐前言时断开，前言收齐后才判断内容，此后 2 秒内没有 SETTINGS 也断开。HTTP 代理的保持连接空闲 32 秒后仍可继续发请求。向 HTTP 代理发送 HTTP/2 前言时双方都回 400，固定版状态行的版本沿用请求写成 `HTTP/2.0`，Oxidepath 为 `HTTP/1.1`，用例只比较状态。失联的对端由 TCP keep-alive 清理。

请求截断用例（`compat/truncated_request_cases.py`）让客户端在 HTTP/1.1 首部的 11 个位置结束发送，覆盖 VMess、Trojan、VLESS 的 WebSocket 入站、XHTTP 和 TrustTunnel，分别作为连接上的第一个和第二个请求（TrustTunnel 只测第一个），共 121 项。首部没有发完时应答 `400` 并关闭连接，第二个请求不足四个字节时直接关闭。另检查全部断开后进程不再占用 CPU。

连接空闲用例（`compat/http2_idle_cases.py`）比较 HTTP/2 与 HTTP/3 连接空闲后的关闭，共 22 项。VLESS、VMess 和 Trojan 的 gRPC 入站、XHTTP 入站、TrustTunnel 入站和 h2mux 会话在没有流满 30 秒后发出 GOAWAY，1 秒后关闭，PING 不延长期限，仍有流时不关闭。TrustTunnel 的 HTTP/3 入站同样为 30 秒。客户端方面，TrustTunnel 出站在最后一条流结束 30 秒后关闭连接，h2mux 与 DoH 每 30 秒没有读到数据时发 PING，h2mux 在 15 秒内没有应答时断开，gRPC 出站不主动关闭。关闭前不发送 GOAWAY。`--long` 另测 XHTTP 复用连接的 300 秒期限和 45 秒 PING 间隔，约 5 分钟，不随默认用例运行。MASQUE 的 HTTP/2 PING 与 DoH 的 300 秒空闲期限按源码对齐，未做黑盒观测。

背压完整性用例（`compat/backpressure_cases.py`）让接收端停顿后分批读取，使隧道两侧的套接字反复写满，再核对 24 MiB 内容的长度和摘要。被测程序分别作为客户端和服务端，另一端为固定版，覆盖 36 种协议组合的上传和下载，含 Naive 的 HTTP、HTTPS 和 QUIC，Sudoku v2 的两种表布局、原生 QUIC 和 HTTP，TUIC 和 ShadowQUIC 的默认设置和双端指定 CUBIC、BBR、NewReno，以及 VLESS XHTTP 在 HTTP/2 下的默认设置、`stream-up` 和 `stream-one`。另有 VMess 帧计数回绕，共 146 项。

REALITY 线路用例（`compat/reality_wire_cases.py`）由固定版客户端经记录代理连接被测入站，伪装站点由脚本扮演并指定 ServerHello 的套件、曲线、随机数与后续加密记录的长度。用例比较入站回给客户端的 ServerHello 是否沿用站点的随机数和扩展顺序，EncryptedExtensions、证书、签名、Finished 与会话票据的记录是否补齐到站点对应记录的长度，以及站点回 TLS 1.2、告警、明文或提前断开时的转发与关闭行为。

REALITY 回退用例（`compat/reality_fallback_cases.py`）由脚本扮演裸 TCP 伪装站点，共 31 项。ClientHello 只到一部分或客户端一直不说话时，已到的数据逐段送达站点，站点先发的数据立即回给客户端，连接去留由站点决定，十二秒后仍然保持；任一方此时关闭，另一方随即关闭。另比较 `limit-fallback-upload` 与 `limit-fallback-download` 在只填速率、突发、余量或缺少速率时的传输耗时，以及一个方向的限制不影响另一方向。转发开始后客户端先关闭时，固定版不通知站点，站点一侧的连接会一直留着，Oxidepath 照常传递关闭，与直接访问站点相同，用例不比较这一项。

DNS 失败日志用例（`compat/dns_failure_log_cases.py`）让回环上游返回各种状态码、空应答、过短报文、不匹配的事务号或不应答，另有关闭的 UDP 与 TCP 端口、读完查询即断开的 TCP 上游和 `rcode://` 上游。每种情形各查询一次监听器和 `/dns/query`，再发起 TCP 连接和 UDP 数据报，比较应答码、上游收到的查询数以及涉及该域名的全部日志。同时打开 IPv6 时，两族都失败一律报告 `couldn't find ip`；只查 IPv4 时报告首个上游的具体错误。查询自身、整批查询与调用方的五秒期限同时到达，固定版报告哪一个先后不定，比较时归为同一记号。

探测失败用例（`compat/sniffer_failure_cases.py`）开启 HTTP 探测和 `parse-pure-ip`，以 `DOMAIN,blocked.test,REJECT` 区分是否仍在探测：客户端经 SOCKS5 向同一回环 IP 和端口先发若干次无法识别的数据或 1.5 秒不发数据，再发 `Host: blocked.test` 的请求。固定版失败 5 次后仍探测并拒绝，失败 6 次后跳过探测并直连，之后一直跳过；被规则拒绝的请求也算探测成功并清零计数；不同端口分别计数；命中 `force-domain` 的域名目标始终探测。客户端未发数据就正常关闭或重置连接时不计失败，发出部分数据后关闭仍计失败。

WebSocket 升级用例（`compat/websocket_upgrade_cases.py`）向 VLESS、VMess 和 Trojan 的 `ws-path` 监听器发送普通 GET、大小写混合的 `Upgrade: WebSocket`、不带 `Sec-WebSocket-Key` 的升级、`Upgrade: h2c` 和错误路径，比较状态码、响应头与正文。固定版对非 WebSocket 升级返回带 `Content-Type: text/plain; charset=utf-8` 的 `400 Bad Request`，错误路径返回 `404 page not found`。

WebSocket 帧用例（`compat/websocket_frame_cases.py`，145 项）由用例扮演 VLESS、Trojan 入站的客户端和 VLESS 出站的服务端，逐帧比较收发。固定版只检查读取所必需的部分：帧内容随到随交付，文本帧不检查 UTF-8，忽略保留位和掩码方向，保留操作码 3、5、6、7 当作数据，操作码 4 和没有开头的延续帧整条丢弃。Ping 原样回应，超过 125 字节则断开。收到关闭帧时只回应状态码，状态码无效时以 1002 和原因回应，随后断开两端。单独结束写方向时不发关闭帧，只结束底层连接的写方向，断开连接前则发出状态码 1000 的关闭帧。经中继连接固定版 VMess 和 VLESS 对端的部分比较应用或目标结束后线路上的帧。Sudoku 的 WebSocket 隧道与固定版一样按 RFC 6455 检查帧首部。

TLS 收尾用例（`compat/tls_close_cases.py`，186 项）由用例扮演 TLS 客户端和服务端，经 Trojan、VLESS、HTTP 与 SOCKS5 的入站和出站（含 Chrome 指纹）比较连接结束时的告警和 TCP 状态。固定版关闭连接前总是发送 `close_notify`，包括目标复位、经控制器断开、认证失败和目标拒绝连接；单独结束写方向时只发送 `close_notify`，不结束 TCP。对端没有发送 `close_notify` 就结束 TCP 时，在记录之间结束视为正常的半关闭，在记录中间结束则断开。另向监听器和出站发送残缺、超长、错误版本、未知类型的记录和明文告警，比较是否回应告警、告警的内容与版本号。

半关闭用例（`compat/half_close_cases.py`）覆盖 73 种协议、传输与伪装组合，分别测试应用或目标先结束写方向后，另一端写入的内容能否送达以及哪一端看到结束。新增的 Sudoku v2 四种传输组合均能双向半关闭。Naive 的 HTTP、HTTPS 和 QUIC 在应用先结束写入时仍能接收响应，在目标先结束写入时关闭整条连接。固定版只有一部分流支持半关闭，其余组合在任一方向结束时关闭整条连接，包括 gRPC、V2Ray HTTP/2 和 XHTTP 传输、VLESS 加密、REALITY 入站、Trojan 的内层 Shadowsocks、simple-obfs 客户端、ShadowTLS v3、Snell 的非复用连接、Hysteria2、TUIC、ShadowQUIC、TrustTunnel、AnyTLS 和 mieru。固定版整条关闭时偶尔丢失最后一段数据，Oxidepath 先发完再关闭。下列三处固定版没有把结束传给另一端，Oxidepath 有意保留不同的行为：

- h2mux 服务端的目标结束后，固定版不通知客户端，应用会一直等待。
- Sudoku 的 `ws` 传输中，应用结束写方向后，固定版不通知目标。
- ResTLS 1.3 的目标结束后，固定版保留目标连接，直到应用再次写入。

HTTP/2 收尾用例（`compat/http2_close_cases.py`，96 项）由用例扮演 HTTP/2 客户端和服务端，比较 gRPC、`h2` 传输、XHTTP 和 TrustTunnel 的流结束时写出的帧。固定版的服务端总是先发 END_STREAM 再发 `RST_STREAM(NO_ERROR)`，此后收到的 DATA 以 `STREAM_CLOSED` 重置，收到 GOAWAY 后立即回发 GOAWAY；gRPC、XHTTP 与 TrustTunnel 客户端发送 `RST_STREAM(CANCEL)`，`h2` 传输直接断开连接。

ShadowTLS 收尾用例（`compat/shadowtls_close_cases.py`，54 项）在客户端与服务端之间记录三个版本结束时的 TLS 记录，并向任一侧插入坏记录、错误类型、告警和残缺记录。固定版 v3 读到连接结束或无效记录时，回发一条内容随机的 26 字节告警；读到告警时直接断开。

[真实地址反查用例](fake_ip_mapping_cases.py)共 39 项。回环 DNS 上游返回 TEST-NET、IPv6 文档地址或私有地址，客户端向混合端口提交带目标 IP 的 HTTP CONNECT，按实际收到请求的回环代理判断命中的规则。覆盖默认 `fake-ip-filter`、`fake-ip-disable-mapping`、`hosts`、`redir-host`，以及 TTL 为 0、1 和 10 秒的记录、清缓存、热重载、同一 IP 改名和关闭 DNS。另连续写入 4,098 个地址，在写满 4,096 项后访问第一个地址，再跨一次重载验证后续两次淘汰的顺序。

HTTPS 测速用例（`compat/delay_https_cases.py`）以 `SSL_CERT_FILE` 让被测进程信任回环测试 CA，经 `GET /proxies/DIRECT/delay` 测受信任的 HTTPS 源站、其他 CA 签发或名称不符的证书、HTTPS 返回 404 而期望 204、TLS 握手后断开，以及明文源站接受后断开、只回状态行和返回 302。固定版对证书错误和连接中断返回 503 和 `An error occurred in the delay test`，并把该地址记为不可用；状态码不符时仍返回正延迟和 200，但该地址的存活状态为否、历史延迟记为 0；302 不跟随，按成功计。

订阅重试用例（`compat/provider_retry_cases.py`）为每个用例单独启动被测进程，HTTP 规则集或代理订阅指向回环服务。服务先返回若干次 500 再返回有效内容，记录每次请求相对首次请求的秒数（按 5 秒取整），各用例并行观测 130 秒。固定版的规则集与代理订阅共用同一个资源获取器：下载失败后按 `min(10 秒, interval)` 起每次翻倍、不超过 `interval` 的间隔重试，成功后恢复为 `interval`；启动时没有缓存且首次下载失败，首个定时器按零值更新时间立即到期，因此马上再试一次；缓存早于一个间隔时先强制刷新，首个定时器同样立即到期。`interval` 为 300 时持续失败的请求时刻为 0、0、40、120 秒，`interval` 为 60 且前两次失败时为 0、0、40、100 秒，`interval` 为 15 时每 15 秒重试。

出站证书更新用例（`compat/outbound_certificate_reload_cases.py`）让启用 TLS 的 SOCKS5、HTTP、Trojan、VLESS 和 VMess 节点以配置目录内的文件提供客户端证书，指向回环上请求客户端证书且关闭会话票据的 TLS 服务，记录每次握手收到的客户端证书。被测进程启动后依次完整替换为新证书对、把证书写成无效内容、只替换证书而私钥不匹配、再补上匹配的私钥。固定版的 SOCKS5 和 HTTP 节点监视两份文件，能配对加载时改用新证书，否则保留上一对；Trojan、VLESS 和 VMess 每次连接都重新读取文件，无法加载时不发起 TLS 握手，补上匹配的私钥后恢复；内联 PEM 的节点始终使用原证书。

监听器证书错误用例（`compat/listener_certificate_errors_cases.py`）为 HTTP、SOCKS、混合、AnyTLS、Trojan、VLESS、VMess、Hysteria2、TUIC 和 TrustTunnel 命名监听器配置缺失的证书文件、只填证书或私钥、无法解析的内联 PEM 及空值，记录 `-t` 的退出码和运行后端口的状态。固定版 TCP 类监听器只在证书和私钥都非空时启用 TLS：只填一项时 HTTP、SOCKS、混合和 VMess 以明文监听，AnyTLS、Trojan 和 VLESS 不启动；文件缺失或内容错误时 `-t` 通过而监听器不启动。Hysteria2、TUIC 和 TrustTunnel 缺少任一字段时 `-t` 失败；两项都为空时 Hysteria2 和 TUIC 使用随机 RSA 自签证书启动，TrustTunnel 不启动；文件缺失或内容错误时 `-t` 通过而监听器不启动。

VMess 客户端证书用例（`compat/vmess_mtls_inbound_cases.py`）由固定版 VMess 出站分别不带证书、带受信证书和带其他 CA 签发的证书连接被测入站，在 TCP 与 WebSocket 上比较禁用、`request`、`require-any`、`verify-if-given`、`require-and-verify` 及只填 `client-auth-cert` 时的连通结果。

监听器证书更新用例（`compat/listener_certificate_reload_cases.py`）为 HTTP、Trojan、VMess、AnyTLS、VLESS 和 TrustTunnel 监听器配置证书文件，服务启动后依次换成新证书对、无效证书、私钥不匹配的证书，再补上匹配的私钥，比较之后握手收到的证书，并确认内联 PEM 的监听器不受影响。ECH 入站用例另比较 `ech-key` 文件换成新密钥及写入无效内容后，新旧配置能否被接受。

VLESS Reality 入站用例覆盖 Chrome、Firefox、普通及混合密钥交换、空 Short ID、错误公钥、Short ID 与 SNI、时间窗口、覆盖站点走规则或指定出站、普通 TLS 上的 HTTP/2 透传，以及 TCP、Vision、gRPC 与 XHTTP 的 TCP 和 UDP。

VLESS Vision 入站用例以固定版作为客户端，验证 Vision 与普通用户的请求流模式、内层 TLS 1.2 和 1.3、非对称大流量和 XUDP 多目标。线缆夹具对比两段回环传输中的 TLS 记录，核对内层 TLS 1.3 是否双向直传。

运行 `python3 compat/run.py --wireguard-only --candidate target/debug/oxidepath` 可单独复验 WireGuard 和 AmneziaWG。默认、预共享密钥、显式对端和保留字节四组配置各自启动新进程，首次 IPv4 TCP 回显前只用直连规则探测服务就绪。若首连超时，日志会标出配置名和代理、对端、回显端口。

运行 `python3 compat/run.py --wireguard-options-only --candidate target/debug/oxidepath` 可单独复验 190 项。182 项检查必填字段、空值、整数和开关转换、顶层与对端字段及 IP 栈选项。另 8 项通过 TCP 预热隧道，核对控制器 UDP 开关、双栈 UDP 回显、握手和数据报中的保留字节。顶层与显式对端各测 Base64、十六进制字符串、数值回绕和含空值的小数数组。OpenVPN 和 MASQUE L4 各另测 5 项共享 `ip-stack` 配置，覆盖显式空值和非法类型。

AmneziaWG v3 的 10 组保活用例在首次 UDP 回显后开始采样。分别设置 `keepalive-timeout` 和 `persistent-keepalive`，扣除 `s4` 前缀后检查默认长度、固定填充、范围填充、随机尾部以及两者同时配置时的优先级。随机尾部单独启用时采样三次，每次应在 32 至 499 字节内，至少一次超过 32 字节。每个样本之后都验证 UDP 回显。该检查不比较随机分布。

`--wireguard-only` 包含 16 组握手确认用例。按握手应答中的发送端索引区分会话，再逐包核对计数器、扣除前置填充后的长度和 UDP 回显。普通 WireGuard、旧版 AmneziaWG、v3 和 v3 固定内容填充各测 IPv4、IPv6 待发数据以及多对端下无业务流量的主动保活。v3 另测提前重协商和旧密钥过期两种顺序。提前重协商时，新会话先用计数器 0 发送空确认。旧密钥已过期时，等待新密钥的业务包使用计数器 0。冷启动未产生外层报文时可再触发握手，已出现外层报文但未收到回显则报告失败。

`--wireguard-only` 另含 18 组握手排队用例，覆盖普通 WireGuard、AmneziaWG 旧版和 v3。先用 IPv4 对端完成 TCP 回显，再由中继暂存独立 IPv6 对端的握手应答。向同一目标发送 127、128、129、160 个长度从 20 字节逐包递增的 UDP 载荷，另测各 128 个从 512 和 1000 字节递增的载荷。放行前，先按客户端源端口核对控制器记录的上传总字节数与整批载荷相等，再检查仍未收到隧道数据。放行应答后，中继先收齐整批外层包，再逐包与回环对端交换，集中向客户端送回原始应答。全程不重发，依次核对外层传输计数器、对端解封装后的序号及逐字节回显。仅当序号严格连续时才把结果记为首尾值。固定版每组最多保留最近 128 个包。发送 160 个时，计数器是 0 至 127，载荷序号是 32 至 159。该测试未覆盖极端 MTU、长期过载或所有重协商路径。

分组处理报文后，外层直连 UDP 使用系统默认缓冲区的候选曾只收到 119 个回包。按中继观察到的源端口读取 Linux 套接字丢包计数，恰有 9 个包在外层丢失。本机通过 `ss -uanm` 观测，固定版直连套接字的接收和发送上限均为 14 MiB，原候选各为 212992 字节。Rust 对新建及刷新后的直连套接字分别请求 7 MiB 收发缓冲，实际值受系统限制。本机三种模式分别集中回传 128 个从 512 和 1000 字节递增的载荷，连续三轮均完整回显，收发上限各为 14 MiB，内核丢包计数为 0。多对端经 SOCKS5 转发时，本机固定版与 Rust 的外层收发上限各为 212992 字节。

最初中继直接双向转发，固定版两轮均收到完整回显，Rust 在较大载荷下偶有中继已转发、回环对端未记录的包。改为分段转发后，固定版双轮的 15 项输出保持不变。Rust 只增大 UDP 缓冲区并修正排队顺序后，分段转发两轮每组仍恰好少一个回显。`tokio-smoltcp 0.5.2` 在检查收包批次已满时还会额外取走一个包，接口现按批次上限暂停读取。单测在同一线程预先排入 128 个有序报文，检查应用层逐个收到。修复后，直通和分段转发各两轮均与固定版匹配。独立测试的普通 WireGuard 一次集中回传 128 个从 1024 字节递增至 1151 字节的载荷，两轮均全部收到。

单独诊断 v3 的 `s4` 冷启动时，固定版与回环对端都设为 9 或 16 字节前缀并额外填充 17 字节。15 次首次 IPv4 UDP 探测均超时，其中 7 次请求缺少前缀，另 8 次对端已写回数据但应答缺少前缀。相同内容填充下关闭 `s4` 的 5 次探测都成功。现有记录不能确定两端的内部调度顺序。握手计数器用例分别用旧版验证前缀、用 v3 验证内容填充，v3 定时保活另测预热后的前缀。

运行 `python3 compat/amnezia_startup.py --candidate target/debug/oxidepath` 可单独复验 v3 首个数据包的前缀。脚本使用 `wireguard_fixture`，先用独立 UDP 套接字检查直连回环，再向隧道发送五个不同的 20 字节载荷，每次等待 400 毫秒。每端运行两轮，每组每轮默认启动八次，可用 `--samples` 调整。输出为 JSONL，`steps` 中的 `start` 和 `end` 是 `raw` 数组的起止下标，右端不含。首次探测没有外层包也会单独计数。

- `control` 和 `pair` 两组原样转发。前者两端都关闭前缀，后者两端都设为 9 字节。
- `client` 和 `fixture` 分别只给客户端或回环对端配置 9 字节前缀。中继记录原始包长和计数器后，按接收端配置增删未加密前缀。此时回显成功只说明转换后能通信，判断发送端行为要看 `raw`。
- 各组使用 17 字节固定内容填充，未启用头保护。传输包不带前缀时长 97 字节，带前缀时长 106 字节。`out` 表示客户端发送，`in` 表示回环对端发送。首个传输包的计数器为 0。

改动前的两次独立双轮观测中，`client` 组固定版首个传输包缺前缀的次数分别为 10/16、6/16，Rust 两次均为 0/16。`fixture` 组的回环对端也曾漏发首个前缀。两组后续数据包均带有各自配置的前缀。比例受时序影响，未纳入固定基线。

固定版 AmneziaWG 依赖的内存接口实验覆盖两种顺序。先设置 `s4` 再开始读取，前两次读取偏移都为 25 字节。先开始读取再设置，前两次偏移分别为 16、25 字节。两组都在第二次读取开始后将前缀改为 16 字节，第三次偏移均为 32 字节。每组两轮各 20 次。该实验验证依赖在开始读取时采样前缀长度，未直接观测官方进程内部的并发顺序。

加上 `--peers` 可验证两个对端共享一次设备读取。两个回环端分别使用不同密钥和 IPv4、IPv6 主机路由。前两组分别从 IPv4、IPv6 开始交替发六次 UDP。第三组先用 IPv4 完成 TCP 回显，再从 IPv6 开始交替发包。每个对端的 `raw` 单独编号，IPv6 数据包比 IPv4 长 20 字节。未预热时，首次探测允许完全没有外层报文且超时，或收到回显且原始请求前缀为 0 或 9 字节。后续请求和预热组所有请求均须带 9 字节前缀并收到回显。脚本同时核对两个夹具的 UDP 写回次数，以及未混入 TCP 的各个会话从 0 开始的计数器。

Rust 的 v3 读任务在等待任一地址族的报文前采样。即使对端未就绪，下一次读取也会重新采样。握手期间排队的数据保留各自的采样值，保活使用已配置的前缀。启用头保护时，Rust 始终为随机 nonce 保留足够的空间。

用 `--peers-reversed` 替换 `--peers` 时，只交换配置中两个对端的位置，保留三组相同的发包顺序。异步启动的早期实现由各对端在首次获得调度时标记就绪，按 IPv4、IPv6 排列时，Rust 未预热首探没有外层报文的 12 次都落在 IPv6。反转配置后，7 次中有 6 次落在 IPv4。改为设备先发起绑定、启动对端任务后发布就绪状态。正序和反序各 32 次未预热首探，固定版分别有 27、30 次没有外层报文，Rust 分别有 17、26 次。Rust 正序时 IPv4、IPv6 分别为 7、10 次，反序时分别为 14、12 次。两端预热和后续探测都成功。该样本仍不能排除配置顺序或调度负载的影响。

调整读取顺序后，`client` 两次独立双轮中，固定版首个传输包缺前缀 5/16、9/16 次，Rust 调试构建均为 16/16。双对端三次独立双轮中，合计每端 96 次未预热首探。固定版 79 次没有外层报文，15 次请求无前缀，2 次带前缀。Rust 分别为 11、83、2 次。两端切到另一对端后的首次请求、后续探测以及先完成 TCP 回显的 48 次启动都带前缀且收到回显。读取和配置的先后顺序仍有时序差异。

加上 `--protected` 时，双端启用同一测试密钥，`s4` 为 16 字节，内容填充为 17 字节。中继只记录方向与长度，原样转发，不解密头部。先排除 161 字节的握手发起和 113 字节的应答，再检查双向首个传输包及后续传输包。两次独立双轮中，固定版首个传输包均有 10/16 次为 97 字节，其余为 113 字节。Rust 两次均为 113 字节。回环对端也出现 97 字节的首包。两端后续传输包均为 113 字节。该长度差与配置的前缀长度相同，未观测内部 nonce。

双栈 UDP 用例读取回环对端解封装后的源地址和端口，覆盖先发 IPv4、先发 IPv6、跨对端转发和 AmneziaWG 旧版固定头与范围头。更换夹具源码后需重新构建 `wireguard_fixture`。`ip-stack.mode` 分别设为 `auto`、`mips` 和 `gvisor` 时，每组保持 16 个客户端并交替访问两个地址族，检查端口复用、隔离和下限。前两种模式按 49152 检查，`gvisor` 按 16000 检查。样本不能证明随机分布或端口耗尽行为一致。AmneziaWG 回显失败时，日志记录异常类型、外层数据报方向和长度，以及对端 UDP 收发结果。

单独观察普通 WireGuard 冷启动时，混合端口可连接后立即或等待 150 毫秒发送 IPv4 UDP，随后同一客户端发送 IPv6 UDP。首包等待 1.5 秒，固定版两组各 12 次均有 11 次超时，Rust 共 24 次均收到回显。另在等待 150 毫秒后将观察窗口延长到 6 秒，分别测试默认保活和 3 秒保活。固定版 8 次中 5 次首包超时，其中 3 次未见握手，2 次仅见握手和保活，Rust 8 次均收到回显。这些比例受启动时序影响，单独记录，未加入固定断言。AmneziaWG 旧版用例发送 UDP 前已完成 TCP 回显，冷启动结果无法解释其偶发超时。

运行 `python3 compat/wireguard_startup.py --candidate target/debug/oxidepath` 可对照普通 WireGuard 的三种启动方式。需先构建 `wireguard_fixture`。默认先运行两轮固定版，再运行两轮候选程序，每轮每组独立启动六次。混合端口可连接后，第一组立即发包，第二组只等待，第三组先完成 IPv4 TCP 回显。后两组至少等待 1.2 秒再发送，可用 `--delay` 修改。每次使用同一客户端依次探测 IPv4、IPv4、IPv6，各等 1.5 秒。按行输出的 JSON 包括实际等待时长、各次回显结果、外层数据报方向和长度，以及回环端点的收发记录。

加上 `--udp-ready --debug --delay 0.15` 时，先用另一个 UDP 套接字经直连规则完成回环回显，确认混合端口可转发且未触发隧道流量。每次探测结束后记录截至当时写入日志的事件顺序。固定版的 `udp` 表示记录了 UDP 选路，`up` 表示开始处理接口启动事件，`start` 表示对端开始启动，`ready` 表示接口已完成启动，`init` 表示开始握手。候选端没有相同的日志标记。开启日志会影响调度，不能用日志顺序代替实际入队顺序。

本机一次带上述参数的双轮复验中，固定版立即发包、只等待、TCP 预热三组首包分别超时 8/12、12/12、0/12 次，候选端三组均未超时。两端后续 IPv4 和 IPv6 均成功。固定版 20 次超时都先记录 UDP 选路，后记录接口就绪，期间未看到握手发起或外层数据报。另有 4 次相同的日志顺序仍成功回显。未检查 UDP 就绪的另一次实验中，4 次首包超时时尚无选路日志，其中 3 次第二包也超时，不能把这些样本都归因于对端未就绪。

本次调整设备读取与对端启动顺序后，按相同参数复测，固定版三组首包分别超时 7/12、10/12、0/12 次，Rust 分别为 0/12、2/12、0/12 次。两端后续探测均成功。

`--wireguard-only` 包含 30 组多对端外层端口用例。普通 WireGuard、AmneziaWG 旧版和 v3 分别测试直连和 SOCKS5。两台中继按 IPv4 与 IPv6 的四种组合接入不同密钥的对端，先通过第一个对端完成 TCP 预热，再交替访问两个内层地址。测试记录中继实际收到的源端口、载荷回显和 UDP ASSOCIATE 请求数。固定版每台设备只使用一个外层源端口，经 SOCKS5 时只建立一次关联。另将第二个对端的域名解析从 `127.0.0.1` 切到 `127.0.0.3`，核对两个地址确实收到报文、共享端口保持不变、第一个对端的已有 TCP 连接与第二个对端的 UDP 回显继续可用。

另有 6 组启动用例，在单对端和双对端配置下暂缓 SOCKS5 的 UDP ASSOCIATE 应答。发出第一个内层数据报并等到代理请求后，再从同一客户端发送两个不同载荷。代理尚未放行且外层没有数据时，固定版与 Rust 控制器都已记录一条内层 UDP 连接及 16 字节上传量。放行后验证 TCP 和 UDP 回显。该计数不能证明首包已到达对端。

同一组配置再测 6 项重连行为。保留已有的内层 TCP 连接和 UDP 客户端，关闭 SOCKS5 控制连接并停止旧端口转发。测试端暂不发送新流量，等代理收到替代关联请求并分配另一个 UDP 端口后再验证回显。双对端时 TCP 走 IPv4 对端，UDP 走 IPv6 对端。固定版双轮均主动建立一次替代关联，原有 TCP 和 UDP 均能回显。另增 18 项韧性与漫游用例：覆盖首次拨号拒绝后恢复、代理持续离线超过 10 秒（11.2 秒）后的自动重拨与原有 TCP/UDP 保留、`select` 代理组切换后断开控制连接或经控制器删除内层连接时切至新代理、两级 SOCKS5 串联转发、普通 WireGuard 与 AmneziaWG 旧版/v3 多对端直连和 SOCKS5 在对端端口变更后的严格漫游（关闭旧端口仍通且伪造包不劫持目标），以及单对端直连不漫游与单对端 SOCKS5 接受新源端口回包但继续发往原目标。收发中断期间的精确丢包分布与实网复杂 NAT 切换仍需核对。

`--wireguard-only` 包含 15 组 `workers` 用例。普通 WireGuard、AmneziaWG 旧版和 v3 各测省略、0、1、4、8。先通过 IPv4 对端完成 TCP 预热，再向两个独立对端交错发送四轮 IPv4 和 IPv6 UDP，逐包核对来源与内容。调试日志按设备检查加密、解密和握手三组启动编号，每组均从 1 到指定数量，无重复。省略或填 0 时按 CPU 数量核对，本机为 4。固定版两轮一致。

Rust 的三组任务共享 Tokio 运行时，每个对端一次仅提交一个操作。上述用例没有证明单对端高负载吞吐、并行度或调度时序相同。另实测 `workers: -1`，固定版与 Rust 的配置检查均通过，运行时均无工作任务启动且不转发流量。Rust 为限制资源占用，在打开设备时拒绝负数和大于 1024 的显式值，固定版未实测超过 1024 的极大值边界。

运行 `python3 compat/wireguard_startup.py --worker-sweep --candidate target/debug/oxidepath` 可单独诊断普通 WireGuard 的冷启动。开启调试日志，先用独立套接字验证混合端口能直连转发 UDP，再立即向隧道发包。省略、0、1、4、8 五组轮换顺序，各独立启动 12 次。改为异步启动后，本机一次双轮观测中，固定版首包超时分别为 8、7、11、6、8 次，Rust 分别为 1、2、1、0、2 次。两端的超时首包均未观察到外层报文。两端的后续 IPv4 和 IPv6 探测各 120 次均成功。每次均核对工作任务编号，超时比例不作为固定断言。

单独验证固定版的 wireguard-go 依赖时，以内存接口输入报文，在处理接口启动事件前、对端启动过程中和启动完成后分别读入。前两种情况下首包没有进入发送队列，启动后未补发，第二包才触发握手。最后一种情况下首包就触发握手。三组各重复两轮，每轮十次。普通 WireGuard 和 AmneziaWG v3 按最长前缀选中对端后检查其就绪状态，单测验证启动前的报文不会改走其他对端或在就绪后补发。未直接观测官方进程内部丢包位置，实际调度和超时比例仍有差异。旧版 AmneziaWG 保留原来的启动队列。

WireGuard、MASQUE CONNECT-IP 与 OpenVPN 共用的用户态 IP 栈在进入首次收包等待后才接受拨号，避免启动时漏掉首次发送通知。单测检查在没有入站数据和其他连接的情况下能否发出首个 TCP SYN。回环测试未覆盖实网丢包或长时间高负载。

WireGuard 多对端保留字节用例在线缆上区分握手和数据阶段，验证顶层值继承、节点覆写和长度校验。多对端直连 IPv4 时，固定版收到对端回包后切回顶层值。单对端、原生 IPv6 端点与 SOCKS5 串联继续使用各对端配置的值。

AmneziaWG 用例使用固定版的独立 Go 对端，回环验证固定和范围报文头、握手与数据填充、握手前杂包，以及双栈 TCP 和 UDP。握手探测覆盖首次及重试时的模板顺序、计数器、时间戳、随机字段、范围取值和配置校验。回环对端强制 Cookie 挑战，并校验重试握手的 MAC2 和随后建立的双栈会话。v3 用例验证默认帧、同长度握手、解开头保护后的报文类型、范围上界、内容填充、随机尾部、跳过未设置的 I 模板，以及头保护下的 Cookie 挑战（覆盖范围头、带随机尾部的 Cookie 应答、`disable-cookies: true` 仍接受对端挑战、握手与 Cookie 等长包头，以及 `s3 < 12` 运行期拒绝和全零头保护密钥回退明文）。另验证短和长的握手重试间隔、尝试次数上限、会话重协商、空保活包和无效计时配置。重试耗尽用例让对端不回应，`rekey-timeout` 为 1 秒，`max-handshake-attempts` 分别为 1 和 3。每轮共发出尝试次数加 2 个握手。放弃后再发数据，立即开始完整的新一轮。在最后一次重试后、放弃前发数据时，固定版清零尝试计数但不立即重发，下一次到期时继续重试，共再发尝试次数加 1 个握手。密钥过期用例在首次会话后丢弃所有新握手，在会话建立后的固定时刻发送 UDP。`reject-after-time` 为 3 时，2 秒仍用旧密钥发送并收到回显，3.6 秒只发起握手。取值为 `1-4` 时，固定版按上界 4 秒到期：2.5 秒连续 4 次都收到回显，4.6 秒只发起握手。

WireGuard 用例以 [`go.mod`](wireguard_fixture/go.mod) 和 [`go.sum`](wireguard_fixture/go.sum) 锁定独立 WireGuard-Go 夹具。夹具在回环提供 UDP 外层和双栈 TCP/UDP 回显，Rust 运行时只使用用户态 Rust 协议栈。对端刷新用例修改回环 DNS 的 A 记录，检查首次命中过期缓存时继续使用旧地址、后台更新后迁移到新地址，以及禁用刷新和 DNS 返回 NXDOMAIN 时的行为。用例在迁移前后通过同一 TCP 流及 UDP 关联回显。

Hysteria2 Realm 信令用例使用回环 HTTP/TLS 请求验证注册、心跳、SSE、连接请求应答、限额和热重载。互通用例让两个固定版 mihomo 进程经同一信令服务及回环 STUN 发现对端，再验证内层 TCP 和 UDP。Realm 出站用例以固定版为数据端和信令端，覆盖 HTTP、带 SNI 的 HTTPS、IPv4 与 IPv6 STUN，以及首次 STUN 查询丢失后的重试。`stun-servers` 中有一个地址解析失败时，固定版放弃整次连接（#3262），Oxidepath 跳过它并使用其余服务器，全部失败才报错，出站与入站相同。Realm 入站用例用固定版客户端验证普通 UDP、Salamander、IPv6 STUN 重试、普通 QUIC 与 Realm 共用监听端口、进程收到 `SIGTERM`、`SIGINT` 或执行 `POST /restart` 后同名注册返回 409，以及热重载移除监听器后同名注册返回 200。订阅用例用 HTTPS 信令与两个 STUN 地址验证明文 `hysteria2+realm`、Base64 `hy2+realm`、URL 编码字段与实际 TCP/UDP 转发。

Hysteria2 握手用例丢弃首条 QUIC 连接，验证 TCP 和 UDP 等待同一握手并在超时后重试。控制器测速提前超时后，后续连接仍可使用正在进行的握手。HTTP/3 夹具延迟认证响应，验证认证也受握手期限约束，并观测 `down` 的速率单位转换及认证请求头。

Hysteria2 接收窗口用例通过独立 QUIC 夹具读取握手中的连接与流接收窗口，比较默认、空值、单独设置初始值或上限、整数文本、浮点转换及 QUIC 可变整数边界。固定目标在下载方向发送 192 KiB 首包数据，回环中继引入 40 ms 单向延迟。用例保持 TCP 流打开，等待固定版上游日志记录 `MAX_DATA` 和 `MAX_STREAM_DATA`，验证窗口增长及上限。上限低于初始值时，窗口保持初始大小。双流用例使用更小的初始窗口，丢弃一个下行 QUIC 数据报后检查两条流的载荷。

Hysteria2 拥塞窗口用例在 HTTP/3 认证后暂时阻断上游确认包，比较 TCP 上传首批数据的字节范围及恢复后的完整回显。覆盖默认 32 包、显式 4 包、十六进制文本和上游要求 `auto` 时的较大窗口，也在三档 BBR 配置及未知档位下重复验证。`bbr-profile` 的配置差分覆盖空值、未知文本、数值及不受支持的类型。

`quic_loss_cases.py` 让 Hysteria2、TUIC 和 ShadowQUIC 的上传与下载经过有时延的 UDP 中继，中继按用例隔一个丢一个数据报，或随机丢包并乱序。两端使用同一个程序，比较数据是否完整，以及发出的数据是否少于正文的 2.4 倍。另有 300 毫秒往返时延、不丢包的 TUIC 与 ShadowQUIC 传输，比较接收窗口能否从 1.5 MiB 增长到一个往返内送出 3 MiB 以上。瓶颈带宽中途收窄的情形由 `tunnel/bbr/tests.rs` 按虚拟时间模拟。

`transport_answer_cases.py` 逐字节比较 WebSocket、gRPC 和 XHTTP 入站对普通 HTTP 请求与主动探测的应答。`record_length_cases.py` 比较持续传输时 TLS 记录的长度，覆盖 VLESS、VMess、Trojan、HTTP、AnyTLS 和 TrustTunnel 的两个方向。

Hysteria2 上行用例以固定版为上游，用 192 KiB 的 TCP 回显验证客户端限速、服务端限速、服务端要求 `auto`、省略 `up` 和 `down` 为零时的实际转发节奏。分片 UDP 用例在同一已启用限速的连接上验证数据报转发。Oxidepath 用 Quinn 的丢失字节数和当前 MTU 估算丢包数，丢包补偿及 QUIC 控制包的发送节奏仍需逐包差分。

Hysteria2 端口跳跃用例验证 `ports` 列表和区间、`hop-interval` 配置，以及同一客户端 UDP 地址切换上游端口后保持原 TCP 流和 UDP 关联。覆盖普通 QUIC、IPv4 上的 Salamander 和 IPv6 上的 Gecko。用独立混合端口分别确认上下游已能转发，再测首个 UDP 数据报。首包不重发，仍需跟踪间歇性超时。

QUIC ECH 用例使用固定版 Hysteria2 和 TUIC 服务端。两种协议均在内联配置和 DNS HTTPS 记录下验证 TCP 转发，在内联模式下验证 UDP。用例还检查非法 Base64 在配置阶段被拒绝，错误密钥和畸形列表在拨号阶段被拒绝。

TUIC v5 用例使用固定版服务端，分别验证 `native` 与 `quic`。`native` 将出站分片载荷限制为 600 字节，`quic` 使用单向流传送完整数据报，两种模式均往返传输约 3 KB 的载荷。固定版会忽略节点中的 `udp` 字段。差分测试验证布尔或字符串值可加载，并验证 `udp: false` 时两种模式仍能转发 UDP。

TUIC 窗口用例观察 QUIC 握手中默认及自定义的流和连接窗口，涵盖 `recv-window-conn`、`recv-window`、空值、零值以及字符串和小数写法，并使用自定义小窗口验证 `quic` 模式下的 TCP 和 UDP 转发。超出 QUIC 窗口范围的值会在 Oxidepath 加载配置时被拒绝。

TUIC UDP over Stream 用例使用固定版服务端验证默认版本及显式 v1/v2、IPv6、空载荷、8 KiB 数据报、多个目标和客户端隔离，并比较版本配置及控制器标记。

TUIC v4 用例连接固定版 `token` 认证服务端，验证配置选项、IPv4/IPv6 与域名并发 TCP、上游拒绝与错误 `token` 拒绝、`native` 与 `quic`（含 3 KiB 载荷）UDP 多目标及会话隔离、UDP over Stream v1/v2，以及 Base64 编码的 `tuic://token@...` 分享链接导入与转发。

VMess 用例使用固定版服务端，验证 `cipher` 配置、老式认证、超过单帧长度的 TCP 载荷、数据帧填充和长度认证、证书名称和 UUID 拒绝。UDP 用例覆盖会话复用，以及使用 XUDP 或 packetaddr 向 IPv4 和 IPv6 转发。传输选项用例验证明文 gRPC、WebSocket early data 和 HTTP Upgrade Fast Open。

VMess AEAD 的帧计数器为 16 位，耗尽后与固定版使用的 `sing-vmess v0.2.5` 一样回绕，长连接不会中断。背压完整性用例逐字节回显 66,000 次，单元测试覆盖 AES-GCM 和 ChaCha20-Poly1305、有无认证长度的回绕。

VMess 和 VLESS 的 HTTP 传输用例检查默认请求、自定义方法与请求头、路径转义，以及收到 HTTP/1.0 非 2xx 响应头后的 TCP 和 UDP 转发。

原生 HTTP/2 用例使用回环中继验证明文和 TLS 的 TCP 转发，以及 VMess 的 UDP 转发。多流 HTTP/2 差分实测证实，固定版在 VLESS `network: h2` 进行 UDP 转发时，其 `transport/vmess/h2.go` 的 `establishConn()` 未加锁，读写并发在同一连接上分别开启两条流导致回包超时；Oxidepath 预先建好单条流，明文与 TLS 下的 VLESS 普通、XUDP 与 packetaddr UDP 转发均正常回显。

DNS 代理复用与 `dns.prefer-h3` 用例覆盖经 SOCKS5 代理的 DoT 连接复用、`#disable-reuse=true`、断连重拨与 `select` 代理组切换，以及经代理的 HTTP/1.1 与 HTTP/2 DoH 连接复用及断连恢复。`dns.prefer-h3` 覆盖配置校验、仅 HTTP/3 上游自动选用 HTTP/3、配合 `#skip-cert-verify=true` 回退 HTTP/2 或 HTTP/1.1（含经代理回退）、明文 `http://` 保持 HTTP/1.1，以及关闭 `prefer-h3` 时不走 HTTP/3。固定版在未设置 `#skip-cert-verify=true` 时其 `probeTLS` 未向 `tls.Config` 填入 `ServerName`，导致仅支持 HTTP/2 的上游被误判为 TLS 失败并切至 HTTP/3 超时；Oxidepath 在探测阶段正确设置 `ServerName` 校验，有效证书下可直接回退 HTTP/2。另覆盖 `dns.ipv6-timeout` 在双栈解析下的等待时长（0 回退 100 毫秒）与超时后保留后台 AAAA 查询落入缓存，以及 `dns.cache-max-size` 非正数回退默认值、`dns.cache-algorithm`、`geodata-loader` 和 `geosite-matcher` 配置校验。DoH 重定向与代理订阅拨号覆写用例覆盖直连 301/302/307/308、循环超 10 跳拒绝、经 SOCKS5 代理 302 与 HTTP/3 同源 307 重定向，以及代理订阅 `override` 的 `tfo`、`mptcp`、`interface-name`、`routing-mark` 控制器回显和 `ip-version` 双栈实际选路。经代理引导上游用例覆盖 `default-nameserver` 的 `system`/`system://` 及 UDP、TCP、DoT、DoH、DoQ、HTTP/3 经指定 SOCKS5 代理、`select` 代理组与 `REJECT` 的配置校验和真实引导转发，同时校验域名和 `rcode://` 仍被拒绝。

顶层旧式入站用例对照 `ss-config`、`vmess-config` 和 `tuic-server` 的配置检查、转发、规则与元数据、控制器回显、PATCH 及普通与强制重载。TUIC 的后续检查每次启动新客户端，避免客户端沿用已关闭服务端的 QUIC 连接。固定版存在两处未对齐的缺陷：其 `PATCH /configs` 在请求未携带 `ss-config` 或 `vmess-config` 时，会把监听器内部配置的 JSON 字符串当作 URL 重新解析，导致旧式 Shadowsocks 和 VMess 入站被关闭（例如只修改 `mode` 也会关闭，双轮诊断一致）；TUIC 监听器回显的配置含运行时补全的默认值，与上次请求不等，因此任何 PATCH 都会重启 TUIC 并断开已有 QUIC 连接。Oxidepath 只在对应设置变化时重建，用例的 PATCH 因此同时携带两个 URL。

NTP 用例使用回环 SNTP 夹具返回指定偏差，对照出站与入站的 VMess、Shadowsocks 2022 握手和 DoT 证书检查。双轮诊断证实，固定版经 SOCKS5 节点查询时，`socksPacketConn.ReadFrom` 把带地址头的回复读入 48 字节缓冲区，截断后读取一直等待到 5 秒超时，三次重试均失败，偏差不生效；经 Shadowsocks 节点查询时回复被错位解析，两次实测分别得到约 214583 小时和 638125 小时的随机偏差。Oxidepath 不复刻这两处缺陷，经代理查询时按完整回复计算偏差，用例改用 `direct` 节点验证 `dialer-proxy`。

时钟偏差用例让一端经 SNTP 夹具偏移 ±5、±20、±40、60、±110、±130 秒，另一端保持系统时间，分别核对 VMess AEAD、`alterId` 1 与 Shadowsocks 2022 是否接受。固定版的 sing-vmess 在服务启动时生成 `alterId` 认证表，此后每 10 秒按定时器重建，新表只回溯到上一次生成的时间。因此服务运行超过 10 秒后，落后 20 秒以上的 `alterId` 客户端会被拒绝，刚启动时落后 60 秒仍可接受。Oxidepath 原先只在收到请求时刷新，空闲后仍接受落后 60 秒的请求，现已按启动时间和 10 秒周期推算同样的窗口。落后少于 10 秒的结果取决于刷新相位，用例只取 5 秒和 20 秒以上的偏差。

EasyTier 用例按 [`easytier_reference.json`](easytier_reference.json) 下载并校验官方 easytier-core v2.7.1 发行包，在 `unshare -rn` 中以 TUN 模式运行对端：覆盖网络地址 `10.144.0.1`、主机名 `peer-a`，并代理哑网卡上的 `192.0.2.10`。被测程序连接该对端后，先重复 TCP 回显直到子网与主机名路由可用，再记录结果，避免首包等待路由的时序差异。固定版拨号前回复 SOCKS5 成功，失败目标表现为回复 0 后断开。对端 URI 校验沿用固定版 Go 的较新规则：方括号内必须是 IPv6 地址，括号不在主机开头时拒绝。Oxidepath 直接链接上游 Rust `easytier-core`（与固定版 WASM 内核同一提交），在独立线程的单线程运行时中运行实例。

固定版设置 `dialer-proxy` 后无法建立 UDP 外层套接字：内核以空目标请求绑定，`direct`、SOCKS5 和 Shadowsocks 前置都报 `host take_udp_bind failed with code -4`。Oxidepath 为每个 UDP 套接字建立一条代理关联，所有对端共用，外部端口因此保持不变。`python3 compat/easytier_dialer_cases.py --candidate target/debug/oxidepath` 让官方对端只监听 UDP，分别经直连、SOCKS5、Shadowsocks、UDP over TCP、SOCKS5 套 Shadowsocks 和关闭 `udp` 的 SOCKS5 节点连接，检查 TCP、UDP 回显和控制器中的内部连接。这项改进单独检查，不写入固定版的预期结果。

ZeroTier 用例按 [`zerotier_reference.json`](zerotier_reference.json) 下载并校验官方 Debian 软件包 zerotier-one 1.16.2，安装包在进入网络命名空间前缓存到 `.cache/zerotier`。用例在 `unshare -rn` 中让同一个 zerotier-one 进程同时充当唯一的根节点（自定义 planet）、网络控制器和网络成员 `10.147.20.1`，并在该地址提供 DNS 与回显服务。该软件包为 ZeroTier 的源码可见非商业许可（含非自由控制器），仅用于本地测试，不随 Oxidepath 分发。固定版 HTTP 混合端口在拨号前回复 200，因此用例比较回显与是否在 5 秒拨号期限内结束：固定版对 ZeroTier 的拨号错误按退避重试，直至期限或遇到无法解析的目标。控制器会忽略同一成员短时间内的重复配置请求，未授权身份在首次被拒后再次拨号会耗尽期限。Oxidepath 的节点为参照 zerotier-go 的自研 Rust 实现，不依赖 libzt 或 Go 运行时；身份工作量证明使用手写 Salsa20，使调试构建的配置检查也能在用例时限内完成。

ZeroTier 传输用例（`compat/zerotier_transport_cases.py`）的七个场景各用一个网络命名空间，并行运行。根节点放在公网地址上，因为两种实现都不经中继访问内网地址。端口场景核对主副端口的套接字，并在主端口被占用时确认仍能连通。中继场景由用例扮演 TCP 回退中继，核对问候记录；`auto` 模式在一分钟收不到公网 UDP 后启用中继，恢复后断开。直连场景在另一个命名空间运行第二个成员，由它的控制接口确认两端建立了直接路径。跟踪场景用测试持有的私钥解密发往根节点的报文，逐级比较事件和字段。规则场景由控制器下发十条端口规则，分别只在发送方或接收方生效，以此确认两个方向都执行了规则，并且标签、能力和归属凭据经过了交换与验证。moon 场景用官方 `zerotier-idtool` 生成同一签名密钥的两个版本，由另一个官方节点担任 moon 的根。被测程序的缓存里只有旧版本，用例确认它从这个根取得新版本并写回缓存，发给没有直接路径的成员的报文也改经时延更低的 moon 根转发。只配置 `seed`、没有缓存时两者不同：固定版会在后台任务中丢弃尚未收到过报文的节点，刚查到身份的种子节点随即被清除，因此取不到定义；Oxidepath 按官方 ZeroTier 的行为经 planet 联系种子节点，并已对照官方节点确认能够取得。规则引擎另与固定版所用的 Go 源码随机对照过 40 万组规则、凭据和帧，除含随机概率条件的 18 组外全部一致。

Tailscale 用例按 [`tailscale_reference.json`](tailscale_reference.json) 下载并校验官方 headscale 0.29.8 二进制和 tailscale 1.106.4 发行包，进入网络命名空间前缓存到 `.cache/tailscale`。用例在 `unshare -rn` 中运行 headscale（回环 TLS 控制面、内嵌 DERP 与 STUN、MagicDNS 域 `ts.example`），并以用户态网络运行 tailscaled 对端 `peer`：它通告并已批准子网 `10.77.0.0/24` 与出口节点，把入站尾网连接转给本机回显服务。固定版的 tsnet 在解析配置时即取得证书池，`tls.custom-certificates` 不作用于控制面，两轮观测均需经 `SSL_CERT_FILE` 让系统根证书信任测试 CA，Oxidepath 同样只用系统根证书。HTTP 混合端口在拨号前回复 200，用例比较回显与是否在 5 秒拨号期限内结束：固定版对 Tailscale 拨号错误按退避重试，无法解析的名称立即失败。tsnet 每次启动都从默认偏好开始，重启时省略 `accept-routes` 即不再接受子网路由。Oxidepath 的节点为参照 tailscale 1.102.3 的自研 Rust 实现，不依赖 Go 运行时：自行实现 ts2021 Noise 控制通道、DERP 中继与 WireGuard 数据面，状态目录沿用 tsnet 的文件布局。

`tailscale_direct_cases.py` 用四个网络命名空间搭出 `edge - nat - hub - peer`，被测程序位于做源地址转换的路由器之后，官方 tailscaled 前有拒绝主动入站的防火墙，只有双方都发出探测才能直连。用例以官方 tailscaled 报告的路径和 `tailscale ping` 的结果为准，覆盖同网直连、打洞、UDP 全部丢弃时经 DERP、UDP 中断后转经 DERP 并在恢复后重新直连，经 SOCKS5 前置代理直连，以及控制面下发尾网内的 DNS 解析器时由它回答分流域名（含 UDP 截断后改用 TCP）。另有 4 个场景让路由器对每个目标换用随机源端口：网关不提供端口映射时只能经 DERP，分别提供 NAT-PMP、PCP 和 UPnP 时，对端应直连网关分配的端口。最后 2 个场景在同样无法直连的网络中加入第三台官方节点提供 UDP 中继，访问规则分别只允许被测节点、只允许对端申请，对端报告的路径应是该中继的地址。共 12 个场景。

Linux 的 Tailscale 直连以同一对端、同一路径、等长且相邻的 WireGuard 报文为一批，使用内核 UDP 分段发送。接收时按内核返回的分段长度逐包拆开，沿用原有路径 MTU 策略。探测、前置代理、DERP 和对等中继仍按单包发送。初始化不成功时重新打开普通套接字，单次分段失败时回退到逐包发送，路径是否失效仍按单包结果判断。单测用 IPv4 和 IPv6 回环核对混合长度、报文顺序和边界。

## Linux 日用验证

用 `compat/linux_live.py` 在 Linux x86-64 或 ARM64 上验证已安装的内核与实际节点。需要 Python 3.11 和 curl。脚本使用临时配置和独立回环端口，只允许探测经指定节点转发。现有实例可继续运行。

在仓库之外准备权限为 `0600` 的 JSON 文件，内容为配置中 `proxies` 下的单个节点对象，例如包含 `type`、`server`、`port`、`password`、`sni` 和 `udp` 的 AnyTLS 节点。用自己可访问的 HTTP、HTTPS 和 UDP DNS 端点替换以下示例地址。

```sh
python3 compat/linux_live.py --candidate "$HOME/.local/bin/oxidepath" \
  --node-file "$HOME/.config/oxidepath/live-node.json" \
  --https-url https://health.example/probe --http-url http://health.example/probe \
  --dns-server 192.0.2.53 --dns-name probe.example \
  --rounds 13 --interval 300
```

每轮通过 HTTP CONNECT 和 SOCKS5 TCP 各请求一次 HTTPS。提供 `--http-url` 时检查 HTTP 正向代理，提供 `--dns-server` 时核对 SOCKS5 UDP 中的 DNS 回包和 A 记录。自建 CA 可用 `--ca-file` 指定。JSONL 报告包含各路径的耗时、进程资源、架构和失败数，可直接分享。任一探测失败时，脚本跑完剩余轮次并以非零状态退出。回环恢复、订阅刷新和 DNS 热重载由固定版长测覆盖。

在 `main` 手动运行 GitHub Actions 的 `Linux Live` 工作流，可在两种架构上下载指定 Release、校验 SHA-256 并探测公网 HTTP、HTTPS 和 DNS。选择 `fixture` 时，两台 runner 各自在回环启动固定版 AnyTLS。选择 `node` 时，把已授权节点配置经 `base64 -w0` 编码后存入仓库的 Actions Secret `LINUX_TRIAL_NODE`，两台 runner 都从公网连接该节点。`short` 运行三轮，`one-hour` 约运行一小时。每种架构的报告可从运行页下载。

## Rust Anything 组件回放

在仓库根目录运行以下命令。需要 Linux x86-64 或 AArch64、Python 3.11 以上、C 编译器，带 `rustfmt` 和 `clippy` 的 Rust `1.95.0` 工具链，以及 `protoc`。

```sh
python3 -m compat.rust_anything.check
```

脚本按 `reference.json` 和 `rust_anything/tools.json` 下载并校验 mihomo 源码、Rust Anything `5.1.0` 及 Go `1.26.11`，归档默认缓存到 `.cache/rust-anything/`。可用 `--cache-dir` 指定缓存目录。脚本在临时目录生成桥接、录制 Go 基准输出，再对当前工作树的 Rust 实现运行 `gate`。GitHub Actions 的兼容测试在两个 Linux 架构上各运行一次。Go 和桥接仅用于开发测试。

首个回放调用固定版 `component/trie.ValidAndSplitDomain`，Rust 侧直接编译生产代码 `src/dns/domain.rs` 中供 hosts、域名规则集和 fake-IP 过滤使用的校验函数。比较归一化后的标签，以及 `ErrInvalidDomain` 的分类和原因。Go 适配器在比较前去掉错误消息中带引号的原始输入。AArch64 已通过 229 个样本，其中 51 个是错误输入，覆盖通配符、Unicode 大小写、空白字符及空标签。

当前 Go 桥接会跳过额外的模糊测试。字典树的插入、匹配及网络行为继续由黑盒用例覆盖。
