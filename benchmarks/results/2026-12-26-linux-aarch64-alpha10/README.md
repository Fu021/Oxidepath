# alpha.10 的吞吐、内存与回环对照

2026-12-26 在一台四核 ARM64 Linux 主机上测量。吞吐和时延测量均在服务器队列中独占运行。负载、各指标的含义和命令见[性能基准](../../../docs/benchmark.md)。

| 结果名称 | 程序 |
| --- | --- |
| `mihomo` | [固定版](../../../compat/reference.json) v1.19.35 |
| `meow` | [锁定版 meow-rs](../../meow-lock.json) v0.33.1 |
| `alpha9` 或 `baseline` | [上一轮归档](../2026-12-26-linux-aarch64-alpha9/)的最终候选程序，源代码为 `f10ef7b`，与 alpha.9 的 `src` 和 `vendor` 相同，程序显示 alpha.8 |
| `candidate` 或 `oxidepath` | 本机从发布前的 `a42085e` 构建，程序显示 alpha.9 |

两份本地构建均用 Rust 1.95.0 和 `cargo build --release --locked --bin oxidepath`。上版的 SHA-256 为 `997e47439db0ff3d8ca9612a23e703a5d1eef0c199f97cd524bcea731364980a`，本版为 `94471f47f54b440bec71b2c898384ccee215b998b894ebfe5d7e19aaaa9953ae`。完整配置的 GeoSite 数据摘要为 `a29f0d812db432aa61ccffc8d72fdf8f0b316dea4c95558169dc6c2b021ab6f9`。

## 吞吐与内存

- `transports.jsonl` 由 `bench_transports.py --rounds 3 --settle-seconds 3` 生成。每个角色各下载、上传 1 GiB，按相同协议、角色和方向的三轮中位数比较。每次都保留二进制摘要、实际轮号及完成情况。每轮轮换四个程序的先后次序。`rss_kib` 含同一次采样的总量与匿名、文件、共享内存分项，`executable` 给出计时前后主程序可执行段的驻留量和对齐情况。另用背压用例核对 24 MiB 的长度和摘要。
- `xhttp-stream.jsonl` 在相同的 TLS 和 HTTP/2 配置下，分别在两端明确选择 `stream-up` 与 `stream-one`。每项也是 1 GiB、三轮、断开 3 秒后读回落值。默认 `packet-up` 见 `transports.jsonl` 中的 `vless-xhttp`。
- `memory.json` 由 `bench_memory.py --suite scenarios --geosite …` 生成。完整配置下保持 1,000 条连接，每条下载 2,000,000 字节。`download_peak` 为下载期间实际采样中最大的 RSS，`downloaded` 在下载结束、连接尚未断开时读取，`disconnected` 在断开 28 秒后读取。
- `idle.jsonl` 和 `idle-repeat.jsonl` 各在同一份最简配置下按轮换顺序启动四个程序五次，记录监听就绪后 0.2、2 和 8 秒的内存。README 的最简配置取全部十次 8 秒样本的中位数。
- `idle-nodes-all.jsonl` 和 `idle-nodes-pair.jsonl` 使用 `bench_idle_rss.py --scenario nodes`，与 `memory.json` 的 300 节点场景共用配置。前者四个程序各启动 8 次，每次在监听就绪后 0.2、2、8 秒采样。后者两份本地优化构建各启动 128 次，每次在 0.25 秒采样。两者均轮换启动顺序。
- `alpha9-package-idle.jsonl` 单独检查已发布的 [alpha.9 ARM64 压缩包](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.9) 解压后的程序，SHA-256 为 `a0b6e6b74df2a68eb53c0e8dbc1124213e32279458e76c156361e44b53768f87`。以 `bench_idle_rss.py package=… --rounds 128 --wait 0.2` 测量，保留全部 128 次启动。此项和四方对照分开统计。
- `memory-client.json` 和 `memory-inbound.json` 分别来自 `bench_memory.py --suite connections` 和 `bench_memory_inbound.py`。均指定 `--burst-bytes 262144`，在 500 条连接上分批下载、上传，测空闲、峰值与回落。每条连接先收 1,000 字节。连接保持 3 秒后再做下一项测量，全部断开 28 秒后再测一次。
- `memory-http.json` 来自 `bench_http_forward.py --rounds 3`，在同一批客户端连接上依次执行 GET、最后 4 字节延迟发送的 64 KiB POST、再次 GET。记录源站等待上传的并发数与各阶段内存。`memory-post.json` 另加 `--single-post`，在新连接上只发一次相同的 POST。
- `memory-udp.json` 来自 `bench_memory.py --suite udp`。500 个 SOCKS5 UDP 关联各完成 16 次 1,200 字节回显，统计回包、源端口、文件描述符和内存。该次指定 `--udp-after-close quiet`，在客户端全部关闭后的第 10 至 91 秒采样。`memory-udp-echo.json` 改用 `--udp-after-close echo`，在第 66 秒新增一个独立的 UDP 回显，比较它对已过期会话回收的影响。`memory-udp-direct.json`、`memory-udp-socks5.json`、`memory-udp-ss.json` 依次增设 `--udp-socks5-via direct`、`socks5`、`ss`，同时校验相应中继实际看到的会话。alpha.9 尚不能经 Shadowsocks 转送 SOCKS5 的 UDP 数据，该组只测其余三方。
- `udp.json` 来自 `bench.py --scenario udp --udp-origin-process --rounds 4 --udp-rate 10000 --udp-rate 30000`。发包和回显使用不同进程，每轮轮换程序顺序，原始结果包含绕过代理的直接回环。
- `controller-dns.json` 来自 `bench_controller_dns.py`。三轮中，固定版与两份 Oxidepath 构建每轮各向上游查询 2,049 次。候选程序的空闲、负载峰值和结束后 RSS 中位数分别为 16.5、21.3 和 21.3 MiB。

从仓库根目录复算 48 项的三轮配对并核对两份 README 的表格。

```sh
folder=benchmarks/results/2026-12-26-linux-aarch64-alpha10
python3 -B benchmarks/bench_transports.py --summarize "$folder/transports.jsonl" \
    --relative-to mihomo --require-complete alpha9,candidate --rounds 3 --settle-seconds 3
python3 -B benchmarks/bench_transports.py --summarize "$folder/xhttp-stream.jsonl" \
    --protocols vless-xhttp-stream-up,vless-xhttp-stream-one \
    --relative-to mihomo --require-complete mihomo,alpha9,candidate --rounds 3 --settle-seconds 3
python3 -B benchmarks/summarize_field_startup.py "$folder/field-startup.json"
python3 -B benchmarks/readme_tables.py "$folder" --check
```

## 最简配置

每个程序在两轮中合计启动十次。监听就绪 8 秒后，alpha.9 和候选程序的 RSS 中位数分别为 15.5 和 16.1 MiB，代码映射常驻量分别为 12,480 和 13,184 KiB。匿名内存记录到 0.1 MiB，两者的中位数分别为 1.75 和 1.70 MiB。该组样本中，常驻量增加的部分主要来自映射的程序文件。

## 300 个节点的启动内存

`memory.json` 的单次空闲结果保留为 29.3 MiB，其中匿名内存 2.8 MiB。同期 alpha.9 为 20.8 和 2.7 MiB。这一轮没有记录可执行段映射，以下为单独复测。

- `idle-nodes-all.jsonl` 在就绪 8 秒后取八次中位数。mihomo 42.3、meow-rs 18.4、alpha.9 20.8、候选版 21.3 MiB。
- `idle-nodes-pair.jsonl` 中，alpha.9 的范围是 20.5～20.7 MiB。候选版 124 次在 21.3～21.4 MiB，4 次为 29.4 MiB。这两组的可执行段驻留页分别为 16.94 和 25.00 MiB，匿名内存始终在 2.8～2.9 MiB。
- `idle-nodes-install.jsonl` 用 `install -Dm 0755` 复制候选程序，校验复制前后的 SHA-256 相同。执行 `bench_idle_rss.py candidate=… installed=… --scenario nodes --rounds 128 --wait 0.25`。编译产物仍有 4 次为 29.4 MiB，这四次的代码映射中 `FilePmdMapped` 为 4 MiB，其余为零。安装副本 128 次均在 21.3～21.4 MiB，其中有 5 次映射符合 2 MiB 对齐条件，`FilePmdMapped` 始终为零。

同一份程序在同一配置下可能因文件映射留下不同的驻留页数。这个实验无法反推最初一次高值的映射详情，也不能说明任何一次复制文件都能降低 RSS。

## QUIC 重启与原端口升级

`quic-shutdown.json` 来自 [quic_shutdown_cases.py](../../../compat/quic_shutdown_cases.py)。`original` 和 `replacement` 表示旧服务端和重新启动的服务端，`alpha9-release` 是上文提到的 ARM64 正式包。结果的三列依次表示旧流读到的状态、重启后新 TCP 流的首次回显、使用原 UDP 发送端口的首次回显。每次重启前都在原 TCP 和 UDP 通道上完成额外一次回显。`extra_rtt_ms` 是独立回环中继在两个方向合计增加的时延。

- `--observe-reference` 和 `--candidate <候选程序>` 分别测 0 和 260 毫秒额外往返时延，均覆盖 `SIGTERM`、`SIGINT`、`POST /restart`。固定版的 30 组均未在 1 秒内读到旧流结束，新的 TCP 和 UDP 回显在各自 2 秒内未完成。候选服务端配固定版或候选客户端，60 组均读到 EOF 且首次回显成功。
- `--candidate <候选程序> --previous <alpha.9 正式包> --udp-rtt-ms <毫秒>` 依次用 130、260、400 毫秒。两种退出信号各配两种常驻客户端和五种协议，60 组均成功。

## Shadowsocks 2022 的取舍

`early-ss.jsonl`、`early-ss-client.json`、`early-ss-inbound.json` 和 `early-ss-calls.jsonl` 为初版预读与释放空闲缓冲的吞吐、内存和系统调用对照。此处 `candidate` 的 SHA-256 是 `6cde0d6695329dc389e389ba34020c05069030f747228fbf5d60d04ebd3c7b0e`。该版本在读写暂歇时直接释放较大的空缓冲，遇到下一批数据需要重新分配。

初版测了三轮。与同批 alpha.9 相比，四个方向的吞吐几何平均低 7.4%。在 500 条连接双向传输、保持 3 秒后，客户端的 RSS 从 55.3 MiB 降至 24.8 MiB，服务端从 68.2 MiB 降至 37.1 MiB。

第二版 `pool-ss.jsonl` 和 `pool-ss-calls.jsonl` 改为在每个线程保留一个空缓冲，写入时一次预留长度和载荷所需的空间。程序 SHA-256 为 `1fe142c26bff7d1d4dce60fa7289f43ff4db14769610de2fbbee6fc36cc97391`。吞吐对照轮换四轮，平均比同批 alpha.9 低 3.2%。客户端下载的成功读取调用次数从每 MiB 78.1 次降至 45.9 次，但吞吐从 5.42 降至 4.46 Gbit/s。调用次数是在 `strace` 下单独统计的两轮中位数，吞吐均在不跟踪调用时测量。

第三版的 `direct-ss.jsonl`、`direct-ss-calls.jsonl` 再增加整帧直读。程序 SHA-256 为 `0f956bd2ec6e6b0feb0b0a33e23c99796979515916965f71aafe7352611c9086`。载荷与标签可以放进调用方缓冲、并且一次就能读齐时，交付整帧省去一次复制。以同批 alpha.9 为基准，四轮吞吐中位数的比值几何平均为 98.7%。客户端下载慢 7.4%，服务端下载快 4.2%。两轮跟踪中，客户端下载平均每 MiB 成功读取 45.1 次，alpha.9 为 77.7 次。此处的成功读取合计 `read`、`readv`、`recvfrom`、`recvmsg`、`recvmmsg` 扣除出错的调用次数。四方向的 RSS 峰值比 alpha.9 高 10.9%。16 次测量中，候选程序的空闲代码映射中位数为 17.7 MiB，负载峰值时匿名页为 2.2 MiB。500 连接的内存与全协议三轮吞吐另见上面的完整测试。

## 启动与首包

`early-memory.json`、`early-tcp-echo.json` 和 `early-field.json` 对应上文的第三版程序 `d1b4db5`，也就是调整各协议的预热范围之前的实现。完整配置和最简配置的负载与 `memory.json` 相同。TCP 回环用 `bench_tcp_first.py --rounds 4 --pause-ms 250`。每个样本单独启动一个客户端进程。最终候选程序的首包对照见 `field-startup.json`。

`early-field.json` 和 `field-startup.json` 按同一方法在两地长测的空档收集。对端为固定版和 alpha.9 的 Linux x86-64 正式包。两地各六轮，每轮三种 ARM64 客户端各在四条线路上发送七个数据报，共 1,008 个回显。回环记录中的 `candidate` 在实机记录中标作 `oxidepath`。前一组中，第三版比同轮 alpha.9 首包更快的有 42/48 组，差值中位数为 −52.538 毫秒，后六包的差值中位数为 −0.044 毫秒。

## VMess 连接重试与回环对照

在 `memory-client.json` 的 VMess 首轮，alpha.9 和候选程序分别在第 378、40 条连接的首批 1,000 字节下载前断开，重测整组后完成。`memory-inbound.json` 中候选 VMess 服务端在 60 条连接上共重试 78 次，最后 500 条都完成双向传输。这批内存数据没有同步记录每次拒绝的服务端日志，不能直接判定其原因。

以下复现沿用相同配置，每条只尝试一次，先下 1,000 字节，建连阶段结束后对成功的连接再下 32 字节。每组若首传失败 26 次，提前结束新增连接。前面三份文件由诊断脚本的初版生成。首行记录程序和参数，其余每行是一组。字段 `family` 表示中间隧道的地址族，`held` 为首次下载成功数，`accepted` 为结束时源站的存活连接数，`events` 列出失败，包括再次下载的失败。首传失败时另记源站新接入数 `origin`、两端本次新增日志中的关键词 `reasons` 和日志中是否出现之前的源站活跃对端 `active_peer`。

- `tunnel-first-client.jsonl` 对比固定版、alpha.9 和候选客户端，固定版作服务端。VMess 连接 500 条，中间隧道分别用 IPv4、IPv6，各跑两轮，共 6,000 条。
- `tunnel-first-server.jsonl` 换作固定版客户端，对比固定版和候选服务端，补上 WebSocket，其他设置相同，共 8,000 条。两批都未发生断连。
- `tunnel-first-load.jsonl` 把每组 VMess 连接增加到 1,000，全部走 IPv4。固定版和候选程序分别作客户端、服务端，另一端始终为固定版，轮换四轮。在实际尝试的 14,924 条连接中，52 条首次下载失败，其中候选客户端和两端都是固定版的组合各 26 条。每次都有固定版服务端的回环拒绝日志，来源与源站现有对端重合，源站未收到新连接。其余 14,872 条连接全部完成第二次下载。
- `tunnel-retries.jsonl` 来自归档脚本 `check_tunnel_retries.py --count 1000 --rounds 4`。脚本还记录实际尝试的条数与成功完成第二次下载的条数，要求匹配的地址和端口位于同一行拒绝日志中箭头左边。两段都用 IPv4 时，在 15,679 次实际尝试中，26 次遇到上述回环拒绝，均发生在候选客户端接固定版服务端时。其余 15,653 条均完成两次下载。仅将中间隧道改为 IPv6 回环时，16,000 条连接全部完成两次下载。两组均开启默认的回环检测。端口分配随内核状态而变，同一轮失败也会集中出现，这些次数不能换算成外网的断连概率。

另外用两份内存脚本的 `--protocol vmess --relay-host ::1 --burst-bytes 262144` 复测同一负载，保留首次测量和所有重试。`memory-client-v6.json` 中四方都一次建满 500 条连接。`memory-inbound-v6.json` 中固定版、alpha.9 和候选服务端均无重试，meow-rs 与原测试一样未能启动。候选程序的客户端和服务端峰值分别为 24.5、43.0 MiB，原测为 24.4、42.9 MiB。两次的内存读数接近，仍使用原来的 IPv4 数据做统一对比。

## 吞吐波动与系统调用

三轮主测的 48 项中，alpha.10 和 alpha.9 每项取吞吐中位数，再算比值的几何平均，结果为 100.56%。若先计算同轮比值，分别取三轮比值的中位数，再取几何平均，则为 100.25%。

主测里，Trojan WebSocket 服务端接收与 AnyTLS 客户端下载的中位数相对 alpha.9 分别下降 16.8% 和 14.4%，两项均在第三轮反超。Shadowsocks 2022 服务端下载的中位数高 26.9%，但首轮低 11.3%。所以单独补测这三种协议，原始记录和主表仍只取最初三轮。

`recheck-calls.jsonl` 用 `bench_transport_syscalls.py` 按四个方向各跟踪两轮，每轮 128 MiB。表中为每 MiB 成功读取、写入调用的中位数，包含进程启动和预热。读取按前面的方法计数，写入合计 `write`、`writev`、`sendto`、`sendmsg`、`sendmmsg` 并扣除出错的调用。

| 方向 | mihomo | alpha.9 | alpha.10 |
| --- | ---: | ---: | ---: |
| AnyTLS 客户端下载 | 33.3 / 36.1 | 39.2 / 38.5 | 36.7 / 33.0 |
| Trojan WebSocket 服务端接收 | 35.2 / 82.6 | 71.6 / 33.9 | 75.6 / 34.2 |
| Shadowsocks 2022 客户端下载 | 78.0 / 34.4 | 79.6 / 33.5 | 47.4 / 36.0 |
| Shadowsocks 2022 服务端下载 | 36.9 / 34.9 | 36.3 / 34.2 | 35.5 / 33.5 |

AnyTLS 客户端的两个次数都减少了，Trojan WebSocket 服务端的读调用增加了 5.6%。这组跟踪数据本身无法解释主测的吞吐变化。

`recheck-transports.jsonl` 为独立的四轮 1 GiB 单向吞吐复测，启动参数为 `--protocols anytls,trojan-ws,ss2022-aes-128 --rounds 4 --settle-seconds 3`，轮换四个程序的运行顺序。连接关闭 3 秒后再读一次 RSS。meow-rs 缺少 Trojan WebSocket 服务端的两个方向。

| 方向 | 主测相对 alpha.9 | 复测相对 alpha.9 |
| --- | ---: | ---: |
| AnyTLS 客户端下载 | −14.4% | +0.1% |
| Trojan WebSocket 服务端接收 | −16.8% | +8.1% |
| Shadowsocks 2022 服务端下载 | +26.9% | +1.9% |

复测 12 项相对同批 alpha.9 的吞吐比值几何平均是 100.70%，每 GiB CPU 时间为 99.39%，峰值 RSS 为 101.75%，回落 RSS 为 101.62%。三项在主测中的大幅变化没有稳定复现。两个版本在这台机器上的吞吐接近，不能据此断定三个方向有同等幅度的升降。

## 最终候选的实机首包

`field-startup.json` 中所有 1,008 个回显均通过内容与源地址检查。客户端监听就绪后等待 250 毫秒才发送第一个数据报。与 alpha.9 相比，Hysteria2 首包有 21/24 组更快，TUIC 有 20/24 组更快。两站合计首包差值中位数为 −51.935 毫秒，后六包为 +0.014 毫秒。与固定版比较，两项分别为 −0.502 和 −0.110 毫秒。这个数字包含首次建立隧道的耗时，不能理解为每个数据报都快了约 52 毫秒。

### 实机 UDP

按分组列出首包更快的次数和有效组数。差值单位为毫秒，负值表示候选程序更快。首包和后续分别比较，后续取每组剩余六包的中位数。总计、按站点和按协议拆分的三种观察使用同一批数据。

| 分组 | 比上版快的组数 | 首包差值 | 后续差值 | 比 mihomo 快的组数 | 首包差值 | 后续差值 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 全部 | 41/48 | -51.935 | +0.014 | 38/48 | -0.502 | -0.110 |
| A | 22/24 | -51.651 | +0.069 | 19/24 | -0.760 | -0.124 |
| B | 19/24 | -51.970 | -0.044 | 19/24 | -0.469 | -0.066 |
| TUIC | 20/24 | -51.544 | +0.066 | 21/24 | -1.172 | -0.114 |
| Hysteria2 | 21/24 | -52.006 | -0.013 | 17/24 | -0.356 | -0.110 |

## 负载前后的内存

以下均为进程 RSS，单位 MiB。500 条 TCP 连接上的四个值依次为空闲、连接已建立至双向传输完成期间的采样峰值、传输后再保持 3 秒、全部断开 28 秒。未完成的负载不计入比较。

| 角色与协议 | mihomo | meow-rs | alpha.9 | alpha.10 |
| --- | ---: | ---: | ---: | ---: |
| 客户端 VMess | 38.1 / 76.1 / 76.1 / 76.3 | 14.9 / 165.2 / 165.2 / 15.3 | 19.4 / 24.1 / 24.1 / 20.9 | 19.8 / 24.4 / 24.4 / 20.9 |
| 客户端 VMess WS | 37.9 / 77.4 / 77.4 / 77.5 | 15.9 / 184.2 / 184.2 / 15.7 | 20.2 / 25.2 / 25.2 / 22.2 | 20.5 / 25.4 / 25.4 / 22.7 |
| 客户端 Shadowsocks 2022 | 38.3 / 60.8 / 60.8 / 61.0 | 14.4 / 137.8 / 137.8 / 15.0 | 18.3 / 55.4 / 55.4 / 21.4 | 18.5 / 24.1 / 24.1 / 21.3 |
| 客户端 Hysteria2 | 40.4 / 89.6 / 89.6 / 90.0 | 16.0 / 107.5 / 104.8 / 19.1 | 22.6 / 41.8 / 41.3 / 27.1 | 23.0 / 41.3 / 41.2 / 27.4 |
| 客户端 TUIC | 40.4 / 91.7 / 91.7 / 92.3 | — | 21.6 / 40.3 / 39.2 / 28.2 | 22.0 / 41.6 / 41.2 / 28.3 |
| 服务端 VMess | 38.6 / 122.5 / 122.5 / 122.5 | — | 21.0 / 42.6 / 42.6 / 23.0 | 21.3 / 42.9 / 42.9 / 23.3 |
| 服务端 VMess WS | 39.6 / 134.8 / 134.8 / 134.8 | — | 21.5 / 43.8 / 43.8 / 24.1 | 22.0 / 43.8 / 43.8 / 24.4 |
| 服务端 Shadowsocks 2022 | 38.1 / 93.0 / 93.0 / 93.1 | 14.4 / 130.4 / 130.4 / 15.4 | 18.5 / 68.0 / 68.0 / 23.3 | 18.9 / 37.2 / 37.1 / 23.7 |
| 服务端 Hysteria2 | 40.2 / 97.7 / 97.7 / 97.9 | — | 22.5 / 41.0 / 41.0 / 28.3 | 22.3 / 42.8 / 42.8 / 28.2 |
| 服务端 TUIC | 40.2 / 89.9 / 89.9 / 90.2 | — | 21.5 / 42.2 / 42.2 / 26.4 | 21.9 / 42.4 / 42.2 / 26.8 |

500 条 HTTP 连接上的四个值依次为空闲、上传期间的采样峰值、请求完成后保持 2 秒、客户端全部断开 10 秒。三轮分别取中位数。meow-rs 在第一个 GET 后要求关闭连接，该列单独列出只发 POST 的对照。

| 负载 | mihomo | meow-rs | alpha.9 | alpha.10 |
| --- | ---: | ---: | ---: | ---: |
| 连续请求 | 36.8 / 95.9 / 95.9 / 96.1 | — | 14.7 / 83.3 / 83.3 / 55.2 | 15.4 / 83.8 / 83.8 / 59.5 |
| 单次 POST | 36.7 / 92.9 / 92.9 / 92.9 | 13.7 / 94.6 / 94.6 / 94.6 | 14.7 / 63.7 / 57.4 / 57.5 | 15.3 / 63.9 / 61.5 / 61.5 |

500 个 SOCKS5 UDP 会话的四个值依次为空闲、16 轮回显期间的采样峰值、关闭 10 秒和关闭 70 秒。

| 出站顺序与负载 | mihomo | meow-rs | alpha.9 | alpha.10 |
| --- | ---: | ---: | ---: | ---: |
| 直连，保持静默 | 36.7 / 64.4 / 64.5 / 65.2 | 13.7 / 28.5 / 28.5 / 14.1 | 14.7 / 26.8 / 26.9 / 19.8 | 15.3 / 26.9 / 26.9 / 18.0 |
| 直连，第 66 秒再发一包 | 36.6 / 65.3 / 65.3 / 66.2 | 13.6 / 28.4 / 28.5 / 14.4 | 14.7 / 26.9 / 27.0 / 20.0 | 15.4 / 26.9 / 26.9 / 18.0 |
| SOCKS5 | 37.2 / 86.6 / 86.6 / 86.6 | 13.7 / 29.2 / 29.3 / 14.2 | 15.8 / 61.2 / 61.3 / 21.0 | 16.1 / 63.8 / 63.9 / 18.8 |
| SOCKS5 → SOCKS5 | 37.4 / 104.6 / 104.6 / 106.0 | 13.7 / 29.4 / 29.0 / 14.3 | 15.9 / 66.5 / 66.6 / 23.0 | 25.1 / 79.3 / 79.4 / 28.9 |
| SS → SOCKS5 | 37.2 / 105.9 / 105.9 / 106.0 | 13.9 / 40.5 / 40.2 / 14.8 | — | 17.3 / 74.8 / 74.8 / 21.8 |

双跳 SOCKS5 这轮，alpha.10 的峰值比 alpha.9 高 12.8 MiB。两者启动后就相差 9.2 MiB，此时匿名内存均为 1.7 MiB。16 轮回显中匿名内存的最大值为 54.0 和 50.1 MiB，关闭 70 秒后分别回落到 3.3 和 6.4 MiB。两跳各记录到 500 个会话，两个版本的文件描述符都从 2,011 个回落至 11 个。

## XHTTP 的三种模式

下表只改动模式选项，其他选项及单向传输量相同。每格依次为 mihomo / meow-rs / alpha.9 / alpha.10 的三轮吞吐中位数，单位 Gbit/s。默认行采用 HTTP/2 下的 `packet-up`，另外两行使用流式上传。破折号表示没有完成三轮，错误保留在原始记录中。

| 模式 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 |
| --- | ---: | ---: | ---: | ---: |
| 默认 | 1.62 / 2.03 / 1.73 / 1.71 | 0.24 / 2.24 / 0.24 / 0.24 | 1.60 / — / 2.57 / 2.83 | 0.24 / — / 0.24 / 0.24 |
| stream-one | 1.58 / 1.99 / 1.66 / 1.66 | 1.92 / 2.26 / 2.54 / 2.43 | 1.62 / — / 2.78 / 2.71 | 1.93 / — / 2.18 / 2.23 |
| stream-up | 1.58 / — / 1.62 / 1.66 | 1.92 / — / 2.39 / 2.44 | 1.60 / — / 2.63 / 2.56 | 2.09 / — / 2.43 / 2.38 |
