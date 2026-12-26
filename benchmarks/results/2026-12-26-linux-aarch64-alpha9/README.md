# alpha.9 的吞吐、内存与回环对照

2026-12-26 在同一台四核 ARM64 Linux 主机上对照，测试时通过服务器队列独占运行。工具和负载说明见[性能基准](../../../docs/benchmark.md)。

| 结果名称 | 程序 |
| --- | --- |
| `mihomo` | [锁定版](../../../compat/reference.json) v1.19.35 |
| `meow` | [锁定版 meow-rs](../../meow-lock.json) v0.33.1 |
| `alpha8` 或 `baseline` | 本机从 `4236308` 构建的 alpha.8 |
| `candidate` 或 `oxidepath` | 本机从发布前的 `f10ef7b` 源代码构建，程序仍显示 alpha.8 |

两个本地构建都使用 Rust 1.95.0 和 `cargo build --release --locked --bin oxidepath`。alpha.8 和候选程序的 SHA-256 分别为 `4c58b3c6e95e747d5f428e72a691bedd7d10730867dd40f6ee972b1027745497` 和 `997e47439db0ff3d8ca9612a23e703a5d1eef0c199f97cd524bcea731364980a`。完整配置的 GeoSite 数据摘要为 `a29f0d812db432aa61ccffc8d72fdf8f0b316dea4c95558169dc6c2b021ab6f9`。

## 原始记录

- `memory.json` 来自 `bench_memory.py --suite scenarios --geosite …`。完整配置下保持 1,000 条连接，每条下载 2,000,000 字节，分批启动。`download_peak` 为下载期间实际采样中最大的 RSS，`downloaded` 为下载结束、连接尚未断开时的 RSS，`disconnected` 在断开 28 秒后读取。
- `idle.jsonl` 和 `idle-repeat.jsonl` 在与 `memory.json` 相同的最简配置下另行启动四个程序，轮换顺序，各重复五轮。第一行给出主机与程序信息，其后每行记录一次启动，按监听就绪后 0.2、2 和 8 秒采样。最简配置的对外表格采用全部十次 8 秒样本的中位数。各次采样的 `rss_mib` 和 `anonymous_mib` 来自 `smaps_rollup`，`group_kib.exe_code` 为主程序带可执行权限的映射 RSS 之和。诊断期间记录的 `smaps_kib.Pss_Anon` 和 `smaps_kib.Pss_File` 是逐段 `smaps` 中没有提供的字段，零值表示缺少数据。第二组使用的 `bench_idle_rss.py` 只保留可直接读到的项目，主程序代码段常驻量在 `code_kib.Rss`。
- `idle-files.jsonl` 由 `bench_idle_rss.py candidate=target/release/oxidepath installed=tmp/installed/oxidepath --rounds 128 --wait 0.2` 生成。使用 `install -Dm 0755` 复制同一文件，`aligned_2m` 表示第一个可执行映射的起点减去文件偏移后按 2 MiB 对齐。两者 SHA-256 一致。第一次内存测量只记录合计值，后续单独复测才记录映射信息。
- `memory-client.json` 和 `memory-inbound.json` 分别使用 `bench_memory.py --suite connections` 和 `bench_memory_inbound.py`。均指定 `--burst-bytes 262144`，500 条隧道分别做双向传输，测空闲、峰值与回落。协议包括 VMess、VMess WebSocket、Shadowsocks 2022、Hysteria2 和 TUIC。

  客户端首次测量时，meow-rs 的两种 VMess、mihomo 的 Hysteria2 和候选程序的 TUIC 在建立 500 条连接期间有连接提前中断，按脚本的规则从头重测一次后完成。锁定版 meow-rs 的 TUIC 客户端两次都未能完成，脚本因此返回 1，结果表留空。首轮和最终失败分别保留在 `retried` 和 `failures`。

  服务端测量中，锁定版 meow-rs 仅有 Shadowsocks 2022 在这组配置下连通。alpha.8 的 VMess WebSocket 在建立 500 条连接期间累计重试 67 次，候选版该项未重试。重试发生在负载测量前，不能由此推断实网错误率。

  `memory-inbound-repeat.json` 使用相同配置单独复测 VMess WebSocket。新加的 `retry_details` 记录了每次重试的位置和原因。此次 alpha.8 和候选程序均未重试，mihomo 有 99 次在首个 1,000 字节到达前断开。首轮仍作为汇总依据，复测数据单列。
- `controller-dns.json` 和 `provider-health.json` 分别来自 `bench_controller_dns.py` 和 `bench_provider_health.py`。每个程序各测三轮。未提供等价 API 或缺少实际请求时，只报告观测结果，不纳入性能比较。
- `memory-udp.json` 来自 `bench_memory.py --suite udp`。500 个独立 SOCKS5 UDP 关联各自完成 16 次 1,200 字节回显，按每遍完成时的样本取活动期峰值，再读取持有连接、关闭 10 秒后与 70 秒后的 RSS 和文件描述符数量。
- `udp.json` 来自 `bench.py --scenario udp --udp-origin-process --rounds 4 --udp-rate 10000 --udp-rate 30000`，包括绕过代理的直接回环。每轮轮换程序的先后次序。
- `udp-isolated.json` 在另一个批次只测每秒 3 万包，另加 `--udp-isolate`。CPU 0 和 1 用于代理，2 用于回显，3 用于发包。四个代理的实发率按 `load.sent / load.seconds` 计算，均达到目标的 95% 且最大差值不超过目标的 2% 时才纳入比较。常规调度 1 万包档纳入第 1～4 轮，3 万包档没有可比轮次。分配 CPU 后 3 万包档仅纳入第 1、4 轮。各 JSON 中的 `summary` 包含原始全部轮次。
- `transports.jsonl` 来自 `bench_transports.py --rounds 3 --settle-seconds 3`。每次传输 1 GiB，按收满指定字节数判定完成。另用背压用例核对 24 MiB 内容的长度与摘要。未能建立或完成隧道的记录同样保留。按同一协议、角色、传输方向取三轮中位数，再对匹配的中位数比值求几何平均。可用 `python3 benchmarks/bench_transports.py --summarize 路径/transports.jsonl --relative-to mihomo` 复算。
- `calls.jsonl` 为 `bench_transport_syscalls.py --rounds 2` 的独立诊断，每项 128 MiB。按每项 `calls - errors` 统计成功的读写，包含启动、预热和退出。跟踪器会改变调度，吞吐和 CPU 时间以未跟踪的运行结果为准。

  VMess 客户端下载和服务端接收上传时，每 MiB 成功的写调用从 alpha.8 的 95.5 和 97.2 次降到 47.8 和 49.1 次，成功的读调用从 20.1 和 20.4 次增加到 29.9 和 28.6 次。读包含 `read`、`readv`、`recvfrom`、`recvmsg`、`recvmmsg`，写包含 `write`、`writev`、`sendto`、`sendmsg`、`sendmmsg`。

从仓库根目录复算全部 48 项，确认三轮配对、内存采样和回落间隔都完整。

```sh
python3 -B benchmarks/bench_transports.py \
    --summarize benchmarks/results/2026-12-26-linux-aarch64-alpha9/transports.jsonl \
    --relative-to mihomo --require-complete alpha8,candidate --rounds 3 --settle-seconds 3
```

## 取舍依据

`early.jsonl`、`early-cc.jsonl` 和 `early-calls.jsonl` 保留早期候选版本的传输、拥塞控制和系统调用实测。其中 `candidate` 的 SHA-256 为 `ef1a0650346f0d00fe782ddd3d9097f0b3ba83e48605f44f110fac4f7bc91cff`。该构建同时试用了 VMess 连续读取、Shadowsocks 2022 预读和 QUIC 确认处理改动。后两项在部分发送方向退步，已撤回。正式候选还单独调整了 QUIC 发送缓冲的查找和释放。

`quic-send-buffer.json` 只测 `quinn-proto` 的流发送缓冲，不能用于推算整机吞吐。三种实现对应 `232ba14` 中的原实现、仅优化顺序确认、再加入与 `quinn-proto-jls` 相同的分段位置缓存。后者就是本次采用的版本。字段 `state_bytes` 是 ARM64 上的结构体大小，`ns_per_frame` 为每帧耗时。

每种实现各跑五轮，轮换顺序。预写相同大小的 `Bytes`，每取一帧前补至未确认字节数超过 `(depth + 2) × segment + 4096`，用 `poll_transmit(1400)` 取范围，再用 `get` 逐段读完。保留 `max(1, floor(depth × segment / 1396))` 帧待确认，更早的按序确认，乱序组每 19 帧交换最早两次确认。每项共 300,000 帧，各实现总字节数一致。额外用 48 组固定种子交叉检查分段、乱序确认和重传，101,337 次读取的结果一致，其中 8,882 次为重传。
