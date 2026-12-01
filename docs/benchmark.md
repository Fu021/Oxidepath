# 性能基准

[文档导航](README.md) · [原始数据与图表](../benchmarks/results/)

## 当前重点

以原版 mihomo `v1.19.34` 为同机对照。本轮候选为 `2fdbf87`，main 基线为 `ea24479`。x86-64 和 ARM64 各两台 runner，每台交错跑 6 轮。下文按 x86-64、ARM64 顺序列出各架构的汇总中位数。

1. **4 KiB 顺序回显**。连续两轮四机对照落后于原版。最新一轮为 533 对 629 Mbit/s、446 对 488 Mbit/s，分别低 15.4% 和 8.6%。
2. **高负载 UDP**。目标每秒 4 万包时，候选丢包率为 11.92% 和 5.55%，原版为 2.47% 和 0.56%。候选的实际发流分别高 4.1% 和 8.2%，后续按相同实际包速率比较丢包、P95 延迟和代理 CPU。
3. **建连尾延迟**。单客户端建连加 1 字节回显的 P99 已比原版低约 20%。meow-rs 在其环境报告低 29%，值得用同一环境和负载复核。

本轮 64 并发建连速率比原版高 15%–17%，单位 CPU 开销低 44%–54%。256 连接快照 P99 由 main 的 3.55 / 3.27 毫秒降至 0.97 / 0.90 毫秒。TCP 空闲 RSS 低于原版 78%–81%。包体积列为观察指标，剥离后的二进制和 gzip 均随每轮结果归档。

[TCP](../benchmarks/results/actions-46688199732/tcp.png) · [DNS 与 UDP](../benchmarks/results/actions-46688199732/dns-udp.png) · [CPU](../benchmarks/results/actions-46688199732/cpu.png) · [内存与体积](../benchmarks/results/actions-46688199732/memory-size.png)

## 复跑

在 Linux x86-64 或 ARM64 上从仓库根目录运行，需要 Python 3.11 以上及 GNU `strip`。固定版参考归档由脚本按 [版本锁定文件](../compat/reference.json) 下载并校验 SHA-256，也可传入 `--reference-archive /path/to/archive.gz`。以下命令在待测提交上运行，与四机 [性能工作流](../.github/workflows/performance.yml) 使用相同负载参数。基线和候选使用独立的 Cargo 构建目录。

```sh
mkdir -p .cache/benchmark-72c9be4
git archive 72c9be4 | tar -x -C .cache/benchmark-72c9be4
cargo +1.89.0 build --release --locked \
  --manifest-path .cache/benchmark-72c9be4/Cargo.toml \
  --target-dir .cache/benchmark-72c9be4/target
cargo +1.89.0 build --release --locked --target-dir target
GOMAXPROCS=4 TOKIO_WORKER_THREADS=4 python3 benchmarks/bench.py \
  --candidate target/release/oxidepath \
  --baseline .cache/benchmark-72c9be4/target/release/oxidepath \
  --rounds 6 --seconds 2 --warmup 0.5 \
  --udp-rate 10000 --udp-rate 20000 --udp-rate 30000 --udp-rate 40000 \
  > .cache/benchmark.json
```

加 `--scenario tcp-4k` 或 `--scenario udp` 可单独复测。六轮覆盖三个代理二进制的全部运行顺序。

- **网络**。转发通过回环 SOCKS5 和 `MATCH,DIRECT`。定长 TCP 校验应用层回显数据，4 KiB 场景在单连接内顺序回显 10,000 次。P99 是约 99% 请求能在该时间内完成的延迟。活跃连接快照默认每 100 毫秒查询一次 `/connections`。UDP 同时记录实际发包、漏发、有效吞吐、丢包率和延迟。
- **资源**。代理 CPU 取进程用户态与内核态时间，报告平均占用核心数和单位工作量开销。内存报告代理进程 RSS/PSS 的采样中位数和峰值。体积记录原始文件、剥离后二进制及其 gzip 大小。

## 实验记录

四机批次内的 `benchmark.json` 保留参数、环境、二进制哈希、每轮原始值及汇总。`build.json` 记录提交，`audit.json` 记录失败及中断。读图时按各指标标注的优劣方向和轮次范围比较。

| 四机批次 | 方案与结果 |
| --- | --- |
| [首跑](../benchmarks/results/actions-46679714437/) | 延迟生成连接元数据。候选和基线因共用 Cargo 构建目录而哈希相同，优化对照无效。 |
| [独立构建](../benchmarks/results/actions-46682886184/) | `2e784db` 隔离构建目录并校验哈希。两台各完成 252 项，另两台因 mihomo 建立持有连接失败而停在 192 项。 |
| [缓存快照](../benchmarks/results/actions-46686419873/) | `753f83f` 缓存静态快照字段、减少 UUID 分配，持有连接改绑 `127.0.0.2`。四台各完成 252 项，原版在两台合计发生 235 次并发建连失败。 |
| [精简计量](../benchmarks/results/actions-46688199732/) | `2fdbf87` 用累计量差值更新每秒速率，去掉转发时重复的全局原子累加。四台各完成 252 项，建连、TCP 流及 DNS 均通过。 |
| [TCP 就绪通知](../benchmarks/results/actions-46704135206/) | `f680e5e` 直接轮询就绪状态。四台各完成 252 项，4 KiB 吞吐相对 main 无稳定改善，后续撤回。1 台的三方 DNS 共记录 1,978 次错误，1 台原版并发建连失败 46 次。 |
| [UDP 缓存与阶梯](../benchmarks/results/actions-46705212500/) | `59ac892` 复用回包缓冲并缓存目的地址，另增加 2 万和 3 万包负载档；含上述已撤回的 TCP 试验。四台各完成 300 项，1 台原版并发建连失败 16 次。3 万包档候选的 CPU 比 main 低约 6% / 8%，比原版低约 48% / 32%；4 万包档 ARM64 发流不足，不能按目标速率作等负载比较。 |

早期本机试验的参数和逐轮数据也可直接查看。

| 本机批次 | 方案与记录 |
| --- | --- |
| [首次对照](../benchmarks/results/2026-12-01-linux-aarch64.json) · [扩展基线](../benchmarks/results/2026-12-01-linux-aarch64-meow-baseline.json) | 从 TCP 下载和两档 UDP 扩展到定长回显、建连、DNS 及资源指标，扩展基线使用 `758baca`。 |
| [管道转发原型](../benchmarks/results/2026-12-01-linux-aarch64-relay-interim.json) · [完整对照](../benchmarks/results/2026-12-01-linux-aarch64-relay.json) · [短回显与建连复测](../benchmarks/results/2026-12-01-linux-aarch64-short.json) | 验证 Linux 管道转发、`TCP_NODELAY`、thin LTO 和剥离。原型报告保留二进制哈希，源码快照缺失。 |
| [合并后基线](../benchmarks/results/2026-12-01-linux-aarch64-next-main.json) · [中断记录](../benchmarks/results/2026-12-01-linux-aarch64-next-aborted.md) | 用 `ea24479` 测建连，元数据原型首次测活跃连接时中断。 |
| [16 条连接](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-16.json) · [256 条连接](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-256.json) · [元数据原型](../benchmarks/results/2026-12-01-linux-aarch64-next-metadata.json) · [原型补丁](../benchmarks/results/2026-12-01-next-lazy-metadata.patch) | 复测活跃连接快照，验证延迟生成连接元数据。 |

## meow-rs 公开实测

定长回显、建连和 DNS 参考 meow-rs 的负载设计。其 README 在 Apple M4 Pro、macOS 27.0.1 上测量 meow-rs `v0.21.2` 和 mihomo `v1.19.31`，12 项发布值取三轮中位数。后续在 Apple M4 上使用修正后的压测端复测，4 KiB 顺序回显比该环境的原版 mihomo 快 16.4%。[上游 README](https://github.com/meow-rs/meow-rs#benchmarks) · [上游复测](https://github.com/meow-rs/meow-rs/blob/main/docs/benchmarks/tcp-throughput-746.md)

归一化图按平台分组，每组以自己的原版 mihomo 为 100。两边的宿主、原版版本、建连计时和 DNS 负载均有差异。[发布值 JSON](../benchmarks/results/meow-rs-readme.json) · [归一化对照图](../benchmarks/results/actions-46688199732/meow-reference.png)

使用 Matplotlib 和简体中文字体复绘当前批次的图表及 meow-rs 对照。

```sh
python3 benchmarks/plot.py benchmarks/results/actions-46688199732 \
  --meow-reference benchmarks/results/meow-rs-readme.json
```
