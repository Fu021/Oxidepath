# 性能基准

[文档导航](README.md) · [原始数据与图表](../benchmarks/results/)

## 当前重点

以原版 mihomo `v1.19.34` 为同机对照。以下结果测试的是合入 Trojan 之前的候选 `bbadba3`，main 基线为 `72c9be4`。x86-64 和 ARM64 各两台 runner，每台交错跑 6 轮。下文按 x86-64、ARM64 顺序列出各架构的汇总中位数。

适配 Trojan UDP 回包后，候选 `7b0fc30` 以 `89e952d` 为基线完成了[四机复测](https://github.com/Fu021/Oxidepath/actions/runs/46711907839)，原始产物可从工作流下载。下列数字对应合入 Trojan 之前的 `bbadba3`。本次合入 Shadowsocks 后的 `main` 尚无独立性能复测。

1. **UDP 3 万包档**。三方实际发流相差不到 1%，丢包率中位数均为 0%。候选 CPU 为 0.53 / 0.72 核，比原版低 46% / 34%，比 main 低 6% / 8%。回显 P95 比原版低 39% / 75%。
2. **UDP 4 万包档**。候选丢包率为 9.09% / 1.26%，main 为 11.29% / 1.79%，原版为 3.41% / 0.05%。实际发流为候选 371 / 352、main 375 / 350、原版 363 / 331 Mbit/s。三方各有漏发，仍需在相同实际包速率下复核丢包和尾延迟。
3. **4 KiB 顺序回显**。候选 601 / 461 Mbit/s，原版 555 / 496 Mbit/s。x86-64 在不同批次有领先和落后，ARM64 这三轮持续落后约 5%–7%。直接轮询套接字就绪的方案已撤回。

64 并发建连速率比原版高 17%–18%，单位 CPU 开销低 45%–53%。单客户端建连 P99 比原版低 18%–22%，TCP 空闲 RSS 低 77%–80%。包体积继续随报告归档。

[TCP](../benchmarks/results/actions-46708356104/tcp.png) · [DNS 与 UDP](../benchmarks/results/actions-46708356104/dns-udp.png) · [UDP 负载阶梯](../benchmarks/results/actions-46708356104/udp-load.png) · [CPU](../benchmarks/results/actions-46708356104/cpu.png) · [内存与体积](../benchmarks/results/actions-46708356104/memory-size.png)

## 复跑

在 Linux x86-64 或 ARM64 上从仓库根目录运行，需要 Python 3.11 以上及 GNU `strip`。固定版参考归档由脚本按 [版本锁定文件](../compat/reference.json) 下载并校验 SHA-256，也可传入 `--reference-archive /path/to/archive.gz`。以下命令在待测提交上运行，与四机 [性能工作流](../.github/workflows/performance.yml) 使用相同负载参数。基线和候选使用独立的 Cargo 构建目录。

```sh
mkdir -p .cache/benchmark-89e952d
git archive 89e952d | tar -x -C .cache/benchmark-89e952d
cargo +1.89.0 build --release --locked \
  --manifest-path .cache/benchmark-89e952d/Cargo.toml \
  --target-dir .cache/benchmark-89e952d/target
cargo +1.89.0 build --release --locked --target-dir target
GOMAXPROCS=4 TOKIO_WORKER_THREADS=4 python3 benchmarks/bench.py \
  --candidate target/release/oxidepath \
  --baseline .cache/benchmark-89e952d/target/release/oxidepath \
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
| [UDP 缓存与阶梯](../benchmarks/results/actions-46705212500/) | `59ac892` 在 TCP 试验之上复用 UDP 回包缓冲、缓存目的地址，并增加 2 万和 3 万包负载档。四台各完成 300 项，1 台原版并发建连失败 16 次。3 万包档候选的 CPU 比 main 低约 6% / 8%，比原版低约 48% / 32%。4 万包档 ARM64 实际发流在 335–354 Mbit/s。 |
| [仅 UDP 优化](../benchmarks/results/actions-46708356104/) | `bbadba3` 撤回 TCP 试验后复测，四台各完成 300 项。原版在两台共发生 131 次并发建连失败。[兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/46708356057) 的 ARM64 首跑遇到回环控制端口占用，重跑通过。 |

早期本机试验的参数和逐轮数据也可直接查看。

| 本机批次 | 方案与记录 |
| --- | --- |
| [首次对照](../benchmarks/results/2026-12-01-linux-aarch64.json) · [扩展基线](../benchmarks/results/2026-12-01-linux-aarch64-meow-baseline.json) | 从 TCP 下载和两档 UDP 扩展到定长回显、建连、DNS 及资源指标，扩展基线使用 `758baca`。 |
| [管道转发原型](../benchmarks/results/2026-12-01-linux-aarch64-relay-interim.json) · [完整对照](../benchmarks/results/2026-12-01-linux-aarch64-relay.json) · [短回显与建连复测](../benchmarks/results/2026-12-01-linux-aarch64-short.json) | 验证 Linux 管道转发、`TCP_NODELAY`、thin LTO 和剥离。原型报告保留二进制哈希，源码快照缺失。 |
| [合并后基线](../benchmarks/results/2026-12-01-linux-aarch64-next-main.json) · [中断记录](../benchmarks/results/2026-12-01-linux-aarch64-next-aborted.md) | 用 `ea24479` 测建连，元数据原型首次测活跃连接时中断。 |
| [16 条连接](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-16.json) · [256 条连接](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-256.json) · [元数据原型](../benchmarks/results/2026-12-01-linux-aarch64-next-metadata.json) · [原型补丁](../benchmarks/results/2026-12-01-next-lazy-metadata.patch) | 复测活跃连接快照，验证延迟生成连接元数据。 |

## meow-rs 公开实测

定长回显、建连和 DNS 参考 meow-rs 的负载设计。其 README 在 Apple M4 Pro、macOS 27.0.1 上测量 meow-rs `v0.21.2` 和 mihomo `v1.19.31`，12 项发布值取三轮中位数。后续在 Apple M4 上使用修正后的压测端复测，4 KiB 顺序回显比该环境的原版 mihomo 快 16.4%。[上游 README](https://github.com/meow-rs/meow-rs#benchmarks) · [上游复测](https://github.com/meow-rs/meow-rs/blob/main/docs/benchmarks/tcp-throughput-746.md)

归一化图按平台分组，每组以自己的原版 mihomo 为 100。两边的宿主、原版版本、建连计时和 DNS 负载均有差异。[发布值 JSON](../benchmarks/results/meow-rs-readme.json) · [归一化对照图](../benchmarks/results/actions-46708356104/meow-reference.png)

使用 Matplotlib 和简体中文字体复绘当前批次的图表及 meow-rs 对照。

```sh
python3 benchmarks/plot.py benchmarks/results/actions-46708356104 \
  --meow-reference benchmarks/results/meow-rs-readme.json
```
