# 性能基准

[文档导航](README.md)

## 复跑

在 Linux x86-64 或 AArch64 上从仓库根目录运行，需要 Python 3.11 以上、GNU `strip` 和可用的回环 TCP/UDP 端口。使用官方冻结归档和 Oxidepath 的优化构建。脚本按 `compat/reference.json` 下载并验证归档，也可以用 `--reference-archive /path/to/archive.gz` 指定本地副本。

```sh
cargo +1.89.0 build --release --locked
mkdir -p .cache
GOMAXPROCS=4 TOKIO_WORKER_THREADS=4 python3 benchmarks/bench.py \
  --rounds 3 --seconds 10 --warmup 1 --tcp-streams 4 \
  --udp-rate 10000 --udp-rate 40000 --udp-payload 1200 \
  > .cache/benchmark.json
```

用 `--scenario tcp --scenario tcp-64m` 可单独复跑持续下载和 64 MiB 回显。若手头保留了优化前的发布构建，传入 `--baseline .cache/oxidepath-before` 可在同一次测试里交错比较两个 Oxidepath 构建和 mihomo。六轮会覆盖三种代理二进制的全部运行顺序。

复建本文的优化前版本可在独立目录解包提交 `758baca`：

```sh
mkdir -p .cache/benchmark-baseline
git archive 758baca | tar -x -C .cache/benchmark-baseline
cargo +1.89.0 build --release --locked \
  --manifest-path .cache/benchmark-baseline/Cargo.toml
cp .cache/benchmark-baseline/target/release/oxidepath .cache/oxidepath-before
```

转发场景使用无认证混合端口及 `MATCH,DIRECT`，客户端走 SOCKS5。每项代理试验启动一个新进程，先采空闲数据，再预热并计时。JSON 保留试验顺序、各轮数据、中位数、最小值、最大值和四分位距（IQR），并记录环境、参数、归档校验和及二进制 SHA-256。直连值用于观察同机负载发生器和回显端的能力。兼容性 CI 继续运行差分和组件回放。

定长回显、建连、DNS 和资源指标参考了 [meow-rs README](https://github.com/meow-rs/meow-rs#benchmarks)和[短传输复测](https://github.com/meow-rs/meow-rs/blob/main/docs/benchmarks/tcp-throughput-746.md)。本仓库使用固定版 mihomo 和 Linux 回环，并同时保留持续下载、普通 DNS 及 UDP 转发测量。DNS 使用本仓库的 Python 客户端和八并发，与 meow-rs 的不同实现和六十四并发口径不能直接比较。

## 测量口径

| 指标 | 口径 |
| --- | --- |
| TCP 有效吞吐 | 并发 SOCKS5 CONNECT 下载的应用数据字节数除以实际计时，单位 Mbit/s。计时包含建连，报告提前断开的流。直连使用同一数据源和计时方式。 |
| TCP 延迟 | 吞吐测试结束后，单连接顺序发起 200 次 7 字节回显，记录 RTT 的 P50、P95、P99 和未完成次数。 |
| TCP 定长回显 | 单次 64 MiB、十次独立连接的 1 MiB 全双工回显，以及一条连接上的 10,000 次 4 KiB 顺序回显。吞吐按成功核对的回显字节数计算，SOCKS5 握手在吞吐计时之外。 |
| TCP 建连 | 从建立 TCP 连接到校验 1 字节回显。单客户端报告 P50、P95、P99，64 并发报告每秒成功建连数。超时、提前断开和错误回显计入失败数。 |
| TCP 活跃连接快照 | `tcp-active` 先建立并核对 `--active-connections` 条 TCP 隧道，默认 256 条。保持连接打开，每 100 毫秒通过同一条 HTTP 连接读取 `/connections`，核对返回的连接数。报告快照请求的 P50、P95、P99，以及采样时的代理进程 CPU 和内存。建立隧道的时间排除在快照计时之外。 |
| DNS | 向本机 DNS 监听器发 UDP A 查询，每个客户端交替查询预热域名和唯一域名，记录 QPS、延迟、失败和上游请求数。普通 DNS 使用本机应答服务，fake-IP 场景校验分配地址的网段。 |
| UDP 有效吞吐 | 单客户端按设置的包速率收发回显，从预热到计时保持同一 UDP 套接字及 SOCKS5 控制连接。按计时内收到且校验通过的应用载荷计入有效吞吐，去掉 SOCKS5 报头。 |
| UDP 延迟和丢包 | 结束后再接收 250 毫秒。记录迟到回复、已发送但截止时仍无有效回复的比例、发送错误、无效回复及发生器错过的发包计划。RTT 分位数包含迟到回复。 |
| 内存 | 每 100 毫秒读取代理进程的 `/proc/<pid>/smaps_rollup`，记录 RSS 和 PSS 的中位数及采样峰值，单位 KiB。短于采样周期的瞬时峰值需结合持续下载和并发建连场景观察。RSS 和 PSS 仅覆盖进程映射。 |
| CPU | 代理进程 `/proc/<pid>/stat` 中用户态与内核态时间的增量，报告平均占用核心数、每 GiB 有效载荷或每次成功操作的 CPU 开销。UDP 的 CPU 计时包含收发两向及 250 毫秒接收窗口。少于 20 个 CPU 记账周期时只保留原始值并标记 `cpu_quantized`，不计算单位工作量的 CPU 指标。每次试验同时记录可用 CPU 的整机忙碌比例，包括发生器、回显端和其他进程。 |
| 体积 | 实测二进制原始文件、`strip --strip-all` 后的副本及对该副本统一执行 gzip 9 后的字节数。 |

吞吐发生器与回显端也占用同一主机的 CPU，UDP 高负载下用实际发包量和 `missed_schedule` 判断发生器是否跟上目标速率。多轮区间用于识别此环境下的波动。真实网络、加密出站和不同客户端规模需要单独测量。

## 实验记录

下表按开始时间排列。每份 JSON 的 `runs` 按执行顺序保留每轮每项试验，`summary` 汇总各指标的中位数和区间。对照版本、二进制哈希、运行环境和测试参数均保存在各批 JSON 中。

| 批次（UTC） | 方案与负载 | 结果摘要 |
| --- | --- | --- |
| [13:52 扩展基线](../benchmarks/results/2026-12-01-linux-aarch64-meow-baseline.json) | 使用提交 `758baca` 的发布构建，加入定长回显、建连、普通 DNS 和资源指标。覆盖 TCP、普通 DNS 和两档 UDP。3 轮、持续负载 2 秒、预热 0.5 秒，共 81 次试验。 | 四流下载为 10.37 对 11.90 Gbit/s，CPU 秒/GiB 为 0.916 对 0.176（Oxidepath / mihomo）。优先验证长流的 CPU 开销。 |
| [13:58 转发原型](../benchmarks/results/2026-12-01-linux-aarch64-relay-interim.json) | 用启用 Linux 管道转发的中间构建，与原始发布构建和 mihomo 交错对比。覆盖四流下载、三种回显和 fake-IP DNS。3 轮、持续负载 3 秒、预热 0.5 秒，共 57 次试验。 | 四流 CPU 秒/GiB 为 0.852 → 0.164，mihomo 为 0.179。64 MiB 回显为 2.04 → 4.89 Gbit/s，mihomo 为 3.94。中间构建的源码快照未归档，JSON 记录了该构建的 SHA-256。 |
| [14:05 完整对照](../benchmarks/results/2026-12-01-linux-aarch64-relay.json) | 最终转发实现，启用 `TCP_NODELAY`、thin LTO 和符号剥离。与原始发布构建和 mihomo 交错测量全部场景。3 轮、持续负载 3 秒、预热 0.5 秒，共 117 次试验。 | 四流 CPU 秒/GiB 为 0.751 → 0.165，mihomo 为 0.178。四流吞吐仍低于 mihomo，64 MiB 回显超过 mihomo。CPU、内存、体积和各场景结果见下表和原始数据。 |
| [14:28 短连接复测](../benchmarks/results/2026-12-01-linux-aarch64-short.json) | 沿用完整对照的三个二进制，集中测量 4 KiB 回显、单客户端建连和 64 并发建连。6 轮、持续负载 1.5 秒、预热 0.25 秒，共 72 次试验。 | 64 并发建连为 718 → 956 次/秒，mihomo 为 685。4 KiB 和并发建连的区间均重叠，单客户端建连 P99 仍高于 mihomo。 |
| [15:13 合并后基线](../benchmarks/results/2026-12-01-linux-aarch64-next-main.json) | 使用 `ea24479` 的发布构建，比较单客户端和 64 并发建连。4 轮、计时 2 秒、预热 0.5 秒，共 24 次试验。 | 并发建连 CPU 为 433 对 702 微秒/次，单客户端 P99 为 2.57 对 1.29 毫秒（Oxidepath / mihomo）。 |
| [原型对照首次尝试](../benchmarks/results/2026-12-01-linux-aarch64-next-aborted.md) | 延迟生成连接元数据。两个建连场景均跑完 6 轮，首次测试活跃连接时回显失败。 | 下次运行前调整了基准报告，试验中断时也写出已完成轮次和出错位置。该批仅有终端已打印的建连速率。 |
| [16 连接试跑](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-16.json)及 [256 连接试跑](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-256.json) | 分别建立 16 和 256 条连接，读取控制器快照。两批各 1 轮、计时 0.2 秒、预热 0.2 秒。 | 三个二进制都返回了预期连接数，随后使用 256 条连接复测。 |
| [15:22 延迟生成元数据](../benchmarks/results/2026-12-01-linux-aarch64-next-metadata.json) | 注册时仅保存结构化元数据，查询时再构造 JSON。单客户端、64 并发和 256 条活跃连接，6 轮、计时 2 秒、预热 0.5 秒，共 66 次试验。[原型补丁](../benchmarks/results/2026-12-01-next-lazy-metadata.patch) | 并发建连 CPU 为 430 → 404 微秒/次，活跃连接峰值 RSS 为 19.52 → 18.34 MiB，快照 P99 为 5.74 → 5.86 毫秒。 |
| [15:31 四台 runner 首跑，优化对照无效](../benchmarks/results/actions-46679714437/) | 两台 x86-64、两台 AArch64，各 6 轮，测量 TCP、UDP、DNS、连接快照和体积。每台运行 252 次试验。 | 所有机器的候选与基线 SHA-256 相同。两个源码树共用 Cargo 构建目录，复用了基线二进制。原始报告留档用于诊断。修复后两个构建目录独立，且同一二进制会在测量前报错。 |
| [15:49 四台 runner 独立构建，部分中断](../benchmarks/results/actions-46682886184/) | 候选 `2e784db`，基线 `ea24479`。相同四机矩阵和 6 轮参数。单独构建并验证两个二进制 SHA-256 不同。 | 两台各完成 252 次测量，另两台各完成 192 次。中断均在 mihomo 建立持有连接时发生。已完成的 256 连接快照 P99 为 1.35 / 1.20 毫秒，原版为 2.84 / 2.23 毫秒（x86-64 / ARM64）。x86-64 第一台的原版并发建连同时记录了 67 次失败。 |
| [16:04 缓存连接快照字段](../benchmarks/results/actions-46686419873/) | 候选 `753f83f`，基线 `ea24479`。静态元数据和启动时间仅在第一次查询时序列化，UUID 单次分配。持有连接客户端绑定 `127.0.0.2`，快照移到场景末尾。 | 四台各完成 252 次测量。快照 P99 相对原版下降 61% / 64%。单客户端建连 CPU 下降 64% / 60%，4 KiB 顺序回显吞吐低 18% / 5%（x86-64 / ARM64）。 |
| [16:13 精简流量计量](../benchmarks/results/actions-46688199732/) | 候选 `2fdbf87`，继续使用 `ea24479` 和原版 `v1.19.34`。每秒速率改用累计量差值，每次转发少一次全局原子累加。参数与快照缓存轮相同，四台复用 Cargo 缓存。 | 四台各完成 252 次测量。并发建连全部成功，成功建连速率比原版高 17% / 15%，单位 CPU 开销低 54% / 44%（x86-64 / ARM64）。 |

每批四机对照的子目录保留原始 `benchmark.json`、源码提交 `build.json` 和各项非零错误计数 `audit.json`。对应的 `tcp.png`、`dns-udp.png`、`cpu.png` 和 `memory-size.png` 标明三种二进制、各项优劣方向、纳入该项的 runner 台数和全轮次范围。也可使用 Matplotlib 和支持简体中文的字体复绘并输出审计计数。

```sh
python3 benchmarks/plot.py benchmarks/results/actions-46682886184 \
  --font /usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc
```

## 2026 年 12 月 1 日连接元数据优化

使用提交 `ea24479` 的发布构建作为本轮基线。可按前文命令解包该提交并构建旧版。原型补丁针对该提交，应用后构建即可复跑原型。两种方案都在控制器请求时生成快照，直接序列化方案进一步省去中间 JSON 树。快照读出活跃连接引用后释放注册表锁，再序列化连接。

```sh
GOMAXPROCS=4 TOKIO_WORKER_THREADS=4 python3 benchmarks/bench.py \
  --baseline .cache/oxidepath-before \
  --rounds 6 --seconds 2 --warmup 0.5 \
  --scenario tcp-connect --scenario tcp-connection-rate --scenario tcp-active
```

本机原型对照的直连速率在单客户端场景为 450–2,418 次/秒，64 并发场景为 482–1,980 次/秒。性能工作流为 x86-64 和 AArch64 各安排两台 runner，每台独立交错测量固定版 mihomo、`ea24479` 和候选版。两台同架构 runner 共用 Cargo 缓存，由第一台写入。产物保留各轮 JSON 及构建提交。[工作流配置](../.github/workflows/performance.yml)

### 四机复测

每台运行 6 轮，持续场景计时 2 秒、预热 0.5 秒。四流下载和 DNS 分别使用 4 和 8 个客户端，UDP 目标每秒 1 万及 4 万包，载荷 1,200 字节。同架构数据取两个 runner 各自中位数的中位数。[原始数据](../benchmarks/results/actions-46686419873/) · [TCP](../benchmarks/results/actions-46686419873/tcp.png) · [DNS 与 UDP](../benchmarks/results/actions-46686419873/dns-udp.png) · [CPU](../benchmarks/results/actions-46686419873/cpu.png) · [内存及体积](../benchmarks/results/actions-46686419873/memory-size.png)

| 指标 | x86-64 原版 / main / 当前 | ARM64 原版 / main / 当前 |
| --- | ---: | ---: |
| 256 连接快照 P99（毫秒）↓ | 2.53 / 3.40 / 0.98 | 2.55 / 3.31 / 0.91 |
| 256 连接快照峰值 PSS（MiB）↓ | 51.02 / 18.74 / 15.46 | 49.58 / 18.05 / 14.55 |
| 四流下载有效吞吐（Gbit/s）↑ | 62.68 / 62.95 / 62.84 | 44.30 / 48.14 / 48.28 |
| 四流下载 CPU（秒/GiB）↓ | 0.0894 / 0.0812 / 0.0819 | 0.1471 / 0.1202 / 0.1182 |
| 4 KiB 顺序回显（Mbit/s）↑ | 785 / 703 / 647 | 468 / 442 / 445 |
| TCP 空闲 RSS（MiB）↓ | 38.74 / 8.72 / 8.73 | 38.41 / 7.41 / 7.21 |
| 剥离后二进制（MiB）↓ | 59.08 / 14.47 / 14.49 | 54.63 / 12.39 / 12.39 |
| 剥离后 gzip（MiB）↓ | 21.52 / 5.63 / 5.64 | 19.59 / 5.21 / 5.22 |

四台均完成快照和 DNS。单客户端建连和持续下载无失败。原版的 64 并发建连在两台分别失败 169 和 66 次，计算速率时只计成功连接。ARM64 的 4 万包档实际发流为原版 314、当前版 347 Mbit/s，且两者丢包率中位数分别为 0.16% 和 5.20%。实际负载不同，该档用于观察饱和表现。[计数核对](../benchmarks/results/actions-46686419873/audit.json)

## 2026 年 12 月 1 日流量计量优化

上传和下载各保留一个全局累计计数器和每条连接的计数器。速率任务每秒采样全局累计量，按同方向相邻两次采样的差值更新 `/traffic`。本地回环确认首个窗口报告实际转发量，停止传输后速率归零且累计量保留。x86-64 与 ARM64 的兼容性 CI 均通过 478 项差分、双向 HTTP CONNECT 互操作和 229 项组件回放。

候选包含本节与前一节的两轮优化。两批对照使用相同参数与基线二进制，x86-64 第二批包含两种 CPU 型号。每批的候选与基线在同一台 runner 上测量。以下数字是每个架构两台 runner 中位数的中位数。[原始数据](../benchmarks/results/actions-46688199732/) · [TCP](../benchmarks/results/actions-46688199732/tcp.png) · [DNS 与 UDP](../benchmarks/results/actions-46688199732/dns-udp.png) · [CPU](../benchmarks/results/actions-46688199732/cpu.png) · [内存及体积](../benchmarks/results/actions-46688199732/memory-size.png)

| 指标 | x86-64 原版 / main / 当前 | ARM64 原版 / main / 当前 |
| --- | ---: | ---: |
| 四流下载有效吞吐（Gbit/s）↑ | 59.64 / 60.00 / 59.75 | 44.11 / 47.36 / 47.22 |
| 四流下载平均 CPU（核心）↓ | 0.743 / 0.666 / 0.673 | 0.761 / 0.656 / 0.655 |
| 四流下载 CPU（秒/GiB）↓ | 0.1095 / 0.0986 / 0.0993 | 0.1487 / 0.1198 / 0.1198 |
| 64 并发建连（次/秒）↑ | 1,991 / 2,285 / 2,320 | 1,348 / 1,534 / 1,555 |
| 64 并发建连（CPU 微秒/次）↓ | 396 / 205 / 183 | 602 / 356 / 336 |
| 256 连接快照 P99（毫秒）↓ | 2.77 / 3.55 / 0.97 | 2.48 / 3.27 / 0.90 |
| 4 KiB 顺序回显（Mbit/s）↑ | 629 / 559 / 533 | 488 / 450 / 446 |
| TCP 空闲 RSS（MiB）↓ | 39.30 / 8.75 / 8.76 | 38.31 / 7.41 / 7.21 |
| 剥离后二进制（MiB）↓ | 59.08 / 14.47 / 14.49 | 54.63 / 12.39 / 12.39 |
| 剥离后 gzip（MiB）↓ | 21.52 / 5.63 / 5.64 | 19.59 / 5.21 / 5.22 |

两个架构的 4 KiB 吞吐仍低于原版，差距分别为 15.4% 和 8.6%。每秒 1 万包的 UDP 有效吞吐均约为 96 Mbit/s，候选进程平均 CPU 低约 51%。每秒 4 万包档的发生器有漏发，候选实际发流比原版多 4.1% 和 8.2%。该档候选丢包率为 11.92% 和 5.55%，原版为 2.47% 和 0.56%。本批的建连、TCP 流及延迟测试无失败，DNS 无错误或超时，UDP 无发送错误或无效回复。[计数核对](../benchmarks/results/actions-46688199732/audit.json)

## meow-rs README 公开实测

上游的发布数据取自 Apple M4 Pro（arm64）、macOS 27.0.1，版本为 meow-rs `v0.21.2`（`095912e7`）及原版 mihomo `v1.19.31`。该表是三次成功运行的中位数。TCP 使用 SOCKS5 回环直连，建连吞吐使用 64 并发、10 秒，DNS 使用 fake-IP 配置，QPS 场景缓存命中率为 50%。下表沿用上游单位。CPU 与 gzip 数据见本仓库的四机实测部分。[上游 README](https://github.com/meow-rs/meow-rs#benchmarks) · [发布值 JSON](../benchmarks/results/meow-rs-readme.json)

| 指标 | 原版 mihomo v1.19.31 | meow-rs v0.21.2 |
| --- | ---: | ---: |
| 剥离后二进制（MB）↓ | 54.0 | 7.8 |
| 空闲 RSS（MB）↓ | 31.3 | 9.7 |
| 负载峰值 RSS（MB）↓ | 42.4 | 12.2 |
| 64 MiB 回显（Gbit/s）↑ | 14.40 | 14.91 |
| 1 MiB × 10 回显（Gbit/s）↑ | 17.19 | 16.76 |
| 4 KiB × 10,000 顺序回显（Gbit/s）↑ | 1.25 | 1.24 |
| 单客户端建连及回显 P50（微秒）↓ | 217 | 199 |
| 单客户端建连及回显 P95（微秒）↓ | 323 | 250 |
| 单客户端建连及回显 P99（微秒）↓ | 415 | 293 |
| 64 并发建连（次/秒）↑ | 588 | 724 |
| DNS（次/秒）↑ | 21,491 | 30,795 |
| DNS P99（微秒）↓ | 89 | 60 |

归一化图将 Linux x86-64、Linux ARM64 和上游 macOS 分组，每组把本环境的原版 mihomo 设为 100。各组使用自己的测量程序、系统和基准版本。图选取两边都有的 TCP 负载、空闲 RSS 和剥离后二进制指标。DNS 与负载峰值 RSS 保留各自的绝对值和测量口径。[归一化对照图](../benchmarks/results/actions-46688199732/meow-reference.png)

上游另有一轮修复压测端 `TCP_NODELAY` 后的 TCP 复测。该批在 Apple M4、macOS 27.0 上比较 meow-rs `0.22.0`（`3c27aca`）与原版 `v1.19.31`，共三批，每批 60 轮。4 KiB、1 MiB 和 64 MiB 的 meow-rs 中位数分别为 0.782、11.451、14.033 Gbit/s，原版分别为 0.671、11.361、15.778 Gbit/s。[上游复测与逐轮数据](https://github.com/meow-rs/meow-rs/blob/main/docs/benchmarks/tcp-throughput-746.md)

```sh
python3 benchmarks/plot.py benchmarks/results/actions-46688199732 \
  --meow-reference benchmarks/results/meow-rs-readme.json
```

## 2026 年 12 月 1 日转发优化

在同一 4 核 Arm Neoverse-N1 主机上，对优化前、优化后和固定版 mihomo 交错运行。三个代理使用 4 个运行时 worker，建连使用 64 并发，DNS 使用 8 并发。复跑完整对照时，在上方命令中加上 `--baseline .cache/oxidepath-before`，并设置 `--seconds 3 --warmup 0.5`。该机器测试开始时 1 分钟平均负载为 4.70，试验时还存在其他负载，以下区间和整机忙碌比例均应结合原始数据判断。[完整原始数据](../benchmarks/results/2026-12-01-linux-aarch64-relay.json)

| 指标（三轮中位数） | mihomo | 优化前 | 优化后 |
| --- | ---: | ---: | ---: |
| 四流持续下载（Gbit/s） | 22.43 | 15.70 | 17.01 |
| 四流持续下载平均 CPU 核心数 | 0.466 | 1.461 | 0.326 |
| 四流持续下载用户态 / 内核态 CPU 秒 | 0.11 / 1.29 | 0.34 / 4.05 | 0.04 / 0.96 |
| 四流持续下载 CPU 秒/GiB | 0.178 | 0.751 | 0.165 |
| 64 MiB 回显（Gbit/s） | 9.64 | 3.35 | 10.64 |
| 1 MiB 回显（Gbit/s） | 3.94 | 0.30 | 6.05 |
| 4 KiB 回显（Mbit/s） | 330.8 | 375.7 | 263.2 |
| 单客户端建连及回显 P99（毫秒） | 1.03 | 3.88 | 3.95 |
| 64 并发建连（次/秒） | 911 | 750 | 748 |
| 普通 DNS（次/秒） | 8,474 | 9,981 | 11,292 |
| fake-IP DNS（次/秒） | 13,036 | 15,240 | 15,179 |
| TCP 空闲 RSS / PSS（MiB） | 36.77 / 36.77 | 6.94 / 5.43 | 6.91 / 5.40 |
| TCP 负载峰值 RSS / PSS（MiB） | 37.49 / 37.48 | 7.32 / 5.80 | 7.40 / 5.89 |
| 剥离后二进制 / gzip（MiB） | 54.63 / 19.59 | 11.64 / 4.92 | 11.95 / 5.03 |

四流下载的 CPU 开销相对旧版下降约 78%，与 mihomo 接近；绝对吞吐中位数低于 mihomo。64 MiB 回显在三轮中分别为 10.52、10.92、10.64 Gbit/s，旧版为 3.28、3.35、3.63 Gbit/s。1 MiB、4 KiB、建连和 DNS 的各轮波动较大：例如优化后 4 KiB 为 258–390 Mbit/s，mihomo 为 264–384 Mbit/s，不能据此断言稳定差距。UDP 4 万包档三方发包量不同且均存在丢包，该档不用于宣称代理吞吐领先。

优化在 Linux 明文 TCP 使用内核管道转发长流，并保留缓冲路径、半关闭和连接计量。TLS、其他平台及不能使用内核转发的路径仍使用常规转发。每个进入快速路径的方向独立创建管道，请求的容量上限为 1 MiB。管道和套接字的内核内存不计入进程 RSS/PSS。新发布构建启用 thin LTO 并剥离符号，原始构建产物由 15.67 MiB 降为 11.95 MiB。统一剥离符号后，优化版比旧版大约 0.31 MiB，gzip 后大约 0.11 MiB。

### 短连接复测

单独选择 `--scenario tcp-4k --scenario tcp-connect --scenario tcp-connection-rate`，使用 `--rounds 6 --seconds 1.5 --warmup 0.25`。覆盖三种代理二进制的六种运行顺序，计时内所有建连和回显成功。4 KiB 和 64 并发建连的中位数在本次测试高于 mihomo，三轮对照中低于 mihomo。两批的区间都重叠。单客户端建连尾延迟中位数在两批均高于 mihomo。[六轮原始数据](../benchmarks/results/2026-12-01-linux-aarch64-short.json)

| 指标（中位数及六轮范围） | mihomo | 优化前 | 优化后 |
| --- | ---: | ---: | ---: |
| 4 KiB 回显（Mbit/s） | 284（18–409） | 301（28–392） | 316（35–401） |
| 64 并发建连（次/秒） | 685（503–966） | 718（573–985） | 956（510–1,119） |
| 64 并发建连（CPU 微秒/次） | 702（666–774） | 455（415–474） | 426（405–433） |
| 单客户端建连及回显 P99（毫秒） | 2.26（1.30–8.08） | 3.09（0.91–6.80） | 4.35（1.04–7.11） |

## 2026 年 12 月 1 日早期对比

本次在 4 核 Arm Neoverse-N1 主机上运行，内核 `7.0.0-1017-oracle`，Python `3.12.3`。Oxidepath `0.1.0-alpha.2` 使用 Rust `1.89.0` 优化构建，mihomo 使用 `v1.19.34` 官方 Linux AArch64 二进制。两个运行时各配置 4 个 worker；选择 TCP 和两档 UDP，每项负载预热 1 秒、计时 5 秒，跑 5 轮，共 45 次试验。[原始 JSON](../benchmarks/results/2026-12-01-linux-aarch64.json)

| 指标（五轮中位数） | mihomo | Oxidepath |
| --- | ---: | ---: |
| TCP 空闲 RSS / PSS（MiB） | 37.1 / 37.1 | 7.5 / 6.0 |
| TCP 负载采样峰值 RSS / PSS（MiB） | 37.8 / 37.7 | 7.8 / 6.3 |
| TCP 4 流有效吞吐（Gbit/s） | 22.61（19.50–23.66） | 22.29（19.46–23.14） |
| TCP CPU 秒/GiB | 0.178 | 0.735 |
| TCP 回显 P95（毫秒） | 0.103 | 0.107 |
| UDP 1 万包/秒有效吞吐（Mbit/s） | 95.88（95.56–96.00） | 95.79（94.79–95.95） |
| UDP 1 万包/秒负载采样峰值 RSS（MiB） | 47.1 | 7.4 |
| UDP 1 万包/秒平均占用核心数 | 0.894 | 0.447 |
| UDP 1 万包/秒回显 P95（毫秒） | 0.882（0.239–1.843） | 0.295（0.239–2.563） |
| UDP 4 万包/秒有效吞吐（Mbit/s） | 214.30（210.65–223.83） | 235.79（227.89–238.10） |
| UDP 4 万包/秒丢包率 | 26.21% | 30.27% |

- TCP 空闲 RSS 下降 **79.8%**。吞吐中位数低 **1.4%** 且区间重叠，Oxidepath 转发同等数据使用约 **4.1 倍**的代理进程 CPU 时间。两者的 TCP 流和回显请求均无失败。
- UDP 每秒 1 万包时，两者均达到约 96 Mbit/s，五轮丢包率中位数分别为 0.014% 和 0%。Oxidepath 平均占用核心数低 **50.0%**。两者的回显 P95 均随试验轮次波动。
- UDP 每秒 4 万包档的目标发送量为 384 Mbit/s。直连、mihomo 和 Oxidepath 的实际发送量中位数分别为 304、295 和 336 Mbit/s，直连有效吞吐中位数为 266 Mbit/s。各组实际负载有差异，这一档用于观察发生器与转发路径共同过载时的表现。所有 UDP 试验均无发送错误或无效回复。
