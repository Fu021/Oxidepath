# alpha.14 与 mihomo v1.19.36 的同机对照

2026-12-31 在一台四核 ARM64 主机上运行，Linux 7.0.0-1021-oracle。各项测量独占构建队列。主机上保留常驻实机探针，回环测试前段也有少量本地兼容性检查。短流结果可能受调度影响。

| 数据名称 | 版本来源 | 可执行文件 SHA-256 |
| --- | --- | --- |
| mihomo | [官方 v1.19.36](../../../compat/reference.json) | `12cbf5bb870769a50ca876c75220569ccb415e2aac1c2a0c23c289a1a5c778f5` |
| meow | [meow-rs v0.33.1](../../meow-lock.json) | `00d5e5221d4de6a603aeb3a2f4dff85833bf5a8d655152f8c773e0d36745ec75` |
| alpha14 | [Oxidepath v0.1.0-alpha.14](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14) Linux glibc ARM64 包，提交 `c72108f` | `47ea7c4ed248cbfb3fd03df1a6b0ec5e7dd19c5a8bbe781ee53e0908d1895118` |

这里测的是已发布的优化包。本次对齐 v1.19.36 的源码改动还未包含在该包中。

## 常用协议

[原始记录](transports.jsonl)包含 12 种协议、客户端和服务端、上传和下载共 48 项，每项每个程序轮换 3 轮。对端统一使用官方 v1.19.36，每个方向传 256 MiB。各项先取三轮中位数，再对相同方向的比值求几何平均。下表均为 Oxidepath 除以比较对象。历史 1 GiB 数据仅供参考，不能据此判定版本间的性能变化。

| 比较对象 | 共同完成 | 吞吐 | 每 GiB CPU 时间 | 采样峰值 RSS | 吞吐至少达到对方 90% |
| --- | ---: | ---: | ---: | ---: | ---: |
| mihomo | 48 | 110.14% | 85.20% | 54.03% | 47 |
| meow-rs | 26 | 102.00% | 85.69% | 128.93% | 21 |

meow-rs 有 11 种协议和角色组合未能按本次配置启动或连通。记录保留了 33 次失败，仅将本机路径改成仓库相对路径。缺失的 22 个方向未参与比值计算。相对 mihomo，48 项中有 17 项吞吐较低，48 项采样峰值 RSS 均较低。

| 需要关注的方向 | 吞吐 Gbit/s，Oxidepath / mihomo | CPU 秒/GiB，Oxidepath / mihomo |
| --- | ---: | ---: |
| TUIC 服务端上传 | 1.39 / 1.57 | 4.32 / 7.08 |
| VMess WebSocket 服务端下载 | 2.81 / 3.12 | 1.88 / 1.60 |
| VLESS XHTTP 客户端上传 | 0.23 / 0.24 | 4.64 / 2.96 |

TUIC 服务端上传的 3 轮吞吐分别为 1.39、1.67、1.32 Gbit/s，对照为 1.57、1.63、1.25 Gbit/s。样本范围重叠，需延长测量再判断。XHTTP 的默认 `packet-up` 受[发包间隔](../../../docs/benchmark.md#分开测量-xhttp-的上传模式)限制。两者的吞吐接近，但 Oxidepath 多用 56.8% 的 CPU 时间。优化时应保留默认发送间隔。

## 完整配置

[原始记录](memory-full.json)包含 300 个代理节点、14 万条本地规则、GeoSite 和 fake-IP DNS。1,000 条连接各下载 2,000,000 字节，断开后等待 28 秒，再执行 10 次配置重载。对 meow-rs 解除了默认的连接数上限。3 轮轮换均无重试或失败。下表为各阶段进程 RSS 中位数，单位 MiB。

| 阶段 | Oxidepath | mihomo | meow-rs |
| --- | ---: | ---: | ---: |
| 空闲 | 29.9 | 84.6 | 52.4 |
| 建立连接 | 37.3 | 100.0 | 62.2 |
| 下载期间采样峰值 | 37.3 | 100.2 | 176.8 |
| 下载结束，保持连接 | 37.3 | 100.2 | 175.8 |
| 断开 28 秒后 | 32.1 | 100.7 | 37.5 |
| 重载 1 次后 | 37.8 | 92.6 | 78.7 |
| 重载 10 次后 | 39.3 | 86.9 | 86.1 |

Oxidepath 在第 10 次重载后比初始空闲高 9.4 MiB。区分缓存、分配器保留和持续增长还需要更多次重载及更长的静置观察。

## Linux TUN

[原始记录](memory-tun.json)在独立网络命名空间中运行，300 条并发连接各下载 20,000 字节再下载 1,000,000 字节，每种配置测一次。各单元格依次为空闲、大文件下载期间的采样峰值和断开 28 秒后的 RSS，单位 MiB。

| 配置 | Oxidepath | mihomo | meow-rs |
| --- | ---: | ---: | ---: |
| system | 16.9 / 54.1 / 21.2 | 40.2 / 49.0 / 49.1 | 15.3 / 56.8 / 16.4 |
| gvisor | 16.9 / 54.4 / 21.4 | 41.1 / 74.8 / 74.9 | 15.2 / 52.6 / 18.1 |

Oxidepath 的两种配置使用同一 Rust 用户态栈。mihomo 的 system 使用内核套接字，内核缓冲区不计入进程 RSS。本轮 Oxidepath 的 system 峰值高 5.1 MiB，gvisor 峰值低 20.4 MiB。比较进程占用时需要保留栈类型，不能据此推断整机总内存。

## 隧道内 TCP

[50 毫秒、无丢包](tunnel.jsonl)每个方向传 8 秒，[170 毫秒、每向丢包 0.5%](tunnel-loss.jsonl)每个方向传 20 秒。使用网络命名空间和本地对端，Tailscale 记录的路径均为直连。该脚本只对照 Oxidepath 与 mihomo。每个组合的三轮都成功，取中位数。下表各列依次为下载 Mbit/s、上传 Mbit/s 和进程峰值 RSS MiB。

| 隧道 | 往返时延 | 每向丢包 | Oxidepath | mihomo |
| --- | ---: | ---: | ---: | ---: |
| Tailscale | 50 ms | 0% | 300.6 / 344.0 / 40.1 | 504.5 / 502.2 / 409.2 |
| ZeroTier | 50 ms | 0% | 405.7 / 244.0 / 48.4 | 402.4 / 501.1 / 90.1 |
| Tailscale | 170 ms | 0.5% | 11.2 / 1.6 / 28.8 | 13.3 / 6.2 / 124.9 |
| ZeroTier | 170 ms | 0.5% | 173.2 / 1.9 / 49.1 | 82.6 / 1.9 / 67.8 |

50 毫秒下 ZeroTier 上传三轮均为 243.75 至 244.50 Mbit/s，低于对照的 457.80 至 512.38 Mbit/s。丢包时 Tailscale 上传中位数为 1.57 对 6.22 Mbit/s，三轮范围也没有重叠。两项值得优先分析。Tailscale 弱网下载波动较大，Oxidepath 为 3.06 至 15.87 Mbit/s，mihomo 为 4.35 至 20.00 Mbit/s。

## 复跑

在仓库根目录运行，先设置 `OX`、`MEOW`、`MIHOMO` 为上表三个可执行文件的路径，`REF` 为官方 ARM64 压缩包路径，`GEOSITE` 为与 [memory-full.json](memory-full.json) 中摘要相同的 GeoSite 文件路径。各命令依次独占运行，服务器上按仓库约定使用构建队列。隧道测试的对端准备工作见[性能基准](../../../docs/benchmark.md#隧道内-tcp)。

```sh
mkdir -p tmp/ref36-rerun
export TMPDIR="$PWD/tmp/ref36-rerun"
queue="$HOME/.local/bin/build-queue"
"$queue" --exclusive python3 -B benchmarks/bench_transports.py --mib 256 --rounds 3 \
    --reference-archive "$REF" meow="$MEOW" alpha14="$OX" > "$TMPDIR/transports.jsonl"
"$queue" --exclusive python3 -B benchmarks/bench_memory.py --suite full --meow "$MEOW" \
    --geosite "$GEOSITE" --reference-archive "$REF" alpha14="$OX" > "$TMPDIR/memory-full.json"
"$queue" --exclusive python3 -B benchmarks/bench_memory_tun.py --meow "$MEOW" \
    --reference-archive "$REF" alpha14="$OX" > "$TMPDIR/memory-tun.json"
"$queue" --exclusive python3 -B benchmarks/bench_tunnel.py mihomo="$MIHOMO" alpha14="$OX" \
    --links 50:0 --rounds 3 --seconds 8 > "$TMPDIR/tunnel.jsonl"
"$queue" --exclusive python3 -B benchmarks/bench_tunnel.py mihomo="$MIHOMO" alpha14="$OX" \
    --links 170:0.5 --rounds 3 --seconds 20 > "$TMPDIR/tunnel-loss.jsonl"
```

复算已归档的吞吐对照和隧道结果。

```sh
dir=benchmarks/results/2026-12-31-linux-aarch64-mihomo-1.19.36
python3 -B benchmarks/bench_transports.py --summarize "$dir/transports.jsonl" \
    --require-complete mihomo,alpha14 --relative-to mihomo --rounds 3
python3 -B benchmarks/bench_transports.py --summarize "$dir/transports.jsonl" --relative-to meow
python3 -B benchmarks/bench_tunnel.py --summarize "$dir/tunnel.jsonl"
python3 -B benchmarks/bench_tunnel.py --summarize "$dir/tunnel-loss.jsonl"
```
