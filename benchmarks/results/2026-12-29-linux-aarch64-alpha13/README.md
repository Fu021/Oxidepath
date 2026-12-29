# alpha.13 的性能对照

2026-12-29 在同一台四核 ARM64 Linux 主机上测量。吞吐测量在服务器队列中独占运行，负载与复跑方法见[性能基准](../../../docs/benchmark.md)。

| 记录中的名称 | 程序 |
| --- | --- |
| `mihomo` | [固定版](../../../compat/reference.json) v1.19.35 |
| `meow` | [锁定版 meow-rs](../../meow-lock.json) v0.33.1 |
| `alpha12` | [alpha.12](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.12) 发行包中的程序 |
| `candidate` | [`0a6e499`](https://github.com/Fu021/Oxidepath/commit/0a6e499900f7db65122c58385505c62f59aab4de) 的[打包工作流](https://github.com/Fu021/Oxidepath/actions/runs/52459420394)产物，自报 alpha.12 |

发布版与 `candidate` 的程序源码相同，只改了版本号。

## 隧道内 TCP

[`tunnel.jsonl`](tunnel.jsonl) 每个方向传 8 秒，[`tunnel-loss.jsonl`](tunnel-loss.jsonl) 传 20 秒，各三轮并轮换程序顺序。结果和说明见[性能基准](../../../docs/benchmark.md#隧道内-tcp)。`path` 为官方对端报告的路径，alpha.12 只能走中继。alpha.12 在有丢包的两组中六次全部超时，保留在记录里。

```sh
python3 -B benchmarks/bench_tunnel.py --summarize benchmarks/results/2026-12-29-linux-aarch64-alpha13/tunnel.jsonl
```

## 常用协议回归

[`transports.jsonl`](transports.jsonl) 是 12 种协议共 48 项的单轮测量，每个方向传 1 GiB，用来检查有没有回退。单项数值会随轮次波动，不用于比较单个协议。

| 比较对象 | 共同完成 | 吞吐 | 每 GiB 的 CPU 时间 | 峰值 RSS | 关闭 3 秒后 RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| mihomo | 48 | 111.65% | 83.46% | 52.74% | 51.97% |
| alpha.12 | 48 | 100.34% | 99.63% | 99.60% | 100.32% |

## 内存

[`memory-full.json`](memory-full.json) 是完整配置的四轮轮换，下表取中位数，单位 MiB。

| 阶段 | mihomo | meow-rs | alpha.12 | 候选 |
| --- | ---: | ---: | ---: | ---: |
| 空闲 | 80.9 | 48.9 | 29.7 | 29.3 |
| 1,000 条连接下载期间的采样峰值 | 97.4 | 177.2 | 36.8 | 36.7 |
| 断开 28 秒后 | 97.8 | 39.1 | 31.6 | 31.4 |
| 重载 10 次后 | 83.0 | 88.3 | 38.7 | 38.7 |

[`memory-tun.json`](memory-tun.json) 是 TUN 入站的单次测量，300 条连接，单位 MiB。`system` 一档中 mihomo 使用内核套接字，缓冲不计入进程内存。

| 协议栈与阶段 | mihomo | meow-rs | alpha.12 | 候选 |
| --- | ---: | ---: | ---: | ---: |
| system，空闲 | 37.3 | 15.5 | 16.8 | 17.0 |
| system，下载后 | 46.3 | 58.7 | 52.7 | 54.7 |
| system，断开后 | 46.4 | 16.8 | 20.5 | 21.2 |
| gvisor，空闲 | 38.5 | 15.6 | 16.8 | 17.1 |
| gvisor，下载后 | 70.0 | 49.5 | 54.5 | 54.2 |
| gvisor，断开后 | 70.2 | 18.4 | 20.7 | 21.0 |
