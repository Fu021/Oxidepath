# AnyTLS 首次 TLS 写入前的随机数开销

本机 ARM64 用 `aws-lc-sys 0.47.0` 的已有调试静态库链接 [C 探针](probe.c)。每个进程显式执行库初始化，再连续生成三次各 32 字节随机数。探针通过链接器记录 JitterEntropy 初始化与采种的时间，继续调用原来的实现。六个独立进程，统计线程 CPU 和单调时钟经过时间，单位毫秒。

| 阶段，越低越好 ↓ | 经过时间中位数 | 线程 CPU 中位数 |
| --- | ---: | ---: |
| 首次 `RAND_bytes` | 56.646 | 55.882 |
| 其中，初始化抖动熵收集器 | 27.592 | 27.440 |
| 其中，提取首次种子 | 28.172 | 28.146 |
| 后两次 `RAND_bytes`，共 12 个样本 | 0.0007 | 0.0011 |

另用已有 Oxidepath 调试构建跑了两轮三会话回环跟踪，把 `getrandom`、`futex` 和内存相关调用加进追踪范围。两轮首次 TLS 写入前分别耗时 123.50 和 65.63 ms。首次 `getrandom` 调用本身各不超过 0.019 ms，大段耗时发生在它之前。独立探针复现了同数量级的首次随机数 CPU 开销，并定位到两段抖动熵工作。该本机证据适合定位原因，四机发布构建的量级见[同进程对照](../actions-47007261579/)。

复跑用与应用构建相同的 `libaws_lc_0_47_0_crypto.a`。本次静态库 SHA-256 为 `f085913d481cec156dbb4ba8d2b5b726842835bea7e37d8a3f656f62e2246f00`。

```sh
cc -O2 -Wall -Wextra -Werror benchmarks/results/anytls-rng-cold-start/probe.c \
  /path/to/libaws_lc_0_47_0_crypto.a \
  -Wl,--wrap=aws_lc_0_47_0_jent_entropy_collector_alloc \
  -Wl,--wrap=aws_lc_0_47_0_jent_read_entropy -pthread -o /tmp/oxidepath-rng-probe
for run in 1 2 3 4 5 6; do /tmp/oxidepath-rng-probe; done
```

[原始测量](local-arm64.csv) · [回环跟踪汇总](local-anytls-syscalls.json) · [CPU 阶段图](local-arm64.png)
