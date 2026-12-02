# Reality 普通 TCP 的 ARM64 读取调用

在 ARM64 本机使用优化构建、固定 mihomo `v1.19.34` 回环 Reality 服务端和锁定 meow-rs `v0.30.0`。每轮下载固定的 64 MiB，校验字节数与 SHA-256。用 `strace -D -ff -yy` 按真实监听端口统计客户端上游读取和下游写入。跟踪会改变系统调度，吞吐、CPU 和内存使用未跟踪的四机结果。

[前三方探针](before.json)的九次下载均通过。原版 mihomo 每 GiB 上游读取约 33,103 次，meow-rs 约 144,918 次，原分支 `0164a8e` 约 66,321 次。上游读取次数不能单独解释 meow-rs 的吞吐领先。

候选仅为无 Vision 的原生 TCP Reality 出站在累计收到 64 KiB 密文后启用 32 KiB 预读。Rustls 继续逐记录处理缓冲里的密文。读取提前量不超过预读缓冲上限。该路径覆盖原始 TCP 下载和长流内层 TLS，不涉及 Vision 直通、Reality gRPC 或 VLESS UDP。

[同机四方探针](after.json)十六次全部通过。下表为各组四轮的中位数。

| 客户端系统调用 | mihomo | meow-rs | 优化前 | 当前候选 |
| --- | ---: | ---: | ---: | ---: |
| 上游读调用/GiB ↓ | 33,210 | 146,138 | 72,698 | 32,882 |
| 上游平均读取，字节/次 ↑ | 32,335 | 7,347 | 14,800 | 32,654 |
| 下游写调用/GiB ↓ | 67,112 | 68,008 | 67,040 | 65,776 |

候选 `ce66516` 的上游读调用下降 54.8%，下游写调用变化约 1.9%。预读增加一次有界内存复制和每长流最多 32 KiB 缓冲。本机候选通过 39 项 Reality 和 20 项 Vision 专项差分，也通过无 Vision 的先下载 2 MiB 再上传 1 MiB 完整性检查。[简体图](socket-calls.png) · [独立四机跑分](https://github.com/Fu021/Oxidepath/actions/runs/46987577299) · [固定 main 对照](https://github.com/Fu021/Oxidepath/actions/runs/46987811259)

无追踪的四机独立对照中，两台 ARM64 吞吐均下降、CPU/GiB 均上升，运行时代码已撤回。[独立结果](../actions-46987577299/) · [固定 main 结果](../actions-46987811259/)

在仓库根目录运行 `benchmarks/bench_reality_syscalls.py`，指定 `--candidate`、`--candidate-ref`、`--baseline`、`--baseline-ref`、`--meow` 和固定版 `--reference-archive`。脚本使用单流，记录每个读写尺寸的次数、`EAGAIN` 和二进制哈希。
