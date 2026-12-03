# Reality 明文直转后的系统调用诊断

ARM64 本机使用 `7d5d23a` 优化构建，固定版 mihomo `v1.19.34` 和锁定版 meow-rs `v0.30.0`；基准省略 main 基线。固定版 mihomo 运行回环 Reality 服务端，三方交错各跑三次，每次下载 64 MiB，并校验字节数和 SHA-256。实际二进制哈希和每次系统调用尺寸保存在[原始 JSON](trace.json)。

| 指标 | mihomo | meow-rs | 当前 |
| --- | ---: | ---: | ---: |
| 上游读调用/GiB ↓ | 33,873 | 144,152 | 75,448 |
| 上游平均每次读取字节 ↑ | 31,699 | 7,449 | 14,232 |
| 下游写调用/GiB ↓ | 67,216 | 67,008 | 66,752 |
| 下游平均每次写入字节 ↑ | 15,975 | 16,024 | 16,086 |

九次下载均通过内容校验，未发生运行失败。[审计](audit.json) · [中文图](socket-calls.png)

下游写调用数与两方相近。meow-rs 的上游读取次数比当前多，但在未跟踪的四机性能测试中吞吐更高，不能单凭减少读取次数判断性能。[四机固定 main 对照](../actions-46992277698/) · [先前预读实验](../reality-read-batching-diagnostic/)

系统调用用 `strace -D -ff -yy` 按真实监听端口归类。追踪改变调度，该图不用于比较吞吐、CPU 或跨机性能。本机构建的二进制哈希与 GitHub runner 的构建不同，源码指向相同提交，哈希均记录在原始报告。

复跑 `python3 benchmarks/bench_reality_syscalls.py --candidate <本机优化版> --candidate-ref 7d5d23a --meow <锁定版可执行文件> --reference-archive <固定版归档>`。本轮未测优化前，三方顺序保持不变。
