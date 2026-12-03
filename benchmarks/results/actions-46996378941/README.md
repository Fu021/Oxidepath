# Reality 内层 TLS 提前 EOF 诊断

上一批固定 main 对照中，ARM64 的当前版本在内层 TLS 下载测量开始时有一条流提前 EOF，收到 0 字节。[原始批次](../actions-46992277698/)没有客户端或服务端调试日志，无法判断断开位置。

本轮开启客户端和固定版 mihomo 服务端调试日志，候选 `f353905` 的运行时代码与 `02a607c` 相同；优化前为 `f2d3caa`，同时比较 mihomo `v1.19.34` 和 meow-rs `v0.30.0`。Linux x86-64 和 ARM64 各两台，每台每组 16 轮，四流下载每轮测量三秒，预热 0.75 秒。

四台各完成 64 次测量，总计 **256 次测量、1,024 条测量流**。四方在两架构均为 **0 条提前断流**，也没有预热重试或试验中断。因此本轮未复现问题，无法据此认定根因或排除低频缺陷。每次服务端日志偏移和原始日志保留在各台 JSON 中。[审计](audit.json) · [断流图](reality-diagnose.png)

此批专为诊断打开调试日志，不能与常规批次比较吞吐、CPU 或延迟。复跑在 `anytls-performance.yml` 选择 `reality-diagnose`、`baseline_kind=previous`、`baseline_ref=f2d3caa`，结果用 `python3 benchmarks/plot_reality_diagnose.py benchmarks/results/actions-46996378941` 审计和绘图。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46996378941)
