# Vision 模式切换前下载缓冲对照

候选 `483245f` 将 Linux Vision 模式确定前的下行缓冲从 32 KiB 减至 8 KiB。TLS 持续时仍用 32 KiB，双向直通后的 TCP 和 `splice` 转发与优化前 `5ce9b11` 相同。本轮同机四方为 mihomo `v1.19.34`、meow-rs `v0.30.0`、优化前 `5ce9b11`、候选 `483245f`。

| 指标 | x86-64 优化前 → 当前 | ARM64 优化前 → 当前 |
| --- | ---: | ---: |
| 普通 TCP 下载，Gbit/s ↑ | 14.84 → 14.77 | 14.48 → 14.52 |
| 内层 TLS 1.3 下载，Gbit/s ↑ | 10.62 → 10.62 | 6.88 → 7.00 |
| 内层 TLS 1.3 客户端 CPU，秒/GiB ↓ | 0.214 → 0.289 | 0.195 → 0.290 |
| 内层 TLS 1.3 客户端峰值 RSS，MiB ↓ | 17.25 → 16.25 | 14.12 → 14.04 |
| 短连接客户端 CPU，微秒/次 ↓ | 694.5 → 693.3 | 909.3 → 915.0 |
| 短连接 P99，毫秒 ↓ | 8.63 → 8.70 | 11.36 → 11.48 |

短连接单位 CPU 和 P99 的变化在 1.2% 以内，ARM64 内层 TLS 1.3 客户端 CPU/GiB 在两台分别升 **79.9%**、**24.2%**。x86-64 两台一降一升。小缓冲收益不足，已恢复 32 KiB。

四台各场景八轮，共 384 条测量，**96/96** 个有效四方配对。锁定版本、二进制哈希与两种内层 TLS 场景的双向直通探针均通过。ARM64 本机 `strace` 复核发现候选部分下载整段仍用 `recvfrom` / `sendto`，下一步需要区分 Vision 模式切换与 `splice` 的连续满缓冲触发条件。[逐轮审计](audit.json) · [本机追踪](../vision-splice-64m-trace/)

本机候选与固定 mihomo 的 Vision **18 项**专项差分一致。兼容 CI 两次均在 ARM64 的 UDP 用例中断，首次固定 mihomo 的 VMess 回环连接被拒，第二次候选的直连 UDP 监听端口被占用。x86-64 两次均取消。撤回后的运行时代码与已通过双架构 CI 的 `5be27d1` 一致。[兼容审计](compatibility.json) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46966188738)

用指向 `483245f` 的分支或标签运行 `anytls-performance.yml`，选择 `vision-isolate`、`baseline_kind=previous`、`baseline_ref=5ce9b11`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46966220021 --expect vision-tcp vision-tls13 vision-short`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46966220021)

[普通 TCP](vision-tcp.png) · [内层 TLS 1.3](vision-tls13.png) · [短连接](vision-short.png)
