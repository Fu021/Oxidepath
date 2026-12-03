# AnyTLS 混合密钥份额与固定 main 对照

候选 `21e57e2`、固定 main `c90526d`、mihomo `v1.19.34`、meow-rs `v0.30.0`。Linux x86-64、ARM64 各两台，每台四轮，每轮各新建三条会话。**192 条测量、48/48 个四方配对**。

| 请求至首条回显写入，毫秒 ↓ | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 第 1 次新建 | 15.50 / 11.34 | 25.57 / 22.17 | 43.91 / 45.14 | 42.70 / 44.99 |
| 第 2 次新建 | 14.88 / 11.12 | 15.80 / 12.28 | 14.30 / 10.46 | 14.31 / 10.28 |
| 第 3 次新建 | 14.87 / 11.09 | 15.88 / 12.59 | 14.22 / 10.43 | 14.33 / 10.43 |

依次为 x86-64、ARM64。当前及两个外部实现均 **0/48** 个 `HelloRetryRequest`，固定 main 为 **48/48**。回环上的第一次等待主要位于 TLS 首次写入前，混合密钥份额不解决这段等待。该诊断受 `strace` 开销影响。

复跑用 `anytls-first-echo` 档，`baseline_ref=c90526dba76113019e8c6778a467ba913eaf7c2b`，`baseline_kind=main`。[审计](audit.json) · [会话 1](anytls-first-echo-session-1.png) · [会话 2](anytls-first-echo-session-2.png) · [会话 3](anytls-first-echo-session-3.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47009698448)
