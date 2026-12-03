# AnyTLS 首次发送混合密钥份额

候选 `21e57e2` 让普通 AnyTLS TLS 出站优先发送 `X25519MLKEM768` 密钥份额。优化前 `001161c`、mihomo `v1.19.34`、meow-rs `v0.30.0` 与候选在 Linux x86-64、ARM64 各两台 runner 上交错跑四轮。每轮每组用同一进程新建三条会话，服务端固定为 mihomo。完成 **192 条测量、48/48 个四方配对**。

| 指标，越低越好 ↓ | mihomo | meow-rs | 优化前 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| `HelloRetryRequest` 次数 | 0/48 | 0/48 | 48/48 | 0/48 |
| 首条会话请求至首条回显写入（ms） | 20.31 / 11.48 | 39.22 / 22.11 | 58.99 / 44.83 | 57.96 / 44.84 |
| 第二条会话请求至首条回显写入（ms） | 19.48 / 11.11 | 21.44 / 12.47 | 18.93 / 10.38 | 18.44 / 10.36 |
| 第三条会话请求至首条回显写入（ms） | 19.70 / 11.19 | 22.30 / 12.60 | 18.52 / 10.44 | 18.49 / 10.28 |

双架构数值依次为 x86-64、ARM64。候选在与固定版服务端的握手中省掉一次额外往返，首条会话的首次写入前仍花 **47.64 / 37.31 ms**。本轮在回环上跟踪系统调用。冷启动的随机数开销见[本机探针](../anytls-rng-cold-start/)，吞吐、CPU 和 RSS 见[64 流实测](../actions-47008441331/)。

复跑用 `anytls-first-echo` 档，`baseline_ref=001161ca0eada7eedd7e2cb88fb3c984182cb449`，`baseline_kind=previous`。[审计](audit.json) · [会话 1](anytls-first-echo-session-1.png) · [会话 2](anytls-first-echo-session-2.png) · [会话 3](anytls-first-echo-session-3.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47008436847)
