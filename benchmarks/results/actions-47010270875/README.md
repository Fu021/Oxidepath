# AnyTLS 随机数初始化预热的首次回显跟踪

候选 `efd8674` 在 AnyTLS 配置构造时，通过 `OnceLock` 初始化 AWS-LC 随机数生成器一次。优化前 `e7224e0` 已包含混合密钥份额候选。两组与 mihomo `v1.19.34`、meow-rs `v0.30.0` 在 Linux x86-64、ARM64 各两台交错四轮，每个进程新建三条会话。**192 条测量、48/48 个四方配对**。

| 指标，越低越好 ↓ | mihomo | meow-rs | 优化前 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 首次 connect 至 TLS 首次写入（ms） | 8.82 / 4.29 | 19.25 / 13.53 | 38.94 / 37.25 | 8.89 / 4.44 |
| 首次请求至首条回显写入（ms） | 17.46 / 11.35 | 29.92 / 22.12 | 48.02 / 44.73 | 17.67 / 11.55 |
| 第二次请求至首条回显写入（ms） | 17.11 / 11.19 | 18.27 / 12.32 | 16.41 / 10.23 | 16.59 / 10.48 |
| 第三次请求至首条回显写入（ms） | 17.00 / 11.05 | 18.51 / 12.55 | 16.18 / 10.19 | 16.17 / 10.32 |

依次为 x86-64、ARM64。跟踪显示首次请求至回显写入相对优化前下降 **63.2% / 74.2%**。所有四组各 **0/48** 次 `HelloRetryRequest`。预热把计算移入 AnyTLS 初始化，进程监听时间和未跟踪回显指标须结合单独基准评价。

复跑选 `anytls-first-echo` 档，`baseline_ref=e7224e0`，`baseline_kind=previous`。[审计](audit.json) · [会话 1](anytls-first-echo-session-1.png) · [会话 2](anytls-first-echo-session-2.png) · [会话 3](anytls-first-echo-session-3.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47010270875)
