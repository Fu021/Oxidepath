# Tokio I/O 事件轮询间隔的独立回显对照

候选 `b0964c2` 的 Tokio 外部事件轮询间隔为 7 个调度 tick，优化前 `4acab85` 使用默认值 61。x86-64 和 ARM64 各两台 runner，三档回显分别完成 **16/16 个四方配对**，共 192 条测量，无失败、无效测量或预热重试。三档均先做 64 流 AnyTLS 下载，再分别经 AnyTLS、经 SOCKS5 直连或由基准程序直连独立回显服务。

| 指标 | x86-64（优化前 → 候选） | ARM64（优化前 → 候选） |
| --- | ---: | ---: |
| AnyTLS 回显：SOCKS5 方法协商（ms）↓ | 9.01 → 15.68 | 10.47 → 18.85 |
| AnyTLS 回显：CONNECT 请求应答（ms）↓ | 3.48 → 7.83 | 3.47 → 9.18 |
| AnyTLS 回显：建连至第三次回显（ms）↓ | 43.37 → 45.00 | 36.93 → 49.06 |
| AnyTLS 回显：P99（ms）↓ | 3.297 → 1.120 | 2.675 → 1.371 |
| DIRECT 回显：SOCKS5 方法协商（ms）↓ | 8.01 → 17.27 | 10.49 → 21.95 |
| DIRECT 回显：建连至第三次回显（ms）↓ | 33.99 → 36.43 | 36.96 → 39.39 |
| DIRECT 回显：P99（ms）↓ | 3.128 → 1.214 | 3.626 → 1.122 |

AnyTLS 回显的 SOCKS5 方法协商在四台均变慢，两架构中位数分别高 **74.0% / 80.0%**，CONNECT 请求应答分别高 **124.9% / 164.8%**；P99 在四台均下降。基准程序直连档没有 SOCKS5 阶段，也有宿主竞争波动。完整的去留结论需结合独立吞吐和跨协议对照。

复跑选 `anytls-echo-route`，设置 `baseline_ref=4acab85`、`baseline_kind=previous`。[审计](audit.json) · [尾延迟汇总](tail.json) · [AnyTLS 回显图](anytls-tcp-64-echo-relay.png) · [DIRECT 回显图](anytls-tcp-64-echo-direct.png) · [基准程序直连图](anytls-tcp-64-echo-native.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47022872835)
