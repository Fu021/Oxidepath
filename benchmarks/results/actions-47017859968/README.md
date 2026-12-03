# AnyTLS 下游关闭后让出调度的独立回显对照

候选 `f1ea721` 在下游读端关闭后，每次丢弃同一流的 PUSH 帧时主动让出 Tokio 调度。前一版 `c3abf99` 仅在首次写入返回 `BrokenPipe` 时让出一次。两版的 FIN、半关闭和控制帧路径相同。负载、三种回显路径和阶段计时与[分段基线](../actions-47016316864/)一致。

x86-64 和 ARM64 各两台 GitHub runner，三档分别 **16/16 个四方配对**，共 192 条测量，无失败、无效测量或预热重试。

| 指标 | x86-64（优化前 → 候选） | ARM64（优化前 → 候选） |
| --- | ---: | ---: |
| AnyTLS 回显：SOCKS5 协商与应答（ms）↓ | 14.44 → 11.10 | 17.92 → 13.96 |
| AnyTLS 回显：建连至第三次回显（ms）↓ | 37.33 → 29.27 | 38.29 → 28.58 |
| AnyTLS 回显：P99（ms）↓ | 2.516 → 1.186 | 2.945 → 3.141 |
| 代理 DIRECT：SOCKS5 协商与应答（ms）↓ | 10.41 → 8.16 | 17.34 → 12.90 |
| 代理 DIRECT：建连至第三次回显（ms）↓ | 23.31 → 23.88 | 33.99 → 29.73 |
| 代理 DIRECT：回显 P99（ms）↓ | 3.527 → 2.558 | 3.692 → 2.660 |
| 基准程序直连：建连至第三次回显（ms）↓ | 1.973 → 1.536 | 1.562 → 2.202 |

回显走 AnyTLS 时，SOCKS5 协商与应答、建连至第三次回显在四台均缩短，后者在两架构分别减少 **21.6% / 25.4%**。ARM64 整体回显 P99 两台变化方向不同。走 DIRECT 的 P99 四台均下降，两架构中位数下降 **27.5% / 28.0%**。直接访问回显服务仍有波动，独立上传与下载档用于判断长流影响。

复跑选 `anytls-echo-route`，设置 `baseline_ref=c3abf99` 和 `baseline_kind=previous`。[审计](audit.json) · [尾延迟汇总](tail.json) · [AnyTLS 回显图](anytls-tcp-64-echo-relay.png) · [DIRECT 回显图](anytls-tcp-64-echo-direct.png) · [基准程序直连图](anytls-tcp-64-echo-native.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47017859968)
