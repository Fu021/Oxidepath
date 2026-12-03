# AnyTLS 64 流后的 SOCKS5 协商分段

候选 `36e4aa1`、固定 main `c90526d`、mihomo `v1.19.34` 和 meow-rs `v0.30.0`。每轮先下载 64 条 AnyTLS 流 3 秒，再分别测 SOCKS5 经 AnyTLS 回显、SOCKS5 经 DIRECT 回显、基准程序直连独立回显进程。两台同架构 runner 以相反顺序执行三档。

每档 **16/16 个四方配对**，共 192 条测量，无失败、无效测量或预热重试。各架构取两台 runner 中位数的中位数。

| 指标（x86-64 / ARM64） | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| DIRECT：本机 TCP 建连（ms）↓ | 0.271 / 0.217 | 0.115 / 0.191 | 0.167 / 0.179 | 0.374 / 0.183 |
| DIRECT：SOCKS5 方法协商（ms）↓ | 10.04 / 9.68 | 0.056 / 0.109 | 20.09 / 28.60 | 6.98 / 11.41 |
| DIRECT：SOCKS5 CONNECT 请求应答（ms）↓ | 0.55 / 0.95 | 0.048 / 0.075 | 10.08 / 9.53 | 4.61 / 4.68 |
| DIRECT：建连至第三次回显（ms）↓ | 17.41 / 16.42 | 0.77 / 1.18 | 57.37 / 64.89 | 28.67 / 37.87 |
| AnyTLS：SOCKS5 方法协商（ms）↓ | 6.28 / 18.15 | 0.055 / 0.112 | 19.91 / 23.67 | 9.85 / 10.65 |
| AnyTLS：SOCKS5 CONNECT 请求应答（ms）↓ | 0.72 / 1.83 | 0.051 / 0.074 | 9.23 / 8.06 | 4.50 / 5.55 |
| 基准程序直连：建连至第三次回显（ms）↓ | 3.71 / 1.26 | 0.45 / 0.62 | 2.17 / 4.13 | 2.87 / 3.30 |

两种代理回显路径都在方法协商阶段出现等待，发生在发出 CONNECT 请求之前。TCP 握手、代理任务接受连接、读取和回复方法选择以及基准程序线程调度均包含在实际过程里，单靠这些分段不能确定具体根因。mihomo 在两台 runner 之间也有较大波动，meow-rs 的下载吞吐较低，结束时的竞争环境可能不同。

复跑选 `anytls-echo-route`，设置 `baseline_ref=c90526d`、`baseline_kind=main`。[审计](audit.json) · [尾延迟汇总](tail.json) · [AnyTLS 回显图](anytls-tcp-64-echo-relay.png) · [DIRECT 回显图](anytls-tcp-64-echo-direct.png) · [基准程序直连图](anytls-tcp-64-echo-native.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47021276818)
