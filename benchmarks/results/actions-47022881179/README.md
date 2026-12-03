# Tokio I/O 事件轮询间隔的热门协议对照

候选 `b0964c2` 将 Tokio I/O 轮询间隔从默认 61 个调度 tick 改为 7，优化前为 `4acab85`。四台 runner 各交错四轮，另外对照 mihomo `v1.19.34` 和 meow-rs `v0.30.0`。覆盖 Hysteria2 单流至八流下载和三档 1,200 字节 UDP、VLESS Vision 普通下载和内层 TLS、AnyTLS 八流和 64 流下载及三档上传。

| 指标（x86-64 / ARM64） | mihomo | meow-rs | 优化前 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| Hysteria2 四流吞吐（Gbit/s）↑ | 3.39 / 2.49 | 4.86 / 3.75 | 4.46 / 3.40 | 4.55 / 3.39 |
| Hysteria2 四流 CPU（秒/GiB）↓ | 4.521 / 5.614 | 2.699 / 3.380 | 2.310 / 2.981 | 2.299 / 2.970 |
| Hysteria2 四流后回显 P99（ms）↓ | 0.233 / 0.508 | 0.211 / 0.532 | 0.184 / 0.423 | 0.259 / 0.460 |
| Hysteria2 10k UDP P99（ms）↓ | 6.61 / 8.65 | 4.23 / 6.58 | 4.84 / 5.70 | 5.24 / 6.36 |
| Vision 内层 TLS CPU（秒/GiB）↓ | 0.136 / 0.184 | 0.541 / 0.582 | 0.114 / 0.141 | 0.113 / 0.141 |
| AnyTLS 64 流吞吐（Gbit/s）↑ | 11.73 / 13.23 | 8.15 / 6.57 | 11.46 / 11.08 | 11.37 / 10.79 |
| AnyTLS 64 流 CPU（秒/GiB）↓ | 1.157 / 1.007 | 1.387 / 1.751 | 1.262 / 1.475 | 1.274 / 1.514 |

四机共 **223/224 个四方配对**。一台 ARM64 的 mihomo 在 Vision 短连接第一轮有 26 次失败，该轮已排除。没有其他无效测量或预热重试，版本和构建哈希审计通过。Hysteria2 四流回显 P99 升高 **40.7% / 8.9%**，10k UDP P99 升高 **8.4% / 11.6%**。Vision 吞吐、CPU/GiB 无明显收益。AnyTLS 64 流吞吐下降 **0.8% / 2.6%**。结合独立长流和回显，分支已恢复默认调度。

复跑选 `protocols`，设置 `baseline_ref=4acab85`、`baseline_kind=previous`。[审计](audit.json) · [Hysteria2 四流图](hysteria2-tcp-4.png) · [Hysteria2 UDP 10k 图](hysteria2-udp-10000.png) · [Vision 内层 TLS 图](vision-tls13.png) · [AnyTLS 64 流图](anytls-tcp-64.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47022881179)
