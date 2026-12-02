# Vision 下载缓冲与 Hysteria2 UDP 头缓存

候选 `0fa5851`，main `abe9dcf`。Vision 撤回填充帧去复制实验，下载缓冲由 8 KiB 改为 32 KiB，上传维持 8 KiB。Hysteria2 UDP 按目标复用已编码的地址头，QUIC 分片及重组策略维持原样。

- **Vision 普通 TCP 目标**。按 x86-64、ARM64 顺序，当前吞吐为 **13.76 / 13.15 Gbit/s**，比 main 快 **19.6% / 29.3%**，相对原版 **快 0.2% / 慢 8.4%**，比 meow-rs 慢 **10.8% / 16.4%**。CPU/GiB 比 main 低 **30.4% / 27.2%**。两架构峰值 RSS 为 **16.6 / 13.6 MiB**。[普通 TCP 四流](vision-tcp.png)
- **Vision 内层 TLS 1.3**。CPU/GiB 比 main 低 **32.3% / 30.5%**，仍高于原版。吞吐相对 main **低 0.7% / 3.6%**，短连接速率变化在 1% 内。一台 x86-64 的原版独立直通探针未通过，该台内层 TLS 长流和短连接均从配对统计剔除。ARM64 一台普通 TCP 的单次回显不完整，剔除该同轮。[内层 TLS 1.3](vision-tls13.png) · [短连接](vision-short.png)
- **Hysteria2 UDP**。10k 档 CPU 相对 main 为 **−1.1% / +1.0%**，P99 为 **5.68 / 5.56 ms**，main 为 **5.36 / 5.58 ms**。吞吐和丢包没有跨架构一致收益，后续撤回头缓存。[1k 档](hysteria2-udp-1000.png) · [5k 档](hysteria2-udp-5000.png) · [10k 档](hysteria2-udp-10000.png)

保留 384 条已完成测量、直通探针明细及剔除依据。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46919354625) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46919356640)

同期 x86-64 兼容首跑在固定版参考二进制的 AnyTLS ShadowTLS v3 TLS 1.2 UDP 回环超时，发生在执行候选差分之前。
