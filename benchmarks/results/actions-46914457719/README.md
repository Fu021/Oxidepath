# Vision 双向直通复测

候选 `f8af3c2`，main `3465898`。运行时代码与 [首轮四机候选](../actions-46913035979/)一致。每台 runner 增加单独的内层 TLS 1.3 回显探针，从固定版 mihomo 服务端日志检查读写双方的 `XTLS Vision direct`。计时负载使用另一套关闭调试日志的回环服务端。

- [内层 TLS 1.3 四流](vision-tls13.png)及[短连接](vision-short.png)的四个客户端在四台机器上均通过双向直通探针。普通 TCP 图对应明文目标，另一个独立 TLS 探针在一台 x86-64 的原版上未完成，该点不影响明文目标测量。
- 去掉填充帧复制后，普通 TCP 的两架构吞吐相对 main 分别为 **+0.2% / −0.3%**。内层 TLS 1.3 长流为 **+1.1% / +1.2%**，单位 CPU 变化均不到 1%，短连接在两批中没有稳定方向。后续撤回这项改动，单独测量 Vision 的下载转发缓冲。
- [AnyTLS 64 流](anytls-tcp-64.png)本次 x86-64 **8/8**、ARM64 **7/8** 四方配对。ARM64 一台的负载或延迟样本因失败剔除。Hysteria2 UDP 10k 档另有一次无效样本。保留全部 704 条完成样本和剔除依据。[审计](audit.json)

[性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46914457719) · [同期兼容工作流](https://github.com/Fu021/Oxidepath/actions/runs/46914457260)
