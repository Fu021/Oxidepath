# AnyTLS 回显控制组冒烟

本机 ARM64 使用固定 mihomo `v1.19.34` 回环服务端。四流预热 0.25 秒，测量 0.6 秒，每组一轮。两次通过的运行用 mihomo 同时填入原版和候选位置，以固定发布版检验夹具。meow-rs 使用锁定的 `v0.30.0`。这些数据用于确认测试路径。

- [首跑](first-attempt.json)将 meow-rs 传给候选参数，未启用该客户端所需的证书指纹，四条预热流被重置。
- [共用回显进程](shared-origin.json)和[独立回显进程](separate-origin.json)使用 `--meow` 传入锁定版以启用证书指纹。三组的即时回显、新建会话回显和复用会话回显各完成 200 次。新建都观测到一条上游 TCP 连接，复用都保留该连接且未观察到新增端点。

复跑使用 `python3 benchmarks/bench.py --suite anytls --scenario anytls-tcp --candidate <mihomo> --meow <meow> --reference-archive <固定版归档> --rounds 1 --warmup 0.25 --tcp-streams 4 --anytls-seconds 0.6 --anytls-tail-controls --keep-going`。独立回显进程加 `--anytls-echo-origin-process`。
