# AnyTLS 同一进程连续新建三条会话

候选 `346017d`、固定 main `c90526d`、mihomo `v1.19.34`、meow-rs `v0.30.0`。Linux x86-64 和 ARM64 各两台，轮换四组的执行次序，每台四轮。同一客户端进程用三个目标端口分别选中三个独立出站，首次探测前等待 750 ms，后两次各等待 50 ms。每次观察一条新增的上游 TCP 连接和三次完整回显。

| 上游 TCP connect 至首次 TLS 写入，毫秒 ↓ | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 第 1 次新建 | 8.89 / 4.24 | 18.96 / 13.80 | 39.04 / 37.12 | 38.68 / 37.17 |
| 第 2 次新建 | 8.75 / 4.29 | 8.99 / 4.56 | 8.53 / 3.98 | 8.47 / 4.01 |
| 第 3 次新建 | 8.91 / 4.27 | 8.95 / 4.53 | 8.45 / 4.00 | 8.67 / 3.98 |

每格依次为 x86-64、ARM64。先取每台四轮的中位数，再取同架构两台的中位数。当前版本请求至首条回显写入的第 1 次为 **48.31 / 44.99 ms**，第 2 次为 **16.64 / 10.52 ms**，第 3 次为 **16.89 / 10.50 ms**。主要等待集中在进程首次握手发出 TLS 数据之前，后两次接近或快于同机对照。

**192 条测量、48/48 个四方配对。** 当前和 main 各 **48/48** 条连接的首个 TLS 响应是 `HelloRetryRequest`，mihomo 和 meow-rs 各 **0/48**。这个额外往返出现在首次 TLS 写入之后。回环上重试的等待很短，首次写入前的冷启动开销需单独分析。`strace` 会改变耗时，图用于阶段定位。

本机冒烟分两步完成。固定版 mihomo 临时兼任候选时，9 条会话均新建成功。主工作区已有的旧发布构建不支持 AnyTLS，启动退出 1。随后用已有调试构建验证，9 条均完成三次回显，调试构建的 3 条均识别到重试。这些样本只用于检查夹具和解析。[固定版冒烟](fixture-reference-smoke.json) · [调试构建冒烟](fixture-smoke.json)

复跑选 `anytls-first-echo` 工作流档并指定 `baseline_ref=c90526dba76113019e8c6778a467ba913eaf7c2b`。下载后运行 `python3 benchmarks/plot_anytls_first_echo.py benchmarks/results/actions-47007261579`。[审计](audit.json) · [会话 1](anytls-first-echo-session-1.png) · [会话 2](anytls-first-echo-session-2.png) · [会话 3](anytls-first-echo-session-3.png) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/47007261579)
