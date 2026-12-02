# Reality 下载流量计数合并冒烟

候选 `630207e` 在无 Vision 的 Reality TCP 上累计一次任务轮询中成功写给下游的字节。单次轮询最多推进 16 步，返回 `Pending`、成功或错误前都会把累计值提交到连接计数器和全局计数器。通过减少共享原子更新来试验下载单位 CPU 开销。

本机以 `7d5d23a` 优化构建作优化前，对比 mihomo `v1.19.34` 和 meow-rs `v0.30.0`。固定版 mihomo 运行回环服务端。四流交错，每组四轮，预热 0.5 秒，测量 2 秒。16 次均通过。主机负载有波动，尤其短回显 P99，此报告只作冒烟，以 GitHub 四机对照作为保留依据。[原始数据](benchmark.json) · [审计](audit.json) · [中文图](accounting-smoke.png)

使用固定版服务端，SOCKS5 和 HTTP CONNECT 均通过 2 MiB 下载、1 MiB 上传及 SHA-256 回执校验。访问 `/connections` 核对活动连接及全局累计，上传 **1,048,577** 字节（含 1 字节指令），下载 **2,097,184** 字节（含 32 字节回执）。关闭连接后全局累计一致。格式、Clippy、四个单测、Reality 39 项和 Vision 20 项差分通过。

正常构建后使用 `python3 benchmarks/bench.py --suite reality --scenario reality-tcp --candidate <候选> --baseline <优化前> --meow <锁定版> --reference-archive <固定版归档> --rounds 4 --warmup 0.5 --tcp-streams 4 --seconds 2 --keep-going` 复跑。
