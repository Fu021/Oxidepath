# Vision 内层 TLS 下载系统调用追踪

候选 `483245f` 的 ARM64 本机调试构建与固定版 mihomo `v1.19.34`，同一个 mihomo 回环服务端、一个内层 TLS 1.3 客户端，逐次下载并校验 64 MiB。`strace -D -ff -yy` 跟踪客户端的套接字与管道调用，按真实 TCP 端口筛选下载方向。吞吐和 CPU 结论使用未追踪的优化构建。

三批各三轮、每轮两种客户端，全部 18 次载荷的长度和 SHA-256 均校验通过。固定版九次下载都使用了 `splice`。候选九次中四次使用、五次未使用，后者每次有约 8,226 个上游 `recvfrom` 和 8,208 个下游 `sendto`。后两批未使用 `splice` 的三轮中，两轮服务端观测到双向直通，一轮在采集日志时只观测到写方向直通。服务端日志只记录对端的切换状态。JSON 保留二进制 SHA-256、系统调用大小分布和每轮结果。

已进入 `splice` 的下载，两端申请的管道均为 1 MiB；调用次数随轮次波动，不能用调试追踪比较真实效率。四机未追踪结果见[独立对照](../actions-46962133046/)和[main 对照](../actions-46962135564/)。

恢复 32 KiB 后，以相同探针复跑三轮，两种客户端的载荷均校验通过。固定版三轮均用 `splice`；Oxidepath 有一轮服务端已观测到双向直通，客户端仍未调用 `splice`。下一轮应区分本地模式切换和连续满缓冲触发条件。

追踪过程中，首个探针在原版客户端内层 TLS 握手遇到提前 EOF；加入调试日志后另一次运行的原版未触发 `splice`，原探针将其误判为追踪错误；随后一批第 2 轮原版握手遇到 TCP reset。最终探针记录未触发 `splice` 的正常数据，并在客户端就绪后等待 200 毫秒。最后一次脚本缩进错误在执行前退出，修正后复测。所有这些失败都不计入性能对比。

使用 [probe.py](probe.py) 从仓库根目录复跑，传入对应构建路径和提交。重型构建按仓库 `AGENTS.md` 排队。

```sh
PYTHONPATH="$PWD/benchmarks" GOMAXPROCS=4 TOKIO_WORKER_THREADS=4 \
  python3 benchmarks/results/vision-splice-64m-trace/probe.py \
    --candidate target/debug/oxidepath --candidate-ref 483245f
```

[首次完整追踪](trace-before-direct-check.json) · [直通日志追踪](trace-with-direct-check.json) · [归档脚本复跑](trace-reproduction.json) · [恢复 32 KiB 后复跑](trace-restored-32k.json)
