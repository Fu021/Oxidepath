# alpha.12 候选版的阶段对照

这批数据来自开发中的候选程序。此处只列已完成的测量，正式版安装入口和首页仍使用 alpha.11。

2026-12-28 在同一台四核 ARM64 Linux 主机上测量。涉及吞吐、CPU 和时延的对照在服务器队列中独占运行。负载与复跑方法见[性能基准](../../../docs/benchmark.md)。

| 记录中的名称 | 程序 |
| --- | --- |
| `mihomo` | [固定版](../../../compat/reference.json) v1.19.35 |
| `meow` | [锁定版 meow-rs](../../meow-lock.json) v0.33.1 |
| `alpha11` 或 `baseline` | 由 [alpha.11](https://github.com/Fu021/Oxidepath/tree/v0.1.0-alpha.11) 的 `eee8bbd` 在本机重编 |
| `candidate` 或 `oxidepath` | 以 [`385be2c`](https://github.com/Fu021/Oxidepath/commit/385be2c5642d0fd8100e75335bfa61e91ec4c06d) 构建，尚未修改版本号，自报 alpha.11 |

上版与候选都用 Rust 1.95.0 运行 `cargo +1.95.0 build --release --locked --bin oxidepath`。上版 SHA-256 为 `0baf0837255bd2a6c32f9309a3ab9d8317941c3f19eac269f3a9b0bcbb71f73e`，本目录顶层候选为 `a4c05fdbc69638c79f436af45fdf29dd1e54e454142ec68019686e704083b3d8`。

[直连优化的第一次对照](first/)和[放大套接字队列的实验](queue/)使用各自标出的程序。第二个实验会让部分回显等待更久，已从候选版撤回。两个子目录均不参与顶层汇总。

从仓库根目录复算。

```sh
results=benchmarks/results/2026-12-28-linux-aarch64-alpha12
```

## 兼容对照

[候选版 CI](https://github.com/Fu021/Oxidepath/actions/runs/52217530137) 在 Linux x86-64 和 ARM64 上各运行 12,083 项主对照及 92 个独立脚本。原有 11,657 项的预期未变，新增 426 项，数量增加 3.65%。其中 215 项为订阅表达式，144 项为分享链接字段，52 项为 TUIC 初始发送窗口，15 项为 DNS 租期显示。每个架构均用固定版复跑两遍。通过率只描述已覆盖的用例。

## 配置校验

[八轮原始结果](config.json)中，每个程序都在独立目录执行 `-t`，使用相同配置并轮换顺序。每格依次是从启动进程至退出的耗时和进程 CPU 时间，单位为毫秒，各取八轮中位数。最后一列先计算每轮候选与 alpha.11 的耗时比值，再取中位数。最简配置只含日志和直连规则，另外两组各有六类节点与一个选择组。计时不含写入配置，也未建立出站连接。

| 节点数 | mihomo | meow-rs | alpha.11 | 候选 | 耗时比值 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 9.5 / 9.9 | 7.7 / 8.3 | 3.2 / 2.9 | 3.2 / 3.0 | 101.08% |
| 300 | 45.6 / 54.3 | 33.9 / 33.9 | 17.8 / 17.5 | 12.3 / 12.0 | 69.14% |
| 3,000 | 235.0 / 288.4 | 255.2 / 253.5 | 150.1 / 147.9 | 90.6 / 90.1 | 61.08% |

```sh
python3 -B benchmarks/bench_config.py --summarize "$results/config.json"
```

## 12 种协议的单流吞吐

[原始记录](transports.jsonl)中，被测程序分别充当客户端、服务端，另一端使用固定版 mihomo。每个协议、角色的上传和下载各传 1 GiB，关闭连接后等 3 秒采样。每轮轮换四个程序的先后顺序。各方向先取三轮中位数，计算候选与同条件对照的比值，再对各项比值取几何平均。单位流量 CPU 时间与 RSS 越低越好。

| 比较对象 | 共同完成 | 吞吐 | 每 GiB 的 CPU 时间 | 峰值 RSS | 关闭 3 秒后 RSS | 吞吐持平或更高 | 达到对方的 90% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| mihomo | 48 | 110.19% | 84.68% | 54.39% | 53.54% | 34/48 | 47/48 |
| meow-rs | 26 | 100.51% | 86.16% | 127.42% | 130.77% | 16/26 | 21/26 |
| alpha.11 | 48 | 99.17% | 100.11% | 103.08% | 103.05% | 21/48 | 44/48 |

meow-rs 在其中 11 种协议与角色组合上均未完成启动或就绪检查。每轮保留错误记录，将本机程序路径替换为仓库相对路径。与 meow-rs 的比较只计入共同完成的 26 项。

### 需要复测的方向

下表列出相对固定版吞吐低于 90%，或相对 alpha.11 变化达到 10% 的方向。各程序的数值为 Gbit/s。主表保留三轮原始结果，单项变化仍需复测。TUIC 命名监听器省略拥塞算法时，候选程序与固定版一样选用 BBR，alpha.11 选用 CUBIC。两版默认算法有别。

| 方向 | mihomo | meow-rs | alpha.11 | 候选 | 相对 mihomo | 相对 alpha.11 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| VLESS gRPC 服务端下载 | 1.75 | — | 2.78 | 2.42 | 138.3% | 87.1% |
| VMess 服务端上传 | 3.33 | — | 4.62 | 3.95 | 118.6% | 85.5% |
| AnyTLS 客户端下载 | 3.69 | 3.97 | 4.50 | 3.70 | 100.3% | 82.2% |
| Hysteria2 服务端下载 | 1.52 | — | 1.25 | 1.51 | 99.3% | 120.8% |
| TUIC 服务端下载 | 1.49 | — | 1.67 | 1.30 | 87.2% | 77.8% |

测试机的常驻探测继续运行。第二轮期间有实机下载，和 VLESS gRPC、VLESS XHTTP、VMess 的部分测量在时间上重叠。未排除这些样本。

```sh
python3 -B benchmarks/bench_transports.py --summarize "$results/transports.jsonl" \
    --require-complete mihomo,alpha11,candidate --relative-to mihomo --rounds 3 --settle-seconds 3
python3 -B benchmarks/bench_transports.py --summarize "$results/transports.jsonl" --relative-to alpha11
python3 -B benchmarks/bench_transports.py --summarize "$results/transports.jsonl" --relative-to meow
```
