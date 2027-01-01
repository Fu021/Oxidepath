# 性能基准

[文档导航](README.md) · [原始数据与图表](../benchmarks/results/)

## 当前重点

[ARM64 隧道、内存与新协议复测](../benchmarks/results/2026-12-31-linux-aarch64-tunnels/)覆盖 Naive、Sudoku v2、TUN、Tailscale、ZeroTier、DNS 和 SSH。逐包丢失和保留系统分段卸载的数据分别比较。[Windows TUN 复测](../benchmarks/results/2026-12-31-windows-tun/)记录不同缓冲区配置对吞吐、UDP 突发收发和工作集的影响。两份报告均区分正式构建与诊断补丁。

**alpha.14 与 mihomo v1.19.36。** 在四核 ARM64 主机上，每个方向传 256 MiB，三轮轮换。48 项吞吐比值的几何平均为 110.14%，每 GiB CPU 时间为 85.20%，峰值 RSS 为 54.03%。TUIC 服务端上传吞吐为对照的 88.5%，XHTTP 客户端上传 CPU 时间高 56.8%。完整配置下 1,000 条连接下载的峰值 RSS 为 37.3 MiB，断开 28 秒后为 32.1 MiB。TUN 的 system 配置 300 连接下载峰值比 mihomo 高 5.1 MiB。50 毫秒往返时延下，ZeroTier 和 Tailscale 上传吞吐分别为对照的 48.7% 和 68.5%。[测量条件、三方对照和原始数据](../benchmarks/results/2026-12-31-linux-aarch64-mihomo-1.19.36/)

以下是以往各轮结果，使用当时的程序、负载和基准版本。

**alpha.13 的隧道类出站。** 往返时延 50 毫秒时，Tailscale 和 ZeroTier 的下载从 alpha.12 的不足 1 Mbit/s 升至 281 和 399 Mbit/s，上传从约 1.2 Mbit/s 升至 315 和 229 Mbit/s，上传仍低于 mihomo。12 种常用协议的吞吐和内存与 alpha.12 持平。[测量方法与结果](#隧道内-tcp) · [原始数据](../benchmarks/results/2026-12-29-linux-aarch64-alpha13/)

**alpha.12 四核 ARM64 回环实测。** 同批对照中，48 项吞吐比值的几何平均比 alpha.11 低 0.8%，每 GiB 的 CPU 时间高 0.1%，采样峰值 RSS 高 3.1%。完整配置五次测量的中位数中，1,000 条连接下载期间的峰值为 36.7 MiB，断开 28 秒后为 31.5 MiB。[四方原始数据与复算方法](../benchmarks/results/2026-12-28-linux-aarch64-alpha12/)

同机执行[配置校验](../benchmarks/results/2026-12-28-linux-aarch64-alpha12/#配置校验)时，300 和 3,000 个节点的耗时分别比 alpha.11 低 30.9% 和 38.9%。[SOCKS5 UDP 直连](../benchmarks/results/2026-12-28-linux-aarch64-alpha12/#同一关联的连续-udp-回显)比较先核对实际发送包率，再逐轮计算响应时间、丢包和单包 CPU 开销。[放大套接字接收上限的实验](../benchmarks/results/2026-12-28-linux-aarch64-alpha12/queue/)减少了部分丢包，但也增加了尾延迟，未采用这项改动。

双架构数值依次为 x86-64、ARM64。优先观察吞吐、单位流量 CPU、RSS 和尾延迟，包体积只记录。

| 场景 | 已验证的结果与剩余差距 |
| --- | --- |
| AnyTLS | 会话直接转发让 64 流吞吐比固定 main 高 **8.7% / 17.7%**，客户端 CPU/GiB 低 **17.2% / 22.3%**。相对 mihomo，x86-64 吞吐高 **9.0%**、CPU/GiB 低 **13.7%**，ARM64 吞吐低 **3.4%**、CPU/GiB 高 **13.5%**。64 流后两架构短回显 P99 仍高于 mihomo 和 meow-rs。提前发送混合密钥份额让握手重试从 **48/48** 降至 **0/48**。[四方对照](../benchmarks/results/actions-47030584361/) · [独立对照](../benchmarks/results/actions-47030580796/) · [握手对照](../benchmarks/results/actions-47009698448/) |
| VLESS Vision | 下载单向直通后复用 Linux `splice`，内层 TLS 1.3 客户端 CPU/GiB 比优化前低 **52.8% / 51.9%**。固定 main 对照中比 mihomo 低 **17.0% / 22.1%**、比 meow-rs 低 **73.3% / 74.7%**；吞吐比 mihomo 慢 **5.9% / 1.0%**，ARM64 比 main 慢 **6.2%**。短流单位 CPU 比优化前高 **0.8% / 1.7%**。[四方对照](../benchmarks/results/actions-46973447408/) · [独立对照](../benchmarks/results/actions-46973128103/) · [系统调用诊断](../benchmarks/results/vision-transition-diagnostic/) · [此前小缓冲试验](../benchmarks/results/actions-46966220021/) |
| VLESS Reality | 无 Vision 的普通 TCP 明文直转已保留。独立对照吞吐提高 **2.9% / 3.0%**，客户端 CPU/GiB 下降 **6.8% / 4.4%**。固定 main 对照比 mihomo 快 **2.4% / 0.8%**，比 meow-rs 慢 **18.1% / 9.3%**。带 Vision 的内层 TLS 下载客户端 CPU/GiB 比 mihomo 低 **16.5% / 22.5%**，两端合计高 **6.3% / 3.1%**。[固定 main 对照](../benchmarks/results/actions-46992277698/) · [独立对照](../benchmarks/results/actions-46992275177/) · [Vision 基线](../benchmarks/results/actions-46979326422/) · [已撤回的 32 KiB 预读](../benchmarks/results/actions-46987577299/) |
| 基础 VLESS | 32 KiB 下载缓冲让 VLESS TLS 四流在复测中比原版快 **15.5% / 4.8%**，x86-64 与 meow-rs 接近，ARM64 慢 **3.4%**。VLESS TCP 两架构吞吐也超过原版。[缓冲试验](../benchmarks/results/actions-46927790856/) · [复测](../benchmarks/results/actions-46932641955/) |
| Hysteria2 | 32 KiB 下载缓冲四流复测比 mihomo 快 **34.6% / 33.8%**，比 meow-rs 慢 **3.6% / 9.2%**，CPU/GiB 比两者低。UDP 发送侧共享分片缓冲未降低 4,096 字节 5k 档 CPU，ARM64 两台 P99 均升高，已撤回。该档 ARM64 丢包仍高于 mihomo。[四流下载](../benchmarks/results/actions-46937300029/) · [发送侧试验](../benchmarks/results/actions-47001991410/) · [接收侧试验](../benchmarks/results/actions-46952445890/) |
| 直连 | 独立回显进程补齐 ARM64 35k、40k 各 **8/8** 个等发包率配对。40k 四方丢包中位数均为 0%，当前 CPU 比 mihomo 低 **37% / 24%**；ARM64 SOCKS5 / HTTP CONNECT 4 KiB 吞吐仍约低 **9%**。[四机复测](../benchmarks/results/actions-46941742760/) · [旧负载阶梯](../benchmarks/results/actions-46925241917/) |
| DNS 与规则 | 热缓存 DNS 比原版快 **24% / 35%**，比 meow-rs 慢 **4% / 9%**。域名转换复用无稳定收益。[基准](../benchmarks/results/actions-46922728875/) · [复测](../benchmarks/results/actions-46923472864/) · [名称复用](../benchmarks/results/actions-46925241774/) |
| 其他协议 | TUIC v5 四流比原版快 **25% / 29%**，CPU/GiB 低约 **43% / 40%**。VMess 0.5 秒窗口 **16/16** 组有效，ARM64 吞吐仍比原版慢 **12.5%**；长流在 AEAD 帧 nonce 耗尽时主动断开，不能简单回绕。传统 Shadowsocks 读缓冲未取得稳定跨架构收益，已撤回。[补充基线](../benchmarks/results/actions-46922727129/) · [VMess 短窗口](../benchmarks/results/actions-46926590127/) · [长流诊断](../benchmarks/results/actions-46938180634/) · [Shadowsocks 与 Trojan](../benchmarks/results/actions-46925879847/) |

**AnyTLS 下载转发新实验。** [四机数据和简体图](../benchmarks/results/actions-46897397181/)比较了固定 main `74b9571`、原版 mihomo `v1.19.34`、meow-rs `v0.30.0` 和三个仅改变 AnyTLS 下载缓冲的同二进制档位。四流下，32 KiB 相对 8 KiB 在四台 runner 分别快 **13.3%、24.8%、17.8%、17.2%**，每 GiB 客户端 CPU 分别低 **21.5%、41.4%、16.5%、18.3%**。相对原版，x86-64 分别快 2.7%、7.4%，ARM64 分别慢 3.0%、4.8%。64 KiB 的收益与 32 KiB 接近，高并发 RSS 更高，因此选择 **32 KiB**。该优化只作用于 AnyTLS 常规 TCP 入站，其他协议留待兼容工作完成后研究。四机对比见[四流下载](../benchmarks/results/actions-46897397181/relay-4-streams.png)和[复用短流](../benchmarks/results/actions-46897397181/relay-reuse.png)。

首轮有 17/24 个同机轮次的六组都通过复用检查，复用图只使用这些配对轮次。两台 x86 的高并发负载分别在 8 流和 64 流预热中断。ARM64 一台的 64 流 main 出现 7 个连接失败，该台完整 64 流对比从图中剔除。本机独立 `strace` 三轮中，32 KiB 每 GiB 的客户端写调用中位数约 3.30 万次，8 KiB 为 13.14 万次。性能结论使用未追踪的 runner。64 KiB 专项兼容性首跑遇一次 ShadowTLS UDP 超时，8 KiB 对照及 64 KiB 重跑各通过 41 项 AnyTLS 专项差分。

**x86-64 补测。** [两机八流](../benchmarks/results/actions-46901432443/relay-8-streams.png)中，32 KiB 达到 10.39 Gbit/s，8 KiB 为 7.85，原版为 9.80，meow-rs 为 5.79。32 KiB 客户端 CPU 为 1.45 秒/GiB，8 KiB 为 2.29，原版为 1.37。两台的 64 流预热各重试一次后仍有提前 EOF，分别出现在 32 KiB 和 8 KiB。原始和审计保留了已完成轮次与错误，64 流 x86-64 尚无完整配对结论。[补测目录](../benchmarks/results/actions-46901432443/)

32 KiB 正式构建 `9ec5e75` 本地通过 41 项 AnyTLS 专项差分，[兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/46901432537) 两架构各通过 1,461 项全量差分和 Rust Anything 门禁。其他协议待兼容开发完成后，再按下行写调用/GiB、吞吐、CPU/GiB 和高并发 RSS 分别验证。

### 直连与上一轮 AnyTLS

以原版 mihomo `v1.19.34` 和固定的 main `b576746` 为同机对照。[本轮候选](../benchmarks/results/actions-46887864169/) `004a35a` 直接从接收缓冲区转发 AnyTLS 载荷，并把会话内双工缓冲上限从 16 KiB 提到 64 KiB。x86-64 和 ARM64 各两台 runner，每台交错跑 6 轮。以下按 x86-64、ARM64 顺序列出各架构两台机器中位数的中位数。

1. **AnyTLS 四流下载**达到 10.27 / 10.82 Gbit/s，比 main 快 1.9% / 6.7%，每 GiB 的客户端 CPU 开销低 6.6% / 10.4%。相对原版，吞吐仍低约 10% / 19%，单位 CPU 开销高约 22% / 46%。下载峰值 RSS 相对 main 为 +1.2% / −0.4%，高并发下的内存上限待测。
2. **AnyTLS 复用和 UDP**。18/24 个同机轮通过复用检查，三方短流成功速率的中位数均为 250 次/秒。当前短流客户端 CPU 比原版低约 55% / 50%，峰值 RSS 为 15.5 / 12.9 MiB，原版为 46.2 / 44.9 MiB。UDP 1 万包档实际发流均约 96 Mbit/s，丢包率中位数均为 0%，当前 P99 为 0.38 / 0.96 毫秒，原版为 0.89 / 1.70 毫秒。
3. **直连**。64 并发建连比原版快 13% / 14%，单位 CPU 开销低 49% / 42%。4 KiB 顺序回显在 ARM64 上仍慢约 8%，x86-64 的相对名次随批次变化。UDP 3 万包档丢包率中位数均为 0%，4 万包档当前为 23.17% / 3.04%，原版为 9.25% / 0.11%。该档实际发流相差约 7%，发生器也有漏发，仍需在相同实际发包速率下复测。

[AnyTLS TCP 与复用](../benchmarks/results/actions-46887864169/anytls-tcp.png) · [AnyTLS UDP](../benchmarks/results/actions-46887864169/anytls-udp.png) · [直连 TCP](../benchmarks/results/actions-46887864169/tcp.png) · [DNS 与 UDP](../benchmarks/results/actions-46887864169/dns-udp.png) · [CPU](../benchmarks/results/actions-46887864169/cpu.png) · [内存与体积](../benchmarks/results/actions-46887864169/memory-size.png)

## 复跑

在 Linux x86-64 或 ARM64 上从仓库根目录运行，需要 Python 3.11 以上、GNU `strip` 和 OpenSSL。固定版参考归档由脚本按 [版本锁定文件](../compat/reference.json) 下载并校验 SHA-256，也可传入 `--reference-archive /path/to/archive.gz`。

```sh
mkdir -p .cache/benchmark-b576746
git archive b576746 | tar -x -C .cache/benchmark-b576746
cargo +1.95.0 build --release --locked \
  --manifest-path .cache/benchmark-b576746/Cargo.toml \
  --target-dir .cache/benchmark-b576746/target
for suite in direct anytls; do
  GOMAXPROCS=4 TOKIO_WORKER_THREADS=4 python3 benchmarks/bench.py \
    --candidate .cache/benchmark-b576746/target/release/oxidepath \
    --suite "$suite" --rounds 6 --seconds 2 --warmup 0.5 \
    --udp-rate 10000 --udp-rate 20000 --udp-rate 30000 --udp-rate 40000 \
    > ".cache/benchmark-$suite.json"
done
```

加 `--scenario tcp-4k`、`--scenario anytls-reuse` 等可单独复测对应场景。以上命令运行原版和 main 两组，六轮各有三次先跑机会。优化分支的[工作流](../.github/workflows/performance.yml)默认开启 `compare_candidate`，本地可传 `--baseline` 指定单独构建的 main。三方对照的六轮覆盖全部运行顺序。

- **直连**。通过回环 SOCKS5 和 `MATCH,DIRECT` 转发，4 KiB 场景在单连接内顺序回显 10,000 次。活跃连接快照每 100 毫秒查询一次 `/connections`。
- **AnyTLS**。各客户端连接同一固定版 mihomo AnyTLS 回环服务端，验证临时 CA 与 SNI。TCP 流量目标绑定 `::1`，IPv4 代理链路保持独立。负载包括四流下载、每秒 250 个串行短流的复用、每秒 1 千 / 5 千 / 1 万个 1,200 字节 UDP 数据报。每档测 4 秒。复用在窗口前后检查服务端套接字，要求保有同一条已建立连接且未观测到新连接。图表按同机同轮配对，任一客户端未通过复用检查就剔除该组，原始报告和审计保留这些样本。服务端 CPU 随实际吞吐变化，下载效率按客户端每 GiB 的 CPU 时间比较。
- **尾延迟**。P95/P99 分别表示 95%/99% 的已完成请求能在该时间内收到响应。UDP 以有效回包的往返时间计算，结合实际发流、丢包率和漏发判读。
- **资源**。代理 CPU 取进程用户态与内核态时间，报告平均占用核心数和单位工作量开销。内存报告代理进程 RSS/PSS 的采样中位数和峰值。体积记录原始文件、剥离后二进制及其 gzip 大小。

### 内存占用

内存与性能基准都以固定版 mihomo 和[锁定版 meow-rs](../benchmarks/meow-lock.json) 为对照，内存脚本要求 `--meow`。先从 meow-rs 的 GitHub Release 下载锁定版归档，按锁文件核对 SHA-256 后解压，再与各 Oxidepath 正式构建一起运行：

```sh
python3 benchmarks/bench_memory.py --meow <meow 路径> --geosite <geosite.dat 路径> \
    main=<基线路径> candidate=<候选路径> > memory.json
python3 benchmarks/bench_memory.py --suite full --meow <meow 路径> --geosite <geosite.dat 路径> \
    main=<基线路径> candidate=<候选路径> > memory-full.json
python3 benchmarks/bench_memory.py --suite mapping --meow <meow 路径> \
    main=<基线路径> candidate=<候选路径> > memory-mapping.json
python3 benchmarks/bench_ssh.py --meow <meow 路径> --before <基线路径> \
    --candidate <候选路径> --fixture target/debug/examples/ssh_fixture --rounds 3 > memory-ssh.json
python3 benchmarks/bench_memory_tun.py --meow <meow 路径> \
    main=<基线路径> candidate=<候选路径> > memory-tun.json
```

[`bench_memory.py`](../benchmarks/bench_memory.py) 记录五种配置的空闲内存。最简配置与完整配置另测 1,000 条连接、下载后、断开后和连续重载后的内存，并按协议计算 500 条空闲连接的单条开销。

`bench_memory.py --suite mapping` 为所有程序复用同一份 `redir-host` 配置，DNS 应答缓存设为 256 项。回环上游为 8,192 个域名分别返回不同的 IPv4 地址，TTL 均为 1 秒。每个应答都核对类型与地址，同时检查上游收齐所有名称。启动 2 秒后、每 1,024 次查询后和负载结束后 10、70 秒采集 RSS、匿名内存与历史峰值。规则命中和反查淘汰顺序由[独立的黑盒对照](../compat/fake_ip_mapping_cases.py)检查。

[`bench_ssh.py`](../benchmarks/bench_ssh.py) 使用 [SSH 回环夹具](../examples/ssh_fixture.rs)，分别生成 Ed25519 和 `ssh-mldsa44-ed25519` 临时主机与用户密钥。每种算法复用同一份配置，先测空闲进程及预热后的共享 SSH 会话，再建立 500 条通道。每条先核对 1 KiB，再分批并发回显 64 KiB。载荷带各通道的源端口，截断或串线会使测试失败。记录连接、负载、静置 3 秒和全部关闭 28 秒后的进程 RSS、匿名内存与历史峰值，不计回显端。用 `--nodes` 增加同配置的节点数，仅第一个承载流量。每轮轮换顺序。旧版本不接受复合密钥、meow-rs 明确拒绝 SSH 时保留跳过记录。固定版与候选必须通过两种配置。

[`bench_memory_tun.py`](../benchmarks/bench_memory_tun.py) 在独立网络命名空间中分别测 `system` 和 `gvisor`。保持 300 条连接，每批 50 条，每条依次下载 20,000 和 1,000,000 字节。每批开始前后和传输中每隔约 50 毫秒采样一次，记录观测到的 RSS 峰值。每轮下载结束 1 秒后、断开连接 28 秒后再各测一次。任一下载中断都会使本次测量失败。[多平台接入后的 ARM64 原始记录](../benchmarks/results/2026-12-29-linux-aarch64-platforms/README.md) 区分了加入峰值采样前后的数据。

为 TUN 基准加上 `--reuse` 会在断开前继续复用原来的 300 条连接。每次静置 1、5、15 秒中的一个时长，采样仍连接时的 RSS，再让每条连接下载 1,000,000 字节并核对内容。报告同时记录各次复用的采样峰值、总耗时与有效载荷速率，包含客户端分批调度、内容检查和 RSS 采样的开销。

给 `bench_memory_tun.py` 加 `--upload` 可单独测客户端经 TUN 上传。每次写入后都由回环 SOCKS5 服务核对长度与内容，收到确认才算完成。与 `--reuse` 同用时，静置后的三轮也上传，覆盖从空闲状态恢复读取的路径。初次传输的采样键为 `upload-peak-*`、`uploaded-*`，续传的采样键与下载相同。两个方向分别运行并保留结果。

[`bench_tun_tcp.py`](../benchmarks/bench_tun_tcp.py) 用同样的独立网络命名空间和回环 SOCKS5 服务，测量已有连接对新连接的影响。按项目队列独占执行第一条命令。

```sh
python3 benchmarks/bench_tun_tcp.py --meow <meow 路径> \
    main=<基线路径> candidate=<候选路径> --held 0 128 512 \
    --stacks gvisor --flows 1 8 --mib 128 --rounds 3 --settle-seconds 28 > tun-tcp.jsonl
python3 benchmarks/bench_tun_tcp.py --summarize tun-tcp.jsonl
```

每条保持的连接先双向传输各 256 KiB 再静置 3 秒。零保持连接时用两条短连接分别预热收发。每轮新建一条或八条 TCP 连接，合计下载 128 MiB，再另建连接合计上传 128 MiB。计时包括建连、内容检查与上传回执。结束前让每条保持的连接再收发一次。汇总校验样本数、有效字节、速率与恢复数。输出依次为栈、程序、保持连接数、RSS（空闲、预热后、传输期间进程历史峰值、断开后）、吞吐中位数（Mbit/s）和代理进程 CPU 用时中位数（秒/GiB）。后两列按每种并发数先下载再上传。设 `--settle-seconds 0` 时省略断开后的内存采样。

`--suite full` 只复测完整配置。按参与对比的程序数决定轮数，每轮把排在首位的程序移到末尾，让每个程序在每种顺序下各启动一次。每次都建立 1,000 条连接，每条下载 2,000,000 字节，全部关闭 28 秒后测一次，再连续重载十次。阶段切换时额外读取 `/proc/<pid>/smaps`，记录主程序可执行段的常驻量和对齐情况。传输期间仍只读内存汇总，避免扫描所有映射影响峰值采样。

要观察长期重载，在 `--suite full` 下追加 `--reload-count 100 --reload-settle-seconds 90`。每次重载完成后等 3 秒，在第 1 次、此后每 10 次和最后一次采样。全部完成后额外静置 90 秒再读一次。长测同时记录文件描述符数和线程数，可识别随重载持续增长的资源。默认仍重载 10 次。

只测客户端转发连接时，可在 `bench_memory.py` 的命令末尾追加 `--suite connections --burst-bytes 262144 --protocol vmess vmess-ws ss2022-aes-128 hysteria2 tuic`。新增协议沿用背压测试的回环配置，服务端使用固定版 mihomo。测试服务端时，在 `bench_memory_inbound.py` 的命令末尾追加 `--burst-bytes 262144 --protocol vmess vmess-ws shadowsocks-2022 hysteria2 tuic`，改由固定版 mihomo 作客户端。

Naive 可选 `naive-http`、`naive-https`、`naive-quic`。默认单会话下，出站试验在 HTTPS 第 251 条、QUIC 第 101 条同时保持的连接上停止，固定版和候选程序一致。仅在 500 条连接的内存测试中，后两种传输的客户端使用 `insecure-concurrency: 5`，并在原始结果的 `relay_client_overrides` 中记录。额外会话会影响流量特征，程序默认配置及单流吞吐量测试均不作此调整。Sudoku v2 对应 `sudoku-v2`、`sudoku-v2-entropy`、`sudoku-v2-quic` 和 `sudoku-v2-http`。首字节等待期限短于沉默测试的采样间隔，故仅统计中转。对照程序若明确拒绝相关节点或监听器类型，记录为 `skipped`，连接失败仍记为失败。

两种角色下，每条连接先下载 1,000 字节，500 条全部建立后等 3 秒，按此时的匿名内存增量计算每条连接的开销。指定 `--burst-bytes` 后，按每批 100 条连接各下载一次指定字节数，再用相同负载上传。上传需要源站确认收齐，避免只测到本地写入缓冲区。记录下载和上传完成时（`downloaded`、`uploaded`）、各保持 3 秒后（`download_settled`、`settled`）和全部断开 28 秒后（`disconnected`）的内存。

服务端基准在建连或最初 1,000 字节下载失败时允许单条连接最多尝试 5 次。成功建立整组后，`connection_retries` 给出重试次数，新版脚本的 `retry_details` 另列连接序号、失败的尝试序号和异常。客户端基准失败时整组重测一次，首次失败记入 `retried`。重试没有增加用于计算单条连接开销的分母。

两个代理和回环源站在同一台机器时，不同目的端口的 TCP 连接可能共用同一个本地地址和端口。若到达代理服务端的来源恰好与它正在使用的直连出站地址相同，回环检测会拒绝新连接。`bench_memory.py --suite connections` 与 `bench_memory_inbound.py` 默认沿用 IPv4 回环。两者都可以加 `--relay-host ::1` 做对照，只让代理间的隧道走 IPv6，保持 SOCKS5 客户端、源站与沉默连接使用 IPv4。直连场景没有中间隧道。报告的 `relay_host` 给出选用的地址。

[`check_tunnel_retries.py`](../benchmarks/check_tunnel_retries.py) 复用这两套配置，轮换客户端和服务端，另一端始终为固定版。它依次尝试打开指定数量的连接，每条先下载 1,000 字节，失败不重试，最后让所有成功的连接再下载 32 字节。发生失败时只检查这次尝试新增的服务端日志，记录是否拒绝回环、拒绝日志中的来源是否与尝试开始时源站的活跃对端相同，以及源站新接收的连接数。默认一组有 26 次失败就停止新增连接，仍检查已连通的连接。该检查用于归因，不参与吞吐和内存汇总。

```sh
python3 -B benchmarks/check_tunnel_retries.py candidate=target/release/oxidepath \
  --protocol vmess --count 1000 --rounds 4
```

1,000 条连接的下载和 500 条连接的追加传输都在开始时、传输期间每约 50 毫秒及每批完成时采样。`download_peak` 和 `upload_peak` 分别保存两个方向上 RSS 最大的样本，每个采样点的 `peak_rss_mib` 是该进程从启动到采样时的历史峰值。传输不完整的轮次不计为有效结果。配置和连接测量报告里的 `geosite_sha256` 可用于核对加载的规则库。

各方使用同一份配置，只有一处例外：meow-rs 的入站默认只接受 256 条并发连接，因此单独传入 `max-connections: 0`。meow-rs 会忽略 Trojan 节点的 `client-fingerprint`，TUN 的 `gvisor` 一档实际运行它自己的 lwIP 栈。

2026-12-23 在 4 核 ARM64 主机上的结果如下，单位 MiB，每条连接一项为 KiB。[原始数据](../benchmarks/results/2026-12-23-linux-aarch64-alpha4/)，优化前的[上一轮数据](../benchmarks/results/2026-12-23-linux-aarch64-four-way/)

| 场景 | mihomo | meow-rs | alpha.3 | alpha.4 |
| --- | ---: | ---: | ---: | ---: |
| 最简配置，空闲 | 37.8 | 15.1 | 20.9 | 15.9 |
| 完整配置，空闲 | 73.7 | 53.0 | 167.2 | 29.1 |
| 完整配置，1,000 条连接下载后 | 97.5 | 176.0 | 217.8 | 45.3 |
| 完整配置，全部断开后 | 97.7 | 39.0 | 218.3 | 31.1 |
| 完整配置，重载 10 次 | 83.1 | 78.4 | 354.7 | 37.5 |
| TUN（gvisor），300 条连接下载后 | 71.0 | 51.3 | 82.3 | 53.8 |
| TUN（gvisor），全部断开后 | 71.1 | 17.2 | 82.9 | 19.0 |
| AnyTLS，每条空闲连接 | 75.0 | 70.2 | 55.9 | 24.4 |

alpha.5 以同样方法复测，各场景与 alpha.4 相差不超过 1.5 MiB：完整配置空闲 29.4 MiB，1,000 条连接下载后 43.9 MiB，全部断开后 31.8 MiB；mihomo 同批为 89.3、95.4 和 96.2 MiB。[原始数据](../benchmarks/results/2026-12-24-linux-aarch64-alpha5/)

alpha.7 在同一台主机上复测，单位 MiB，每条连接一项为 KiB。被测程序是提交 `05eea48` 的打包产物。[原始数据](../benchmarks/results/2026-12-24-linux-aarch64-alpha7/)

| 场景 | mihomo | meow-rs | alpha.6 | alpha.7 |
| --- | ---: | ---: | ---: | ---: |
| 最简配置，空闲 | 37.2 | 15.1 | 15.9 | 15.7 |
| 完整配置，空闲 | 74.0 | 52.5 | 29.1 | 28.9 |
| 完整配置，1,000 条连接下载后 | 96.1 | 176.8 | 45.6 | 36.0 |
| 完整配置，全部断开后 | 96.6 | 36.9 | 31.3 | 30.6 |
| 完整配置，重载 10 次 | 89.1 | 114.9 | 38.0 | 38.1 |
| 直连，每条空闲连接 | 21.9 | 25.2 | 15.6 | 6.3 |
| AnyTLS，每条空闲连接 | 74.5 | 70.0 | 24.2 | 14.7 |
| Trojan，每条空闲连接 | 70.9 | 49.4 | 20.7 | 11.3 |
| VLESS，每条空闲连接 | 64.7 | 49.6 | 20.9 | 10.9 |
| Hysteria2，每条空闲连接 | 26.2 | 30.9 | 16.8 | 8.0 |

以上每条连接的开销在客户端一侧测得。

[`bench_memory_inbound.py`](../benchmarks/bench_memory_inbound.py) 测作服务端时每条客户端连接的开销。中转连接由固定版 mihomo 经各协议保持 500 条空闲连接，沉默连接是 1,000 条不发完握手的 TCP 连接。单位 KiB，每格依次为 mihomo / meow-rs / alpha.6 / alpha.7，“—”表示不适用或无法以该配置启动。

| 协议 | 中转连接 | 沉默连接 |
| --- | ---: | ---: |
| SOCKS5 | 21.7 / 25.2 / 15.8 / 6.8 | 3.2 / 8.4 / 27.8 / 10.0 |
| HTTP | 35.2 / 25.2 / 14.3 / 7.0 | 5.9 / 8.4 / 27.6 / 11.5 |
| Shadowsocks | 45.9 / 52.8 / 44.0 / 28.5 | 4.2 / 28.6 / 35.7 / 15.7 |
| Shadowsocks 2022 | 53.7 / 31.1 / 57.1 / 37.1 | 4.1 / 8.6 / 35.7 / 15.8 |
| Trojan | 62.7 / — / 52.4 / 18.2 | 8.4 / — / 34.8 / 13.9 |
| Trojan WebSocket | 72.3 / — / 72.5 / 31.3 | 11.4 / — / 34.7 / 13.8 |
| Trojan gRPC | 42.4 / — / 16.4 / 16.6 | 11.8 / — / 34.8 / 13.9 |
| VLESS | 63.9 / — / 48.5 / 34.8 | 11.7 / — / 35.9 / 15.2 |
| VLESS Vision | 64.5 / 53.0 / 59.2 / 38.9 | 11.3 / 35.0 / 35.9 / 15.1 |
| VMess | 104.4 / — / 41.0 / 26.2 | 12.0 / — / 35.3 / 13.9 |
| VMess WebSocket | 102.2 / — / 66.4 / 27.2 | 11.5 / — / 35.2 / 13.9 |
| AnyTLS | 77.0 / 66.4 / 59.2 / 40.3 | 8.7 / 31.8 / 33.1 / 13.8 |
| TrustTunnel | 42.8 / — / 7.4 / 7.2 | 11.5 / — / 32.5 / 13.8 |
| Hysteria2 | 30.7 / — / 12.5 / 10.6 | — |
| TUIC | 27.4 / — / 9.6 / 9.4 | — |

沉默连接仍比 mihomo 多约 2～12 KiB，中转连接只在 Shadowsocks 2022 上高于 meow-rs。

alpha.4 同批性能数据为 8 轮中位数：

| 项目 | mihomo | meow-rs | alpha.3 | alpha.4 |
| --- | ---: | ---: | ---: | ---: |
| 直连，4 流吞吐（Gbit/s） | 19.1 | 19.1 | 19.1 | 19.2 |
| 直连，4 KiB 往返每次 CPU（µs） | 63.0 | 58.5 | 61.5 | 52.5 |
| 直连，新建连接每次 CPU（µs） | 855 | 540 | 435 | 431 |
| AnyTLS，32 流下载（Gbit/s） | 6.65 | 4.92 | 6.00 | 6.37 |
| AnyTLS，下载 CPU（秒/GiB） | 1.95 | 3.25 | 2.24 | 2.19 |
| AnyTLS，32 流上传（Gbit/s） | 2.02 | 2.04 | 1.95 | 2.11 |
| AnyTLS，上传 CPU（秒/GiB） | 2.78 | 2.51 | 3.14 | 2.17 |
| UDP 每秒 3 万包，丢包（%） | 0.99 | 0.77 | 18.8 | 1.71 |

落后 mihomo 的项目为 AnyTLS 下载（吞吐低 4%，CPU/GiB 高 12%）和 UDP 每秒 3 万包的丢包。256 条活跃连接的往返延迟比 mihomo 低约 51%，但比 alpha.3 高约 17%。

#### alpha.9 的完整配置与重载

2026-12-26 在同一台四核 ARM64 主机上，用相同配置对照固定版 mihomo、锁定版 meow-rs、alpha.8 和 alpha.9 发布前的优化构建。下表单位为 MiB。最简配置取十次启动后第 8 秒的中位数，其他行来自同一次完整配置测试。每条连接下载 2,000,000 字节，全部下载完成后保留连接，再统一断开。最后一次断开 28 秒后读回落值。[原始数据](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/)

| 场景 | mihomo | meow-rs | alpha.8 | alpha.9 |
| --- | ---: | ---: | ---: | ---: |
| 最简配置，空闲 | 37.5 | 15.1 | 15.8 | 16.2 |
| 完整配置，空闲 | 75.7 | 53.9 | 29.2 | 29.2 |
| 完整配置，1,000 条连接下载期间的采样峰值 | 97.5 | 175.0 | 36.4 | 36.5 |
| 完整配置，1,000 条连接下载后 | 97.5 | 175.1 | 36.4 | 36.5 |
| 完整配置，连接全部断开后 | 97.8 | 37.4 | 31.2 | 31.3 |
| 完整配置，重载 10 次 | 93.3 | 84.2 | 38.4 | 39.6 |

#### alpha.10 的完整配置与重载

2026-12-26 在同一台四核 ARM64 主机上，用相同配置对照固定版 mihomo、锁定版 meow-rs、alpha.9 和 alpha.10 发布前的优化构建。单位为 MiB。最简配置取十次启动后第 8 秒的中位数，其他行来自同一轮完整配置测试。每条连接下载 2,000,000 字节，全部下载完成后保留连接，再统一断开。最后一次断开 28 秒后读回落值。[原始数据](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/)

| 场景 | mihomo | meow-rs | alpha.9 | alpha.10 |
| --- | ---: | ---: | ---: | ---: |
| 最简配置，空闲 | 37.3 | 15.1 | 15.5 | 16.1 |
| 完整配置，空闲 | 80.3 | 55.0 | 29.0 | 29.5 |
| 完整配置，1,000 条连接下载期间的采样峰值 | 99.2 | 179.8 | 36.3 | 36.8 |
| 完整配置，1,000 条连接下载后 | 99.2 | 179.8 | 36.3 | 36.8 |
| 完整配置，连接全部断开后 | 99.8 | 40.5 | 31.3 | 31.6 |
| 完整配置，重载 10 次 | 91.5 | 84.5 | 38.6 | 38.3 |

#### alpha.11 的完整配置与重载

2026-12-27 在同一台四核 ARM64 主机上轮换测量，单位为 MiB。最简配置取十次启动后第 8 秒的中位数，完整配置取首次测量和四轮复测的中位数。[原始数据与各轮读数](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/#完整配置与最简配置)包括启动、下载、断开、重载时的 RSS 和匿名内存。

| 场景 | mihomo | meow-rs | alpha.10 | alpha.11 |
| --- | ---: | ---: | ---: | ---: |
| 最简配置，空闲 | 37.2 | 15.4 | 18.4 | 16.0 |
| 完整配置，空闲 | 80.4 | 51.2 | 32.1 | 29.5 |
| 完整配置，1,000 条连接下载期间的采样峰值 | 101.1 | 178.2 | 39.1 | 36.9 |
| 完整配置，1,000 条连接下载后 | 101.1 | 178.3 | 39.1 | 36.9 |
| 完整配置，连接全部断开后 | 101.4 | 39.0 | 33.9 | 31.7 |
| 完整配置，重载 10 次 | 85.9 | 84.5 | 40.8 | 38.9 |

首次下载的采样峰值为 44.5 MiB，后四轮在 36.7～37.0 MiB。五次峰值的匿名内存均在 15.6～15.8 MiB，首轮没有单独记录可执行段驻留量。

### 大配置校验

[`bench_config.py`](../benchmarks/bench_config.py) 在 Linux 上比较四个程序运行 `-t` 的耗时。最简配置只设置静默日志与直连规则。另两组使用内存测试里的六类节点，各有 300 或 3,000 个节点和一个手动选择组。相同规模写入的配置逐字节相同。先验证每个程序会拒绝一份语法错误的配置，再按规模各预热一次。每次在新的临时目录里校验，每轮将第一个程序移到末尾。

```sh
python3 -B benchmarks/bench_config.py --meow /path/to/meow --baseline /path/to/previous \
    --candidate target/release/oxidepath --rounds 8 > config.json
python3 -B benchmarks/bench_config.py --summarize config.json
```

`wall_ms` 包括创建子进程到退出的时间，`cpu_ms` 取子进程用户态与内核态时间之和，均为各轮中位数。两列百分比先在同轮除以 `baseline` 的相应耗时，再取比值的中位数。计时不含配置生成和写盘。校验期间不会实际拨号，这组数字不代表完整服务的启动时间。不同程序的校验范围也可能有差异。

### 最简配置的启动内存

记录进程 RSS 时，匿名内存和可执行文件的驻留页都算在内。[alpha.9 的首次测量](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/memory.json)中，最简配置下候选程序空闲时的 RSS 达到 40.1 MiB，其中匿名内存只有 1.7 MiB。四个程序以相同配置重新启动，轮换次序，[第一组五轮](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/idle.jsonl)和[第二组五轮](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/idle-repeat.jsonl)共 10 轮。下表取每次混合端口就绪 8 秒后的读数，单位 MiB。

| 程序 | 空闲 RSS 中位数 | 空闲 RSS 范围 | 匿名内存中位数 | 可执行文件代码段 RSS 中位数 |
| --- | ---: | ---: | ---: | ---: |
| mihomo | 37.5 | 37.3～37.8 | 7.3 | 15.1 |
| meow-rs | 15.1 | 15.1～15.2 | 3.1 | 7.8 |
| alpha.8 | 15.8 | 15.8～15.9 | 1.7 | 12.6 |
| alpha.9 | 16.2 | 15.6～16.5 | 1.7 | 13.0 |

为检查波动来源，将同一个优化构建按打包脚本的方式用 `install` 复制，再交替启动编译产物和安装副本。两者的 SHA-256 相同。[各启动 128 次](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/idle-files.jsonl)，就绪 0.2 秒后读取 `/proc/<pid>/smaps`。两者各有 3 次可执行映射与文件偏移按 2 MiB 对齐。这 3 次里，编译产物的主程序可执行段有 37,760 KiB 驻留，进程 RSS 为 40.2 MiB。安装副本的可执行段有 12,224 KiB 驻留，进程 RSS 为 15.3 MiB。安装副本全部 128 次都在 15.2～15.3 MiB 之间。该现象限于这台主机上的文件和映射条件，单次读数无法代表长期占用。

另在同机用 [alpha.9 的 ARM64 正式包](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.9) 解压出的程序[启动 128 次](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/alpha9-package-idle.jsonl)。就绪 0.2 秒后 RSS 为 15.6～15.7 MiB，其中 3 次按 2 MiB 对齐，RSS 均为 15.7 MiB。该测试只检查正式包的空闲内存，不计入四方对照。

```sh
python3 benchmarks/bench_idle_rss.py alpha8=/path/to/alpha.8/oxidepath \
    candidate=target/release/oxidepath --meow /path/to/meow --rounds 10 > idle.jsonl
install -Dm 0755 target/release/oxidepath tmp/installed/oxidepath
python3 benchmarks/bench_idle_rss.py candidate=target/release/oxidepath \
    installed=tmp/installed/oxidepath --rounds 128 --wait 0.2 > idle-files.jsonl
```

再加上 `--scenario nodes` 可只加载与内存测试相同的 300 个节点和一个手动选择组。两种配置分开保存，`readme_tables.py` 会拒绝把节点配置混入最简配置。判断 RSS 波动时同时看匿名内存、代码段的驻留页数和 `FilePmdMapped`，不能只按映射的起点是否对齐来判断是否使用了大页。

```sh
python3 benchmarks/bench_idle_rss.py alpha9=/path/to/alpha.9/oxidepath \
    candidate=target/release/oxidepath --scenario nodes --meow /path/to/meow \
    --rounds 8 > idle-nodes-all.jsonl
python3 benchmarks/bench_idle_rss.py alpha9=/path/to/alpha.9/oxidepath \
    candidate=target/release/oxidepath --scenario nodes --rounds 128 --wait 0.25 \
    > idle-nodes-pair.jsonl
```

alpha.10 的 300 节点场景首次记录到 29.3 MiB 空闲 RSS，其中匿名内存为 2.8 MiB。四方各复测 8 次，监听就绪 8 秒后 RSS 中位数依次为 mihomo 42.3、meow-rs 18.4、alpha.9 20.8、alpha.10 21.3 MiB。另做两轮各 128 次短启动，每轮都在同一个候选程序上测到 4 次 29.4 MiB，主要变化在可执行段的驻留页。按打包脚本复制的同一程序 128 次均为 21.3～21.4 MiB。[各轮原始记录和映射明细](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/#300-个节点的启动内存)

### 500 条连接双向传输后的内存

alpha.9 的[客户端](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/memory-client.json)和[服务端](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/memory-inbound.json)各自连接固定版对端。预热后，每条连接先收到 1,000 字节，再分批下载和上传各 256 KiB。每格依次为预热后空闲、连接与传输期间采样峰值、传输结束后继续保持连接 3 秒、关闭全部连接 28 秒后的进程 RSS，单位 MiB。破折号表示这组配置下未完成测量。[复跑方法和连接重试记录](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/)

| 测试端 | 协议 | mihomo | meow-rs | alpha.8 | alpha.9 |
| --- | --- | ---: | ---: | ---: | ---: |
| 客户端 | VMess | 38.8 / 75.0 / 75.0 / 75.1 | 14.9 / 166.2 / 166.2 / 15.3 | 20.0 / 24.8 / 24.8 / 21.5 | 20.0 / 24.7 / 24.7 / 21.2 |
| 客户端 | VMess WebSocket | 38.4 / 79.0 / 79.0 / 79.1 | 15.9 / 183.3 / 183.3 / 15.7 | 20.6 / 25.8 / 25.8 / 22.5 | 20.8 / 25.6 / 25.6 / 22.7 |
| 客户端 | Shadowsocks 2022 | 38.5 / 58.7 / 58.7 / 59.0 | 14.4 / 139.6 / 139.6 / 15.1 | 18.7 / 55.8 / 55.8 / 21.6 | 18.4 / 55.5 / 55.5 / 21.3 |
| 客户端 | Hysteria2 | 40.1 / 87.9 / 87.9 / 88.3 | 16.0 / 110.9 / 103.6 / 19.3 | 23.1 / 43.5 / 43.5 / 27.3 | 23.0 / 41.4 / 40.8 / 27.7 |
| 客户端 | TUIC | 40.4 / 93.3 / 93.3 / 93.8 | — | 22.1 / 43.7 / 43.3 / 28.7 | 22.1 / 43.1 / 42.9 / 28.6 |
| 服务端 | VMess | 39.0 / 125.3 / 125.3 / 125.4 | — | 21.1 / 42.2 / 42.2 / 23.1 | 22.1 / 43.6 / 43.6 / 24.1 |
| 服务端 | VMess WebSocket | 40.1 / 133.4 / 133.4 / 133.4 | — | 21.9 / 44.2 / 44.2 / 24.3 | 22.2 / 43.8 / 43.8 / 24.5 |
| 服务端 | Shadowsocks 2022 | 38.7 / 93.6 / 93.6 / 94.0 | 14.4 / 130.5 / 130.5 / 15.5 | 18.9 / 68.3 / 68.3 / 23.8 | 18.8 / 68.4 / 68.4 / 23.9 |
| 服务端 | Hysteria2 | 40.5 / 92.1 / 92.1 / 92.3 | — | 22.7 / 43.7 / 43.4 / 28.4 | 22.7 / 42.3 / 42.3 / 28.4 |
| 服务端 | TUIC | 39.7 / 92.3 / 92.3 / 92.7 | — | 21.6 / 40.6 / 37.1 / 26.6 | 22.0 / 42.0 / 40.0 / 27.0 |

10 组中 alpha.9 的采样峰值都低于 mihomo。Shadowsocks 2022 在客户端的差距最小，保持连接时仅低 3.2 MiB。作服务端时，停止收发后仍占用 68.4 MiB，断开连接后降至 23.9 MiB。

### HTTP 正向代理的长连接

发布对照可用 [summarize_relay_memory.py](../benchmarks/summarize_relay_memory.py) 一次复算 HTTP 和 UDP 的内存。各行按阶段列出 RSS（MiB）、匿名内存（MiB）和打开的文件描述符数。HTTP 各列取三轮中位数，UDP 的峰值取 16 轮回显中 RSS 最大的那个采样点。程序按架构和 SHA-256 对齐，避免把不同构建的两组结果合并。

```sh
python3 -B benchmarks/summarize_relay_memory.py memory-http.json memory-post.json memory-udp*.json memory-ss*.json
```

复算只接受下文的标准负载。HTTP 要求源站同时等到 500 个未收完的 POST，拒绝复用的程序单独列出。UDP 逐跳检查 500 条会话并核对关闭后的采样时间，若发生重测会列出次数。加了 `--ready-hold` 的诊断数据不与正式结果混用。

[`bench_http_forward.py`](../benchmarks/bench_http_forward.py) 测量非 CONNECT 的 HTTP/1.1 转发。每条连接先发 GET 并校验路径，再发 64 KiB POST，最后四个字节包含连接编号。所有连接都写完前缀后等待 0.5 秒，记录此时源站还在接收正文的请求数。补齐编号后核对每份完整回显，再在同一客户端连接上发一次 GET。报告同时记录源站累计连接数，便于区分上游复用和重新拨号。

默认保持 500 条客户端连接，负载期间每隔约 20 毫秒采样一次，完成后保持 2 秒，再断开并等待 10 秒。每轮将第一个程序移到末尾。三个阶段的请求必须都成功，响应状态、长度、内容和源站请求总数都要吻合。如果首轮 GET 全部返回正确内容并明确带有 `Connection: close`，记录为不支持复用，不计入长连接结果。若只有部分连接要求关闭，或在第二次请求后提前关闭，则本次测量失败。

加 `--single-post` 可在相同的 500 条新连接上只发 POST，省去前后两次 GET，并将 `Proxy-Connection` 设为 `close`。同样在最后四个字节到达前采样，并完整校验回显。这一组用于比较无法复用普通 HTTP 连接的程序。两种模式的负载和结果分别汇总。

客户端从 `127.0.0.2` 连接代理。代理和源站均监听 `127.0.0.1`。这样即使内核给两段连接分配相同的源端口，也不会把客户端误认成代理自己的直连出站。报告在 `client_ip` 中记录这个地址，所有程序都保留默认的回环检测设置。

排查转发失败时，可加 `--log-level warning` 给各程序启用警告日志。报告中的 `config` 记录实际设置。测试失败时输出程序名、轮次、源站收到的连接与请求数。若收到了错误应答，还会标出方法、路径编号和状态行。失败后退出，整组重测。

```sh
python3 benchmarks/bench_http_forward.py --count 500 --rounds 3 \
    --meow /path/to/meow --baseline /path/to/alpha.10/oxidepath \
    --candidate target/release/oxidepath > memory-http.json
python3 benchmarks/bench_http_forward.py --count 500 --rounds 3 --single-post \
    --meow /path/to/meow --baseline /path/to/alpha.10/oxidepath \
    --candidate target/release/oxidepath > memory-post.json
```

[alpha.11 的四方对照](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/#http-正向代理)中，500 条保活连接的传输峰值从 alpha.10 的 86.2 MiB 降至 66.6 MiB，关闭 10 秒后的 RSS 从 62.3 降至 21.1 MiB。单次 POST 的相应读数从 68.8 和 58.7 MiB 降至 58.7 和 20.7 MiB。meow-rs 的首个 GET 返回 `Connection: close`，仅对比单次 POST。

### UDP 会话与高包率回显

`bench_memory.py --suite udp` 使用混合端口和 DIRECT。启动 2 秒后测空闲，建立 500 个独立的 SOCKS5 UDP 关联，记录尚未发送数据时的内存。之后依次经每个关联收发一个 1,200 字节数据报，重复 16 遍，每遍采样一次。回显端检查会话编号和轮次，确认 500 个来源始终独立且不变。客户端核对完整的 SOCKS5 头部和负载。收发完成 1 秒后记录内存，关闭客户端及其控制连接，10 秒和 70 秒后再取样。每次同时记录文件描述符数，用来区分控制连接和等待空闲超时的 UDP 会话。

要区分 UDP 会话自然过期与新包到达后触发的清理，可用同一配置分别加 `--udp-after-close quiet` 和 `--udp-after-close echo` 各测一次。两组都在客户端关闭后持续采样到第 91 秒。前者保持安静，后者在第 66 秒新建一个关联，发出并核对一次回显后关闭该关联，再记录当时的 RSS 和文件描述符数。各时点的 `elapsed_seconds` 为相对原有客户端关闭完毕的实际时间，包含回显与采样耗时。

在 `--suite udp` 上增加 `--udp-socks5-via direct` 时，所有请求经一个固定版 SOCKS5 出站。把 `direct` 换成 `ss` 或 `socks5`，可在它之前再经过另一进程上的 Shadowsocks 或 SOCKS5。最后一跳始终连接同一个回显端。基准从各跳的控制器分别核对目标端口与 500 个 UDP 会话，只统计被测客户端的内存。

用 `--udp-xudp vless` 或 `--udp-xudp vmess` 测单跳 XUDP。两者均由固定版接收，仅在回环使用明文 VLESS，VMess 采用 AEAD 认证与 AES-128-GCM。脚本逐条核对源端口和固定版控制器中指向回显端口的 UDP 会话数。内存与包率脚本均可使用此参数。

同机建立大量 XUDP 会话时，新的 TCP 源端口可能与固定版中继已有的 UDP 出站端口同号，触发误判。脚本只对这个专用的回环中继设置 `DISABLE_LOOPBACK_DETECTOR=true`，所有被测进程保留默认检测。回显目标始终是测试程序独立绑定的 UDP 端口。

将上述选项换为 `--udp-ss-via direct`、`--udp-ss-via ss` 或 `--udp-ss-via socks5`，可用相同负载测量末跳为 Shadowsocks 的 UDP 链路。末跳采用 AES-128-GCM，前置代理和末跳分别由两个独立的固定版进程提供。

[alpha.11 的五条 UDP 路径](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/#500-个-udp-会话)中，500 个会话通过双层 SOCKS5 时，RSS 采样峰值从 alpha.10 的 70.4 MiB 降至 34.2 MiB。前置节点为 Shadowsocks、末跳为 SOCKS5 时，从 78.8 降至 40.5 MiB。双层 Shadowsocks 在 alpha.10 上未收到回显，alpha.11 完成 8,000 次回显，两跳各核对到 500 个会话。此时峰值为 51.4 MiB，mihomo 为 88.8 MiB，meow-rs 为 48.5 MiB。

包率测试的 `bench.py --scenario udp` 也接受这两组选项。例如测量经 Shadowsocks 拨号的 SOCKS5 路径时，运行以下命令。

```sh
python3 benchmarks/bench.py --scenario udp --udp-origin-process --udp-socks5-via ss \
    --udp-rate 10000 --seconds 6 --rounds 4 --baseline /path/to/previous \
    --candidate target/release/oxidepath --meow /path/to/meow --keep-going > udp-socks5-via-ss.json
```

对每种程序、每轮和每档包率都重新建立各跳服务。计时前后各查一次每跳的控制器，按预期目标端口核对单个 UDP 会话。未完成预热或中转路径不符的组合记录在 `trial_failures`，不能把绕过前置代理的结果当成有效样本。CPU 和 RSS 只计被测客户端。输出里的 `direct` 仍是直接访问回显端的对照。

`bench.py` 单独测一个关联的连续回显。每轮预热 1 秒、发包 4 秒，使用独立的回显进程。发包端错过的时隙计入 `missed_schedule`，丢包率以实际发送成功的包数为分母。四个代理进程依次运行，只有同轮实发率均达到目标的 95%，最高和最低实发率之差不超过目标的 2% 时，才将这轮纳入比较。另测的无代理回环只用于检查发包能力。

```sh
python3 benchmarks/bench_memory.py --suite udp --meow /path/to/meow \
    alpha8=/path/to/alpha.8/oxidepath candidate=target/release/oxidepath > memory-udp.json
python3 benchmarks/bench_memory.py --suite udp --udp-socks5-via ss --meow /path/to/meow \
    candidate=target/release/oxidepath > memory-udp-ss.json
python3 benchmarks/bench.py --scenario udp --udp-origin-process --rounds 4 \
    --udp-rate 10000 --udp-rate 30000 --meow /path/to/meow \
    --baseline /path/to/alpha.8/oxidepath --candidate target/release/oxidepath > udp.json
```

使用 `--udp-isolate` 时，当前进程允许使用的 CPU 至少要有四个。程序将 CPU 编号从小到大排序，最后一个用于发包，倒数第二个用于回显，其余用于代理。实际分配写入结果中的 `parameters.udp_cpu_sets`。这个选项只适用于 `--scenario udp --udp-origin-process`。代理可用的 CPU 数量发生变化，两种调度方式的测量应分开比较。

运行 `python3 -B benchmarks/summarize_udp.py "$results/udp.json" "$results/udp-isolated.json"`，可分别复算两种调度下的轮次与中位数。`results` 指向[本次原始数据目录](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/)。脚本检查各程序的发包、漏发、及时回复、迟到和丢包计数，按同轮实发率配对。若一个档位没有可比轮次，只报告配对数量和直接回环发包率。

每个回包消耗的 CPU 时间用代理进程实际消耗的 CPU 总秒数除以收到的有效回包数，含计时结束后收齐的迟到包。CPU 采样持续到接收结束，因此不能简单用平均占用核数乘以发包秒数。复算先按同轮求候选版与上一版的比值，再取中位数，同时列出候选版消耗更少的轮数。如果任一可比轮没有回包、CPU 读数为零或低于有效采样精度，不汇总该程序的单包开销。

排查丢包时，在单个代理直连回显端的配置下加 `--udp-socket-drops`。程序在预热后和计时结束后分别从 Linux 的 `/proc/self/net/udp` 和 `udp6` 读取本次测试套接字的丢包计数。只统计发包端、代理监听端、代理其余 UDP 套接字和回显端。任一套接字在计时期间重建或计数回退时，该次测量无效。汇总中的 `lost` 和各段数字是可比轮次的计数之和，`residual` 是未收到的包数减去四段内核丢包数。它不能单独说明在哪个进程丢包。

加 `--udp-socket-limits` 时同时采集丢包计数，计时后用 iproute2 的 `ss` 查询本轮使用的 UDP 端口，只保留与该轮套接字 inode 一致的接收上限，并与回显端读取的 `SO_RCVBUF` 交叉核对。复算列出可比轮次中出现过的上限。该值表示内核允许排队的字节数，实际占用随流量变化。

可再加 `--udp-echo-rcvbuf 1048576`，单独向内核申请 1 MiB 的回显端接收缓冲。报告保留 `SO_RCVBUF` 的实际读数，可能与申请值不同。该选项不改代理或发包端的缓冲，也不更改系统参数。复算时分开报告不同缓冲设置下的结果。这三个诊断选项都要求 `--suite direct --scenario udp --udp-origin-process`，不与多跳选项合用。

[500 个 UDP 会话的实测](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/memory-udp.json)中，每个程序完成 8,000 次回显。内存为进程 RSS，单位 MiB。

| 程序 | 空闲 | 关联 | 收发采样峰值 | 持有连接 | 关闭 10 秒后 | 关闭 70 秒后 | 文件描述符（空闲 / 持有 / 关闭 10 秒 / 关闭 70 秒） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| mihomo | 36.7 | 41.3 | 65.4 | 65.4 | 65.4 | 66.4 | 8 / 1008 / 508 / 8 |
| meow-rs | 13.6 | 20.2 | 28.5 | 28.5 | 28.5 | 14.1 | 10 / 1510 / 10 / 10 |
| alpha.8 | 14.9 | 15.7 | 27.0 | 27.0 | 27.0 | 19.9 | 11 / 1011 / 511 / 11 |
| alpha.9 | 14.9 | 15.8 | 27.0 | 27.0 | 27.1 | 20.1 | 11 / 1011 / 511 / 11 |

关闭客户端 10 秒后，两个 oxidepath 构建和 mihomo 均比空闲时多 500 个文件描述符，70 秒后回到初始数量。此时 alpha.9 的匿名内存为 5.1 MiB，启动时为 1.6 MiB。

[alpha.9 的常规调度对照](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/udp.json)中，1 万包档四轮都能配对，3 万包档四轮均未达到要求。下表列出通过配对的各轮中位数。P99 表示有效回包的往返时间，CPU 核数为代理进程占用的平均核数。

| 目标包数/秒 | 实现 | 配对轮次 | 实发包数/秒 | 丢包率 | P99（ms） | CPU 核数 |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 10,000 | mihomo | 4/4 | 9,991 | 0.000% | 2.206 | 1.03 |
| 10,000 | meow-rs | 4/4 | 9,984 | 0.000% | 1.790 | 0.60 |
| 10,000 | alpha.8 | 4/4 | 9,995 | 0.000% | 1.106 | 0.53 |
| 10,000 | alpha.9 | 4/4 | 9,988 | 0.000% | 0.872 | 0.51 |

[单独分配 CPU 的 3 万包档复测](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/udp-isolated.json)给代理留出两个 CPU。第 1、4 轮可以配对，第 2、3 轮实发率之差分别达到目标的 3.56% 和 2.46%。只有两轮可比，高包率结果只作为本机诊断。

| 目标包数/秒 | 实现 | 配对轮次 | 实发包数/秒 | 丢包率 | P99（ms） | CPU 核数 |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 30,000 | mihomo | 2/4 | 29,477 | 1.986% | 5.328 | 1.13 |
| 30,000 | meow-rs | 2/4 | 29,431 | 0.605% | 6.175 | 1.20 |
| 30,000 | alpha.8 | 2/4 | 29,374 | 1.633% | 4.730 | 0.96 |
| 30,000 | alpha.9 | 2/4 | 29,673 | 1.117% | 3.425 | 0.95 |

### Tailscale 加密 DNS 的复用和回收

[`bench_tailnet_dns.py`](../benchmarks/bench_tailnet_dns.py) 在独立的 Linux 网络命名空间中复用 [Headscale、官方对端和本地加密 DNS 夹具](../compat/tailscale_doh_cases.py)。HTTP/1.1 与 HTTP/2 各查询 512 个不同的名字，交替发送，共 8 个工作线程。测试地址只绑定在该命名空间的回环设备上。检查每个应答和解析器收到的请求，通过测试端实际看到的源端口数衡量复用。端口可能重用，因此不将其视为精确的握手次数。

```sh
cargo build --locked --example doh_h2_fixture
python3 -B benchmarks/bench_tailnet_dns.py target/release/oxidepath \
  --h2-fixture target/debug/examples/doh_h2_fixture --rounds 3 > tailnet-dns.json
```

每轮轮换程序顺序。采集尾网就绪后、查询完成时、空闲 5 秒和 15 秒以及重新查询后被测进程的 RSS、匿名内存、峰值 RSS、文件描述符和两个解析器的 TCP 连接数。连接数只统计该进程持有、远端为测试上游且处于 `ESTABLISHED` 的套接字。服务端等待 30 秒，覆盖解析器的 10 秒回收期。H2 回环夹具与本地协调服务器不计入被测进程的内存。

最后再检查 HTTP/1.1 并发查询。夹具让第一条查询占用现有连接，暂停第二次 TLS 握手，再放行第一条应答。`busy_h1.delivered` 记录两条查询能否在暂停期间完成，`reused` 记录是否共用原连接。`elapsed_ms` 从放行第一条应答起算，直到收到两条应答。超过 2 秒的样本记为 `null`，恢复握手后仍须核对两份答案。这个时间只反映握手受阻时的表现。

`burst_h1` 再连续发送两批各 6 个不同域名的查询。第一批全部占用连接后启动第二批，暂停新握手，再同时放行第一批。第二批共用 2 秒期限，等其全部抵达或超时才开始回复。记录同时到达的请求数、两批复用的源端口数、期限内收到的应答数和整批用时。超时记为空值，恢复握手后仍逐条校验全部答案。

加 `--baseline /path/to/previous/oxidepath` 同时比较另一份构建，三者逐轮轮换顺序。`load` 记录完成 HTTP/1.1 和 HTTP/2 混合查询的总时长与客户端进程 CPU 时间，排除后续空闲期和握手阻塞实验。

用 `--handoffs 8` 单独执行 8 次双批交接。可分别传入 `--h1-mode default`（回环源站分开发送响应头与正文）、`nodelay`（源站启用 TCP_NODELAY）、`buffer`（写入缓冲区后一起发）或 `no-tickets`（关闭 TLS 会话票据）。模式只改变回环夹具。首批完成与第二批抵达的时刻均相对放行第一批应答计算，负数表示第二批查询提前到达。第二批完成时刻相对放行第二批应答计算。各批的逐请求时间以毫秒记录，按时间先后排列。

### 同名并发 DNS 查询

`bench.py` 的 `dns-burst` 负载按批次发起查询。每批从 `--dns-workers` 个独立的 UDP 端口依次发出相同的 A 查询，再分别收取响应，核对每份响应的请求编号、问题和地址。整批结束后改用一个新的域名。预热与计时使用不同的域名。该负载需显式选择，默认测试组合不变。

```sh
python3 -B benchmarks/bench.py --scenario dns-burst --dns-workers 16 --rounds 4 \
    --meow /path/to/meow --baseline /path/to/previous --candidate target/release/oxidepath
```

`burst_p99_ms` 是每批从第一次发送到最后一份响应通过检验的总时间的 P99。超时或收到不匹配的应答会使本次测量失败。`upstream_per_burst` 是实测上游查询次数除以完整批数。直接请求回环上游时，该值等于每批请求数。一次上游响应能满足整批查询时，该值为 1。仅凭这个比值无法区分响应前共用请求与响应后命中缓存。并发到达与上游响应的相对次序由独立的[共享查询用例](../compat/dns_sharing_cases.py)控制和检验。

### 控制器列表与活动连接

[`bench_controller_lists.py`](../benchmarks/bench_controller_lists.py) 只访问本机控制器。规则表包含 20,000 条域名规则和一条兜底规则。节点表包含 2,000 个节点及两个手选组，分别引用全部节点和偶数编号节点。两个工作线程各发六次 GET。每一对请求均在上一次响应读完、内容核对通过后同时开始。规则核对序号、目标、类型、内容与计数，节点和订阅核对成员及顺序。meow-rs 在同一配置的 `/providers/proxies` 上返回空的 `providers` 时，记录跳过原因，不与完整列表比较。

```sh
python3 benchmarks/bench_controller_lists.py --meow /path/to/meow \
    --baseline /path/to/previous --candidate target/release/oxidepath --rounds 4 > controller-lists.json
python3 benchmarks/bench_controller_lists.py --summarize controller-lists.json
```

单个订阅成员的查询独立运行。配置中有一个内联订阅，包含 5,000 个节点。两个请求端各自在保活连接上依次查询第一项、中间项和末项，重复 60 次。每次校验返回的节点名、协议和订阅名。汇总还会按请求端核对查询顺序。四个程序返回的 JSON 字段数有差别，耗时包括读取完整正文，不包含客户端解析。

```sh
python3 benchmarks/bench_controller_lists.py --meow /path/to/meow \
    --baseline /path/to/previous --candidate target/release/oxidepath --rounds 4 \
    --scenario member --nodes 5000 --repetitions 180 > controller-member.json
python3 benchmarks/bench_controller_lists.py --summarize controller-member.json
```

每个程序最多等待 30 秒就绪，未就绪或提前退出时本组失败。`setup_ms` 包括写入配置、启动、等待监听和固定版额外的稳定等待，只用于排查启动问题。请求计时和负载采样都在程序就绪后开始。

空闲值在监听后 2 秒采样。负载期间每 10 毫秒尝试读取一次 `smaps_rollup`，保留采到的最大 RSS。另记负载结束 10 秒后的 RSS 和包含启动阶段在内的进程高水位 `VmHWM`。每轮用收到完整正文时的耗时中位数和进程消耗的总 CPU 时间，再对各轮取中位数。响应验证在客户端完成，不计入该请求的耗时。

[`bench.py`](../benchmarks/bench.py) 的 `tcp-active` 场景让每条 TCP 连接完成两字节上传、一字节回显后继续保持。依次记录空闲、全部连接建立、轮询期间、停止轮询、全部连接断开时的内存。每次读取 `/connections` 后逐项核对来源端口、标识、开始时间、选路以及累计和单条连接的流量。meow-rs 缺省 `providerChains` 时允许此字段为空。

```sh
python3 benchmarks/bench.py --scenario tcp-active --meow /path/to/meow \
    --baseline /path/to/previous --candidate target/release/oxidepath --rounds 4 --seconds 8 \
    --active-connections 512 --snapshot-interval 0 --snapshot-cooldown 6 --snapshot-groups > controller-active.json
```

`--snapshot-groups` 经两层手选组访问 DIRECT。去掉此项可直接走 DIRECT。`--snapshot-interval` 默认为 0.1 秒，设为 0 时校验完上一份响应就发起下一次请求。计时从发出 GET 到读完响应正文，轮询次数受客户端校验速度影响。`--snapshot-cooldown` 指定停止轮询后和断开所有连接后分别等几秒再采样，默认 0 表示不追加两次采样。使用该选项时，最后还要核对连接列表已经清空。

[alpha.11 的四轮对照](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/#控制器)中，读取规则表、节点表和订阅表的耗时中位数比 alpha.10 分别下降 89.9%、84.9% 和 85.3%。单个订阅成员的查询从 0.952 毫秒降到 0.635 毫秒。512 条连接经两层手选组转发时，读取连接快照的 P99 从 3.963 毫秒降到 3.593 毫秒。该项受调度影响，四轮的取值范围有重叠。

### 控制器 DNS 查询内存

2026-12-26 在同一台 ARM64 主机上，四个进程依次使用相同配置，轮换顺序运行三轮。每轮重新启动进程，空闲 2 秒后取样。8 个客户端各发 512 次 `GET /dns/query`，交替查询带 8 条应答的同一条 `ANY` 和不同域名的 `A`。负载期间每隔约 20 毫秒读取 `smaps_rollup`，关闭客户端 10 秒后再次取样。表中是各阶段 RSS 的三轮中位数，单位 MiB。[原始结果与二进制校验和](../benchmarks/results/2026-12-26-linux-aarch64-controller-dns.json)

| 阶段 | mihomo v1.19.35 | meow-rs v0.33.1 | alpha.7 正式包 | 开发版 |
| --- | ---: | ---: | ---: | ---: |
| 空闲 | 36.6 | 15.4 | 16.9 | 16.6 |
| 查询期间采样峰值 | 48.2 | 19.4 | 21.7 | 21.7 |
| 停止查询 10 秒后 | 48.2 | 19.4 | 21.8 | 21.8 |

上游记录的 TTL 为 90 或 120 秒，停止查询后取样时尚未到期。每轮 4,096 次查询中，回环上游收到来自 mihomo 和两个 oxidepath 构建的请求各 2,049 次，来自 meow-rs 的请求 4,096 次。四方使用不带过滤参数的上游地址，meow-rs 会把 `#disable-qtype-99=true` 解释成代理名。开发版沿用 alpha.7 的版本号，原始结果中 `baseline` 为正式包，`candidate` 为本次修改后的优化构建。

```sh
cargo +1.95.0 build --release --locked --bin oxidepath
python3 benchmarks/bench_controller_dns.py --meow /path/to/meow \
    --baseline /path/to/alpha.7/oxidepath --candidate target/release/oxidepath \
    > controller-dns.json
```

[alpha.9 候选构建与本机编译的 alpha.8 复测](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/controller-dns.json)使用相同负载，各程序向上游发出的请求数与上表对应的测试一致。单位仍为 MiB。

| 阶段 | mihomo v1.19.35 | meow-rs v0.33.1 | alpha.8 | alpha.9 |
| --- | ---: | ---: | ---: | ---: |
| 空闲 | 36.8 | 15.1 | 16.6 | 16.6 |
| 查询期间采样峰值 | 48.1 | 19.1 | 21.9 | 22.5 |
| 停止查询 10 秒后 | 48.1 | 19.1 | 22.0 | 22.6 |

### 多地址订阅健康检查

[`bench_provider_health.py`](../benchmarks/bench_provider_health.py) 用同一内联订阅和五个 HTTP 地址，逐轮轮换四个优化构建。小订阅有 2 个节点，每次 HEAD 在本机等待 80 毫秒。大订阅有 48 个节点，每次等待 20 毫秒。调用订阅的 `healthcheck` 接口，计时到它返回为止，同时记录实际请求数、同时等待响应的请求峰值和 RSS。每轮启动 2 秒后测空闲，检查期间每约 10 毫秒采样，结束 10 秒后测回落。取样完成后再读取各地址的健康状态。缺少请求或健康状态的轮次不参与速度比较。

```sh
python3 benchmarks/bench_provider_health.py --meow /path/to/meow \
    --baseline /path/to/alpha.8/oxidepath --candidate target/release/oxidepath \
    > provider-health.json
```

[alpha.9 候选构建的三轮中位数](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/provider-health.json)如下。RSS 单位为 MiB，每格按空闲、检查期间采样峰值、结束 10 秒后的顺序排列。

| 程序 | 2 个节点耗时（毫秒） | 2 个节点 RSS | 48 个节点耗时（毫秒） | 48 个节点 RSS |
| --- | ---: | ---: | ---: | ---: |
| mihomo | 114.25 | 38.0 / 39.5 / 39.5 | 986.61 | 39.1 / 43.8 / 43.8 |
| meow-rs | — | 15.8 / 16.3 / 16.3 | — | 16.2 / 16.8 / 16.8 |
| alpha.8 | 423.28 | 18.2 / 20.6 / 20.6 | 1,056.79 | 18.3 / 21.5 / 21.6 |
| alpha.9 | 115.17 | 18.2 / 20.6 / 20.6 | 927.65 | 17.8 / 21.8 / 21.9 |

两个节点共需检查 10 次，alpha.8 同时只发出 2 个请求。alpha.9 和 mihomo 都能同时发出 10 个请求。48 个节点共需检查 240 次，三者并发峰值都是 10。meow-rs 在两组中均未向测试地址发出预期请求，其内存只反映调用接口时的进程状态。

### 新进程的监听与 UDP 首包

[`bench_udp_startup.py`](../benchmarks/bench_udp_startup.py) 在回环上逐次启动新客户端，轮换四个程序的顺序。每次先连上混合端口，按 `--pause-ms` 指定的时间等待，再建立一条 SOCKS5 UDP 关联，依次发两个内容不同的 80 字节数据报，逐字节核对地址和回显内容。默认每个程序、协议和等待时长各测 8 轮。失败单独记录，不能当成零延迟。

```sh
python3 benchmarks/bench_udp_startup.py --meow /path/to/meow \
    --baseline /path/to/previous --candidate target/release/oxidepath \
    --rounds 8 --pause-ms 0 250 > udp-startup.json
python3 benchmarks/bench_udp_startup.py --summarize udp-startup.json
```

- `ready_ms` 从启动进程计到首次连上监听端口。`before_send_ms` 包含指定的等待时间、建立关联和发送前的准备工作。
- `first_send_ms` 从应用发送第一包计到中转套接字首次收到上行数据。Shadowsocks、Hysteria2 和 TUIC 的中转套接字原样转发给固定版 mihomo，首个上行数据报可能是握手。DIRECT 以回显端收到第一包为准。
- `first_echo_ms`、`second_echo_ms` 分别是两包的往返时间。`launch_to_echo_ms` 包含从启动进程至第一包回显的全部时间。`after` 记录两次收发结束时的内存。

默认测 DIRECT、Shadowsocks AES-128-GCM、Hysteria2 和 TUIC。加上 `--protocol ss-none ss-stream ss2022-aes-128` 可单独比较 Shadowsocks 的 `none`、AES-128-CTR 和 AEAD-2022 三种配置，分别在就绪后立即发包和等待 250 毫秒后发包。

首次连上 TCP 端口时，程序可能还无法转发 UDP。零等待组的超时会保留在原始记录中。`--summarize` 检查是否有漏测、重复或时长不一致，逐组列出成功次数和各阶段耗时中位数。`candidate-baseline` 仅对同组同轮中双方都完成两次收发的样本求差值中位数，正值表示候选程序耗时较长。

比较首包时需同时检查监听就绪、启动到回显的总耗时和第二包。单独看第一包的往返时间，无法判断等待是否转移到了启动阶段。

### Linux 进程规则与首个 TCP 回显

[`bench_process.py`](../benchmarks/bench_process.py) 在同一台 Linux 主机上轮换四个程序，比较关闭进程查找和按进程名匹配两条路径。后者只有发起连接的 Python 进程名匹配才直连，其余连接拒绝。每轮还将规则改成不存在的进程名，检查回显确实被拦截。代理即使应答 SOCKS5 握手，也必须正确转发两次回显才算成功。

```sh
python3 -B benchmarks/bench_process.py --meow /path/to/meow \
  --baseline /path/to/previous --candidate /path/to/oxidepath \
  --reference-archive /path/to/mihomo.gz > tmp/process.json
python3 -B benchmarks/bench_process.py --summarize tmp/process.json
```

每个程序每种模式默认测 4 轮，每轮启动后预热 5 次，再逐条新建 80 条 SOCKS5 连接。延迟从发起连接算到读完首个 80 字节回显，汇总各成功轮的原始计时，报告中位数和 P95。CPU 时间使用代理进程的时钟，每轮除以连接数，再取各轮中位数。RSS 分别在预热前、负载期间和结束 250 毫秒后采集，短负载的采样峰值可能低于瞬时峰值。出错的轮次保留阶段和已完成的计时，不计入统计。比较前先看各方成功轮数。

### 新进程的 TCP 回显

[`bench_tcp_first.py`](../benchmarks/bench_tcp_first.py) 在同一协议的各次测量中复用一组回环端口和临时证书。每次启动一个独立的被测进程，经本地 SOCKS5 CONNECT 连接回显端。除 DIRECT 外，另一端都用固定版 mihomo。默认比较 16 种配置，包括 HTTP、SOCKS5、VLESS 的明文与 TLS 两组设置。每轮轮换四个程序的顺序，每种等待时间各启一个新进程。首次和再次回显各 80 字节、内容不同，两次都匹配才算成功。

```sh
python3 benchmarks/bench_tcp_first.py --meow /path/to/meow \
    --baseline /path/to/previous --candidate target/release/oxidepath \
    --rounds 8 --pause-ms 0 250 > tcp-echo.json
python3 benchmarks/bench_tcp_first.py --summarize tcp-echo.json
```

- `ready_ms` 从启动到首次连上监听端口。`setup_ms` 计入连接本机代理、协商方法和取得 CONNECT 应答。`first_echo_ms` 从发起连接计到收到首个回显，已含 `setup_ms`。有些程序会在连通目标前应答 CONNECT。
- `second_echo_ms` 只计同一连接上的第二次回显。`launch_to_echo_ms` 为启动至收到首个回显的总时间，包含就绪后的等待和采样。立即发起连接的一组不在两者之间采样，适合检查刚启动就有请求时的表现。
- 另一次启动后先等 250 毫秒，读取空闲内存、代码段驻留页与进程累计 CPU 时间，再发起连接。`idle_cpu_ms` 是启动到这一次读数的用户态与内核态时间之和，粒度取决于系统时钟节拍。等待组可以看出哪些设置把工作移到了收到请求之前。
- `--summarize` 检查计划中的每一轮和各阶段时间，分别列出成功数、总数与成功样本的中位数。`candidate-baseline` 只用同协议、同等待、同轮且双方都成功的记录，先相减再取中位数。

### 实机 UDP 首包

两处测试站点各运行固定版和上一版 Oxidepath 服务端，各提供 Hysteria2、TUIC 两条线路。每轮依次为固定版、上一版和候选版客户端启动新进程，六轮覆盖三种客户端的全部排列。同轮同线路通过本机回环转发使用同一个外网 UDP 源端口，四条线路分别保留独立的本地 SOCKS5 UDP 源端口。

监听就绪 250 毫秒后，四条线路同时开始测试。每条线路串行发送七个 80 字节的随机载荷。每个回包都要匹配 SOCKS5 头部和完整载荷。归档保留程序摘要、客户端顺序、协议和每次往返时间。只对所有回显都通过的完整六轮复算。

```sh
python3 benchmarks/summarize_field_startup.py field-startup.json
```

同站点、同轮、同服务端、同协议为一组，共 48 组。每组取首包的往返时间和后续六包的中位数，各自计算候选版减对照的差值。汇总列出差值为负的组数与全部差值的中位数。四条线路共享客户端进程和网络，结果只说明此次测试条件下的表现。

### 实机 16 MiB 下载

测试机每 12 轮做一次下载。每个站点提供固定内容，按同一协议分别经两种客户端连接两种服务端。客户端每次轮换先后顺序，每个客户端都先连 mihomo 服务端。只统计两端都运行指定版本的完整时间段，换装期间的记录不混入前后两版。每次成功下载必须返回 HTTP 200，长度为 16 MiB，且内容摘要与该站点的测试文件匹配。

归档只保留站点代号、版本、协议、程序和文件的 SHA-256、轮号、次序、耗时与速度。用 `null` 记录失败。程序逐轮核对间隔与次序，按下载字节数和总耗时复查速度。四种搭配只要有一次失败，整轮不参与速度比较，另报失败次数。`first` 为固定一端排在同类第一位的完整轮数。

```sh
python3 -B benchmarks/summarize_field_downloads.py B-shadowquic-10.json B-shadowquic-11.json
python3 -B benchmarks/summarize_field_downloads.py --clients B-shadowquic-10.json B-shadowquic-11.json
```

默认固定客户端，加 `--clients` 固定服务端。两列速度分别取中位数，百分比先按同轮计算 `(Oxidepath / mihomo - 1) × 100%`，再取中位数。只合读同站点、同协议、相同对照与文件、按时间排列且没有重叠的记录。两种服务端顺序固定，跨版本也分属不同时间段，公网波动、路径和顺序都可能影响结果。

### 加密协议单流吞吐

[`bench_transports.py`](../benchmarks/bench_transports.py) 让被测程序依次担任客户端和服务端，另一端使用 [当前固定版](../compat/reference.json) mihomo，每个方向在回环上传输 1 GiB。每行输出吞吐、被测进程的 CPU 秒数和 RSS。

```sh
python3 benchmarks/bench_transports.py meow=<meow 路径> main=<基线路径> candidate=<候选路径> > transports.jsonl
python3 benchmarks/bench_transports.py --summarize transports.jsonl --relative-to mihomo
```

从 alpha.10 的最终候选开始，传输记录还保存每行被测程序的 SHA-256。`rss_kib` 分别列出传输前、传输期间采样峰值与等待回落后同一时点的 `VmRSS`、`RssAnon`、`RssFile` 和 `RssShmem`。峰值选取总 RSS 最高的那一次，保留该次各分量的原值。`executable` 只在传输计时之外读取主程序代码段的常驻量和 2 MiB 对齐情况，便于区分匿名内存增长与文件驻留页变化。未指定回落等待时，两项均不含 `settled`。复算时核对每次采样的三项之和、由 KiB 换算的 MiB、峰值与空闲值的关系，以及同一进程前后的代码段对齐情况。旧版只有 MiB 的记录仍可用于原有对照。

每轮把第一个被测程序移到队尾。脚本只统计本次启动的子进程，同一台机器可以保留使用相同二进制的长测服务。复测部分协议可加 `--protocols vmess,vmess-ws`。用 `--protocols tuic-cubic,tuic-bbr,tuic-new_reno,hysteria2` 可对照三种拥塞控制下的 TUIC 和默认 Hysteria2。TUIC 的两端都显式指定同一种控制器，原来的 `tuic` 保持默认配置。使用 `--settle-seconds 3` 时，每次传输结束并关闭连接后等待 3 秒，再记录该进程的 RSS（`settled`）。每个角色依次测试下载和上传，两个方向共用一个进程。

长测中断后，保留已完整测完的协议，删除中断协议在该轮的残缺记录。若第三轮从 TUIC 起要补测两个协议，在相同程序列表和参数下加 `--start-round 3 --rounds 1 --protocols tuic,ss2022-aes-128`，结果写入新文件。用 `--summarize transports.jsonl resumed.jsonl --relative-to mihomo` 一起统计。带轮号的成功样本若重复，脚本会指出对应文件和行号。

`--summarize` 依次输出吞吐（Gbit/s）、CPU 时间（秒）、传输期间的采样峰值 RSS（MiB）。同组记录都有 `settled` 且等待时间一致时，最后再列等待后的 RSS（MiB）。加上 `--relative-to mihomo` 可复算总表。先按协议、客户端或服务端、上传或下载取各自中位数，再对两方中位数的比值求几何平均。`pairs` 表示成功轮次一致的组合数与对照组的有效组合总数。旧记录没有轮号，按成功次数相同配对。汇总行中的 `cpu` 是每 GiB 的 CPU 时间比。所有配对都用相同时间等待回落时，`settled@3s` 等字段给出对应的 RSS 比值。以下各表最右列是每种协议在各轮、各方向和角色下所有有效峰值样本的中位数。

两边漏掉同一轮或同一方向时，`pairs` 仍可能显示全部配对成功。发布前用 `--require-complete` 指定必须测全的程序，对照程序自动加入检查。提供与实测相同的 `--protocols`、`--start-round`、`--rounds` 和 `--settle-seconds`。以下命令要求默认的 12 种协议各有客户端和服务端双向数据、完整三轮和 3 秒回落值。未列出的 meow-rs 仍参与统计，允许一部分协议不支持。

```sh
python3 benchmarks/bench_transports.py --summarize transports.jsonl --relative-to mihomo \
    --require-complete main,candidate --rounds 3 --settle-seconds 3
```

当前脚本在测量开始前计算程序本体的 `sha256`，写入该程序的每条结果。续测时应使用相同文件。汇总时同一列若出现两种程序摘要，或只有部分记录包含摘要，会给出文件名和行号。没有摘要的历史数据仍能单独汇总。

新版本的四方测试完成后，用 [readme_tables.py](../benchmarks/readme_tables.py) 从结果目录复算两个 README 里的 5 行内存和 6 行客户端下载吞吐。加 `--check` 可核对数值和加粗位置。脚本还会输出 48 项吞吐相对 mihomo 的几何平均比值和达到其 90% 的项数。它核对 `memory.json`、两组各 5 次的 `idle.jsonl` 与 `idle-repeat.jsonl`、三轮 `transports.jsonl` 中的程序摘要。只读取结果文件，不会改写文档。

结果目录中有 `memory-full.json` 时，完整配置的各列取 `memory.json` 首次测量和四轮复测共五个读数的中位数。脚本同时核对架构、程序与 GeoSite 摘要、轮换顺序、连接数、每条下载字节数和重载采样。先前没有复测记录的版本沿用首次测量。

```sh
python3 benchmarks/readme_tables.py 结果目录 --check
```

加 `--transports alpha.10` 可单独复算下文 alpha.10 的 12 行协议明细表。换版本时同时更换目录和标题。四个吞吐列按角色和方向分别取三轮中位数，峰值 RSS 列合并同一协议、同一程序全部成功样本再取中位数。某个角色的 meow-rs 若有完整三轮失败记录，两个方向都显示为 `—`。漏测整个角色、缺轮或成功失败混杂都会报错。省略 `--check` 会打印待核对的表格。

```sh
python3 benchmarks/readme_tables.py benchmarks/results/2026-12-26-linux-aarch64-alpha10 \
    --transports alpha.10 --check
```

需要确认分块和缓冲调整对系统调用的影响时，在 Linux 上另跑 [`bench_transport_syscalls.py`](../benchmarks/bench_transport_syscalls.py)。它通过 `strace -D -f -c` 汇总本次启动的被测代理所有线程上的读写与等待，不记录报文内容。默认测 VMess 和 Shadowsocks 2022 的客户端接收、服务端接收，每个方向传输 128 MiB，轮换两次。用 `--point tuic:client:upload` 选择单项，可重复传入。结果含启动、预热与退出，按每项的 `calls - errors` 统计成功调用。跟踪会影响调度，吞吐、CPU 与内存数据仍从独立的正常传输取得。

```sh
python3 benchmarks/bench_transport_syscalls.py main=<基线路径> candidate=<候选路径> > calls.jsonl
```

用 `--udp-passes` 可单独跟踪 SOCKS5 UDP 直连。每组新起一个进程，在同一个 UDP 关联上逐个发送 1,200 字节报文，核对源站和客户端的报文、回包头及源端口。下例同一轮中分别发 8 个和 1,024 个，用两次的成功调用数之差除以 1,016，可以估算每增加一个回显所需的系统调用次数。只比较这项差值，避免把启动时的固定调用算到每个包上。

```sh
python3 benchmarks/bench_transport_syscalls.py --udp-passes 8 --udp-passes 1024 \
    main=<基线路径> candidate=<候选路径> > udp-calls.jsonl
```

#### 分开测量 XHTTP 的上传模式

`vless-xhttp` 保留 HTTP/2 下的默认选项。固定版和 Oxidepath 都使用 `packet-up`。每次 POST 默认最多发送 1,000,000 字节，相邻请求至少间隔 30 毫秒。该设置即使不计其他开销，也会把持续上传的速率限制在约 0.27 Gbit/s。比较时要区分发送间隔和程序本身的处理开销。

`vless-xhttp-stream-up` 和 `vless-xhttp-stream-one` 在两端明确使用同一种流式模式。上行与下行分别使用两个请求，或共用一个请求。其余选项与默认证书、路径、HTTP/2 设置相同。先用慢读和随机长度写入检查上传、下载各 24 MiB 的完整性，再独立计时。详细用法见[使用指南](usage.md)。

```sh
python3 compat/backpressure_cases.py --candidate target/release/oxidepath \
    --only vless-xhttp vless-xhttp-stream-up vless-xhttp-stream-one
python3 benchmarks/bench_transports.py --protocols vless-xhttp-stream-up,vless-xhttp-stream-one \
    --rounds 3 --settle-seconds 3 meow=/path/to/meow baseline=/path/to/previous \
    candidate=target/release/oxidepath > xhttp-stream.jsonl
```

流式模式的结果单独列出，不加入默认的 48 项汇总。

#### 给 QUIC 链路增加固定时延

在支持非特权用户命名空间、网络命名空间和 netem 的 Linux 上，可以用 `--udp-rtt-ms` 比较 Hysteria2、TUIC 和 ShadowQUIC。需要 `unshare`、`ip`、`tc` 和已经下载的固定版压缩包。下例给两个方向各加 25 毫秒，每个方向传 64 MiB。

```sh
python3 benchmarks/bench_transports.py --protocols hysteria2,tuic-bbr,tuic-cubic \
    --reference-archive .cache/mihomo/mihomo-linux-arm64-v1.19.36.gz \
    --udp-rtt-ms 50 --mib 64 --rounds 3 --settle-seconds 3 \
    meow=/path/to/meow main=/path/to/previous candidate=target/release/oxidepath > rtt50.jsonl
python3 benchmarks/bench_transports.py --summarize rtt50.jsonl --relative-to mihomo \
    --protocols hysteria2,tuic-bbr,tuic-cubic --require-complete main,candidate --rounds 3 --settle-seconds 3
```

脚本只在新建的网络命名空间里设置队列。该空间只有回环接口，测试客户端和服务端使用 IPv4 UDP，本地 TCP 两段不加时延。正式传输前做三次往返探测，取中位数写入 `measured_rtt_ms`。实测比设定值低超过 1 毫秒或高超过 3 毫秒时停止。每个方向记录队列计数的增量 `packets` 和 `drops`，包含控制报文与可选的回落等待期。计数器读取时间不计入吞吐。汇总拒绝没有 UDP 流量、队列丢包、时延检查不通过或负载规格不同的记录。

指定 `--udp-rtt-ms` 时还会记录隔离网络中 `/proc/net/snmp` 的 IPv4 UDP 计数增量。`UDP totals (2/3)` 表示三个成功样本中有两个带这项记录，后面的值是这两个样本之和。`InDatagrams` 和 `OutDatagrams` 包括双向的控制流量，`NoPorts` 表示目标未监听，`RcvbufErrors` 和 `SndbufErrors` 分别记录收发缓冲错误。`InErrors` 与 `RcvbufErrors` 可能重叠。端点错误保留在结果里，和 `netem` 队列的丢包分开看。分段与聚合可能改变计数单位，不能用收发数之差推算线路丢包率。

该实验只增加固定时延，没有模拟带宽上限、移动网络抖动或随机丢包。`--udp-rtt-ms 0` 仍会经过队列。未指定此参数时沿用普通回环，未指定 `--mib` 时每个方向传 1 GiB。汇总时从数据文件读取这两个参数，各组分别复算。

[alpha.9 在四核 ARM64 上的四组对照](../benchmarks/results/2026-12-26-linux-aarch64-quic-delay/)均为单向 64 MiB、三轮中位数。对客户端上传和服务端下载分别取与 mihomo 的吞吐比值，再算几何平均，得到 Hysteria2 发送方向的相对吞吐。普通回环为 96.5%，经过 0、50、150 毫秒队列时分别为 105.1%、85.9%、91.2%。主表的普通回环采用 1 GiB，该比值为 83.7%。队列和传输大小都会影响测量，比较两版时要保持一致。

#### ShadowQUIC 的初始窗口与长距离传输

`shadowquic` 保留出站和监听器各自的默认值。`shadowquic-bbr`、`shadowquic-cubic` 和 `shadowquic-new_reno` 分别在两端明确指定同一算法。先用背压测试核验两种角色的收发长度和摘要，再用 16 MiB 负载观察窗口增大需要多个往返时的传输。每项重新启动两端，通过一次小回显后依次下载、上传。这里的结果单独比较，不加入 README 的 48 项。

```sh
python3 -B compat/backpressure_cases.py --candidate target/release/oxidepath \
    --only shadowquic shadowquic-bbr shadowquic-cubic shadowquic-new_reno
python3 -B benchmarks/bench_transports.py --protocols shadowquic \
    --reference-archive .cache/mihomo/mihomo-linux-arm64-v1.19.36.gz \
    --udp-rtt-ms 170 --mib 16 --rounds 3 --settle-seconds 3 \
    alpha10=/path/to/previous candidate=target/release/oxidepath > shadowquic-rtt170.jsonl
python3 -B benchmarks/bench_transports.py --summarize shadowquic-rtt170.jsonl \
    --relative-to mihomo --protocols shadowquic --require-complete alpha10,candidate \
    --rounds 3 --settle-seconds 3
```

另可在客户端和服务端的每连接内存测试中指定 `--protocol shadowquic`。锁定版 meow-rs v0.33.1 的出站和监听器都明确报告不支持该类型，内存报告的 `skipped` 字段会分别记录原因。其余连接失败仍按原规则报告。

#### QUIC 拥塞控制器的独立回放

[`bench_bbr.py`](../benchmarks/bench_bbr.py) 读取本地 Git 基线和候选源码，提取两个版本的控制器与采样器，用相同的初始相位替代随机选择。代码结构不匹配时会停止准备。可传入 `--candidate 提交号` 复跑历史比较，默认使用工作区。下例从仓库根目录执行，输出目录应尚不存在。

```sh
python3 -B benchmarks/bench_bbr.py prepare tmp/bbr --baseline v0.1.0-alpha.10
rustc --edition=2024 -C opt-level=3 -C codegen-units=1 tmp/bbr/bbr_workload.rs -o tmp/bbr/run
tmp/bbr/run 500000 > tmp/bbr/results.jsonl
python3 -B benchmarks/bench_bbr.py summarize tmp/bbr/results.jsonl
```

按[`bbr_workload.rs`](../benchmarks/bbr_workload.rs) 中的六组窗口、确认批量、时延、丢包及延迟确认条件与七个初始相位逐一回放。每组预热一次、测量四次，轮换两个实现的顺序。发送时记录下一次可发送的时间差，每批确认后记录窗口和速率，滚动汇总成 `checksum`。预热时还逐项对比全部时间差、窗口和速率，计时路径不写这份明细。同组各次的摘要、传输总字节数及最终窗口与速率必须相同。以实际发送包数（包括初始填满的窗口）计算每包耗时，各组取七个相位共 28 次的中位数，最后求六组新旧耗时比值的几何平均。这个结果只反映固定输入下的控制器开销，实际速度与内存仍以协议实测为准。

#### 传输结果

2026-12-24 在 4 核 ARM64 主机上的三轮中位数如下，单位 Gbit/s，每格依次为 mihomo / meow-rs / alpha.4 / alpha.5。[原始数据](../benchmarks/results/2026-12-24-linux-aarch64-alpha5/)

| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| VLESS Vision | 4.10 / 3.95 / 4.55 / 4.63 | 3.70 / 3.75 / 3.91 / 3.66 | 4.08 / 4.20 / 4.03 / 3.71 | 3.76 / 4.38 / 4.35 / 4.36 | 44 / 16 / 23 / 24 |
| VLESS gRPC | 1.75 / 2.24 / 2.21 / 1.83 | 2.16 / 2.39 / 1.10 / 2.73 | 1.71 / — / 1.45 / 2.90 | 2.17 / — / 2.64 / 2.45 | 51 / 48 / 25 / 29 |
| VLESS XHTTP | 1.61 / 2.02 / 2.13 / 1.80 | 0.24 / 2.20 / 0.24 / 0.24 | 1.63 / — / 2.36 / 2.68 | 0.24 / — / 0.24 / 0.24 | 55 / 33 / 28 / 30 |
| VMess | 3.36 / 2.78 / 2.76 / 2.97 | 3.40 / 3.33 / 3.33 / 3.33 | 3.33 / — / 3.24 / 3.24 | 3.32 / — / 2.54 / 2.85 | 46 / 15 / 21 / 22 |
| VMess WebSocket | 3.17 / 2.58 / 2.68 / 2.62 | 2.77 / 1.53 / 2.85 / 2.72 | 3.21 / — / 3.13 / 2.89 | 2.75 / — / 2.54 / 2.80 | 46 / 16 / 22 / 23 |
| Trojan | 4.27 / 3.64 / 4.92 / 4.99 | 4.16 / 4.10 / 4.11 / 4.14 | 4.25 / — / 4.17 / 4.15 | 4.18 / — / 4.23 / 4.66 | 44 / 16 / 23 / 23 |
| Trojan WebSocket | 3.64 / 4.16 / 4.39 / 4.45 | 3.90 / 2.81 / 3.13 / 3.86 | 3.65 / — / 3.02 / 3.54 | 3.82 / — / 4.11 / 3.93 | 45 / 17 / 24 / 24 |
| AnyTLS | 3.81 / 3.89 / 4.24 / 4.68 | 3.77 / 4.01 / 3.86 / 3.84 | 3.83 / 4.26 / 3.79 / 3.97 | 3.74 / 4.50 / 2.23 / 4.20 | 44 / 20 / 25 / 26 |
| TrustTunnel | 1.66 / — / 2.19 / 1.74 | 2.23 / — / 2.23 / 2.56 | 1.64 / — / 2.20 / 2.86 | 2.21 / — / 2.58 / 2.49 | 49 / — / 25 / 26 |
| Hysteria2 | 1.60 / 1.49 / 1.93 / 1.87 | 1.58 / 0.39 / 1.17 / 1.15 | 1.63 / — / 0.78 / 1.29 | 1.53 / — / 1.35 / 1.90 | 53 / 44 / 39 / 40 |
| TUIC | 1.60 / — / 1.94 / 1.93 | 1.57 / — / 1.72 / 1.67 | 1.65 / — / 1.73 / 1.72 | 1.55 / — / 1.86 / 1.81 | 52 / — / 27 / 28 |
| Shadowsocks 2022 | 5.41 / 4.95 / 5.12 / 5.07 | 5.63 / 5.02 / 5.17 / 5.42 | 5.40 / 4.17 / 4.39 / 5.27 | 5.62 / 5.49 / 5.55 / 5.14 | 44 / 15 / 20 / 21 |

“—”表示 meow-rs 无法以该配置启动或连通。XHTTP 上传受协议的发送间隔限制，mihomo 与 Oxidepath 都遵守该间隔，meow-rs 没有。Hysteria2 作发送方时吞吐比 mihomo 低约 21%～27%，VMess 解密方向最多低 17%，其余项目比 mihomo 高或相差不到 10%。

alpha.7 以同样方法复测，每格依次为 mihomo / meow-rs / alpha.6 / alpha.7。[原始数据](../benchmarks/results/2026-12-24-linux-aarch64-alpha7/)

| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| VLESS Vision | 4.03 / 3.95 / 4.36 / 4.38 | 3.72 / 3.82 / 3.64 / 3.67 | 3.99 / 4.06 / 3.99 / 3.95 | 3.60 / 4.35 / 4.37 / 4.25 | 44 / 16 / 23 / 22 |
| VLESS gRPC | 1.73 / 2.25 / 1.85 / 1.83 | 2.18 / 2.45 / 2.73 / 2.69 | 1.70 / — / 3.00 / 2.82 | 2.22 / — / 2.51 / 2.45 | 47 / 41 / 26 / 25 |
| VLESS XHTTP | 1.61 / 2.10 / 1.81 / 1.69 | 0.24 / 2.38 / 0.24 / 0.24 | 1.57 / — / 2.64 / 2.75 | 0.24 / — / 0.24 / 0.24 | 50 / 32 / 28 / 27 |
| VMess | 3.35 / 2.60 / 3.03 / 2.97 | 3.36 / 3.42 / 3.29 / 3.33 | 3.38 / — / 3.24 / 3.15 | 3.23 / — / 2.87 / 2.86 | 46 / 15 / 21 / 21 |
| VMess WebSocket | 3.15 / 2.50 / 2.50 / 3.06 | 2.82 / 1.58 / 2.74 / 2.70 | 3.19 / — / 3.15 / 3.07 | 2.62 / — / 2.68 / 2.87 | 46 / 16 / 22 / 21 |
| Trojan | 4.22 / 3.77 / 4.90 / 4.67 | 4.19 / 4.16 / 4.15 / 4.13 | 4.15 / — / 4.23 / 4.20 | 4.03 / — / 4.63 / 4.69 | 43 / 15 / 22 / 22 |
| Trojan WebSocket | 3.48 / 4.22 / 4.49 / 4.69 | 3.81 / 2.67 / 3.89 / 3.80 | 3.56 / — / 3.50 / 3.56 | 3.84 / — / 4.28 / 4.42 | 44 / 17 / 23 / 23 |
| AnyTLS | 3.75 / 3.71 / 4.54 / 4.39 | 3.80 / 4.01 / 3.79 / 3.64 | 3.78 / 4.12 / 3.88 / 3.99 | 3.79 / 4.51 / 4.31 / 4.03 | 43 / 19 / 24 / 24 |
| TrustTunnel | 1.66 / — / 1.77 / 1.76 | 2.22 / — / 2.52 / 2.46 | 1.63 / — / 2.66 / 2.65 | 2.21 / — / 2.49 / 2.48 | 47 / — / 25 / 25 |
| Hysteria2 | 1.59 / 1.56 / 1.90 / 1.84 | 1.47 / 0.39 / 1.21 / 1.18 | 1.57 / — / 1.25 / 1.19 | 1.53 / — / 1.88 / 1.90 | 52 / 41 / 38 / 35 |
| TUIC | 1.58 / — / 1.90 / 1.84 | 1.59 / — / 1.62 / 1.65 | 1.60 / — / 1.64 / 1.69 | 1.55 / — / 1.81 / 1.79 | 51 / — / 25 / 25 |
| Shadowsocks 2022 | 5.31 / 4.27 / 4.58 / 4.76 | 5.23 / 5.04 / 5.10 / 5.45 | 5.31 / 4.30 / 5.06 / 5.25 | 5.41 / 4.98 / 5.35 / 5.39 | 42 / 15 / 20 / 20 |

alpha.7 的 48 项平均吞吐为 mihomo 的 107%，与 alpha.6 相同，其中 43 项不低于 90%，满速时的峰值 RSS 平均为 mihomo 的 52%。低于 90% 的是 Hysteria2 作发送方（低约 20%～24%）、VMess 解密方向（低约 11%）和 Shadowsocks 2022 客户端下载（低约 10%）。

2026-12-26 在同一台四核 ARM64 主机上复测，每格依次为 mihomo / meow-rs / alpha.8 / alpha.9。每次单向传输 1 GiB，取三轮吞吐中位数（Gbit/s）。峰值 RSS 一列取同一协议下所有有效峰值样本的中位数。锁定版 meow-rs 在这组配置下完成 26 项，其余项留空。[原始记录和复算命令](../benchmarks/results/2026-12-26-linux-aarch64-alpha9/)

| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| VLESS Vision | 3.99 / 4.38 / 4.24 / 4.79 | 3.67 / 3.80 / 3.54 / 3.61 | 4.03 / 4.19 / 3.74 / 3.99 | 3.59 / 4.01 / 4.11 / 4.36 | 44 / 16 / 22 / 23 |
| VLESS gRPC | 1.68 / 2.22 / 1.79 / 1.79 | 2.13 / 2.36 / 2.70 / 2.60 | 1.67 / — / 2.76 / 2.64 | 2.11 / — / 2.35 / 2.37 | 47 / 40 / 25 / 26 |
| VLESS XHTTP | 1.58 / 2.06 / 1.64 / 1.68 | 0.24 / 2.30 / 0.24 / 0.24 | 1.57 / — / 2.50 / 2.62 | 0.24 / — / 0.24 / 0.24 | 49 / 31 / 28 / 28 |
| VMess | 3.20 / 2.55 / 3.00 / 4.28 | 3.21 / 3.28 / 3.30 / 3.30 | 3.25 / — / 3.38 / 3.30 | 3.40 / — / 2.84 / 4.25 | 45 / 15 / 21 / 21 |
| VMess WebSocket | 3.01 / 2.61 / 2.98 / 4.17 | 2.78 / 1.65 / 2.79 / 2.73 | 3.12 / — / 3.11 / 3.06 | 2.76 / — / 2.92 / 3.62 | 45 / 16 / 21 / 21 |
| Trojan | 4.25 / 3.73 / 5.00 / 4.83 | 4.16 / 4.17 / 4.18 / 4.06 | 4.25 / — / 4.11 / 4.22 | 4.13 / — / 4.36 / 4.71 | 44 / 15 / 22 / 22 |
| Trojan WebSocket | 3.64 / 4.12 / 4.88 / 4.87 | 3.88 / 2.85 / 3.79 / 3.90 | 3.50 / — / 3.51 / 3.42 | 3.83 / — / 4.67 / 4.63 | 44 / 17 / 23 / 24 |
| AnyTLS | 3.72 / 3.89 / 4.36 / 4.32 | 3.87 / 3.87 / 3.73 / 3.81 | 3.89 / 4.30 / 3.88 / 3.92 | 3.75 / 4.29 / 4.06 / 4.48 | 43 / 19 / 24 / 24 |
| TrustTunnel | 1.64 / — / 1.74 / 1.70 | 2.17 / — / 2.52 / 2.58 | 1.59 / — / 2.70 / 2.72 | 2.23 / — / 2.50 / 2.45 | 46 / — / 25 / 25 |
| Hysteria2 | 1.62 / 1.51 / 1.85 / 1.96 | 1.46 / 0.38 / 1.15 / 1.22 | 1.60 / — / 1.28 / 1.34 | 1.58 / — / 1.94 / 1.91 | 51 / 36 / 33 / 35 |
| TUIC | 1.61 / — / 1.95 / 1.92 | 1.54 / — / 1.73 / 1.72 | 1.57 / — / 1.73 / 1.74 | 1.58 / — / 1.85 / 1.88 | 52 / — / 25 / 26 |
| Shadowsocks 2022 | 5.67 / 3.99 / 4.57 / 5.24 | 5.38 / 5.17 / 5.45 / 5.13 | 5.64 / 4.22 / 5.42 / 5.20 | 5.51 / 4.77 / 5.59 / 5.18 | 42 / 15 / 20 / 20 |

48 项中，alpha.9 的吞吐、单位流量 CPU 时间、峰值 RSS 和关闭连接 3 秒后的 RSS 相对 mihomo 的比值几何平均依次为 111.08%、86.48%、53.12% 和 52.38%。其中 46 项吞吐达到 mihomo 的 90% 以上。与 alpha.8 同机对照，四项比值依次为 103.73%、96.25%、101.33% 和 101.69%。Shadowsocks 2022 的客户端下载快 14.7%，其余三个方向慢 4.1%～7.3%。

VMess 客户端下载从 alpha.8 的 3.00 提高到 4.28 Gbit/s，服务端接收上传从 2.84 提高到 4.25 Gbit/s。每 GiB 的 CPU 时间分别从 2.92、3.09 秒降至 1.97、2.04 秒。另做两轮系统调用跟踪，每 MiB 成功写调用从 95.5、97.2 次降至 47.8、49.1 次，读调用从 20.1、20.4 次增至 29.9、28.6 次。吞吐与 CPU 比较只采用未跟踪的样本。使用 WebSocket 时，相同两个方向的吞吐分别提高 39.9% 和 24.0%。

Hysteria2 客户端上传和服务端下载比 alpha.8 快 6.1% 和 4.7%，仍比 mihomo 慢约 16%。这两个方向消耗的 CPU 时间比 mihomo 少 12%～14%。回环的吞吐差距不能直接用来推断跨地区线路上的表现。

TUIC 和 Trojan WebSocket 服务端各有一轮在下载前的 RSS 已超过 42 MiB，保留了原样本。三轮下载峰值的中位数分别为 26.9、22.7 MiB。传输测试没有记录映射明细，无法判断这两次空闲内存偏高的原因。

##### alpha.10

2026-12-26 在同一台四核 ARM64 主机上复测。每格依次为 mihomo / meow-rs / alpha.9 / alpha.10。每次单向传输 1 GiB，取三轮吞吐中位数（Gbit/s）。峰值 RSS 一列取同一协议下所有有效峰值样本的中位数。锁定版 meow-rs 在这组配置下完成 26 项，其余项留空。[原始记录和复算命令](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/)

| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| VLESS Vision | 4.05 / 4.59 / 4.35 / 4.45 | 3.68 / 3.82 / 3.39 / 3.58 | 3.96 / 4.15 / 3.99 / 3.84 | 3.54 / 4.39 / 4.28 / 4.37 | 44 / 16 / 22 / 23 |
| VLESS gRPC | 1.70 / 2.23 / 1.81 / 1.80 | 2.21 / 2.33 / 2.74 / 2.58 | 1.73 / — / 2.76 / 2.87 | 2.20 / — / 2.47 / 2.51 | 47 / 40 / 26 / 25 |
| VLESS XHTTP | 1.62 / 2.03 / 1.73 / 1.71 | 0.24 / 2.24 / 0.24 / 0.24 | 1.60 / — / 2.57 / 2.83 | 0.24 / — / 0.24 / 0.24 | 50 / 30 / 27 / 27 |
| VMess | 3.19 / 2.49 / 3.88 / 4.33 | 3.29 / 3.34 / 3.36 / 3.31 | 3.41 / — / 3.32 / 3.31 | 3.37 / — / 4.30 / 4.36 | 45 / 15 / 20 / 21 |
| VMess WebSocket | 3.18 / 2.62 / 4.00 / 4.06 | 2.83 / 1.68 / 2.82 / 2.81 | 3.24 / — / 3.09 / 3.12 | 2.78 / — / 3.91 / 3.80 | 46 / 16 / 21 / 21 |
| Trojan | 4.27 / 3.47 / 4.43 / 4.80 | 4.22 / 4.16 / 4.18 / 4.17 | 4.19 / — / 4.30 / 4.19 | 4.22 / — / 4.44 / 4.61 | 43 / 15 / 22 / 22 |
| Trojan WebSocket | 3.54 / 4.27 / 4.85 / 4.81 | 3.75 / 2.86 / 3.89 / 3.83 | 3.52 / — / 3.55 / 3.51 | 3.70 / — / 4.70 / 3.91 | 44 / 17 / 22 / 23 |
| AnyTLS | 3.74 / 3.79 / 4.51 / 3.86 | 3.81 / 4.08 / 3.81 / 3.83 | 3.77 / 4.27 / 4.02 / 3.98 | 3.63 / 4.58 / 3.63 / 3.83 | 43 / 18 / 24 / 24 |
| TrustTunnel | 1.66 / — / 1.73 / 1.69 | 2.19 / — / 2.48 / 2.30 | 1.64 / — / 2.84 / 2.82 | 2.26 / — / 2.45 / 2.48 | 46 / — / 25 / 25 |
| Hysteria2 | 1.62 / 1.52 / 1.95 / 1.93 | 1.51 / 0.39 / 1.27 / 1.34 | 1.61 / — / 1.47 / 1.46 | 1.58 / — / 1.87 / 1.94 | 51 / 36 / 34 / 33 |
| TUIC | 1.63 / — / 1.97 / 1.83 | 1.60 / — / 1.75 / 1.75 | 1.66 / — / 1.70 / 1.74 | 1.65 / — / 1.88 / 1.88 | 52 / — / 25 / 26 |
| Shadowsocks 2022 | 5.71 / 4.19 / 4.71 / 5.15 | 5.74 / 5.06 / 5.51 / 5.32 | 5.70 / 4.39 / 4.35 / 5.52 | 5.09 / 4.64 / 5.07 / 5.34 | 42 / 15 / 20 / 20 |

alpha.10 的吞吐、单位流量 CPU 时间、峰值 RSS 和关闭连接 3 秒后的 RSS 相对 mihomo 的比值几何平均依次为 110.00%、87.07%、52.35% 和 51.41%。48 项中有 47 项的吞吐达到 mihomo 的 90% 以上。

VMess 的 IPv4 内存测试中，alpha.9 和候选客户端各重测了一组，候选服务端累计重试 78 次。另测发现，当两段回环连接复用同一本地端口时，固定版服务端会拒绝新连接。原测未同时保存服务端日志，不能逐次归因。只让代理之间走 IPv6 回环后，候选程序两种角色都一次完成 500 条连接，客户端和服务端的峰值分别为 24.5 和 43.0 MiB，与原测都相差 0.1 MiB。主表保留原测。详见[重试对照](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/#vmess-连接重试与回环对照)。

三轮主测中，Trojan WebSocket 服务端接收、AnyTLS 客户端下载比 alpha.9 慢 16.8%、14.4%，Shadowsocks 2022 服务端下载快 26.9%。这三项在轮换顺序再测四轮后分别快 8.1%、0.1% 和 1.9%。[补测的 12 项](../benchmarks/results/2026-12-26-linux-aarch64-alpha10/#吞吐波动与系统调用)合计与 alpha.9 相差不到 1%，单项涨跌没有在复测中稳定重现。

##### alpha.11

2026-12-27 在同一台四核 ARM64 主机上复测。每格依次为 mihomo / meow-rs / alpha.10 / alpha.11。每次单向传输 1 GiB。吞吐取各方向三轮中位数（Gbit/s），峰值 RSS 取同一协议下所有成功样本的中位数。锁定版 meow-rs 在这组配置下完成 26 项，其余项用 `—` 标出。[原始记录和复算命令](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/)

| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| VLESS Vision | 4.03 / 4.77 / 4.32 / 4.21 | 3.86 / 4.05 / 3.61 / 3.77 | 4.07 / 4.08 / 3.83 / 3.91 | 4.05 / 4.92 / 4.59 / 4.07 | 43 / 16 / 26 / 23 |
| VLESS gRPC | 1.83 / 2.40 / 2.06 / 2.08 | 2.24 / 2.47 / 2.67 / 2.65 | 1.79 / — / 2.87 / 2.62 | 2.29 / — / 2.44 / 2.54 | 47 / 41 / 28 / 26 |
| VLESS XHTTP | 1.73 / 2.31 / 1.91 / 1.94 | 0.24 / 2.46 / 0.24 / 0.24 | 1.73 / — / 2.59 / 2.59 | 0.24 / — / 0.24 / 0.24 | 51 / 31 / 30 / 29 |
| VMess | 3.31 / 2.57 / 4.18 / 4.63 | 3.52 / 3.48 / 3.42 / 3.34 | 3.28 / — / 3.24 / 3.32 | 3.31 / — / 4.41 / 4.18 | 45 / 16 / 23 / 21 |
| VMess WebSocket | 3.14 / 2.62 / 4.12 / 4.27 | 2.74 / 2.16 / 2.81 / 2.75 | 3.17 / — / 3.18 / 3.21 | 2.77 / — / 3.57 / 3.98 | 45 / 17 / 23 / 22 |
| Trojan | 4.23 / 3.93 / 4.96 / 4.68 | 4.23 / 4.20 / 4.31 / 4.30 | 4.33 / — / 4.29 / 4.22 | 4.29 / — / 4.98 / 5.11 | 44 / 16 / 25 / 22 |
| Trojan WebSocket | 3.64 / 4.42 / 5.38 / 4.83 | 3.86 / 2.93 / 3.83 / 3.82 | 3.68 / — / 3.62 / 3.52 | 3.82 / — / 4.83 / 4.61 | 44 / 18 / 25 / 23 |
| AnyTLS | 3.58 / 3.96 / 4.43 / 4.19 | 3.68 / 4.08 / 3.85 / 3.84 | 3.79 / 4.17 / 3.99 / 3.84 | 3.64 / 4.26 / 4.40 / 4.24 | 43 / 19 / 27 / 24 |
| TrustTunnel | 1.73 / — / 1.92 / 1.94 | 2.31 / — / 2.55 / 2.56 | 1.72 / — / 2.64 / 2.74 | 2.40 / — / 2.58 / 2.56 | 46 / — / 28 / 25 |
| Hysteria2 | 1.61 / 1.86 / 1.87 / 1.90 | 1.51 / 0.43 / 1.27 / 1.29 | 1.70 / — / 1.19 / 1.54 | 1.51 / — / 1.86 / 1.81 | 52 / 33 / 38 / 34 |
| TUIC | 1.59 / — / 1.78 / 1.94 | 1.60 / — / 1.71 / 1.75 | 1.55 / — / 1.72 / 1.76 | 1.62 / — / 1.80 / 1.77 | 51 / — / 28 / 27 |
| Shadowsocks 2022 | 5.72 / 5.11 / 5.30 / 5.51 | 5.50 / 4.93 / 5.16 / 5.45 | 5.49 / 4.37 / 5.47 / 5.45 | 5.22 / 5.65 / 5.42 / 6.12 | 42 / 15 / 23 / 20 |

48 项中，alpha.11 的吞吐、每 GiB 的 CPU 时间、峰值 RSS 和关闭连接 3 秒后的 RSS 相对 mihomo 的比值几何平均依次为 110.96%、83.23%、53.13% 和 51.93%。37 项吞吐持平或更高，47 项达到其 90% 以上。Hysteria2 客户端上传为 85.4%。

相对同机重编的 alpha.10，首测变化超过 10% 的六个方向又做了[四轮复测](../benchmarks/results/2026-12-27-linux-aarch64-alpha11/#首测吞吐变化较大的六个方向)。合并七轮后，VLESS Vision 服务端上传持平，Trojan WebSocket 客户端下载低 3.6%，VMess 客户端下载和 VMess WebSocket 服务端上传分别高 12.4% 和 11.5%。首测和复测中，Shadowsocks 2022 服务端上传一升一降。

##### alpha.12

2026-12-28 在同一台四核 ARM64 主机上复测。每格依次为 mihomo / meow-rs / alpha.11 / alpha.12。每次单向传输 1 GiB。吞吐取各方向三轮中位数（Gbit/s），峰值 RSS 取同一协议下所有成功样本的中位数。锁定版 meow-rs 在这组配置下完成 26 项，其余项用 `—` 标出。[原始记录和复算命令](../benchmarks/results/2026-12-28-linux-aarch64-alpha12/)

| 协议 | 客户端下载 | 客户端上传 | 服务端下载 | 服务端上传 | 峰值 RSS（MiB） |
| --- | ---: | ---: | ---: | ---: | ---: |
| VLESS Vision | 3.94 / 4.52 / 4.73 / 4.59 | 3.92 / 4.08 / 3.82 / 3.80 | 3.92 / 4.16 / 3.85 / 3.73 | 3.87 / 4.33 / 4.35 / 4.49 | 44 / 16 / 23 / 24 |
| VLESS gRPC | 1.83 / 2.36 / 2.03 / 2.01 | 2.22 / 2.47 / 2.54 / 2.67 | 1.75 / — / 2.78 / 2.42 | 2.18 / — / 2.48 / 2.47 | 48 / 40 / 26 / 28 |
| VLESS XHTTP | 1.61 / 2.26 / 1.95 / 1.88 | 0.24 / 2.27 / 0.23 / 0.24 | 1.70 / — / 2.57 / 2.43 | 0.24 / — / 0.24 / 0.24 | 51 / 31 / 28 / 28 |
| VMess | 3.39 / 2.90 / 4.64 / 4.31 | 3.32 / 3.48 / 3.23 / 3.29 | 3.40 / — / 3.39 / 3.32 | 3.33 / — / 4.62 / 3.95 | 45 / 16 / 21 / 21 |
| VMess WebSocket | 3.26 / 2.53 / 4.26 / 3.99 | 2.87 / 2.54 / 2.76 / 2.76 | 3.19 / — / 3.16 / 3.19 | 2.87 / — / 3.78 / 4.15 | 46 / 17 / 21 / 22 |
| Trojan | 4.18 / 3.98 / 4.33 / 4.66 | 4.16 / 4.18 / 4.25 / 4.26 | 4.18 / — / 4.26 / 4.06 | 3.99 / — / 4.81 / 5.14 | 44 / 16 / 22 / 23 |
| Trojan WebSocket | 3.44 / 4.34 / 4.68 / 4.56 | 3.78 / 2.82 / 3.86 / 3.76 | 3.58 / — / 3.57 / 3.53 | 3.84 / — / 4.44 / 4.42 | 44 / 17 / 23 / 24 |
| AnyTLS | 3.69 / 3.97 / 4.50 / 3.70 | 3.63 / 4.02 / 3.62 / 3.51 | 3.72 / 4.15 / 3.90 / 3.82 | 3.66 / 4.03 / 3.97 / 3.85 | 44 / 19 / 24 / 25 |
| TrustTunnel | 1.63 / — / 1.85 / 1.91 | 2.13 / — / 2.34 / 2.53 | 1.69 / — / 2.63 / 2.66 | 2.17 / — / 2.50 / 2.49 | 46 / — / 26 / 26 |
| Hysteria2 | 1.59 / 1.66 / 1.86 / 1.87 | 1.46 / 0.42 / 1.21 / 1.32 | 1.52 / — / 1.25 / 1.51 | 1.47 / — / 1.79 / 1.78 | 51 / 31 / 35 / 36 |
| TUIC | 1.54 / — / 1.82 / 1.90 | 1.53 / — / 1.68 / 1.66 | 1.49 / — / 1.67 / 1.30 | 1.49 / — / 1.74 / 1.72 | 52 / — / 26 / 27 |
| Shadowsocks 2022 | 5.25 / 4.47 / 4.76 / 4.87 | 5.74 / 4.92 / 5.45 / 5.48 | 5.25 / 4.29 / 5.57 / 5.31 | 5.21 / 5.64 / 5.38 / 5.90 | 42 / 15 / 20 / 21 |

48 项中，alpha.12 的吞吐、每 GiB 的 CPU 时间、峰值 RSS 和关闭连接 3 秒后的 RSS 相对 mihomo 的比值几何平均依次为 110.19%、84.68%、54.39% 和 53.54%。34 项吞吐持平或更高，47 项达到其 90% 以上。TUIC 服务端下载为 87.2%。

### 隧道内 TCP

[`bench_tunnel.py`](../benchmarks/bench_tunnel.py) 测 Tailscale 与 ZeroTier 出站的单流吞吐。每次在新的网络命名空间中启动官方对端和被测程序，两个方向各加固定时延和随机丢包，链路就绪后先下载再上传。上传按对端收齐的字节数和时刻计算。WireGuard、OpenVPN 和 MASQUE 使用同一套隧道内 TCP，未单独测量。

```sh
python3 -B benchmarks/bench_tunnel.py mihomo=/path/to/mihomo previous=/path/to/previous \
    candidate=target/release/oxidepath --links 0:0 50:0 --rounds 3 --seconds 8 > tunnel.jsonl
python3 -B benchmarks/bench_tunnel.py --summarize tunnel.jsonl --require-direct
```

汇总时用 `--require-complete` 核对全部程序、网络、链路和轮次。漏测、重复、失败或缺少约定的内存与 CPU 样本都会返回错误。`--require-direct` 还会检查 Tailscale 在下载前、下载后和上传后的路径快照均为直连，无法排除两次快照之间出现过短时切换。旧结果只检查原先记录的末次路径。若没有记录计划中的网络或链路，严格汇总时须传入原始 `--networks` 与 `--links`。省略严格检查时仍可查看未完成的测量。

排查单向吞吐时可附加 `--diagnostics --body random --settle-seconds 28`。默认载荷是 64 KiB 全零块，`random` 使用固定种子的等长伪随机块。上传必须收到完整的字节数确认且与写入量一致。诊断模式分别记录下载和上传的进程 CPU 秒数、各方向结束时的 RSS 和截至该时刻的进程峰值、结束时仍存活的最忙六个线程的 CPU 秒数，以及 netem 队列累计字节、包和丢包数的增量。Tailscale 的两端队列分开统计，ZeroTier 的回环队列包含双向 UDP。队列计数包含控制报文和传输开销。同步从各网络命名空间的 `/proc/<pid>/net/snmp` 采集 IPv4 UDP 收发、输入错误和收发缓冲区错误增量。Tailscale 按本端与对端分开，ZeroTier 的两端共用一个命名空间。缓冲区错误可能同时计入输入错误，不能直接相加。空闲 RSS 在预热结束后读取，进程峰值取传输结束时的 `VmHWM`，回落 RSS 在指定静置时间后读取 `VmRSS`。

在 Tailscale 上区分两种丢包条件。默认保留系统的 UDP 分段能力，netem 可能一次丢弃一组分段。此时用丢弃次数除以数据报数无法得出逐包丢包率。需要更接近每个 UDP 数据报独立丢包时，用 `--networks tailscale --segment-before-netem`。该选项在独立网络命名空间内通过 `ethtool` 关闭两端虚拟网卡的 UDP 发送分段和中间路由两侧的接收合并，并读取实际生效的选项。它不更改主机网卡。两种测法分别归档和汇总，记录头中的 `segment_before_netem` 用于区分，旧文件默认保留分段。

总峰值取预热后、每个方向传输结束和两次传输完成时读到的 RSS 与 `VmHWM` 中的最大值。Linux 上后一次 `VmHWM` 读数可能小于前一次。保留最后一次读数 `final_hwm_mib`、分方向诊断读数和断开后回落的 RSS。回落等待期不计入传输峰值。

用 `--netem-seed 20261231` 可让同一轮的各个程序从相同的伪随机序列开始丢包。需要内核和 `tc` 都支持 [netem 的 seed 参数](https://man7.org/linux/man-pages/man8/tc-netem.8.html)与 JSON 查询。每次下载、上传开始前分别重设实验队列并读回种子，避免预热或下载时的包数影响下一次传输。每轮预留四个连续种子，Tailscale 的两条单向队列各用一个，ZeroTier 的共享队列每次使用首个。未指定时仍按系统默认行为测试。汇总时核对每轮的 `netem_seeds`。控制报文、批量分段和发送速率会改变哪一个数据报命中丢包位置，仍需结合实际丢包计数比较多轮结果。

`bench_tunnel_memory.py` 单独检查 ZeroTier 内的长连接。需要与上面相同的 ZeroTier 环境。每次用 `unshare -rnm` 建立新命名空间，核对它与父进程不同且只有回环接口后才设置该空间内的 `tcp_sack`。在内核接收端用 `TCP_INFO` 读取协商结果。`sack` 与 `no-sack` 使用 CUBIC，`bbr3` 与 `probe` 使用 BBRv3 和 SACK。`probe` 在发送开头的单字节标记时丢弃该空间内的 UDP 25 毫秒，要求有实际丢包且标记得到应答。四次写入共用一条连接，各自校验 SHA-256，最后半关闭并核对对端的收讫消息。每次传输后读取 RSS，峰值取所有检查点 RSS 和 VmHWM 的最大读数，回落从断开后开始计时。多轮轮换起始程序，汇总表按列取中位数。

```sh
"$HOME/.local/bin/build-queue" --exclusive python3 -B benchmarks/bench_tunnel_memory.py \
    mihomo=/path/to/mihomo previous=/path/to/previous candidate=target/release/oxidepath \
    --mib 128 --settle 28 --rounds 2 > tmp/history.jsonl
python3 -B benchmarks/bench_tunnel_memory.py --summarize tmp/history.jsonl
```

2026-12-29 在四核 ARM64 主机上测量，各取三轮中位数。每格为下载 / 上传（Mbit/s）/ 峰值 RSS（MiB）。前四行每个方向 8 秒，后两行 20 秒。[原始数据](../benchmarks/results/2026-12-29-linux-aarch64-alpha13/)

| 隧道 | 往返时延 | 每向丢包 | mihomo | alpha.12 | alpha.13 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Tailscale | 0 ms | 0% | 1328.1 / 1559.7 / 379.0 | 5.8 / 53.4 / 26.2 | 1275.0 / 358.2 / 33.9 |
| Tailscale | 50 ms | 0% | 501.9 / 491.4 / 358.5 | 0.2 / 1.2 / 25.9 | 281.1 / 315.2 / 40.0 |
| ZeroTier | 0 ms | 0% | 860.4 / 726.0 / 64.4 | 153.2 / 129.0 / 22.7 | 419.8 / 256.1 / 32.0 |
| ZeroTier | 50 ms | 0% | 337.3 / 467.8 / 89.3 | 0.7 / 1.2 / 22.4 | 398.8 / 228.7 / 51.5 |
| Tailscale | 170 ms | 0.5% | 10.2 / 7.3 / 158.2 | 未完成 | 10.4 / 1.3 / 32.4 |
| ZeroTier | 170 ms | 0.5% | 84.5 / 2.0 / 68.8 | 未完成 | 177.7 / 2.0 / 46.6 |

alpha.12 的 Tailscale 只能经 DERP 中继，另外两方走 UDP 直连。它在有丢包的两组中三轮都没能在 90 秒内收齐数据。

alpha.13 的内存低于 mihomo，但多数上传和部分下载仍较慢。回环满速时瓶颈在处理器，Tailscale 上传约为 mihomo 的四分之一，ZeroTier 两个方向为三分之一到一半。有丢包的 Tailscale 上传三轮均低于 mihomo。丢包组受随机丢包时机影响，各轮差别较大。

### AnyTLS 下载转发实验

[独立工作流](../.github/workflows/anytls-performance.yml) 的手动 `full` 档在 Linux x86-64 和 ARM64 各跑两台 runner。每台交错比较原版 mihomo `v1.19.34`、固定 main `74b9571`、三个同二进制的缓冲档和 [锁定版 meow-rs](../benchmarks/meow-lock.json)。实验只改变常规 TCP 入站转发 AnyTLS 下载的缓冲大小，上传维持 8 KiB，会话内部双工缓冲维持 64 KiB。跑 1、4、8、64 条并发流，每档六轮，让每组各占一次运行顺位。`x86-stress` 档只补测 x86-64 的 8、64 条并发流。meow-rs 校验回环服务端的叶证书 SHA-256，其他客户端使用临时 CA 与 SNI。工作流按架构和锁文件缓存 meow-rs 发布归档，每次解压前校验归档哈希。

本地复跑先执行 `cargo +1.95.0 build --release --locked --features bench-anytls-relay`，再给 `benchmarks/bench.py --suite anytls --scenario anytls-tcp` 传入 `--anytls-relay-size 8 --anytls-relay-size 32 --anytls-relay-size 64`、各发布二进制和对应并发数。`benchmarks/bench_anytls_syscalls.py` 单独统计套接字读写调用的大小和次数。用 `benchmarks/plot_anytls_relay.py` 对归档目录复绘简体图并生成审计，x86 补测目录加 `--streams 8 64`。

### 加密协议对照

在同一[工作流](../.github/workflows/anytls-performance.yml)手动选择 `protocols` 跑 Hysteria2、Vision 和 AnyTLS，`vision-hy2-udp` 跑 Vision 与 Hysteria2 UDP 专项，`classic` 跑 Trojan TLS 与三组 Shadowsocks。`baseline_ref` 固定 main 提交，原版 mihomo 作为所有客户端共用的回环协议服务端。上传每 256 KiB 由负载对端确认一次。Vision 用独立日志探针检查双向直通。逐轮报告中的 UDP 实际发流、误差和异常先核对，再用 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号>` 生成配对审计和简体图。

新图的图例从左到右、每组横条从上到下按 **mihomo → meow-rs → main 基线 → 当前** 排列。缺少某组实测数据时，其余组保持相对顺序。单项优化的独立对照在第三位标「优化前」。`anytls-diagnose` 保留 64 流的双端调试日志，`anytls-stress` 关闭调试日志测 64 流性能。

`anytls-buffer` 测四流和 64 流下载及四流上传。`vision-isolate` 测 Vision 普通 TCP、内层 TLS 1.3 和短连接。单独验证某项改动时，设置 `baseline_kind=previous` 并用 `baseline_ref` 固定改动前的提交。

`anytls-syscalls` 用 `strace` 对照四流和 64 流下载的上游 TLS 套接字读取、下游 SOCKS5 套接字写入，分别记录每 GiB 调用数、实际传输大小和 `EAGAIN` 次数。用 `python3 benchmarks/plot_anytls_syscalls.py benchmarks/results/actions-<运行号>` 生成图表和配对审计。跟踪会改变调用时序，吞吐和 CPU 比较仍使用未跟踪的 `anytls-buffer` 或 `anytls-stress`。

`anytls-session` 测复用短流及每秒 1 千、1 万个 1,200 字节 UDP 数据报。短流仅比较四方均通过套接字复用检查的轮次。UDP 使用独立回显进程与实际发包率门槛。直写试验让普通 TCP 入站把客户端套接字交给 AnyTLS 会话，用 `anytls-buffer`、`anytls-stress` 和 `anytls-syscalls` 分别核对独立性能、固定 main 和套接字调用密度。

AnyTLS 按不完整帧预留接收缓冲的试验已撤回。独立对照有 **96/96 个四方配对**，64 流吞吐低 **0.7% / 1.0%**，CPU/GiB 高 **0.6% / 0.9%**，x86-64 负载后建连至第三次回显慢 **28.6%**。[独立对照](../benchmarks/results/actions-47013235258/) · [固定 main 对照](../benchmarks/results/actions-47013238935/)

`reality-diagnose` 为无 Vision 的内层 TLS 下载启用客户端和固定服务端调试日志。每台交错 16 轮，保留失败流、预热重试和日志偏移；用 `python3 benchmarks/plot_reality_diagnose.py benchmarks/results/actions-<运行号>` 审计并绘制断流数。调试日志会影响测量，该结果不用于比较性能。

上一批出现一次内层 TLS 提前 EOF，[四机日志复测](../benchmarks/results/actions-46996378941/)的 1,024 条测量流均未复现，根因仍未确认。[ARM64 单流系统调用诊断](../benchmarks/results/reality-plaintext-syscall-diagnostic/)显示当前下游写调用数与 mihomo 和 meow-rs 接近。

`reality` 使用固定 mihomo Reality 服务端，分别测无 Vision 和带 Vision 的普通 TCP、内层 TLS 1.3 四流下载与四并发短连接。`reality-plain` 只跑无 Vision 三个场景。每台同机轮转八轮，默认 main 基线为 `b4cbf96`。带 Vision 的内层 TLS 结果需通过单独的双向直通日志探针。

**下载计数合并试验已撤回。** `630207e` 每次轮询只更新一次 Reality 下载计数。相对优化前 `f353905`，普通 TCP 吞吐变化 **−0.7% / +2.2%**，客户端 CPU/GiB 变化 **+0.4% / −4.2%**。两台 ARM64 的 CPU/GiB 分别变化 **+0.6% / −9.0%**，内层 TLS 吞吐变化均小于 0.1%。固定 main 对照包含已保留的明文直转。两批各有 32 轮普通 TCP 和 32 轮内层 TLS 完整配对，短连接按失败剔除后分别保留 28 和 27 轮。候选双架构各通过 1,810 项差分和 Rust Anything 229/229。[独立对照](../benchmarks/results/actions-46998199953/) · [固定 main 对照](../benchmarks/results/actions-46998198217/) · [计数校验](../benchmarks/results/reality-traffic-accounting-smoke/) · [兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/46998138921)

`hysteria2-payload` 对照单片 256 字节和分片 4,096 字节的 UDP 回包，每档分别发送 1,000 和 5,000 包/秒，使用独立回显进程。配对使用下文直连 UDP 的实际发包率门槛。

`anytls-tail` 测 64 流下载后的即时回显，并在 0、25 和 100 毫秒三档采集回显前后的上游 TCP 套接字。0 毫秒档包含快照耗时。记录实际等待、保留连接和新增端点，快照可能漏掉两次采样之间消失的连接。即时回显同轮另启动独立代理，先验证新建一条会话，再验证空闲 50 毫秒后复用这一会话，两次都完成全部回显才进入空闲会话对照图。`python3 benchmarks/analyze_anytls_tail.py benchmarks/results/actions-<运行号>` 汇总建连、第一条回显、建连至第三条和第十二条回显、P99 与套接字观察。

SOCKS5 建连计时截至代理返回成功应答。各客户端可能在不同阶段等待上游连接，跨实现比较使用建连连同首次及随后回显的总耗时。

`anytls-echo-route` 测 64 流 AnyTLS 下载后的三条回显路径。前两档经过同一 SOCKS5 入站，下游分别走 AnyTLS 与 DIRECT。第三档由基准程序直接连接同一个独立回显进程。记录本机 TCP 建连及 SOCKS5 协商、应答两段耗时。四机复测中，候选走 DIRECT 时 TCP 建连需 **0.206 / 0.375 ms**，SOCKS5 协商与应答需 **11.52 / 23.79 ms**；基准程序直连至第三次回显需 **1.85 / 1.96 ms**。[三档分段对照](../benchmarks/results/actions-47016316864/) · [此前两档对照](../benchmarks/results/actions-47014351025/)

新的分段计时分别记录 SOCKS5 方法协商和 CONNECT 请求应答。四机复测中，候选走 DIRECT 时方法协商耗时 **6.98 / 11.41 ms**，CONNECT 请求应答耗时 **4.61 / 4.68 ms**。方法协商完成之前尚未发出 CONNECT 请求，下一步重点查入站任务调度。[四机对照](../benchmarks/results/actions-47021276818/) · [本机冒烟](../benchmarks/results/socks5-phase-smoke/)

AnyTLS 下游关闭后逐帧让出调度的试验已撤回。独立路由对照的 64 流后建连至第三次回显缩短 **21.6% / 25.4%**。另一批 64 流独立对照中，ARM64 同一指标变慢 **10.3%**，回显 P99 升高 **50.2%**。[独立路由对照](../benchmarks/results/actions-47017859968/) · [独立上传与下载](../benchmarks/results/actions-47017863731/) · [固定 main 对照](../benchmarks/results/actions-47017867412/)

Tokio I/O 事件轮询间隔从 61 调为 7 的试验已撤回。四机单项对照中，64 流后 AnyTLS 回显 P99 下降 **66.0% / 48.8%**，建连至第三次回显增加 **3.8% / 32.9%**。独立长流批次的 64 流下载吞吐下降 **1.7% / 2.0%**，Hysteria2 四流回显 P99 升高 **40.7% / 8.9%**。候选双架构各通过 **1,810 项差分**和 **Rust Anything 229/229**。[独立回显](../benchmarks/results/actions-47022872835/) · [独立长流](../benchmarks/results/actions-47022876953/) · [固定 main 对照](../benchmarks/results/actions-47022885463/) · [热门协议对照](../benchmarks/results/actions-47022881179/) · [兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/47022875411)

恢复默认调度后，64 流 AnyTLS 上游 TLS 读取次数比 mihomo 高 **80% / 73%**，下游 SOCKS5 写入次数接近。TCP 层密文预读两档均已撤回。16 KiB 在 64 流使 CPU/GiB 高 **3.0% / 4.0%**；64 KiB 使上游读取次数下降 **73.4% / 76.7%**，但 64 流吞吐下降 **5.1% / 5.9%**，峰值 RSS 增加 **8.6% / 8.9%**。[套接字诊断](../benchmarks/results/actions-47025565080/) · [16 KiB 独立对照](../benchmarks/results/actions-47026637007/) · [64 KiB 独立对照](../benchmarks/results/actions-47027463580/) · [64 KiB 固定 main 对照](../benchmarks/results/actions-47027470796/)

直接转发让普通 TCP 入站把客户端套接字交给 AnyTLS 会话，避免帧载荷通过双工管道往返。独立对照中 64 流吞吐提高 **5.0% / 14.7%**，CPU/GiB 低 **12.3% / 20.2%**，峰值 RSS 低 **24.1% / 24.3%**。候选双架构各通过 **1,810 项差分**和 **Rust Anything 229/229**。[独立对照](../benchmarks/results/actions-47030580796/) · [调用诊断](../benchmarks/results/actions-47030590735/) · [复用与 UDP](../benchmarks/results/actions-47030587521/) · [首包、流量计量与取消](../benchmarks/results/anytls-direct-relay-smoke/) · [兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/47030583143)

复测各有 **16/16** 个等发包率 UDP 四方配对，两档丢包率中位数均为 0%。x86-64 10k 档 P99 在一台持平、一台升高，ARM64 两台均升高。两架构该档 P99 和 CPU 仍低于 mihomo。候选短流复用 **15/16** 轮通过检查，全部短流完成。[四机复测](../benchmarks/results/actions-47031952727/)

**单缓冲写入试验。** `d43bb40` 用普通写入发送连续的 TCP 下载帧。64 流吞吐比 `f4913e3` 高 **1.4% / 1.7%**，系统态 CPU/GiB 低 **2.1% / 3.9%**。负载后建连至第三次回显在 x86-64 缩短 **62.2%**，ARM64 汇总增加 **71.0%**，且两台回显 P99 变化方向不同。候选双架构各通过 **1,810 项差分**和 **Rust Anything 229/229**。暂停时该候选保留在性能分支，是否采用取决于独立的 64 流尾延迟复测。[独立对照](../benchmarks/results/actions-47033598475/) · [固定 main 对照](../benchmarks/results/actions-47033597229/) · [调用诊断](../benchmarks/results/actions-47033596326/) · [兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/47033562977)

**暂停记录（2026-12-03）。** 64 流独立复测的四台 runner 均在构建阶段取消，未产出测量。复跑使用与 `d43bb40` 相同的运行时代码，选 `anytls-stress`，设置 `baseline_ref=f4913e3`、`baseline_kind=previous`。既有四方对照固定在 `a53a645`，后续 Hysteria2 对照需要把远端 main 新增的 QUIC 接收窗口工作纳入候选和基线。[取消的复测](https://github.com/Fu021/Oxidepath/actions/runs/47035261866)

`anytls-tail-origin` 在同四台 runner 上分别使用共用与独立回显进程，重复即时回显负载。每个架构的两台 runner 以相反顺序执行两档，排查 64 个下载线程在回显开始时的竞争。

`anytls-first-echo` 跟踪同一进程连续三次新建会话，首次写入前的等待集中在第一次握手。本机 ARM64 探针测到 AWS-LC 首次随机数耗费 **55.9 ms** 线程 CPU，主要用于抖动熵初始化和采种。同步预热让空闲新建至第三次回显缩短约 **89% / 88%**，同时监听就绪延后 **23.31 / 32.06 ms**，64 流后即时回显在四台均变慢，已撤回。保留混合密钥份额，双架构各通过 1,810 项固定版差分和 Rust Anything 229/229。[三会话对照](../benchmarks/results/actions-47007261579/) · [冷启动探针](../benchmarks/results/anytls-rng-cold-start/) · [预热跟踪](../benchmarks/results/actions-47010270875/) · [监听时间](../benchmarks/results/actions-47011010925/) · [混合密钥兼容性](https://github.com/Fu021/Oxidepath/actions/runs/47008364823)

`direct` 分别测 SOCKS5 的 3 万、3.5 万和 4 万包档，以及 SOCKS5、HTTP CONNECT 的 4 KiB 顺序回显。UDP 回显服务使用单独进程，减少 Python 发包端与回显端的解释器锁竞争；旧批次使用线程，跨批结果应分别判读。直连 UDP 比较只用各实现实际发包率均达到目标的 95%，且同轮最大差值在目标的 2% 以内的样本。其余试验保留原始数据和未配对原因。

`additional` 测 VMess AEAD、VLESS TCP/TLS、Snell v3 和 TUIC v5 的四流下载及 UDP 回显。锁定版 meow-rs 缺少 TUIC 客户端，TUIC 使用其余三方。`dns-rules` 分开测 DNS 热缓存、fake-IP，以及 1,000 / 20,000 条域名或 CIDR 的现有规则集匹配路径。规则基准计入真实 SOCKS5 建连和短回显，名单用不合并的 CIDR 项。

## 实验记录

四机批次内的 `benchmark.json` 和 `anytls.json` 保留参数、环境、二进制哈希、每轮原始值及汇总。`build.json` 记录编译和脚本提交，`audit.json` 记录异常计数与中断。细线覆盖各轮的最小值和最大值。meow-rs 的公开对照适用于共有的直连项目。

| 四机批次 | 方案与结果 |
| --- | --- |
| [首跑](../benchmarks/results/actions-46679714437/) | 延迟生成连接元数据。候选和基线因共用 Cargo 构建目录而哈希相同，优化对照无效。 |
| [独立构建](../benchmarks/results/actions-46682886184/) | `2e784db` 隔离构建目录并校验哈希。两台各完成 252 项，另两台因 mihomo 建立持有连接失败而停在 192 项。 |
| [缓存快照](../benchmarks/results/actions-46686419873/) | `753f83f` 缓存静态快照字段、减少 UUID 分配，持有连接改绑 `127.0.0.2`。四台各完成 252 项，原版在两台合计发生 235 次并发建连失败。 |
| [精简计量](../benchmarks/results/actions-46688199732/) | `2fdbf87` 用累计量差值更新每秒速率，去掉转发时重复的全局原子累加。四台各完成 252 项，建连、TCP 流及 DNS 均通过。 |
| [TCP 就绪通知](../benchmarks/results/actions-46704135206/) | `f680e5e` 直接轮询就绪状态。四台各完成 252 项，4 KiB 吞吐相对 main 无稳定改善，后续撤回。1 台的三方 DNS 共记录 1,978 次错误，1 台原版并发建连失败 46 次。 |
| [UDP 缓存与阶梯](../benchmarks/results/actions-46705212500/) | `59ac892` 在 TCP 试验之上复用 UDP 回包缓冲、缓存目的地址，并增加 2 万和 3 万包负载档。四台各完成 300 项，1 台原版并发建连失败 16 次。3 万包档候选的 CPU 比 main 低约 6% / 8%，比原版低约 48% / 32%。4 万包档 ARM64 实际发流在 335–354 Mbit/s。 |
| [仅 UDP 优化](../benchmarks/results/actions-46708356104/) | `bbadba3` 撤回 TCP 试验后复测，四台各完成 300 项。原版在两台共发生 131 次并发建连失败。[兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/46708356057) 的 ARM64 首跑遇到回环控制端口占用，重跑通过。 |
| [AnyTLS 首轮](../benchmarks/results/actions-46880684377/) | `7940c0b` 对比固定版 mihomo。四台各完成 222 项直连、60 项 AnyTLS。22/24 个同机轮通过复用检查，两次异常各观测到一个新连接。原版在一台 x86-64 的并发建连出现 30 次失败。 |
| [AnyTLS 三方复测](../benchmarks/results/actions-46881856361/) | `e2e930b`（运行时代码等同 `b576746`）对比 `7940c0b` 和原版。四台各完成 300 项直连、90 项 AnyTLS，20/24 个同机轮通过复用检查。原版在两台 ARM64 并发建连合计失败 111 次，复用场景的漏发见审计。基准分支[兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/46880684333) 首次因固定版 Snell UDP 超时失败，重跑两架构通过。 |
| [AnyTLS 接收缓冲](../benchmarks/results/actions-46887263240/) | `3e59f98` 用缓冲区内的范围引用代替逐帧分配和复制。四台各完成 300 项直连、90 项 AnyTLS，19/24 个同机轮通过复用检查。下载比同机 main 快 1.2%–3.9%，每 GiB 客户端 CPU 低 1.7%–8.1%。[兼容性](https://github.com/Fu021/Oxidepath/actions/runs/46887262918) 首跑固定版 Snell 差分波动，重跑通过两架构。 |
| [AnyTLS 扩大缓冲](../benchmarks/results/actions-46887864169/) | `004a35a` 在上一方案上将双工缓冲上限提至 64 KiB。四台各完成 300 项直连、90 项 AnyTLS，18/24 个同机轮通过复用检查。每台下载更快且单位 CPU 更低。两轮 x86-64 宿主不同，增大缓冲的独立收益尚未在同机验证。[兼容性](https://github.com/Fu021/Oxidepath/actions/runs/46887864215) 首跑 ARM64 回环端口占用，重跑两架构各通过 1,368 项差分。 |

仅归档基准的 `03a3f9f` 在 ARM64 遇到固定版 Snell TCP 差分波动。两轮优化均通过重跑。[兼容性日志](https://github.com/Fu021/Oxidepath/actions/runs/46886809293)

早期本机试验的参数和逐轮数据也可直接查看。

| 本机批次 | 方案与记录 |
| --- | --- |
| [首次对照](../benchmarks/results/2026-12-01-linux-aarch64.json) · [扩展基线](../benchmarks/results/2026-12-01-linux-aarch64-meow-baseline.json) | 从 TCP 下载和两档 UDP 扩展到定长回显、建连、DNS 及资源指标，扩展基线使用 `758baca`。 |
| [管道转发原型](../benchmarks/results/2026-12-01-linux-aarch64-relay-interim.json) · [完整对照](../benchmarks/results/2026-12-01-linux-aarch64-relay.json) · [短回显与建连复测](../benchmarks/results/2026-12-01-linux-aarch64-short.json) | 验证 Linux 管道转发、`TCP_NODELAY`、thin LTO 和剥离。原型报告保留二进制哈希，源码快照缺失。 |
| [合并后基线](../benchmarks/results/2026-12-01-linux-aarch64-next-main.json) · [中断记录](../benchmarks/results/2026-12-01-linux-aarch64-next-aborted.md) | 用 `ea24479` 测建连，元数据原型首次测活跃连接时中断。 |
| [16 条连接](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-16.json) · [256 条连接](../benchmarks/results/2026-12-01-linux-aarch64-next-smoke-256.json) · [元数据原型](../benchmarks/results/2026-12-01-linux-aarch64-next-metadata.json) · [原型补丁](../benchmarks/results/2026-12-01-next-lazy-metadata.patch) | 复测活跃连接快照，验证延迟生成连接元数据。 |

## meow-rs 公开实测

定长回显、建连和 DNS 参考 meow-rs 的负载设计。其 README 在 Apple M4 Pro、macOS 27.0.1 上测量 meow-rs `v0.21.2` 和 mihomo `v1.19.31`，12 项发布值取三轮中位数。后续在 Apple M4 上使用修正后的压测端复测，4 KiB 顺序回显比该环境的原版 mihomo 快 16.4%。[上游 README](https://github.com/meow-rs/meow-rs/blob/46f1887e954173d86ed26abef7b8e9013a3fa31d/README.md#benchmarks) · [上游复测](https://github.com/meow-rs/meow-rs/blob/46f1887e954173d86ed26abef7b8e9013a3fa31d/docs/benchmarks/tcp-throughput-746.md)

归一化图按平台分组，每组以自己的原版 mihomo 为 100。ARM64 上 Oxidepath 的 4 KiB 回显为 92，meow-rs README 为 99。64 并发建连分别为 114 和 123。两边的宿主、原版版本、建连计时和 DNS 负载均有差异。meow-rs 的公开表覆盖直连及 DNS。AnyTLS 使用 `v0.30.0` 的 Linux 发布二进制另跑同机对照。[发布值 JSON](../benchmarks/results/meow-rs-readme.json) · [归一化对照图](../benchmarks/results/actions-46887864169/meow-reference.png)

使用 Matplotlib、fontTools 和简体中文字体复绘当前批次的图表及 meow-rs 对照。默认从 Noto Sans CJK 字体集合中提取简体中文字形，也可用 `--font` 指定独立的简体中文字体文件。

```sh
python3 benchmarks/plot.py benchmarks/results/actions-46887864169 \
  --meow-reference benchmarks/results/meow-rs-readme.json
```
