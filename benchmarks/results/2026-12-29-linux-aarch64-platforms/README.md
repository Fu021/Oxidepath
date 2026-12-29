# 多平台接入后的 Linux ARM64 内存复测

2026-12-29 在同一台 ARM64 Linux 主机上用服务器队列独占运行。配置、负载与采样方法见[性能基准](../../../docs/benchmark.md)。内存均为进程 RSS，单位 MiB，内核套接字占用不计入 RSS。meow-rs 使用项目基准脚本的 `max-connections: 0` 设置，避免默认 256 条连接上限中断测试。

| 程序 | 构建来源 | 可执行文件 SHA-256 |
| --- | --- | --- |
| mihomo | [固定版 v1.19.35](../../../compat/reference.json) | `482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13` |
| meow-rs | [锁定版 v0.33.1](../../meow-lock.json) | `00d5e5221d4de6a603aeb3a2f4dff85833bf5a8d655152f8c773e0d36745ec75` |
| alpha.13 | [Linux ARM64 发布包](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.13) | `bad82f7935ce3d50da1139c6351a9c0a50028ea057c28835b22233cfedbde700` |
| 4d2e8ec | [Linux Packages 优化构建](https://github.com/Fu021/Oxidepath/actions/runs/52571446850)，自报 alpha.13 | `7a1ff48543f9e8d75bff0f40a8801b22393e54ef36f45b027643cdfd9eca261d` |

## 首轮 TUN 对照

[原始记录](memory-tun-4d2e8ec.json)来自 `4d2e8ec` 的 `bench_memory_tun.py`。每组保持 300 条连接，每批 50 条，每条先下载 20,000 字节，再下载 1,000,000 字节。下表取空闲、第二轮下载结束 1 秒后和断开 28 秒后的读数。该版本脚本未在下载过程中采样。

| 栈与阶段 | mihomo | meow-rs | alpha.13 | 4d2e8ec |
| --- | ---: | ---: | ---: | ---: |
| system 空闲 | 37.7 | 15.3 | 17.0 | 17.2 |
| system 下载后 | 46.3 | 57.4 | 53.4 | 54.5 |
| system 断开后 | 46.4 | 16.6 | 21.1 | 21.5 |
| gvisor 空闲 | 39.5 | 15.3 | 17.0 | 17.2 |
| gvisor 下载后 | 70.9 | 52.0 | 53.7 | 54.9 |
| gvisor 断开后 | 71.0 | 17.9 | 21.0 | 21.7 |

两种配置下 Oxidepath 都使用用户态协议栈。固定版的 system 栈将一部分缓冲留在内核，因此下载后 Oxidepath 的进程 RSS 高于它。与同样使用用户态栈的 gvisor 相比，下载结束后低 16.0 MiB。首轮每组仅运行一次。
