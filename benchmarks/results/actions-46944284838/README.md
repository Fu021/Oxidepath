# AnyTLS 接收缓冲游标实验

候选 `bf6c680`、固定 main `1f49a87`、mihomo `v1.19.34`、meow-rs `v0.30.0`。候选把 AnyTLS 接收 `Vec` 换成 `BytesMut`，通过推进游标移除已消费前缀，保留 16 KiB 的接收缓冲策略和原有帧检查。四台 runner 每档交错跑八轮。

| 64 流下载 | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 吞吐，Gbit/s ↑ | 15.64 / 13.50 | 10.34 / 6.58 | 14.89 / 10.97 | 15.05 / 11.03 |
| 客户端 CPU，秒/GiB ↓ | 0.858 / 0.987 | 1.017 / 1.752 | 0.907 / 1.478 | 0.896 / 1.461 |
| 下载后短回显 P99，毫秒 ↓ | 0.148 / 0.325 | 0.153 / 0.361 | 2.684 / 2.578 | 2.684 / 2.398 |

依次为 x86-64、ARM64。当前相对 main 的 64 流吞吐和 CPU/GiB 变化均约 1%，四台的短回显 P99 方向不一致。ARM64 仍比 mihomo 少约 **18%** 吞吐，CPU/GiB 高约 **48%**。与 main 的差异也包含此前的上传和收尾改动，接收游标的独立收益由[优化前对照工作流](https://github.com/Fu021/Oxidepath/actions/runs/46944561758)判定。

四台保留 384 条测量，**96/96** 同轮四方配对有效，二进制哈希与版本校验均通过。[四流下载](anytls-tcp-4.png) · [64 流下载](anytls-tcp-64.png) · [四流上传](anytls-upload-4.png) · [审计](audit.json)

复跑：用指向 `bf6c680` 的分支或标签运行 `anytls-performance.yml`，选择 `anytls-buffer` 和 `baseline_ref=1f49a872c223fe45cdbb76cb2438582aef36c5d8`。下载原始报告后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号>`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46944284838)
