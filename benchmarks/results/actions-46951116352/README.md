# Hysteria2 UDP 回包复用首轮构建失败

候选 `16e7871`，优化前 `60802c8`，计划在四台 Linux runner 使用 `hysteria2-payload`，比较每秒 1,000 和 5,000 包下的 256 字节单片回包和 4,096 字节分片回包。候选把 QUIC 重组器的返回类型改为 `Bytes`，单片沿用接收缓冲，分片仍按顺序合并。

四台性能 runner 均在候选构建阶段失败。TUIC 出站封装仍返回 `Vec<u8>`，与新的 `Bytes` 类型不符。同期本机队列任务 `20261202T191937.500984Z-95k7u3xd` 的 Clippy 以 101 退出，报告 `E0308`。本轮没有性能测量或图表。

[性能状态](audit.json) · [兼容检查](compat-checks.json) · [编译错误](compile-errors.log) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46951116352)
