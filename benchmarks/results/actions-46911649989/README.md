# 加密协议第一轮构建中断

2026 年 12 月 2 日，候选 `8c6198e`，main 基线 `3465898`。方案将 Hysteria2 下载转发缓冲由 8 KiB 提到 32 KiB，上传维持 8 KiB。预定在 x86-64、ARM64 各两台 runner 交错比较 mihomo `v1.19.34`、main、当前版本和 meow-rs `v0.30.0`。

四台 runner 均在构建步骤报 `Baseline and candidate produced identical binaries`。两个普通 release 构建共用了 Cargo `target`，候选未重编译。本轮在负载启动前结束，测量样本为零。后续运行使用独立构建目录，把两个 SHA-256 写入原始产物后再检查。

[GitHub Actions 运行与四机日志](https://github.com/Fu021/Oxidepath/actions/runs/46911649989)
