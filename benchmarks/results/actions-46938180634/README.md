# VMess AEAD 长流断流诊断

候选 `171c59f`、固定 main `1f49a87`、mihomo `v1.19.34`、meow-rs `v0.30.0`。四台 runner 各交错测试四轮四流下载，预热 0.5 秒、测量上限 3 秒。客户端开启 debug 日志，**本批只用于诊断，不能用作性能结论**。

三台机器上，候选与 main 的 96 条负载连接各在约 **7.0–7.2 亿字节**后提前 EOF；对应客户端日志均记录 `VMess frame nonce exhausted`。同机 mihomo 和 meow-rs 没有负载断流。另一台 x86-64 的 Oxidepath 实测 3 秒内接收约 21.6–23.3 亿字节（四流合计），未触及同样的单流边界。

当前 VMess AEAD 每帧 nonce 含 16 位计数器，代码在计数耗尽时主动报错，避免同一密钥下重复 nonce。不能简单回绕计数器来掩盖断流；与固定版的行为差异及安全兼容策略需要进一步研究。上轮 0.5 秒窗口只覆盖耗尽前的性能，不能作为长流可靠性结论。

64 条测量和全部失败样本保留在原始 JSON。工作流成功表示诊断任务完成，不表示负载连接全部成功。[断流图](vmess-diagnose.png) · [失败审计](audit.json) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/46938180634)

复跑：在 `perf/modern-protocols` 手动运行 `anytls-performance.yml`，选择 `vmess-diagnose`，将 `baseline_ref` 设为 `1f49a872c223fe45cdbb76cb2438582aef36c5d8`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号> --expect vmess-aead-diagnose` 生成诊断审计，运行 `python3 benchmarks/plot_vmess_diagnose.py benchmarks/results/actions-<运行号>` 绘图。
