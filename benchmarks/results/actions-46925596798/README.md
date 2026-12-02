# Shadowsocks 缓冲实验取消记录

候选 `4d92969` 的读侧改为缓冲套接字时，写侧辅助函数仍使用原套接字类型。检查发现该编译错误后，在四机工作流排队期间取消了 [46925596798](https://github.com/Fu021/Oxidepath/actions/runs/46925596798) 和对应[兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46925537081)，未产生有效性能测量。后续候选 `f975349` 修正写侧类型并重新提交对照。
