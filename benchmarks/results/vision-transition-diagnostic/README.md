# Vision 单向直通诊断

基于 `1c8bdde` 临时加入状态追踪，在 ARM64 调试构建、`strace` 和固定 mihomo `v1.19.34` 服务端下，按[此前 64 MiB 脚本](../vision-splice-64m-trace/)各跑三轮，追踪用补丁与二进制哈希分别见补丁和 JSON。追踪会改变调度，不用于比较性能。

共九次候选下载，均完成长度和 SHA-256 校验。前六次中五次先进入原始套接字转发、随后使用 `splice`，另一次未切换；最后三次有两次切换，第三次读取到服务端 `DIRECT` 帧后，本地状态为 `read=Direct, write=Padded`，之后完整下载均未进入 `splice`。这证明至少一种未命中的原因是转发等待两个方向同时进入直通，而下载方向已经可以直通；它并不排除其他运行中连续满缓冲门槛造成未命中。

本地 probe 日志在客户端读取结束后立即截取，服务端日志采集也存在时序限制；例如前一批未切换的轮次只看到服务端写方向直通。补丁仅供复现诊断，不参与性能对比。

[首批原始结果](first.json) · [第二批原始结果](second.json) · [方向状态原始结果](third.json) · [首批探针补丁](first-instrumentation.patch) · [方向状态探针补丁](frame-instrumentation.patch)

候选 `973159e` 在下载方向直通后即可使用 `splice`，上行继续由 Vision 处理。原型三轮均完成 64 MiB 校验并使用 `splice`，包括一轮服务端在采集时仍只观测到写方向直通。20 项本机专项差分与固定版一致，包含普通 Vision 和 `-udp443` 两项先下载 2 MiB 再上传 1 MiB 的联通验证。[原型追踪](prototype-trace.json) · [固定版观测](asymmetric-reference.json) · [候选观测](asymmetric-candidate.json) · [四机独立对照](../actions-46973128103/)
