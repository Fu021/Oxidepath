# 预览包

本目录是一个系统和处理器专用的 Oxidepath 预览包，来自 [GitHub Release](https://github.com/Fu021/Oxidepath/releases)。解压前可用同名的 `.sha256` 文件核对散列。

先检查配置，再启动。Windows 上的程序名为 `oxidepath.exe`。

```sh
./oxidepath -d . -f config.example.yaml -t
./oxidepath -d . -f config.example.yaml
```

示例在 `127.0.0.1:7890` 提供 HTTP 和 SOCKS5 代理，流量按规则直连。接入节点时，可在配置文件添加出站和对应路由规则。

- TUN 需要管理员权限：Linux、macOS 和 Android 用 root 运行，Windows 用管理员身份运行。FreeBSD 与 mihomo 一样没有 TUN。
- 从浏览器下载的 macOS 程序带有隔离标记，首次运行前执行 `xattr -d com.apple.quarantine oxidepath`。
- Linux 的 musl 包是静态程序，可直接放到 OpenWrt 等软路由上。

Windows 包内置 [Wintun](https://www.wintun.net/)，许可见 `LICENSE-wintun.txt`。`REVISION` 记录源码提交。
