# Oxidepath

An experimental proxy core written in Rust. It reads mihomo configuration files and uses about half the memory.

This crate points to the releases on [GitHub](https://github.com/Fu021/Oxidepath). It does not contain the sources, because crates.io does not accept some of the dependencies, so plain `cargo install oxidepath` stops with these instructions.

Install the released binary for Linux, macOS, Windows, or FreeBSD with [cargo-binstall](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall oxidepath@@VERSION@
```

Or build the same version from source with Rust 1.95 or later and `protoc` 3.15 or later:

```sh
cargo install --git https://github.com/Fu021/Oxidepath --tag v@VERSION@ --locked oxidepath
```

---

此包指向 [GitHub](https://github.com/Fu021/Oxidepath) 上的发布版本，自身不含源码，因为部分依赖无法发布到 crates.io。请用上面的 `cargo binstall` 安装官方二进制，或从源码编译。
