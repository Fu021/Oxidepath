"""生成引用上游同版本的清单，供 cargo-deny 检查 vendor/ 中的包。

cargo-deny 只核对来自 crates.io 的包，会跳过路径补丁。用法见 .github/workflows/advisories.yml。
"""

from pathlib import Path
import sys
import tomllib


def main():
    output = Path(sys.argv[1])
    (output / "src").mkdir(parents=True)
    (output / "src/lib.rs").touch()
    lines = ["[package]", 'name = "vendored"', 'version = "0.0.0"', 'edition = "2021"', "", "[workspace]", "", "[dependencies]"]
    for path in sorted(Path(__file__).resolve().parent.glob("*/Cargo.toml")):
        package = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
        lines.append(f'{package["name"]} = {{ version = "={package["version"]}", default-features = false }}')
    (output / "Cargo.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
