"""校验并渲染 GitHub Release 文案。

    python3 packaging/platforms/release_notes.py --check docs/releases/v0.1.0-alpha.15.md v0.1.0-alpha.15
    python3 packaging/platforms/release_notes.py --render docs/releases/v0.1.0-alpha.15.md v0.1.0-alpha.15

按 `docs/releases/TEMPLATE.md` 校验中英文结构，并在版本标题之后、更新详情之前
插入覆盖全部 28 个发布包的下载区。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS_PATH = Path(__file__).resolve().with_name("targets.json")
DEFAULT_REPO = "Fu021/Oxidepath"

REQUIRED_SECTIONS_BASE = [
    "更新",
    "验证与已知问题",
    "Updates",
    "Verification and known issues",
]
REQUIRED_SECTIONS_WITH_USAGE = [
    "更新",
    "使用提示",
    "验证与已知问题",
    "Updates",
    "Usage notes",
    "Verification and known issues",
]
PLACEHOLDER_RE = re.compile(r"<(?:版本号|完整版本|主题句|面向用户|可选|同提交|Topic sentence|Optional|Translate)[^>]*>")

# 下载区按常见桌面/服务器优先分组，所有包必须与 linux-x86_64/linux-aarch64 + targets.json 完全一致。
DOWNLOAD_GROUPS: list[tuple[str, list[tuple[str, str, bool, str]]]] = [
    ("Windows", [
        ("windows-x86_64", "x64 (.zip)", True, ""),
        ("windows-aarch64", "ARM64 (.zip)", True, ""),
        ("windows-i686", "x86 (.zip)", True, ""),
    ]),
    ("Linux (glibc)", [
        ("linux-x86_64", "x64 (.tar.gz)", True, ""),
        ("linux-aarch64", "ARM64 (.tar.gz)", True, ""),
    ]),
    ("macOS", [
        ("macos-aarch64", "Apple Silicon (.tar.gz)", True, ""),
        ("macos-x86_64", "Intel (.tar.gz)", True, ""),
    ]),
    ("Android（命令行）", [
        ("android-aarch64", "ARM64 (.tar.gz)", True, " （多数手机和平板）"),
        ("android-armv7", "ARMv7 (.tar.gz)", True, ""),
        ("android-x86_64", "x64 (.tar.gz)", False, ""),
        ("android-i686", "x86 (.tar.gz)", False, ""),
    ]),
    ("Linux / OpenWrt (musl)", [
        ("linux-x86_64-musl", "x64-musl", False, ""),
        ("linux-aarch64-musl", "ARM64-musl", False, ""),
        ("linux-i686", "i686", False, ""),
        ("linux-armv5", "ARMv5", False, ""),
        ("linux-armv6", "ARMv6", False, ""),
        ("linux-armv7", "ARMv7", False, ""),
        ("linux-mips", "MIPS", False, ""),
        ("linux-mipsle", "MIPSLE", False, ""),
        ("linux-mips64", "MIPS64", False, ""),
        ("linux-mips64le", "MIPS64LE", False, ""),
        ("linux-loong64", "LoongArch64", False, ""),
        ("linux-ppc64le", "PPC64LE", False, ""),
        ("linux-riscv64", "RISC-V 64", False, ""),
        ("linux-s390x", "s390x", False, ""),
    ]),
    ("FreeBSD", [
        ("freebsd-x86_64", "x64", False, ""),
        ("freebsd-aarch64", "ARM64", False, ""),
        ("freebsd-i686", "i686", False, ""),
    ]),
]


def load_expected_packages(targets_path: Path = TARGETS_PATH) -> list[str]:
    targets = json.loads(targets_path.read_text(encoding="utf-8"))
    return ["linux-x86_64", "linux-aarch64", *(entry["package"] for entry in targets)]


def validate_tag(tag: str) -> str:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", tag):
        raise ValueError(f"invalid release tag: {tag!r}")
    return tag[1:]


def parse_sections(text: str) -> tuple[str, list[tuple[str, str]]]:
    lines = text.splitlines()
    if not lines:
        raise ValueError("release notes are empty")
    title = lines[0].strip()
    sections: list[tuple[str, list[str]]] = []
    preamble: list[str] = []
    for line in lines[1:]:
        if line.startswith("## "):
            sections.append((line[3:].strip(), []))
        elif sections:
            sections[-1][1].append(line)
        else:
            if line.strip():
                preamble.append(line)
    if preamble:
        raise ValueError("unexpected text between title and first '##' section; keep notes concise per TEMPLATE.md")
    return title, [(name, "\n".join(body).strip()) for name, body in sections]


def validate_notes(text: str, tag: str) -> None:
    validate_tag(tag)
    if PLACEHOLDER_RE.search(text):
        raise ValueError("release notes still contain template placeholder text")
    title, sections = parse_sections(text)
    if title != f"# {tag}":
        raise ValueError(f"first line must be '# {tag}', got {title!r}")
    names = [name for name, _ in sections]
    if names not in (REQUIRED_SECTIONS_BASE, REQUIRED_SECTIONS_WITH_USAGE):
        raise ValueError(
            "release notes sections must match docs/releases/TEMPLATE.md order "
            f"({REQUIRED_SECTIONS_BASE} or {REQUIRED_SECTIONS_WITH_USAGE}), got {names}"
        )
    for name, body in sections:
        bullets = [line for line in body.splitlines() if line.lstrip().startswith("- ") and line.lstrip()[2:].strip()]
        if not bullets:
            raise ValueError(f"section '## {name}' must contain at least one non-empty bullet item")


def asset_name(version: str, package: str) -> str:
    ext = "zip" if package.startswith("windows-") else "tar.gz"
    return f"oxidepath-{version}-{package}.{ext}"


def render_downloads(tag: str, repo: str = DEFAULT_REPO, targets_path: Path = TARGETS_PATH) -> str:
    version = validate_tag(tag)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError(f"invalid repository: {repo!r}")
    expected = load_expected_packages(targets_path)
    configured = [pkg for _, items in DOWNLOAD_GROUPS for pkg, _, _, _ in items]
    if len(configured) != len(set(configured)) or set(configured) != set(expected):
        missing = sorted(set(expected) - set(configured))
        extra = sorted(set(configured) - set(expected))
        raise ValueError(f"download table package mismatch (missing={missing}, extra={extra})")

    encoded_tag = urllib.parse.quote(tag, safe="")
    rows = ["## 下载", "", "| 平台 | 安装包 |", "| --- | --- |"]
    for group, items in DOWNLOAD_GROUPS:
        parts: list[str] = []
        stacked = any(badge for _, _, badge, _ in items)
        for package, label, badge, note in items:
            filename = asset_name(version, package)
            encoded_asset = urllib.parse.quote(filename, safe="")
            url = f"https://github.com/{repo}/releases/download/{encoded_tag}/{encoded_asset}"
            entry = f"[{label}]({url})"
            if badge:
                count_url = (
                    f"https://img.shields.io/github/downloads/{repo}/{encoded_tag}/{encoded_asset}"
                    "?label=downloads&displayAssetName=false"
                )
                entry += f" [![{package} downloads]({count_url})]({url})"
            entry += note
            parts.append(entry)
        separator = "<br>" if stacked else " · "
        rows.append(f"| {group} | {separator.join(parts)} |")
    return "\n".join(rows)


def render_notes(text: str, tag: str, repo: str = DEFAULT_REPO, targets_path: Path = TARGETS_PATH) -> str:
    validate_notes(text, tag)
    downloads = render_downloads(tag, repo=repo, targets_path=targets_path)
    heading, _, rest = text.strip().partition("\n\n")
    return f"{heading}\n\n{downloads}\n\n{rest}\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="仅校验发布文案结构")
    mode.add_argument("--render", action="store_true", help="校验并输出带下载区的最终发布正文")
    parser.add_argument("notes", type=Path, help="docs/releases/v<版本>.md 路径")
    parser.add_argument("tag", help="发布标签，例如 v0.1.0-alpha.15")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub 仓库名，默认 Fu021/Oxidepath")
    args = parser.parse_args(argv)

    text = args.notes.read_text(encoding="utf-8")
    if args.check:
        validate_notes(text, args.tag)
        render_downloads(args.tag, repo=args.repo)
        return 0
    sys.stdout.write(render_notes(text, args.tag, repo=args.repo))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
