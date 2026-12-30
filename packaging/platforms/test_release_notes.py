"""发布文案校验与下载区渲染测试。"""

import re
import unittest
from pathlib import Path

import release_notes

ROOT = Path(__file__).resolve().parents[2]

SAMPLE_BASE = """# v0.1.0-alpha.15

## 更新

- **修复 TUN 端口复用。** 服务端先关闭后立即复用同一源端口不再超时。

## 验证与已知问题

- 同提交 CI、打包与平台冒烟以 Actions 记录为准。

## Updates

- **Fixed TUN port reuse.** Reusing the same source port right after the server closes no longer times out.

## Verification and known issues

- See Actions runs for the same commit for CI, packages, and platform smoke checks.
"""

SAMPLE_WITH_USAGE = """# v0.1.0-alpha.15

## 更新

- **修复 TUN 端口复用。** 服务端先关闭后立即复用同一源端口不再超时。

## 使用提示

- 升级前请先用 `-t` 校验配置。

## 验证与已知问题

- Android 与软路由仍建议先在目标真机小范围试运行。

## Updates

- **Fixed TUN port reuse.** Reusing the same source port right after the server closes no longer times out.

## Usage notes

- Check your configuration with `-t` before replacing the binary.

## Verification and known issues

- Real-device verification is still recommended on Android and routers before switching primary traffic.
"""


class ReleaseNotesTests(unittest.TestCase):
    def test_valid_notes_render_complete_downloads_before_updates(self):
        for sample in (SAMPLE_BASE, SAMPLE_WITH_USAGE):
            rendered = release_notes.render_notes(sample, "v0.1.0-alpha.15")
            self.assertTrue(rendered.startswith("# v0.1.0-alpha.15\n\n## 下载\n"))
            self.assertLess(rendered.index("## 下载"), rendered.index("## 更新"))
            self.assertNotIn("img.shields.io", rendered)
            self.assertNotIn("多数手机和平板", rendered)
            for package in release_notes.load_expected_packages():
                filename = release_notes.asset_name("0.1.0-alpha.15", package)
                self.assertIn(
                    f"https://github.com/Fu021/Oxidepath/releases/download/v0.1.0-alpha.15/{filename}",
                    rendered,
                )

    def test_rejects_missing_or_mismatched_sections(self):
        with self.assertRaisesRegex(ValueError, "first line"):
            release_notes.validate_notes(SAMPLE_BASE.replace("alpha.15", "alpha.14", 1), "v0.1.0-alpha.15")

        missing_en_usage = SAMPLE_WITH_USAGE.replace("\n## Usage notes\n\n- Check your configuration with `-t` before replacing the binary.\n", "\n")
        with self.assertRaisesRegex(ValueError, "TEMPLATE.md"):
            release_notes.validate_notes(missing_en_usage, "v0.1.0-alpha.15")

        manual_downloads = SAMPLE_BASE.replace("## 更新", "## 下载\n\n- x\n\n## 更新", 1)
        with self.assertRaisesRegex(ValueError, "TEMPLATE.md"):
            release_notes.validate_notes(manual_downloads, "v0.1.0-alpha.15")

        with_preamble = SAMPLE_BASE.replace("# v0.1.0-alpha.15\n\n", "# v0.1.0-alpha.15\n\n一段多余概述。\n\n", 1)
        with self.assertRaisesRegex(ValueError, "unexpected text"):
            release_notes.validate_notes(with_preamble, "v0.1.0-alpha.15")

    def test_rejects_placeholders_and_empty_sections(self):
        template_doc = (ROOT / "docs/releases/TEMPLATE.md").read_text(encoding="utf-8")
        block = re.search(r"```markdown\n(.*?)\n```", template_doc, re.S)
        self.assertIsNotNone(block)
        with self.assertRaisesRegex(ValueError, "placeholder"):
            release_notes.validate_notes(block.group(1).replace("v<版本号>", "v0.1.0-alpha.15"), "v0.1.0-alpha.15")

        empty_updates = SAMPLE_BASE.replace("- **修复 TUN 端口复用。** 服务端先关闭后立即复用同一源端口不再超时。", "")
        with self.assertRaisesRegex(ValueError, "at least one non-empty bullet"):
            release_notes.validate_notes(empty_updates, "v0.1.0-alpha.15")


if __name__ == "__main__":
    unittest.main()
