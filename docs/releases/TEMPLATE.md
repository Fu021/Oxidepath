# 发布文案模板

参考 [Clash of Rust 的发布文案模板](https://github.com/Fu021/Clash-of-Rust/blob/main/docs/releases/TEMPLATE.md)。每个正式版或预发布版都从本模板准备 `docs/releases/v<版本号>.md`，替换下列占位内容并随源码提交。

文案保持简短：只写用户可感知的主要变化、重要修复和必要迁移说明，相关改动合并为一条，用粗体主题句开头；不写泛泛的版本概述、下载计数解释、Assets 校验文件提示，也不罗列内部字段、测试夹具、单次耗时或细小调整。只填写已经实现或已验证的行为，明确尚未验收的范围；正式版与预发布版使用相同结构。提交时尚未执行的验证写为待验证，实际结果以该提交的 Actions 记录为准。

先写完整中文的“更新”、（可选“使用提示”）和“验证与已知问题”，再逐条翻译为英文；英文覆盖前文全部内容，不额外删减验证范围或已知限制。填写文案时只写更新与验证，不要手写下载区，完整下载表由 [release_notes.py](../../packaging/platforms/release_notes.py) 在发布时自动生成并插入版本标题之后、更新详情之前，避免 GitHub Releases 列表截断链接。

```markdown
# v<版本号>

## 更新

- **<主题句。>** <面向用户的主要变化、重要修复和必要迁移说明。>

## 使用提示

- <可选：仅在确有升级、迁移或权限注意事项时保留本节与英文 Usage notes，否则两节一并删除。>

## 验证与已知问题

- <同提交 CI、打包和平台验证的范围；尚未执行的真机检查和已知限制。>

## Updates

- **<Topic sentence.>** <Translate each Chinese update item one by one.>

## Usage notes

- <Optional: include if and only if the Chinese "使用提示" section is present.>

## Verification and known issues

- <Translate each Chinese verification and known-issues item without omitting caveats.>
```
