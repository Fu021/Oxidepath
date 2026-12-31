//! Styles and comments belong to the matched YAML node, not its scalar value.
use super::{
    Result,
    node::{Node, Style},
};

#[derive(Clone, Copy)]
pub(super) enum Property {
    Style,
    Tag,
    Anchor,
    Alias,
    Comments,
    Head,
    Line,
    Foot,
}

impl Property {
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "style" => Self::Style,
            "tag" => Self::Tag,
            "anchor" => Self::Anchor,
            "alias" => Self::Alias,
            "comments" => Self::Comments,
            "head_comment" | "headComment" => Self::Head,
            "line_comment" | "lineComment" => Self::Line,
            "foot_comment" | "footComment" => Self::Foot,
            _ => return None,
        })
    }
    pub fn get(self, node: &Node) -> Node {
        if matches!(self, Self::Tag) {
            return Node::string(node.reported_tag());
        }
        if matches!(self, Self::Anchor) {
            return Node::string(node.anchor().unwrap_or_default());
        }
        if matches!(self, Self::Alias) {
            return Node::string(
                node.alias()
                    .and_then(|a| a.strip_prefix('*'))
                    .or_else(|| node.text())
                    .unwrap_or_default(),
            );
        }
        if matches!(self, Self::Style) {
            if node.alias().is_some() {
                return Node::string("");
            }
            if node.explicit_tag().is_some() {
                return Node::string(if node.style == Style::Plain {
                    "tagged"
                } else {
                    "<unknown>"
                });
            }
            return Node::string(match node.style {
                Style::Plain => "",
                Style::Double => "double",
                Style::Single => "single",
                Style::Flow => "flow",
                Style::Literal => "literal",
                Style::Folded => "folded",
            });
        }
        let Some(notes) = node.notes.as_deref() else {
            return Node::string("");
        };
        let lines = match self {
            Self::Comments | Self::Head => notes.head.as_slice(),
            Self::Line => notes.line.as_slice(),
            Self::Foot => notes.foot.as_slice(),
            Self::Anchor | Self::Alias | Self::Style | Self::Tag => unreachable!(),
        };
        Node::string(
            lines
                .iter()
                .map(|line| {
                    line.strip_prefix("# ")
                        .or_else(|| line.strip_prefix('#'))
                        .unwrap_or(line)
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }

    pub fn set(self, node: &mut Node, value: &Node) -> Result<()> {
        if matches!(self, Self::Comments) {
            for property in [Self::Head, Self::Line, Self::Foot] {
                property.set(node, value)?;
            }
            node.notes_mut().combined_comment = true;
            return Ok(());
        }
        let text = value.text().ok_or("expected a string")?;
        if matches!(self, Self::Tag) {
            if text
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>'))
            {
                return Err("invalid YAML tag".into());
            }
            node.annotate(text.to_owned(), false);
            return Ok(());
        }
        if matches!(self, Self::Anchor | Self::Alias) {
            if text
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || ",[]{}".contains(c))
            {
                return Err("invalid YAML anchor name".into());
            }
            let notes = node.notes_mut();
            if matches!(self, Self::Anchor) {
                notes.anchor = (!text.is_empty()).then(|| text.to_owned());
            } else if !text.is_empty() {
                notes.alias = Some(format!("*{text}"));
                notes.anchor_path = None;
            }
            return Ok(());
        }
        if matches!(self, Self::Style) {
            node.style = match text {
                "" => Style::Plain,
                "single" => Style::Single,
                "double" => Style::Double,
                "flow" => Style::Flow,
                "literal" => Style::Literal,
                "folded" => Style::Folded,
                _ => return Err(format!("unknown style {text}")),
            };
            return Ok(());
        }
        let lines = text
            .lines()
            .map(|line| {
                if line.starts_with('#') {
                    line.to_owned()
                } else {
                    format!("# {line}")
                }
            })
            .collect::<Vec<_>>();
        let notes = node.notes_mut();
        notes.combined_comment = false;
        match self {
            Self::Head => {
                notes.head = lines;
                if let Some((index, _)) = &mut notes.document_start {
                    *index = 0;
                }
            }
            Self::Foot => {
                notes.foot = lines;
                notes.foot_edited = true;
            }
            Self::Line => {
                if lines.len() > 1 {
                    return Err("line comments must be on one line".into());
                }
                notes.line = lines.into_iter().next();
            }
            Self::Comments | Self::Anchor | Self::Alias | Self::Style | Self::Tag => unreachable!(),
        }
        Ok(())
    }
}
