//! Styles and comments belong to the matched YAML node, not its scalar value.
use super::{
    Result,
    node::{Node, Style},
};

#[derive(Clone, Copy)]
pub(super) enum Property {
    Style,
    Head,
    Line,
    Foot,
}

impl Property {
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "style" => Self::Style,
            "head_comment" | "headComment" => Self::Head,
            "line_comment" | "lineComment" => Self::Line,
            "foot_comment" | "footComment" => Self::Foot,
            _ => return None,
        })
    }
    pub fn get(self, node: &Node) -> Node {
        if matches!(self, Self::Style) {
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
            Self::Head => notes.head.as_slice(),
            Self::Line => notes.line.as_slice(),
            Self::Foot => notes.foot.as_slice(),
            Self::Style => unreachable!(),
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
        let text = value.text().ok_or("expected a string")?;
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
        match self {
            Self::Head => notes.head = lines,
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
            Self::Style => unreachable!(),
        }
        Ok(())
    }
}
