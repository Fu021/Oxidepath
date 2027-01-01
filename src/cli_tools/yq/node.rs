use std::{
    ops::{Deref, DerefMut},
    rc::Rc,
};

use crate::config::yaml::{self, Resolved};

#[derive(Clone)]
pub(super) struct Node(Rc<Content>);

#[derive(Clone)]
pub(super) struct Content {
    pub kind: Kind,
    pub style: Style,
    pub notes: Option<Box<Notes>>,
    pub location: Location,
}

/// YAML coordinates are one-based. Generated values have no source position.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Location {
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Default)]
pub(super) struct Notes {
    /// A slice retains the tag even when the original node wasn't a sequence.
    pub slice_tag: Option<&'static str>,
    /// A pivot result has a collection kind but no reported YAML tag.
    pub untagged: bool,
    /// @yamld and @jsond retain this distinction for a later @yaml.
    pub no_final_newline: bool,
    // The presentation tag is independent of the scalar used for arithmetic
    // or JSON. Preserve it even when it matches the implicit type.
    pub explicit_tag: Option<String>,
    pub anchor: Option<String>,
    pub alias: Option<String>,
    /// Raw collection offsets in the source document, shared by aliases of one anchor.
    pub anchor_path: Option<Rc<[usize]>>,
    // Position among the original header lines, with the original line ending.
    pub document_start: Option<(usize, &'static str)>,
    pub head: Vec<String>,
    pub line: Option<String>,
    pub foot: Vec<String>,
    pub foot_edited: bool,
    /// All three comments were just set from the same expression.
    pub combined_comment: bool,
}

#[derive(Clone)]
pub(super) enum Kind {
    Scalar(&'static str, String),
    Map(Vec<(Node, Node)>),
    Seq(Vec<Node>),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Style {
    #[default]
    Plain,
    Single,
    Double,
    Literal,
    Folded,
    Flow,
}

impl Deref for Node {
    type Target = Content;
    fn deref(&self) -> &Content {
        &self.0
    }
}

impl DerefMut for Node {
    fn deref_mut(&mut self) -> &mut Content {
        Rc::make_mut(&mut self.0)
    }
}

impl Node {
    pub fn new(kind: Kind) -> Self {
        Self(Rc::new(Content {
            kind,
            style: Style::Plain,
            notes: None,
            location: Location::default(),
        }))
    }

    pub fn scalar(tag: &'static str, text: impl Into<String>) -> Self {
        Self::new(Kind::Scalar(tag, text.into()))
    }

    pub fn string(text: impl Into<String>) -> Self {
        Self::scalar("!!str", text)
    }

    pub fn plain(text: String) -> Self {
        let (tag, _) = yaml::resolve_plain("", &text);
        Self::scalar(tag, text)
    }

    pub fn bool(value: bool) -> Self {
        Self::scalar("!!bool", if value { "true" } else { "false" })
    }

    pub fn int(value: impl ToString) -> Self {
        Self::scalar("!!int", value.to_string())
    }

    pub fn null() -> Self {
        Self::scalar("!!null", "null")
    }

    pub fn seq(values: Vec<Self>) -> Self {
        Self::new(Kind::Seq(values))
    }

    pub fn map(entries: Vec<(Self, Self)>) -> Self {
        Self::new(Kind::Map(entries))
    }

    pub fn text(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar(_, text) => Some(text),
            _ => None,
        }
    }

    /// The scalar spelling used by ordering and grouping. Aliases use
    /// their name without the YAML marker. Collections have no scalar value.
    pub fn value_text(&self) -> &str {
        self.alias()
            .and_then(|name| name.strip_prefix('*'))
            .or_else(|| self.text())
            .unwrap_or_default()
    }

    pub fn array_index(&self, len: usize) -> super::Result<usize> {
        let text = self.text().unwrap_or_default();
        let index = text.parse::<isize>().map_err(|_| {
            format!(
                "cannot index array with '{text}' (strconv.ParseInt: parsing {text:?}: invalid syntax)"
            )
        })?;
        if index < 0 {
            len.checked_add_signed(index)
                .ok_or_else(|| format!("index [{index}] out of range, array size is {len}"))
        } else {
            Ok(index as usize)
        }
    }

    pub fn tag(&self) -> &'static str {
        match &self.kind {
            Kind::Scalar(tag, _) => tag,
            Kind::Map(_) => "!!map",
            Kind::Seq(_) => self
                .notes
                .as_ref()
                .and_then(|n| n.slice_tag)
                .unwrap_or("!!seq"),
        }
    }

    pub fn is_null(&self) -> bool {
        self.tag() == "!!null"
    }

    pub fn truthy(&self) -> bool {
        match &self.kind {
            Kind::Scalar("!!null", _) => false,
            Kind::Scalar("!!bool", text) => text.eq_ignore_ascii_case("true"),
            _ => true,
        }
    }

    pub fn length(&self) -> usize {
        match &self.kind {
            Kind::Scalar("!!null", _) => 0,
            Kind::Scalar(_, text) => text.chars().count(),
            Kind::Seq(items) => items.len(),
            Kind::Map(entries) => entries.len(),
        }
    }

    pub fn number(&self) -> Option<serde_json::Number> {
        let Kind::Scalar(tag @ ("!!int" | "!!float"), text) = &self.kind else {
            return None;
        };
        // Arithmetic and JSON conversion parse zero-padded integers in
        // decimal. Do not change the YAML resolver used for proxy configs.
        if *tag == "!!int" && text.trim_start_matches(['+', '-']).starts_with('0') {
            let digits = text.replace('_', "");
            if let Ok(int) = digits.parse::<i64>() {
                return Some(int.into());
            }
        }
        match yaml::resolve_plain(tag, text).1 {
            Resolved::Int(n) => Some(n.into()),
            Resolved::Uint(n) => Some(n.into()),
            Resolved::Float(n) => serde_json::Number::from_f64(n),
            _ => None,
        }
    }

    pub fn same_node(&self, other: &Node) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }

    pub fn equal(&self, other: &Node) -> bool {
        match (&self.kind, &other.kind) {
            (Kind::Scalar("!!null", _), Kind::Scalar("!!null", _)) => true,
            (Kind::Scalar("!!bool", a), Kind::Scalar("!!bool", b)) => a.eq_ignore_ascii_case(b),
            (Kind::Scalar(ta, a), Kind::Scalar(tb, b)) => ta == tb && a == b,
            (Kind::Seq(a), Kind::Seq(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(left, right)| left.equal(right))
            }
            (Kind::Map(a), Kind::Map(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b)
                        .all(|((ak, av), (bk, bv))| ak.equal(bk) && av.equal(bv))
            }
            _ => false,
        }
    }

    pub fn alias(&self) -> Option<&str> {
        self.notes.as_ref()?.alias.as_deref()
    }

    pub fn explicit_tag(&self) -> Option<&str> {
        self.notes.as_ref()?.explicit_tag.as_deref()
    }

    pub fn reported_tag(&self) -> &str {
        if self.alias().is_some() || self.notes.as_ref().is_some_and(|n| n.untagged) {
            ""
        } else {
            self.explicit_tag().unwrap_or(self.tag())
        }
    }

    pub fn annotate(&mut self, tag: String, from_input: bool) {
        if self.notes.as_ref().is_some_and(|n| n.untagged) {
            self.notes_mut().untagged = false;
        }
        let mut show = !tag.is_empty();
        if let Kind::Scalar(kind, text) = &mut self.kind {
            let (resolved, _) = yaml::resolve_plain("", text);
            let core = match tag.as_str() {
                "!!str" => Some("!!str"),
                "!!int" if resolved == "!!int" => Some("!!int"),
                "!!float" if matches!(resolved, "!!int" | "!!float") => Some("!!float"),
                "!!bool" if resolved == "!!bool" => Some("!!bool"),
                "!!null" if resolved == "!!null" => Some("!!null"),
                _ => None,
            };
            if let Some(value) = core {
                *kind = value;
                show = from_input;
            } else if !tag.is_empty() && !tag.starts_with("!!") {
                *kind = if text.is_empty() { "!!str" } else { resolved };
            }
        }
        self.notes_mut().explicit_tag = show.then_some(tag);
    }

    pub fn anchor(&self) -> Option<&str> {
        self.notes.as_ref()?.anchor.as_deref()
    }

    pub fn notes_mut(&mut self) -> &mut Notes {
        self.notes.get_or_insert_with(Box::default)
    }

    pub fn replace(&mut self, mut other: Self) {
        other.locate(self.location);
        if self.notes.is_some() {
            other.notes = self.notes.clone();
            if self.alias().is_some() {
                let notes = other.notes_mut();
                notes.alias = None;
                notes.anchor_path = None;
            }
        }
        if self.alias().is_none() && other.style == Style::Plain && self.tag() == other.tag() {
            other.style = self.style;
        }
        *self = other;
    }

    pub fn locate(&mut self, location: Location) {
        // Node uses copy-on-write. Avoid cloning an unchanged collection.
        if self.location != location {
            self.location = location;
        }
    }
}

/// A small input can expand through aliases, assignments and Cartesian products.
/// Count the actual tree a serializer would see before traversing it for output.
#[derive(Default)]
pub(super) struct Budget {
    nodes: usize,
    pub has_aliases: bool,
    bytes: usize,
}

impl Budget {
    pub fn visit(&mut self, node: &Node, depth: usize) -> super::Result<()> {
        if depth > super::MAX_DEPTH {
            return Err("document is too deeply nested".into());
        }
        self.nodes += 1;
        if self.nodes > super::MAX_ITEMS {
            return Err("too many nodes in expanded document".into());
        }
        if let Some(notes) = &node.notes {
            self.has_aliases |= notes.alias.is_some();
            for text in notes
                .head
                .iter()
                .chain(&notes.line)
                .chain(&notes.foot)
                .chain(&notes.explicit_tag)
                .chain(&notes.anchor)
                .chain(&notes.alias)
            {
                self.bytes = self.bytes.saturating_add(text.len());
            }
        }
        match &node.kind {
            Kind::Scalar(_, value) => self.bytes = self.bytes.saturating_add(value.len()),
            Kind::Seq(items) => {
                for item in items {
                    self.visit(item, depth + 1)?;
                }
            }
            Kind::Map(entries) => {
                for (key, value) in entries {
                    self.visit(key, depth + 1)?;
                    self.visit(value, depth + 1)?;
                }
            }
        }
        if self.bytes > super::MAX_BYTES {
            return Err("expanded document is too large".into());
        }
        Ok(())
    }
}

impl Node {
    pub fn has_header(pair: Option<&(Node, Node)>) -> bool {
        pair.and_then(|(key, _)| key.notes.as_deref())
            .is_some_and(|notes| !notes.head.is_empty())
    }

    pub fn comments(&self) -> Vec<&str> {
        let mut comments = Vec::new();
        self.collect_comments(&mut comments, false);
        comments
    }

    fn collect_comments<'a>(&'a self, comments: &mut Vec<&'a str>, next_has_head: bool) {
        if let Some(notes) = &self.notes {
            // A map value's head would occupy the next key's header. Only
            // suppress the extra copy generated by a combined assignment.
            // Losing a pre-existing comment must still reject an in-place edit.
            if !(next_has_head && notes.combined_comment && self.text().is_some()) {
                comments.extend(notes.head.iter().map(String::as_str));
            }
            comments.extend(notes.line.as_deref());
            // 别名只输出引用本身。模板内部的注释在声明处核对一次。
            if notes.alias.is_some() {
                comments.extend(notes.foot.iter().map(String::as_str));
                return;
            }
        }
        match &self.kind {
            Kind::Seq(items) => {
                for item in items {
                    item.collect_comments(comments, false);
                }
            }
            Kind::Map(entries) => {
                for (i, (key, value)) in entries.iter().enumerate() {
                    key.collect_comments(comments, false);
                    value.collect_comments(comments, Self::has_header(entries.get(i + 1)));
                }
            }
            Kind::Scalar(..) => {}
        }
        if let Some(notes) = &self.notes {
            comments.extend(notes.foot.iter().map(String::as_str));
        }
    }
}
