mod location;

use std::{collections::HashMap, rc::Rc};

use granit_parser::{
    Event, Parser, Placement, ScalarStyle, Scanner, StrInput, StructureStyle, TokenType,
};

use super::{
    Format, Result,
    node::{Budget, Kind, Location, Node, Style},
};

pub(super) struct Document<'a> {
    pub value: Node,
    pub file_index: usize,
    pub index: usize,
    pub name: &'a str,
}

impl Document<'_> {
    pub(super) fn empty() -> Self {
        Self {
            value: Node::scalar("!!null", ""),
            file_index: 0,
            index: 0,
            name: "-",
        }
    }
}

/// Normal eval can emit completed documents before a later document error.
/// In-place writes and expressions that load whole files require a complete input.
#[derive(Default)]
pub(super) struct Parsed {
    pub values: Vec<(Node, bool)>,
    pub has_anchors: bool,
    pub trailing_error: Option<String>,
}

impl Parsed {
    pub(super) fn complete(self) -> Result<Vec<(Node, bool)>> {
        match self.trailing_error {
            Some(error) => Err(error),
            None => Ok(self.values),
        }
    }
}

/// Only the first file can have a body following YAML front matter. A
/// delimiter at the very beginning opens the header. The following one and
/// all subsequent bytes belong to the body, including its line endings.
pub(super) fn front_matter(text: &str) -> &str {
    let end = text.find("\n---").map_or(text.len(), |pos| pos + 1);
    &text[..end]
}

/// Preserve the leading comment lines on the document node. The YAML parser
/// discards blank lines and cannot distinguish comments before and after the
/// first document marker. A query selecting a child must not inherit them.
pub(super) fn source(
    text: &str,
    format: Format,
    reject_tags: bool,
    preprocess: bool,
) -> Result<Parsed> {
    let mut docs = parse(text, format, reject_tags, preprocess)?;
    if format != Format::Yaml {
        return Ok(docs);
    }
    let Some((node, explicit)) = docs.values.first_mut() else {
        return Ok(docs);
    };
    let mut head = Vec::new();
    let mut marker = None;
    for line in text.split_terminator('\n') {
        if line.starts_with('#') || line.trim().is_empty() {
            if head.len() >= super::MAX_ITEMS {
                return Err("too many header lines".into());
            }
            head.push(line.to_owned());
        } else if marker.is_none() && *explicit && line.trim_end() == "---" {
            marker = Some((
                head.len(),
                if line.ends_with('\r') { "---\r" } else { "---" },
            ));
        } else {
            break;
        }
    }
    if !preprocess {
        // The plain YAML reader keeps gaps between comment lines, but not
        // blank lines around a document marker or the marker itself.
        if let Some(first) = head.iter().position(|line| line.starts_with('#')) {
            head.drain(..first);
            while head.last().is_some_and(|line| line.trim().is_empty()) {
                head.pop();
            }
        } else {
            head.clear();
        }
    } else if *explicit {
        node.notes_mut().document_start = marker.or(Some((0, "---")));
    }
    if !head.is_empty() {
        // Do not discard comments outside the recognized leading block.
        let notes = node.notes_mut();
        let count = head.iter().filter(|line| line.starts_with('#')).count();
        head.extend(notes.head.drain(..).skip(count));
        notes.head = head;
    }
    Ok(docs)
}

pub(super) fn documents(
    text: &str,
    format: Format,
    reject_tags: bool,
) -> Result<Vec<(Node, bool)>> {
    parse(text, format, reject_tags, false)?.complete()
}

fn parse(text: &str, format: Format, reject_tags: bool, preprocess: bool) -> Result<Parsed> {
    if text.len() > super::MAX_BYTES {
        return Err("input is too large".into());
    }
    let decoded = match format {
        Format::Base64 | Format::Base64Url => {
            let scheme = if format == Format::Base64 {
                crate::go_base64::STD
            } else {
                crate::go_base64::URL
            };
            let data = scheme
                .decode_go(text.as_bytes())
                .map_err(|(_, at)| format!("illegal base64 data at input byte {at}"))?;
            Some(String::from_utf8(data).map_err(|e| e.to_string())?)
        }
        Format::Uri => Some(
            percent_encoding::percent_decode_str(&text.replace('+', " "))
                .decode_utf8()
                .map_err(|e| e.to_string())?
                .into_owned(),
        ),
        _ => None,
    };
    let parsed = if let Some(value) = decoded {
        Parsed {
            values: vec![(Node::string(value), false)],
            ..Parsed::default()
        }
    } else if format == Format::Json {
        Parsed {
            values: json_documents(text)?,
            ..Parsed::default()
        }
    } else {
        crate::config::yaml::with_alias_keys(text, |text, split| {
            yaml_documents(text, reject_tags, preprocess, split)
        })?
    };
    let mut budget = Budget::default();
    for (value, _) in &parsed.values {
        budget.visit(value, 0)?;
    }
    Ok(parsed)
}

// Deserialize in input order. serde_json::Value would sort object keys.
fn json_documents(text: &str) -> Result<Vec<(Node, bool)>> {
    serde_json::Deserializer::from_str(text)
        .into_iter::<Node>()
        .map(|value| value.map(|node| (node, false)).map_err(|e| e.to_string()))
        .collect()
}

impl<'de> serde::Deserialize<'de> for Node {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> std::result::Result<Node, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Node;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, value: bool) -> std::result::Result<Node, E> {
                Ok(Node::bool(value))
            }
            fn visit_unit<E>(self) -> std::result::Result<Node, E> {
                Ok(Node::null())
            }
            fn visit_str<E>(self, value: &str) -> std::result::Result<Node, E> {
                Ok(Node::string(value))
            }
            fn visit_i64<E>(self, value: i64) -> std::result::Result<Node, E> {
                Ok(Node::int(value))
            }
            fn visit_u64<E>(self, value: u64) -> std::result::Result<Node, E> {
                Ok(Node::int(value))
            }
            fn visit_f64<E>(self, value: f64) -> std::result::Result<Node, E> {
                Ok(Node::scalar("!!float", value.to_string()))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Node, A::Error> {
                let mut entries = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Node>()? {
                    entries.push((Node::string(key), value));
                }
                Ok(Node::map(entries))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Node, A::Error> {
                let mut items = Vec::new();
                while let Some(value) = seq.next_element()? {
                    items.push(value);
                }
                Ok(Node::seq(items))
            }
        }
        decoder.deserialize_any(Visitor)
    }
}

#[derive(Default)]
struct Collection {
    mapping: bool,
    location: Location,
    explicit_tag: Option<String>,
    nodes: Vec<Node>,
    flow: bool,
    column: usize,
    head: Vec<String>,
    anchor: usize,
}

fn yaml_documents(
    text: &str,
    reject_tags: bool,
    preprocess: bool,
    split: &mut Option<usize>,
) -> Result<Parsed> {
    let mut trailing_error = None;
    let mut stack = Vec::new();
    let mut current = Collection::default();
    let mut docs = Vec::new();
    // Comments before a dedent are delivered before the collection ends.
    // Keep their columns until the owning collection or sibling is known.
    let mut head = Vec::<(usize, String, bool)>::new();
    let mut explicit = false;
    let mut inline_marker = None;
    let mut skipped_header = false;
    let mut anchors = HashMap::<usize, (Node, Rc<[usize]>)>::new();
    // The parser assigns numeric IDs. Read anchor spellings lazily for display.
    let mut names =
        Scanner::new(StrInput::new(text)).filter_map(|token| match token.ok()?.into_parts() {
            (span, TokenType::Anchor(name)) => Some((span.start, name.into_owned())),
            _ => None,
        });
    let mut labels = HashMap::new();
    let mut has_anchors = false;
    let mut expanded = Budget::default();
    let mut previous_line = 0;
    for event in Parser::new_from_str(text) {
        let (event, span) = event.map_err(|error| {
            *split = crate::config::yaml::alias_key_colon(text, &error);
            error.to_string()
        })?;
        let separated = span.start.line() > previous_line + 1;
        previous_line = span.end.line();
        let anchor = event.anchor_id().unwrap_or_default();
        let closing = matches!(event, Event::SequenceEnd | Event::MappingEnd);
        if reject_tags && event.tag().is_some() {
            return Err("cannot safely edit explicit YAML tags in place".into());
        }
        let mut start = span.tag_start().unwrap_or(span.start);
        if anchor != 0 && !matches!(event, Event::Alias(_)) {
            has_anchors = true;
            let (mark, name) = names.next().ok_or("missing anchor")?;
            if mark.index() < start.index() {
                start = mark;
            }
            labels.insert(anchor, name);
        }
        let mut location = Location::token(start);
        let mut explicit_tag = event.tag().map(|tag| {
            let uri = format!("{}{}", tag.handle(), tag.suffix());
            if let Some(core) = uri.strip_prefix("tag:yaml.org,2002:") {
                format!("!!{core}")
            } else {
                uri
            }
        });
        let (mut node, anchor) = match event {
            Event::StreamStart | Event::StreamEnd => continue,
            Event::DocumentStart(marked, _) => {
                // After an explicit end marker (...) a following document
                // needs its own start marker. Never consume free text as YAML.
                if !docs.is_empty() && !marked {
                    let offset = span.start.byte_offset().unwrap_or(0);
                    let line = text.as_bytes()[..offset]
                        .iter()
                        .filter(|&&c| c == b'\n')
                        .count();
                    trailing_error = Some(format!(
                        "yaml: line {line}: did not find expected <document start>"
                    ));
                    break;
                }
                // Header preprocessing consumes leading document markers. For
                // inline content its origin is the first non-space after "---".
                inline_marker = if preprocess && docs.is_empty() && marked {
                    span.end.byte_offset().map(|end| {
                        let rest = &text[end..];
                        let spaces = rest.len() - rest.trim_start_matches([' ', '\t']).len();
                        (span.end.line() as u32, (span.end.col() + spaces) as u32)
                    })
                } else {
                    None
                };
                explicit = marked;
                anchors.clear();
                continue;
            }
            Event::DocumentEnd => {
                if let Some(value) = current.nodes.pop() {
                    docs.push((value, explicit));
                    skipped_header = false;
                }
                continue;
            }
            Event::Comment(text, placement) => {
                let comment = format!("#{text}");
                match placement {
                    Placement::Right if !current.nodes.is_empty() => {
                        current.nodes.last_mut().unwrap().notes_mut().line = Some(comment);
                    }
                    Placement::Last if !current.nodes.is_empty() => {
                        current
                            .nodes
                            .last_mut()
                            .unwrap()
                            .notes_mut()
                            .foot
                            .push(comment);
                    }
                    _ => {
                        head.push((span.start.col(), comment, separated));
                    }
                }
                continue;
            }
            Event::Alias(id) => {
                let (mut value, path) = anchors
                    .get(&id)
                    .cloned()
                    .ok_or("unknown or recursive alias")?;
                expanded.visit(&value, stack.len())?;
                value.notes = None;
                value.notes_mut().anchor_path = Some(path);
                let start = span.start.byte_offset().unwrap_or(0);
                let end = span.end.byte_offset().unwrap_or(start);
                value.notes_mut().alias = text
                    .get(start..end)
                    .filter(|s| s.starts_with('*'))
                    .map(str::to_owned);
                (value, 0)
            }
            Event::SequenceStart(style, _, _) | Event::MappingStart(style, _, _) => {
                if stack.len() >= super::MAX_DEPTH {
                    return Err("document is too deeply nested".into());
                }
                if matches!(event, Event::SequenceStart(StructureStyle::Block, _, _))
                    && anchor == 0
                    && explicit_tag.is_none()
                {
                    location.sequence(text, start, &current);
                }
                let next = Collection {
                    mapping: matches!(event, Event::MappingStart(..)),
                    location,
                    nodes: Vec::new(),
                    flow: style == StructureStyle::Flow,
                    column: if matches!(event, Event::SequenceStart(..))
                        && anchor == 0
                        && explicit_tag.is_none()
                    {
                        location.column as usize - 1
                    } else {
                        span.start.col()
                    },
                    explicit_tag,
                    head: head.drain(..).map(|(_, comment, _)| comment).collect(),
                    anchor,
                };
                stack.push(std::mem::replace(&mut current, next));
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let parent = stack.pop().ok_or("unexpected end of collection")?;
                let block = std::mem::replace(&mut current, parent);
                location = block.location;
                let mut result = if matches!(event, Event::SequenceEnd) {
                    Node::seq(block.nodes)
                } else {
                    let mut items = block.nodes.into_iter();
                    let mut entries = Vec::new();
                    while let Some(mut key) = items.next() {
                        if key.text() == Some("<<")
                            && key.style == Style::Plain
                            && key.explicit_tag().is_none()
                        {
                            key.kind = super::node::Kind::Scalar("!!merge", "<<".into());
                        }
                        let value = items.next().ok_or("missing map value")?;
                        entries.push((key, value));
                    }
                    Node::map(entries)
                };
                if block.flow {
                    result.style = Style::Flow;
                }
                if !block.head.is_empty() {
                    result.notes_mut().head = block.head;
                }
                let count = head
                    .iter()
                    .take_while(|(column, ..)| *column >= block.column)
                    .count();
                if count > 0 {
                    // A trailing comment at the indentation of a block entry
                    // belongs to its key (or the last sequence item). A blank
                    // line separates a document comment from that entry.
                    let separated = head[0].2;
                    let owner = if block.flow || separated {
                        None
                    } else {
                        match &mut result.kind {
                            Kind::Map(entries) => entries
                                .last_mut()
                                .filter(|(_, v)| v.style != Style::Flow || v.length() == 0)
                                .map(|(key, _)| key),
                            Kind::Seq(items) => items.last_mut(),
                            _ => None,
                        }
                    };
                    let owner = match owner {
                        Some(owner) => owner,
                        None => &mut result,
                    };
                    owner
                        .notes_mut()
                        .foot
                        .extend(head.drain(..count).map(|(_, comment, _)| comment));
                }
                explicit_tag = block.explicit_tag;
                (result, block.anchor)
            }
            Event::Scalar(value, style, _, _) => {
                let empty = style == ScalarStyle::Plain && span.start.index() == span.end.index();
                if anchor == 0 && explicit_tag.is_none() {
                    if empty && stack.is_empty() {
                        if preprocess && docs.is_empty() && explicit {
                            let rest = &text[span.start.byte_offset().unwrap_or(text.len())..];
                            if rest.trim_start().starts_with("...") {
                                return Err(
                                    "yaml: line 1: did not find expected node content".into()
                                );
                            }
                            skipped_header = true;
                            continue;
                        }
                        location.empty_document(text, start);
                    } else if empty {
                        location.empty(text, start, &mut current);
                    } else if matches!(style, ScalarStyle::Literal | ScalarStyle::Folded) {
                        location.block(
                            text,
                            start,
                            if style == ScalarStyle::Literal {
                                '|'
                            } else {
                                '>'
                            },
                        );
                    }
                }
                let mut result = match style {
                    ScalarStyle::Plain if empty => Node::scalar("!!null", ""),
                    ScalarStyle::Plain => Node::plain(value.into_owned()),
                    _ => Node::string(value.into_owned()),
                };
                result.style = match style {
                    ScalarStyle::Plain => Style::Plain,
                    ScalarStyle::SingleQuoted => Style::Single,
                    ScalarStyle::DoubleQuoted => Style::Double,
                    ScalarStyle::Literal => Style::Literal,
                    ScalarStyle::Folded => Style::Folded,
                };
                (result, anchor)
            }
            _ => return Err("unsupported YAML event".into()),
        };
        if let Some((line, width)) = inline_marker
            && location.line == line
        {
            location.column = location.column.saturating_sub(width).max(1);
        }
        node.locate(location);
        if let Some(tag) = explicit_tag {
            node.annotate(tag, true);
        }
        if !closing && !head.is_empty() {
            node.notes_mut()
                .head
                .extend(head.drain(..).map(|(_, comment, _)| comment));
        }
        if anchor != 0 {
            node.notes_mut().anchor = labels.remove(&anchor);
            let path: Rc<[usize]> = stack
                .iter()
                .skip(1)
                .chain(std::iter::once(&current))
                .map(|parent| parent.nodes.len())
                .collect();
            node.notes_mut().anchor_path = Some(path.clone());
            anchors.insert(anchor, (node.clone(), path));
        }
        current.nodes.push(node);
    }
    if let Some((node, _)) = docs.last_mut()
        && !head.is_empty()
    {
        node.notes_mut()
            .foot
            .extend(head.into_iter().map(|(_, comment, _)| comment));
    }
    if docs.is_empty() {
        docs.push((Node::scalar("!!null", ""), skipped_header));
    }
    Ok(Parsed {
        values: docs,
        has_anchors,
        trailing_error,
    })
}
