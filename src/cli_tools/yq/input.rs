use std::{collections::HashMap, rc::Rc};

use granit_parser::{
    Event, Parser, Placement, ScalarStyle, Scanner, StrInput, StructureStyle, TokenType,
};

use super::{
    Format, Result,
    node::{Budget, Node, Style},
};

pub(super) struct Document<'a> {
    pub value: Node,
    pub explicit: bool,
    pub file_index: usize,
    pub index: usize,
    pub name: &'a str,
}

impl Document<'_> {
    pub(super) fn empty() -> Self {
        Self {
            value: Node::scalar("!!null", ""),
            explicit: false,
            file_index: 0,
            index: 0,
            name: "-",
        }
    }
}

pub(super) fn documents(text: &str, format: Format, writing: bool) -> Result<Vec<(Node, bool)>> {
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
            let data = scheme.decode(text.as_bytes()).map_err(|e| e.to_string())?;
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
    if let Some(value) = decoded {
        return Ok(vec![(Node::string(value), false)]);
    }
    let documents = if format == Format::Json {
        json_documents(text)?
    } else {
        yaml_documents(text, writing)?
    };
    let mut budget = Budget::default();
    for (value, _) in &documents {
        budget.visit(value, 0)?;
    }
    Ok(documents)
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
    nodes: Vec<Node>,
    flow: bool,
    column: usize,
    head: Vec<String>,
    anchor: usize,
}

fn yaml_documents(text: &str, writing: bool) -> Result<Vec<(Node, bool)>> {
    let mut stack = Vec::new();
    let mut current = Collection::default();
    let mut docs = Vec::new();
    // Comments before a dedent are delivered before the collection ends.
    // Keep their columns until the owning collection or sibling is known.
    let mut head = Vec::<(usize, String)>::new();
    let mut explicit = false;
    let mut anchors = HashMap::<usize, (Node, Rc<[usize]>)>::new();
    // The parser assigns numeric IDs. Read anchor spellings lazily for display.
    let mut names =
        Scanner::new(StrInput::new(text)).filter_map(|token| match token.ok()?.into_parts().1 {
            TokenType::Anchor(name) => Some(name.into_owned()),
            _ => None,
        });
    let mut labels = HashMap::new();
    let mut expanded = Budget::default();
    for event in Parser::new_from_str(text) {
        let (event, span) = event.map_err(|e| e.to_string())?;
        let anchor = event.anchor_id().unwrap_or_default();
        let closing = matches!(event, Event::SequenceEnd | Event::MappingEnd);
        if writing && event.tag().is_some() {
            return Err("cannot safely edit explicit YAML tags in place".into());
        }
        if writing && anchor != 0 {
            return Err("cannot safely edit YAML anchors in place".into());
        }
        if anchor != 0 && !matches!(event, Event::Alias(_)) {
            labels.insert(anchor, names.next().ok_or("missing anchor")?);
        }
        let (mut node, anchor) = match event {
            Event::StreamStart | Event::StreamEnd => continue,
            Event::DocumentStart(marked, _) => {
                explicit = marked;
                anchors.clear();
                continue;
            }
            Event::DocumentEnd => {
                if let Some(value) = current.nodes.pop() {
                    docs.push((value, explicit));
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
                    _ => head.push((span.start.col(), comment)),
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
                let next = Collection {
                    nodes: Vec::new(),
                    flow: style == StructureStyle::Flow,
                    column: span.start.col(),
                    head: head.drain(..).map(|(_, comment)| comment).collect(),
                    anchor,
                };
                stack.push(std::mem::replace(&mut current, next));
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let parent = stack.pop().ok_or("unexpected end of collection")?;
                let block = std::mem::replace(&mut current, parent);
                let mut result = if matches!(event, Event::SequenceEnd) {
                    Node::seq(block.nodes)
                } else {
                    let mut items = block.nodes.into_iter();
                    let mut entries = Vec::new();
                    while let Some(mut key) = items.next() {
                        if key.text() == Some("<<") && key.style == Style::Plain {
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
                    .take_while(|(column, _)| *column >= block.column)
                    .count();
                if count > 0 {
                    result
                        .notes_mut()
                        .foot
                        .extend(head.drain(..count).map(|(_, comment)| comment));
                }
                (result, block.anchor)
            }
            Event::Scalar(text, style, _, tag) => {
                let mut result = match style {
                    ScalarStyle::Plain if span.start.index() == span.end.index() => {
                        Node::scalar("!!null", "")
                    }
                    ScalarStyle::Plain => Node::plain(text.into_owned()),
                    _ => Node::string(text.into_owned()),
                };
                result.style = match style {
                    ScalarStyle::Plain => Style::Plain,
                    ScalarStyle::SingleQuoted => Style::Single,
                    ScalarStyle::DoubleQuoted => Style::Double,
                    ScalarStyle::Literal => Style::Literal,
                    ScalarStyle::Folded => Style::Folded,
                };
                if tag.is_some_and(|tag| tag.suffix() == "str") {
                    result = Node::string(result.text().unwrap());
                }
                (result, anchor)
            }
            _ => return Err("unsupported YAML event".into()),
        };
        if !closing && !head.is_empty() {
            node.notes_mut()
                .head
                .extend(head.drain(..).map(|(_, comment)| comment));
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
            .extend(head.into_iter().map(|(_, comment)| comment));
    }
    if docs.is_empty() {
        docs.push((Node::scalar("!!null", ""), false));
    }
    Ok(docs)
}
