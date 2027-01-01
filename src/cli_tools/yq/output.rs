//! Encoders for the command line. Keep input map order and YAML scalar styles.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use serde::{
    Serialize, Serializer,
    ser::{SerializeMap, SerializeSeq},
};

use super::{
    Format, Options, Result,
    eval::Row,
    node::{Kind, Node, Style},
    numbers,
};

// The command-line encoder wraps a numeric conversion failure once per
// containing node. Preserve that diagnostic for callers parsing stderr.
fn numeric_error<E: serde::ser::Error>(error: impl std::fmt::Display) -> E {
    E::custom(format!(
        "json: error calling MarshalJSON for type *yqlib.CandidateNode: {error}"
    ))
}

// A valid JSON float keeps its input spelling. For YAML-only spellings
// such as +1.2e-9, expand the shortest decimal without an exponent and
// keep a fractional part even for whole numbers.
fn fixed_decimal(number: serde_json::Number) -> String {
    let text = number.to_string();
    let Some((coefficient, exponent)) = text.split_once('e') else {
        return text;
    };
    let mut out = String::new();
    let magnitude = coefficient.strip_prefix('-').map_or(coefficient, |s| {
        out.push('-');
        s
    });
    let digits = magnitude.replace('.', "");
    let point = 1 + exponent.parse::<i32>().expect("JSON float exponent");
    if point <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-point) as usize));
        out.push_str(&digits);
    } else if point as usize >= digits.len() {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', point as usize - digits.len()));
        out.push_str(".0");
    } else {
        let (whole, fraction) = digits.split_at(point as usize);
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    }
    out
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match &self.kind {
            Kind::Scalar("!!null", _) => serializer.serialize_none(),
            Kind::Scalar("!!bool", _) => serializer.serialize_bool(self.truthy()),
            Kind::Scalar("!!float", text) => {
                let value = numbers::decimal(self).map_err(numeric_error)?;
                let number = serde_json::Number::from_f64(value)
                    .ok_or_else(|| serde::ser::Error::custom("invalid JSON number"))?;
                // Preserve precision and exponent notation only if the entire
                // numeric token is valid JSON. For 2 tagged as a float, emit 2.0.
                if text.contains(['.', 'e', 'E'])
                    && let Ok(raw) = serde_json::from_str::<&serde_json::value::RawValue>(text)
                {
                    return raw.serialize(serializer);
                }
                serde_json::value::RawValue::from_string(fixed_decimal(number))
                    .map_err(serde::ser::Error::custom)?
                    .serialize(serializer)
            }
            Kind::Scalar("!!int", _) => {
                let (value, _) = numbers::integer(self).map_err(numeric_error)?;
                serializer.serialize_i64(value)
            }
            Kind::Scalar(_, text) => serializer.serialize_str(text),
            Kind::Seq(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item).map_err(numeric_error)?;
                }
                seq.end()
            }
            Kind::Map(entries) => {
                let mut map = serializer.serialize_map(Some(entries.len()))?;
                for (k, v) in entries {
                    let key = k.text().ok_or_else(|| {
                        serde::ser::Error::custom("JSON object keys must be scalars")
                    })?;
                    map.serialize_entry(key, v).map_err(numeric_error)?;
                }
                map.end()
            }
        }
    }
}

pub(super) fn json(node: &Node, indent: usize) -> Result<String> {
    if indent == 0 {
        return serde_json::to_string(node).map_err(|e| e.to_string());
    }
    let mut data = Vec::new();
    let spaces = vec![b' '; indent];
    let formatter = serde_json::ser::PrettyFormatter::with_indent(&spaces);
    let mut serializer = serde_json::Serializer::with_formatter(&mut data, formatter);
    node.serialize(&mut serializer).map_err(|e| e.to_string())?;
    String::from_utf8(data).map_err(|e| e.to_string())
}

fn quote(value: &str) -> String {
    let quoted = serde_json::to_string(value).unwrap();
    if !value.chars().any(|ch| ch as u32 > 0xffff) {
        return quoted;
    }
    let mut output = String::new();
    for ch in quoted.chars() {
        if ch as u32 > 0xffff {
            use std::fmt::Write;
            write!(output, "\\U{:08X}", ch as u32).unwrap();
        } else {
            output.push(ch);
        }
    }
    output
}

fn scalar(node: &Node, pretty: bool, flow: bool) -> String {
    let text = node.text().unwrap_or_default();
    if text.chars().any(|ch| ch as u32 > 0xffff) {
        return quote(text);
    }
    if !pretty {
        match node.style {
            Style::Double => return quote(text),
            Style::Single if !text.contains('\n') => {
                return format!("'{}'", text.replace('\'', "''"));
            }
            _ => {}
        }
    }
    if text.starts_with('!') && !text.chars().any(char::is_control) {
        return format!("'{}'", text.replace(char::from(39), "''"));
    }
    if flow && text.contains([',', '[', ']', '{', '}', ':']) && !text.chars().any(char::is_control)
    {
        return format!("'{}'", text.replace(char::from(39), "''"));
    }
    if node.tag() != "!!str"
        || tag(node, pretty).is_some() && (node.style == Style::Plain || pretty && text.is_empty())
    {
        return text.into();
    }
    if text.is_empty()
        || text.trim() != text
        || text.chars().any(char::is_control)
        || text.starts_with([
            '#', '&', '*', '!', '|', '>', '@', '%', ',', '[', ']', '{', '}', '\'', '"', '\u{60}',
        ])
        || text.contains(": ")
        || text.contains(" #")
        || text.ends_with(':')
        || text.starts_with("- ")
        || text.starts_with("? ")
        || matches!(text, "-" | "?" | "---" | "...")
        || flow && text.contains([',', '[', ']', '{', '}', ':'])
        || crate::config::yaml::resolve_plain("", text).0 != "!!str"
    {
        return quote(text);
    }
    text.into()
}

fn alias(node: &Node) -> Option<&str> {
    node.notes.as_ref()?.alias.as_deref()
}

fn tag(node: &Node, pretty: bool) -> Option<&str> {
    node.explicit_tag()
        .filter(|tag| !pretty || !tag.starts_with("!!"))
}

// An anchor precedes the tag on both block and flow nodes. A tag directive
// may no longer be present in the selected output, so print the resolved URI.
fn prefix(output: &mut String, node: &Node, pretty: bool, block: bool) {
    if node.alias().is_some() {
        return;
    }
    let start = output.len();
    if let Some(anchor) = node.anchor() {
        output.push('&');
        output.push_str(anchor);
    }
    if let Some(tag) = tag(node, pretty) {
        if output.len() != start {
            output.push(' ');
        }
        let verbatim = !tag.starts_with('!');
        if verbatim {
            output.push_str("!<");
        }
        const ESCAPED: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
            .add(b' ')
            .add(b'<')
            .add(b'>')
            .add(b'%');
        let encoded = percent_encoding::utf8_percent_encode(tag, ESCAPED);
        output.extend(encoded);
        if verbatim {
            output.push('>');
        }
    }
    let empty = node.text() == Some("")
        && (node.style == Style::Plain || pretty)
        && (node.is_null() || tag(node, pretty).is_some());
    if output.len() != start && !block && !empty {
        output.push(' ');
    }
}

fn flow(node: &Node, pretty: bool, indent: usize, depth: usize) -> String {
    if let Some(alias) = alias(node) {
        return alias.into();
    }
    let mut output = String::new();
    let mut item = |key: Option<&Node>, value: &Node, last: bool| {
        if let Some(key) = key {
            prefix(&mut output, key, pretty, false);
            output.push_str(&flow(key, pretty, indent, depth + 1));
            output.push_str(": ");
        }
        prefix(&mut output, value, pretty, false);
        output.push_str(&flow(value, pretty, indent, depth + 1));
        if !last {
            output.push(',');
        }
        if let Some(comment) = value.notes.as_ref().and_then(|notes| notes.line.as_deref()) {
            output.push(' ');
            output.push_str(comment);
            output.push('\n');
            output.push_str(&" ".repeat(depth + if last { 0 } else { indent }));
        } else if !last {
            output.push(' ');
        }
    };
    match &node.kind {
        Kind::Seq(items) => {
            for (index, value) in items.iter().enumerate() {
                item(None, value, index + 1 == items.len());
            }
            if node.tag() == "!!seq" {
                format!("[{output}]")
            } else {
                format!("{} [{output}]", node.tag())
            }
        }
        Kind::Map(entries) => {
            for (index, (key, value)) in entries.iter().enumerate() {
                item(Some(key), value, index + 1 == entries.len());
            }
            format!("{{{output}}}")
        }
        Kind::Scalar(..) => scalar(node, pretty, true),
    }
}

struct Yaml {
    indent: usize,
    compact: bool,
    pretty: bool,
    out: String,
}

impl Yaml {
    fn new(options: &Options) -> Self {
        Self {
            indent: options.indent.clamp(2, 9),
            compact: options.compact,
            pretty: options.pretty,
            out: String::new(),
        }
    }

    fn comments(&mut self, comments: &[String], indent: usize) {
        for line in comments {
            self.out.push_str(&" ".repeat(indent));
            self.out.push_str(line);
            self.out.push('\n');
        }
    }

    fn line(&mut self, node: &Node) {
        if let Some(comment) = node.notes.as_ref().and_then(|n| n.line.as_ref()) {
            self.out.push(' ');
            self.out.push_str(comment);
        }
        self.out.push('\n');
    }

    fn block(&self, node: &Node) -> bool {
        !matches!(node.kind, Kind::Scalar(..))
            && node.length() != 0
            && alias(node).is_none()
            && (self.pretty || node.style != Style::Flow)
    }

    // parent is a map key or a sequence dash, already written.
    fn node(&mut self, node: &Node, depth: usize, parent: Option<char>, key_comment: Option<&str>) {
        let mut same_line = parent == Some('-');
        let block = self.block(node);
        let annotated =
            node.alias().is_none() && (node.anchor().is_some() || tag(node, self.pretty).is_some());
        let scalar_value = parent == Some(':') && node.text().is_some();
        let tagged_sequence = block && matches!(node.kind, Kind::Seq(_)) && node.tag() != "!!seq";
        if let Some(info) = &node.notes
            && !info.head.is_empty()
            && !scalar_value
        {
            if parent.is_some() {
                self.out.push('\n');
                same_line = false;
            }
            self.comments(&info.head, depth);
        } else if parent.is_some() {
            if block && !same_line && !tagged_sequence && !annotated {
                self.line(node);
            } else if annotated
                || node.alias().is_some()
                || !matches!(&node.kind, Kind::Scalar("!!null",s) if s.is_empty())
            {
                self.out.push(' ');
            }
        }
        let padding = " ".repeat(depth);
        if tagged_sequence {
            self.out.push_str(node.tag());
            self.out.push('\n');
            same_line = false;
        }
        if annotated {
            if self.out.ends_with('\n') {
                self.out.push_str(&padding);
            }
            prefix(&mut self.out, node, self.pretty, block);
            if block {
                if let Some(comment) = key_comment {
                    self.out.push(' ');
                    self.out.push_str(comment);
                }
                self.out.push('\n');
            }
            same_line = false;
        }
        if !block {
            if self.out.ends_with('\n') {
                self.out.push_str(&padding);
            }
            if let Some(alias) = alias(node) {
                self.out.push_str(alias);
            } else if let Some(text) = node.text() {
                if (text.contains('\n')
                    || !self.pretty && matches!(node.style, Style::Literal | Style::Folded))
                    && node.tag() == "!!str"
                {
                    let folded = node.style == Style::Folded && !text.contains('\n');
                    self.out.push(if folded { '>' } else { '|' });
                    if text.ends_with("\n\n") {
                        self.out.push('+');
                    } else if !text.ends_with('\n') {
                        self.out.push('-');
                    }
                    self.line(node);
                    let prefix = if parent.is_none() {
                        " ".repeat(self.indent)
                    } else {
                        padding
                    };
                    for line in text.split_terminator('\n') {
                        if !line.is_empty() {
                            self.out.push_str(&prefix);
                        }
                        self.out.push_str(line);
                        self.out.push('\n');
                    }
                    return;
                }
                self.out.push_str(&scalar(node, self.pretty, false));
            } else {
                self.out
                    .push_str(&flow(node, self.pretty, self.indent, depth));
            }
            self.line(node);
        } else {
            match &node.kind {
                Kind::Map(entries) => {
                    for (index, (k, v)) in entries.iter().enumerate() {
                        if let Some(notes) = &k.notes {
                            self.comments(&notes.head, depth);
                        }
                        if !same_line {
                            self.out.push_str(&padding);
                        }
                        same_line = false;
                        prefix(&mut self.out, k, self.pretty, false);
                        if let Some(alias) = k.alias() {
                            self.out.push_str(alias);
                        } else {
                            self.out.push_str(&scalar(k, self.pretty, false));
                        }
                        self.out.push(':');
                        let comment = k.notes.as_ref().and_then(|info| info.line.as_deref());
                        if let Some(comment) = comment
                            && !(self.block(v)
                                && (v.anchor().is_some() || tag(v, self.pretty).is_some()))
                        {
                            self.out.push(' ');
                            self.out.push_str(comment);
                            if !self.block(v) {
                                self.out.push('\n');
                                self.node(v, depth + self.indent, None, None);
                                continue;
                            }
                        }
                        let compact = self.compact && matches!(v.kind, Kind::Seq(_));
                        self.node(
                            v,
                            depth + if compact { 0 } else { self.indent },
                            Some(':'),
                            comment,
                        );
                        let key_foot = k.notes.as_deref().map_or(&[][..], |n| n.foot.as_slice());
                        self.comments(key_foot, depth);
                        let value_notes = v.notes.as_deref().filter(|_| v.text().is_some());
                        if (index + 1 < entries.len() && !key_foot.is_empty())
                            || value_notes.is_some_and(|n| {
                                !n.foot.is_empty()
                                    && (index + 1 < entries.len() || !n.head.is_empty())
                            })
                        {
                            self.out.push('\n');
                        }
                        if let Some(notes) = value_notes
                            && !Node::has_header(entries.get(index + 1))
                        {
                            self.comments(&notes.head, depth);
                        }
                    }
                }
                Kind::Seq(items) => {
                    for v in items {
                        if !same_line {
                            self.out.push_str(&padding);
                        }
                        same_line = false;
                        self.out.push('-');
                        self.node(v, depth + 2, Some('-'), None);
                    }
                }
                _ => unreachable!(),
            }
        }
        if let Some(info) = &node.notes {
            let comment_depth = if parent == Some(':') && (scalar_value || info.foot_edited) {
                depth.saturating_sub(self.indent)
            } else if parent == Some('-') && !info.foot_edited {
                depth.saturating_sub(2)
            } else {
                depth
            };
            if block && parent == Some(':') && info.foot_edited && !info.foot.is_empty() {
                self.out.push('\n');
            }
            self.comments(&info.foot, comment_depth);
        }
    }
}

fn shell(node: &Node, separator: &str, path: &mut Vec<String>, out: &mut String) -> Result<()> {
    match &node.kind {
        Kind::Map(entries) => {
            for (key, value) in entries {
                path.push(key.text().ok_or("expected a scalar key")?.into());
                shell(value, separator, path, out)?;
                path.pop();
            }
        }
        Kind::Seq(items) => {
            for (i, value) in items.iter().enumerate() {
                path.push(i.to_string());
                shell(value, separator, path, out)?;
                path.pop();
            }
        }
        Kind::Scalar(_, text) => {
            let key = path.join(separator);
            for ch in key.chars() {
                out.push(if ch.is_ascii_alphanumeric() { ch } else { '_' });
            }
            out.push('=');
            if text
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                out.push_str(text);
            } else {
                out.push('\'');
                out.push_str(&text.replace('\'', "'\"'\"'"));
                out.push('\'');
            }
            out.push('\n');
        }
    }
    Ok(())
}

pub(super) fn uri(text: &str) -> String {
    const SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    percent_encoding::utf8_percent_encode(text, SET)
        .to_string()
        .replace("%20", "+")
}

pub(super) fn yaml_string(node: &Node, options: &Options) -> Result<Node> {
    let mut text = if let Some(scalar) = node.text() {
        format!("{scalar}\n")
    } else {
        let mut writer = Yaml::new(options);
        writer.node(node, 0, None, None);
        writer.out
    };
    if node.notes.as_ref().is_some_and(|n| n.no_final_newline) && text.ends_with('\n') {
        text.pop();
    }
    Ok(Node::string(text))
}

pub(super) fn encode(
    node: &Node,
    format: Format,
    options: &Options,
    indent: usize,
) -> Result<Node> {
    if format == Format::Json {
        let mut text = json(&super::anchors::expanded(node, options)?, indent)?;
        if indent > 0 {
            text.push('\n');
        }
        return Ok(Node::string(text));
    }
    let mut writer = Yaml::new(options);
    writer.indent = indent.clamp(2, 9);
    writer.node(node, 0, None, None);
    Ok(Node::string(writer.out))
}

pub(super) fn render(rows: &[Row], options: &Options, format: Format) -> Result<String> {
    let mut output = String::new();
    let mut previous = None;
    for row in rows {
        let mut node = row.node.clone();
        if format == Format::Yaml && !options.no_doc && previous != Some((row.doc, row.partition()))
        {
            if previous.is_some() {
                output.push_str("---\n");
            } else if let Some((index, separator)) =
                node.notes.as_ref().and_then(|n| n.document_start)
            {
                let head = &mut node.notes_mut().head;
                head.insert(index.min(head.len()), separator.to_owned());
            }
        }
        let node = &node;
        previous = Some((row.doc, row.partition()));
        let unwrap = options.unwrap.unwrap_or(format == Format::Yaml);
        let end = if options.nul { '\0' } else { '\n' };
        match format {
            Format::Yaml | Format::Json
                if unwrap && node.text().is_some() && node.alias().is_none() =>
            {
                let text = node.text().unwrap();
                if options.nul && text.contains('\0') {
                    return Err("cannot print scalar containing NUL".into());
                }
                if format == Format::Yaml
                    && let Some(notes) = &node.notes
                {
                    for line in &notes.head {
                        output.push_str(line);
                        output.push('\n');
                    }
                }
                let header_only = format == Format::Yaml
                    && text.is_empty()
                    && node.is_null()
                    && node
                        .notes
                        .as_ref()
                        .is_some_and(|n| n.document_start.is_some() || !n.head.is_empty());
                if !header_only {
                    output.push_str(text);
                    output.push(end);
                }
            }
            Format::Json => {
                output.push_str(&json(
                    &super::anchors::expanded(node, options)?,
                    options.indent,
                )?);
                output.push(end);
            }
            Format::Yaml => {
                let mut writer = Yaml::new(options);
                writer.node(node, 0, None, None);
                if options.nul {
                    writer.out.pop();
                    writer.out.push(end);
                }
                output.push_str(&writer.out);
            }
            Format::Shell => shell(node, &options.separator, &mut Vec::new(), &mut output)?,
            Format::Base64 | Format::Base64Url | Format::Uri => {
                let text = node.text().ok_or("expected scalar")?;
                match format {
                    Format::Base64 => output.push_str(&STANDARD.encode(text)),
                    Format::Base64Url => output.push_str(&URL_SAFE.encode(text)),
                    _ => output.push_str(&uri(text)),
                }
            }
            Format::Auto => unreachable!(),
        }
    }
    Ok(output)
}
