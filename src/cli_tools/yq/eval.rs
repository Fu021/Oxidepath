//! Evaluation keeps each match tied to its source document and path. Updates
//! use those paths on a copy-on-write tree after selection has finished.
use std::collections::HashMap;

use super::{
    Format, MAX_ITEMS, Options, Result,
    expression::{self, Expr},
    input::{self, Document},
    node::{Kind, Node},
    ops, output, read_file,
};

#[derive(Clone)]
enum Step {
    Key(String),
    Index(usize),
}

impl Step {
    fn value(&self) -> Node {
        match self {
            Self::Key(name) => Node::string(name),
            Self::Index(index) => Node::int(index),
        }
    }
}

#[derive(Clone)]
pub(super) struct Row {
    pub node: Node,
    pub doc: usize,
    path: Option<Vec<Step>>,
}

impl Row {
    fn input(doc: usize, node: Node) -> Self {
        Self {
            node,
            doc,
            path: Some(Vec::new()),
        }
    }

    fn value(&self, node: Node) -> Self {
        Self {
            node,
            doc: self.doc,
            path: None,
        }
    }

    fn child(&self, step: Step, node: Node) -> Self {
        let mut child = self.value(node);
        child.path = self.path.clone();
        if let Some(path) = &mut child.path {
            path.push(step);
        }
        child
    }

    fn key(&self, key: &str) -> Option<Self> {
        let value = match &self.node.kind {
            Kind::Map(entries) => entries
                .iter()
                .find(|(k, _)| k.text() == Some(key))
                .map(|(_, v)| v.clone()),
            _ if self.node.is_null() => None,
            _ => return None,
        };
        Some(self.child(Step::Key(key.to_owned()), value.unwrap_or_else(Node::null)))
    }

    fn index(&self, index: isize) -> Option<Self> {
        if matches!(self.node.kind, Kind::Map(_)) {
            return self.key(&index.to_string());
        }
        let items = match &self.node.kind {
            Kind::Seq(items) => items.as_slice(),
            _ if self.node.is_null() => &[],
            _ => return None,
        };
        let offset = if index < 0 {
            items.len().checked_add_signed(index)?
        } else {
            index as usize
        };
        Some(self.child(
            Step::Index(offset),
            items.get(offset).cloned().unwrap_or_else(Node::null),
        ))
    }

    fn children(&self) -> Result<Vec<Self>> {
        match &self.node.kind {
            Kind::Seq(items) => Ok(items
                .iter()
                .enumerate()
                .map(|(i, item)| self.child(Step::Index(i), item.clone()))
                .collect()),
            Kind::Map(entries) => entries
                .iter()
                .map(|(key, item)| {
                    let name = key.text().ok_or("mapping keys must be scalars")?;
                    Ok(self.child(Step::Key(name.to_owned()), item.clone()))
                })
                .collect(),
            _ => Ok(Vec::new()),
        }
    }

    fn walk(self, out: &mut Vec<Self>) -> Result<()> {
        if out.len() >= MAX_ITEMS {
            return Err("too many matching nodes".into());
        }
        let children = self.children()?;
        out.push(self);
        for child in children {
            child.walk(out)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Context<'a> {
    docs: &'a [Document<'a>],
    options: &'a Options,
    variables: HashMap<String, Node>,
}

pub(super) fn evaluate(expr: &Expr, docs: &[Document<'_>], options: &Options) -> Result<Vec<Row>> {
    let context = Context {
        docs,
        options,
        variables: HashMap::new(),
    };
    let rows = docs
        .iter()
        .enumerate()
        .map(|(i, doc)| Row::input(i, doc.value.clone()));
    if options.all {
        context.eval(expr, rows.collect())
    } else {
        let mut out = Vec::new();
        for row in rows {
            out.extend(context.eval(expr, vec![row])?);
            check_count(out.len())?;
        }
        Ok(out)
    }
}

impl Context<'_> {
    fn one(&self, expr: &Expr, row: &Row) -> Result<Node> {
        Ok(self
            .eval(expr, vec![row.clone()])?
            .into_iter()
            .next()
            .map_or_else(Node::null, |v| v.node))
    }

    fn eval(&self, expr: &Expr, rows: Vec<Row>) -> Result<Vec<Row>> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        match expr {
            Expr::Binding {
                source,
                name,
                initial,
                body,
            } => {
                let mut scope = self.clone();
                if let Some(init) = initial {
                    let mut result = self.eval(init, vec![rows[0].clone()])?;
                    for item in self.eval(source, rows)? {
                        scope.variables.insert(name.clone(), item.node);
                        result = scope.eval(body, result)?;
                    }
                    return Ok(result);
                }
                let mut result = Vec::new();
                for row in rows {
                    for value in self.eval(source, vec![row.clone()])? {
                        scope.variables.insert(name.clone(), value.node);
                        result.extend(scope.eval(body, vec![row.clone()])?);
                        check_count(result.len())?;
                    }
                }
                return Ok(result);
            }
            Expr::Input => return Ok(rows),
            Expr::Binary("|", left, right) => return self.eval(right, self.eval(left, rows)?),
            Expr::Binary(",", left, right) => {
                let mut result = self.eval(left, rows.clone())?;
                result.extend(self.eval(right, rows)?);
                check_count(result.len())?;
                return Ok(result);
            }
            Expr::Collect(body) => {
                let doc = rows[0].doc;
                let items = if let Some(body) = body {
                    self.eval(body, rows)?.into_iter().map(|v| v.node).collect()
                } else {
                    Vec::new()
                };
                return Ok(vec![Row {
                    node: Node::seq(items),
                    doc,
                    path: None,
                }]);
            }
            Expr::Binary(op @ ("*" | "+" | "*+" | "*?" | "*n"), left, right)
                if self.options.all && rows.len() > 1 =>
            {
                let lhs = self.eval(left, rows.clone())?;
                let rhs = self.eval(right, rows)?;
                check_count(lhs.len().saturating_mul(rhs.len()))?;
                let mut result = Vec::new();
                for a in lhs {
                    for b in &rhs {
                        result.push(a.value(ops::binary(op, &a.node, &b.node)?));
                    }
                }
                return Ok(result);
            }
            _ => {}
        }
        let mut result = Vec::new();
        for row in rows {
            match expr {
                Expr::Input | Expr::Collect(_) | Expr::Binding { .. } => unreachable!(),
                Expr::Variable(name) => {
                    let value = self
                        .variables
                        .get(name)
                        .ok_or_else(|| format!("unknown variable ${name}"))?;
                    result.push(row.value(value.clone()));
                }
                Expr::Literal(node) => result.push(row.value(node.clone())),
                Expr::String(text) => {
                    result.push(row.value(Node::string(self.interpolate(text, &row)?)))
                }
                Expr::Key(key) => result.extend(row.key(key)),
                Expr::Index(index) => result.extend(row.index(*index)),
                Expr::Each => result.extend(row.children()?),
                Expr::Descendants => row.walk(&mut result)?,
                Expr::Object(entries) => {
                    let mut map = Vec::new();
                    for (key, value) in entries {
                        map.push((self.one(key, &row)?, self.one(value, &row)?));
                    }
                    result.push(row.value(Node::map(map)));
                }
                Expr::Call(name, args) => self.call(name, args, row, &mut result)?,
                Expr::Binary(op @ ("=" | "|=" | "+=" | "-=" | "*="), lhs, rhs) => {
                    result.push(self.update(row, lhs, Some((op, rhs)))?);
                }
                Expr::Binary("//", left, right) => {
                    let values = self.eval(left, vec![row.clone()])?;
                    if values.is_empty() {
                        result.extend(self.eval(right, vec![row])?);
                    } else {
                        for value in values {
                            if value.node.truthy() {
                                result.push(value);
                            } else {
                                result.extend(self.eval(right, vec![row.clone()])?);
                            }
                        }
                    }
                }
                Expr::Binary(op, left, right) => {
                    let lhs = self.eval(left, vec![row.clone()])?;
                    let rhs = self.eval(right, vec![row])?;
                    check_count(
                        result
                            .len()
                            .saturating_add(lhs.len().saturating_mul(rhs.len())),
                    )?;
                    for a in lhs {
                        for b in &rhs {
                            result.push(a.value(ops::binary(op, &a.node, &b.node)?));
                        }
                    }
                }
            }
            check_count(result.len())?;
        }
        Ok(result)
    }

    fn interpolate(&self, text: &str, row: &Row) -> Result<String> {
        if !self.options.interpolate {
            return Ok(text.to_string());
        }
        let mut rest = text;
        let mut output = String::new();
        while let Some((before, tail)) = rest.split_once("\\(") {
            output.push_str(before);
            let (expr, after) = tail.split_once(')').ok_or("unterminated interpolation")?;
            let value = self.one(&expression::parse(expr)?, row)?;
            output.push_str(value.text().ok_or("can only interpolate scalar values")?);
            rest = after;
        }
        output.push_str(rest);
        Ok(output)
    }

    fn call(&self, name: &str, args: &[Expr], row: Row, out: &mut Vec<Row>) -> Result<()> {
        let doc = &self.docs[row.doc];
        let value = match (name, args) {
            ("fileIndex" | "fi", []) => Node::int(doc.file_index),
            ("documentIndex" | "di", []) => Node::int(doc.index),
            ("filename", []) => Node::string(doc.name),
            ("path", []) => Node::seq(row.path.iter().flatten().map(Step::value).collect()),
            ("key", []) => row
                .path
                .as_ref()
                .and_then(|p| p.last())
                .map_or_else(Node::null, Step::value),
            ("select", [expr]) => {
                if self
                    .eval(expr, vec![row.clone()])?
                    .iter()
                    .any(|v| v.node.truthy())
                {
                    out.push(row);
                }
                return Ok(());
            }
            ("optional", [expr]) => {
                if let Ok(values) = self.eval(expr, vec![row]) {
                    out.extend(values);
                }
                return Ok(());
            }
            ("sort_by" | "unique_by", [expr]) => {
                let mut keyed = row
                    .children()?
                    .into_iter()
                    .map(|item| Ok((self.one(expr, &item)?, item.node)))
                    .collect::<Result<Vec<_>>>()?;
                if name == "sort_by" {
                    keyed.sort_by(|(a, _), (b, _)| ops::order(a, b));
                } else {
                    let mut seen = std::collections::HashSet::new();
                    let mut distinct = Vec::new();
                    for (key, value) in keyed {
                        if seen.insert(output::json(&key, 0)?) {
                            distinct.push((key, value));
                        }
                    }
                    keyed = distinct;
                }
                let mut result = row.node.clone();
                result.kind = Kind::Seq(keyed.into_iter().map(|(_, value)| value).collect());
                result
            }
            ("sort_keys", [expr]) => {
                let mut node = row.node.clone();
                let outer = Row::input(row.doc, node.clone());
                for target in self.eval(expr, vec![outer])? {
                    let mut value = target.node;
                    if let Kind::Map(map) = &mut value.kind {
                        map.sort_by(|(a, _), (b, _)| ops::order(a, b));
                        edit(
                            &mut node,
                            target.path.as_deref().ok_or("expected a path")?,
                            Some(value),
                        )?;
                    }
                }
                node
            }
            ("map_values", [expr]) => {
                out.push(self.update(row, &Expr::Each, Some(("|=", expr)))?);
                return Ok(());
            }
            ("with_entries", [expr]) => {
                let pairs = row.value(ops::entries(&row.node)?);
                let mut result = Vec::new();
                for child in pairs.children()? {
                    result.extend(self.eval(expr, vec![child])?.into_iter().map(|v| v.node));
                    check_count(result.len())?;
                }
                ops::from_entries(&result)?
            }
            ("to_yaml" | "to_json", [] | [_]) => {
                let format = if name == "to_json" {
                    Format::Json
                } else {
                    Format::Yaml
                };
                let indent = if let Some(expr) = args.first() {
                    self.one(expr, &row)?
                        .text()
                        .and_then(|v| v.parse::<usize>().ok())
                        .filter(|&n| n <= 64)
                        .ok_or("invalid indentation")?
                } else {
                    self.options.indent
                };
                output::encode(&row.node, format, self.options, indent)?
            }
            ("from_yaml" | "from_json", []) => {
                let format = if name == "from_json" {
                    Format::Json
                } else {
                    Format::Yaml
                };
                let docs =
                    input::documents(row.node.text().ok_or("expected a string")?, format, false)?;
                out.extend(docs.into_iter().map(|(value, _)| row.value(value)));
                return Ok(());
            }
            ("map", [expr]) => {
                let mut items = Vec::new();
                for child in row.children()? {
                    items.extend(self.eval(expr, vec![child])?.into_iter().map(|r| r.node));
                    check_count(items.len())?;
                }
                Node::seq(items)
            }
            ("del", [expr]) => {
                out.push(self.update(row, expr, None)?);
                return Ok(());
            }
            ("env" | "strenv", [expr]) => {
                if self.options.no_env {
                    return Err("env operations have been disabled".into());
                }
                let key = self.one(expr, &row)?;
                let key = key.text().ok_or("expected an environment variable name")?;
                if key.contains(['\0', '=']) {
                    return Err("invalid variable name".into());
                }
                let text = std::env::var(key).unwrap_or_default();
                if name == "strenv" {
                    Node::string(text)
                } else if text.is_empty() {
                    return Err(format!(
                        "value for env variable '{key}' not provided in env()"
                    ));
                } else {
                    input::documents(&text, Format::Yaml, false)?
                        .into_iter()
                        .next()
                        .ok_or("expected a value")?
                        .0
                }
            }
            ("load" | "load_str", [expr]) => {
                if self.options.no_files {
                    return Err("file operations have been disabled".into());
                }
                let path = self.one(expr, &row)?;
                let path = path.text().ok_or("expected a file name")?;
                let text = read_file(path)?;
                if name == "load_str" {
                    Node::string(text)
                } else {
                    let docs = input::documents(&text, super::Format::Auto.for_path(path), false)?;
                    out.extend(docs.into_iter().map(|(v, _)| row.value(v)));
                    return Ok(());
                }
            }
            _ => {
                let values = args
                    .iter()
                    .map(|arg| self.one(arg, &row))
                    .collect::<Result<Vec<_>>>()?;
                ops::function(name, &row.node, &values)?
            }
        };
        out.push(row.value(value));
        Ok(())
    }

    fn update(&self, mut row: Row, lhs: &Expr, rhs: Option<(&str, &Expr)>) -> Result<Row> {
        let outer = Row::input(row.doc, row.node.clone());
        let mut targets = self.eval(lhs, vec![outer.clone()])?;
        if rhs.is_none() {
            targets.reverse();
        }
        let assigned = match rhs {
            Some(("=", expr)) if !targets.is_empty() => Some(self.one(expr, &outer)?),
            _ => None,
        };
        for target in targets {
            let path = target
                .path
                .as_ref()
                .ok_or("expression is not an update target")?;
            let value = match rhs {
                None => None,
                Some(("=", _)) => assigned.clone(),
                Some(("|=", expr)) => Some(self.one(expr, &target)?),
                Some((op, expr)) => Some(ops::binary(
                    &op[..1],
                    &target.node,
                    &self.one(expr, &outer)?,
                )?),
            };
            edit(&mut row.node, path, value)?;
        }
        super::node::Budget::default().visit(&row.node, 0)?;
        Ok(row)
    }
}

fn check_count(count: usize) -> Result<()> {
    if count > MAX_ITEMS {
        return Err("too many matching nodes".into());
    }
    Ok(())
}

fn edit(input: &mut Node, path: &[Step], value: Option<Node>) -> Result<()> {
    let Some((next, rest)) = path.split_first() else {
        input.replace(value.unwrap_or_else(Node::null));
        return Ok(());
    };
    if input.is_null() {
        if value.is_none() {
            return Ok(());
        }
        input.replace(match next {
            Step::Key(_) => Node::map(Vec::new()),
            Step::Index(_) => Node::seq(Vec::new()),
        });
    }
    match (next, &mut input.kind) {
        (Step::Key(key), Kind::Map(map)) => {
            let existing = map.iter().position(|(k, _)| k.text() == Some(key));
            if value.is_none() && rest.is_empty() {
                if let Some(i) = existing {
                    map.remove(i);
                }
                return Ok(());
            }
            let index = match existing {
                Some(i) => i,
                None if value.is_none() => return Ok(()),
                None => {
                    map.push((Node::string(key), Node::null()));
                    map.len() - 1
                }
            };
            edit(&mut map[index].1, rest, value)
        }
        (Step::Index(index), Kind::Seq(items)) => {
            if value.is_none() && rest.is_empty() {
                if *index < items.len() {
                    items.remove(*index);
                }
                return Ok(());
            }
            if *index >= items.len() {
                if value.is_none() {
                    return Ok(());
                }
                if *index >= MAX_ITEMS {
                    return Err("array index is too large".into());
                }
                items.resize(*index + 1, Node::null());
            }
            edit(&mut items[*index], rest, value)
        }
        _ => Err("cannot update this value".into()),
    }
}
