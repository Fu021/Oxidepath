//! Evaluation keeps each match tied to its source document and path. Updates
//! use those paths on a copy-on-write tree after selection has finished.
mod dates;
mod flow;
mod paths;
mod references;
mod traversal;
use std::{cell::Cell, collections::HashMap, rc::Rc};

use super::{
    Format, MAX_ITEMS, Options, Result,
    expression::{self, Expr},
    input::{self, Document},
    metadata::Property,
    node::{Kind, Node},
    ops, output, read_file,
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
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
    // split_doc starts a new document but retains the selected key. Its
    // output index must never be used to address the source document list.
    partition: Option<Rc<Partition>>,
    // Computed collections have keys and paths too, but editing them
    // cannot write through to the input.
    path: Vec<Step>,
    attached: bool,
    root: Option<Node>,
    is_key: bool,
}

struct Partition {
    index: usize,
    key: Option<Node>,
}

impl Row {
    pub(super) fn partition(&self) -> Option<usize> {
        self.partition.as_ref().map(|p| p.index)
    }

    fn input(doc: usize, node: Node) -> Self {
        Self {
            node,
            doc,
            partition: None,
            path: Vec::new(),
            attached: true,
            root: None,
            is_key: false,
        }
    }

    fn standalone(node: Node) -> Self {
        Self {
            attached: false,
            ..Self::input(0, node)
        }
    }

    fn value(&self, node: Node) -> Self {
        Self {
            node,
            doc: self.doc,
            partition: self.partition.clone(),
            path: Vec::new(),
            attached: false,
            root: None,
            is_key: false,
        }
    }

    /// Operators that replace a value inherit the field's position for
    /// metadata lookups. At the root the result starts a new document.
    fn derived(&self, node: Node) -> Self {
        let mut result = self.value(node);
        result.path = self.path.clone();
        result.root = self.root.clone();
        if result.root.is_none() {
            result.doc = 0;
            result.partition = None;
        }
        result
    }

    fn child(&self, step: Step, node: Node) -> Self {
        let mut child = self.value(node);
        child.attached = self.attached;
        child.path = self.path.clone();
        child.path.push(step);
        child.root = Some(self.root.as_ref().unwrap_or(&self.node).clone());
        child
    }

    fn source_path(&self) -> Option<&[Step]> {
        self.attached.then_some(self.path.as_slice())
    }

    fn key(&self, key: &str, create: bool) -> Option<Self> {
        let value = match &self.node.kind {
            Kind::Map(entries) => entries
                .iter()
                .find(|(k, _)| k.text() == Some(key))
                .map(|(_, v)| v.clone()),
            _ if self.node.is_null() => None,
            _ => return None,
        };
        if value.is_none() && !create {
            return None;
        }
        Some(self.child(Step::Key(key.to_owned()), value.unwrap_or_else(Node::null)))
    }

    // Lookup can return a writable placeholder. In arithmetic, an absent
    // mapping field produces no operand. A written null is still an operand.
    fn missing_field(&self) -> bool {
        self.attached
            && self.node.is_null()
            && matches!(self.path.last(), Some(Step::Key(key))
                if self.parent(1).and_then(|p| p.key(key, false)).is_none())
    }

    fn index(&self, key: &Node, create: bool) -> Result<Option<Self>> {
        let text = key.text().unwrap_or_default();
        if !(matches!(self.node.kind, Kind::Seq(_)) || self.node.is_null() && key.tag() == "!!int")
        {
            return Ok(self.key(text, create));
        }
        let items = match &self.node.kind {
            Kind::Seq(items) => items.as_slice(),
            _ => &[],
        };
        let offset = key.array_index(items.len())?;
        if !create && offset >= items.len() {
            return Ok(None);
        }
        Ok(Some(self.child(
            Step::Index(offset),
            items.get(offset).cloned().unwrap_or_else(Node::null),
        )))
    }

    fn parent(&self, depth: usize) -> Option<Self> {
        if depth == 0 {
            return Some(self.clone());
        }
        let path = &self.path;
        let mut row = Self::input(self.doc, self.root.clone()?);
        row.attached = self.attached;
        row.partition = self.partition.clone();
        for step in &path[..path.len().checked_sub(depth)?] {
            row = match step {
                Step::Key(key) => row.key(key, false)?,
                Step::Index(index) => row.index(&Node::int(index), false).ok()??,
            };
        }
        Some(row)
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

    fn walk(self, include_keys: bool, out: &mut Vec<Self>) -> Result<()> {
        if out.len() >= MAX_ITEMS {
            return Err("too many matching nodes".into());
        }
        if self.node.alias().is_some() {
            out.push(self);
            return Ok(());
        }
        let children = self.children()?;
        out.push(self.clone());
        for (index, child) in children.into_iter().enumerate() {
            if include_keys && let Kind::Map(entries) = &self.node.kind {
                let mut key = child.clone();
                key.node = entries[index].0.clone();
                key.is_key = true;
                out.push(key);
            }
            child.walk(include_keys, out)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Context<'a> {
    docs: &'a [Document<'a>],
    options: &'a Options,
    variables: HashMap<String, Option<Row>>,
    read_only: bool,
    date_layout: Option<Rc<str>>,
    dynamic_depth: u8,
    dynamic_work: &'a Cell<usize>,
}

pub(super) fn evaluate(expr: &Expr, docs: &[Document<'_>], options: &Options) -> Result<Vec<Row>> {
    let context = Context {
        docs,
        options,
        variables: HashMap::new(),
        read_only: false,
        date_layout: None,
        dynamic_depth: 0,
        dynamic_work: &Cell::new(0),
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

    fn together(&self, rows: &[Row]) -> bool {
        self.options.all && rows.iter().all(|row| row.attached && row.root.is_none())
    }

    fn collect_rows(&self, rows: Vec<Row>, body: Option<&Expr>) -> Result<Vec<Row>> {
        // eval-all groups the input documents into one result, visiting all
        // fields of a document before moving to the next. A projection such as
        // .items[] instead produces a separate array for every selected item.
        let together = self.together(&rows);
        let mut scope = self.clone();
        scope.read_only |= together;
        let mut output = Vec::new();
        let mut items = Vec::new();
        for row in rows {
            if let Some(expr) = body {
                for value in scope.eval(expr, vec![row.clone()])? {
                    let mut item = value.node;
                    // A copied declaration cannot redefine aliases that
                    // still point at the original document.
                    if item.anchor().is_some() {
                        item.notes_mut().anchor_path = None;
                    }
                    items.push(item);
                    check_count(items.len())?;
                }
            }
            if !together {
                output.push(row.derived(Node::seq(std::mem::take(&mut items))));
            }
        }
        if together {
            output.push(Row::standalone(Node::seq(items)));
        }
        Ok(output)
    }

    fn eval(&self, expr: &Expr, rows: Vec<Row>) -> Result<Vec<Row>> {
        if rows.is_empty() {
            return if matches!(expr, Expr::Collect(_)) {
                Ok(vec![Row::standalone(Node::seq(Vec::new()))])
            } else {
                Ok(Vec::new())
            };
        }
        match expr {
            Expr::Binding {
                by_ref,
                source,
                name,
                initial,
                body,
            } => {
                let mut scope = self.clone();
                if let Some(init) = initial {
                    let mut result = self.eval(init, vec![rows[0].clone()])?;
                    for item in self.eval(source, rows)? {
                        scope
                            .variables
                            .insert(name.clone(), Some(Row::standalone(item.node)));
                        result = scope.eval(body, result)?;
                    }
                    return Ok(result);
                }
                if *by_ref {
                    return self.bind_references(source, name, body, rows);
                }
                let mut result = Vec::new();
                if self.together(&rows) && rows.len() > 1 {
                    for mut value in self.eval(source, rows.clone())? {
                        value.attached = false;
                        scope.variables.insert(name.clone(), Some(value));
                        result.extend(scope.eval(body, rows.clone())?);
                        check_count(result.len())?;
                    }
                    return Ok(result);
                }
                for row in rows {
                    for mut value in self.eval(source, vec![row.clone()])? {
                        value.attached = false;
                        scope.variables.insert(name.clone(), Some(value));
                        result.extend(scope.eval(body, vec![row.clone()])?);
                        check_count(result.len())?;
                    }
                }
                return Ok(result);
            }
            Expr::Variable(name) => {
                let value = self
                    .variables
                    .get(name)
                    .ok_or_else(|| format!("unknown variable ${name}"))?;
                // A variable names one value even in eval-all. A later
                // projection may still evaluate it once per document.
                return Ok(value
                    .as_ref()
                    .map(|v| v.resolve(&rows))
                    .into_iter()
                    .collect());
            }
            Expr::Input => return Ok(rows),
            Expr::Binary(op, left, right) if op == "|" => {
                return self.eval(right, self.eval(left, rows)?);
            }
            Expr::Binary(op, left, right) if op == "," => {
                // A union of two identity operations returns the input once.
                // Repeated field selections still yield separate matches.
                if matches!((&**left, &**right), (Expr::Input, Expr::Input)) {
                    return Ok(rows);
                }
                let mut result = self.eval(left, rows.clone())?;
                result.extend(self.eval(right, rows)?);
                check_count(result.len())?;
                return Ok(result);
            }
            Expr::Collect(body) => return self.collect_rows(rows, body.as_deref()),
            Expr::Subscript(base, index) if self.together(&rows) => {
                return self.subscript(base, index, rows);
            }
            Expr::Binary(op, left, right) if op == "//" && self.together(&rows) => {
                return self.fallback(left, right, rows);
            }
            Expr::Call(name, args) if name == "eval" && args.len() == 1 => {
                return self.dynamic(&args[0], rows);
            }
            Expr::Call(name, args)
                if matches!(name.as_str(), "split_doc" | "splitDoc") && args.is_empty() =>
            {
                return Ok(flow::split_documents(rows));
            }
            Expr::Call(name, args) if name == "delpaths" && args.len() == 1 => {
                return self.delete_paths(rows, &args[0]);
            }
            Expr::Binary(op, left, right)
                if self.options.all
                    && rows.len() > 1
                    && (op == "+" || op.starts_with('*') && op != "*=") =>
            {
                let lhs = self.eval(left, rows.clone())?;
                let rhs = self.eval(right, rows)?;
                check_count(lhs.len().saturating_mul(rhs.len()))?;
                let mut result = Vec::new();
                for a in lhs {
                    for b in &rhs {
                        result.push(a.derived(a.binary(op, b)?));
                    }
                }
                return Ok(result);
            }
            _ => {}
        }
        self.eval_rows(expr, rows)
    }

    // eval-all applies the stream of keys to each document's selection.
    // For example, .items[0] on two documents supplies two zero indices.
    fn subscript(&self, base: &Expr, index: &Expr, rows: Vec<Row>) -> Result<Vec<Row>> {
        let targets = self.eval(base, rows.clone())?;
        let mut keys = Vec::new();
        for row in rows {
            keys.extend(self.eval(index, vec![row])?);
            check_count(keys.len())?;
        }
        check_count(targets.len().saturating_mul(keys.len()))?;
        let mut result = Vec::new();
        for target in targets {
            for key in &keys {
                result.extend(target.lookup(&key.node, !self.read_only, self.options)?);
            }
        }
        Ok(result)
    }

    fn fallback(&self, left: &Expr, right: &Expr, rows: Vec<Row>) -> Result<Vec<Row>> {
        let values = self.eval(left, rows.clone())?;
        if values.is_empty() {
            return self.eval(right, rows);
        }
        let mut result = Vec::new();
        for value in values {
            if value.node.truthy() {
                result.push(value);
            } else {
                result.extend(self.eval(right, rows.clone())?);
            }
            check_count(result.len())?;
        }
        Ok(result)
    }

    fn eval_rows(&self, expr: &Expr, rows: Vec<Row>) -> Result<Vec<Row>> {
        let mut result = Vec::new();
        for row in rows {
            match expr {
                Expr::Input | Expr::Collect(_) | Expr::Binding { .. } | Expr::Variable(_) => {
                    unreachable!()
                }
                Expr::Conditional { branches, fallback } => {
                    self.branch(branches, fallback, row, &mut result)?;
                }
                Expr::Literal(node) => result.push(Row::standalone(node.clone())),
                Expr::String(text) => {
                    result.push(Row::standalone(Node::string(self.interpolate(text, &row)?)))
                }
                Expr::Key(key) => {
                    result.extend(row.lookup(&Node::string(key), !self.read_only, self.options)?);
                }
                Expr::Subscript(base, index) => {
                    result.extend(self.subscript(base, index, vec![row])?);
                }
                Expr::Slice { base, start, end } => {
                    for target in self.eval(base, vec![row])? {
                        let bound = |expr: &Expr| {
                            let values = self.eval(expr, vec![target.clone()])?;
                            if values.len() != 1 {
                                return Err(format!(
                                    "expected to find 1 number, got {} instead",
                                    values.len()
                                ));
                            }
                            values[0]
                                .node
                                .text()
                                .and_then(|n| n.parse::<isize>().ok())
                                .ok_or_else(|| String::from("slice bounds must be integers"))
                        };
                        let start = start.as_deref().map(bound).transpose()?.unwrap_or(0);
                        let end = end.as_deref().map(bound).transpose()?;
                        let node = ops::slice(&target.node, start, end)?;
                        result.push(target.value(node));
                    }
                }
                Expr::Each => result.extend(row.values(self.options)?),
                Expr::Descendants { include_keys } => row.walk(*include_keys, &mut result)?,
                Expr::Object(entries) => {
                    let mut map = Vec::new();
                    for (key, value) in entries {
                        map.push((self.one(key, &row)?, self.one(value, &row)?));
                    }
                    result.push(row.value(Node::map(map)));
                }
                Expr::Call(name, args) => self.call(name, args, row, &mut result)?,
                Expr::SetProperty {
                    property,
                    target,
                    value,
                    relative,
                } => {
                    let mut updated = row;
                    let outer = Row::input(updated.doc, updated.node.clone());
                    let absolute = (!relative).then(|| self.one(value, &outer)).transpose()?;
                    for item in self.targets(&updated, target)? {
                        let value = match &absolute {
                            Some(v) => v.clone(),
                            None => self.one(value, &item)?,
                        };
                        match target_mut(&mut updated.node, &item) {
                            Ok(node) => property.set(node, &value)?,
                            Err(error) => {
                                // 和普通赋值一样，为缺失路径创建映射和列表。
                                let path =
                                    item.source_path().filter(|_| !item.is_key).ok_or(error)?;
                                let mut node = Node::null();
                                property.set(&mut node, &value)?;
                                edit(&mut updated.node, path, Some(node))?;
                            }
                        }
                    }
                    result.push(updated);
                }
                Expr::Binary(op, lhs, rhs)
                    if matches!(op.as_ref(), "=" | "|=" | "+=" | "-=" | "*=") =>
                {
                    result.push(self.update(row, lhs, Some((op, rhs)))?);
                }
                Expr::Binary(op, left, right) if op == "//" => {
                    result.extend(self.fallback(left, right, vec![row])?);
                }
                Expr::Binary(op, left, right) => {
                    let mut lhs = self.eval(left, vec![row.clone()])?;
                    let mut rhs = self.eval(right, vec![row.clone()])?;
                    if matches!(op.as_ref(), "+" | "-" | "/" | "%") || op.starts_with('*') {
                        lhs.retain(|v| !v.missing_field());
                        rhs.retain(|v| !v.missing_field());
                    }
                    if self.read_only && matches!(op.as_ref(), "==" | "!=") {
                        if lhs.is_empty() {
                            lhs.push(row.value(Node::null()));
                        }
                        if rhs.is_empty() {
                            rhs.push(row.value(Node::null()));
                        }
                    }
                    if op == "+" && (lhs.is_empty() || rhs.is_empty()) {
                        let present = if lhs.is_empty() { rhs } else { lhs };
                        check_count(result.len().saturating_add(present.len()))?;
                        result.extend(present);
                        continue;
                    }
                    check_count(
                        result
                            .len()
                            .saturating_add(lhs.len().saturating_mul(rhs.len())),
                    )?;
                    for a in lhs {
                        for b in &rhs {
                            result.push(a.derived(a.binary(op, b)?));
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
            let (expr, after) = expression::interpolation(tail)?;
            let value = self.one(&expr, row)?;
            output.push_str(value.text().ok_or("can only interpolate scalar values")?);
            rest = after;
        }
        output.push_str(rest);
        Ok(output)
    }

    fn call(&self, name: &str, args: &[Expr], row: Row, out: &mut Vec<Row>) -> Result<()> {
        if args.is_empty()
            && let Some(property) = Property::named(name)
        {
            out.push(row.derived(property.get(&row.node)));
            return Ok(());
        }
        let doc = &self.docs[row.doc];
        let value = match (name, args) {
            ("@yaml", []) => output::yaml_string(&row.node, self.options)?,
            ("@yamld" | "@jsond", []) => {
                // Both short forms read the first YAML document, including JSON.
                let text = row.node.text().filter(|s| !s.is_empty()).ok_or("EOF")?;
                let mut node =
                    input::source(text, Format::Yaml, false, self.options.header_preprocess)?
                        .complete()?
                        .into_iter()
                        .next()
                        .ok_or("EOF")?
                        .0;
                if !text.ends_with('\n') {
                    node.notes_mut().no_final_newline = true;
                }
                node
            }
            ("@json", []) => Node::string(output::json(
                &super::anchors::expanded(&row.node, self.options)?,
                0,
            )?),
            ("explode", [expr]) => {
                let outer = Row::input(row.doc, row.node.clone());
                let mut updated = row;
                for target in self.eval(expr, vec![outer])? {
                    let node = target_mut(&mut updated.node, &target)?;
                    *node = super::anchors::expanded(&target.node, self.options)?;
                }
                out.push(updated);
                return Ok(());
            }
            ("fileIndex" | "file_index" | "fi", []) => Node::int(doc.file_index),
            ("documentIndex" | "document_index" | "di", []) => {
                Node::int(row.partition().unwrap_or(doc.index))
            }
            ("line", []) => Node::int(row.node.location.line),
            ("column", []) => Node::int(row.node.location.column),
            ("parents", []) => row.parents(),
            ("now", []) => dates::timestamp(chrono::Utc::now()),
            ("from_unix" | "fromunix", []) => dates::from_unix(&row.node)?,
            ("with_dtf", [pattern, body]) => {
                out.extend(self.with_layout(row, pattern, body)?);
                return Ok(());
            }
            ("to_unix" | "tounix", []) | ("format_datetime" | "tz", [_]) => {
                self.datetime(name, &row, args.first())?
            }
            ("root", []) => {
                out.extend(row.parent(row.path.len()));
                return Ok(());
            }
            ("error", [expr]) => {
                let messages = self.eval(expr, vec![row])?;
                let message = messages
                    .first()
                    .map_or("aborted", |r| r.node.text().unwrap_or_default());
                return Err(message.to_owned());
            }
            ("array_to_map" | "arraytomap", []) => Node::map(match &row.node.kind {
                Kind::Seq(items) => items
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| !v.is_null())
                    .map(|(i, v)| (Node::int(i), v.clone()))
                    .collect(),
                Kind::Map(items) => items
                    .iter()
                    .filter(|(_, v)| !v.is_null())
                    .cloned()
                    .collect(),
                _ => Vec::new(),
            }),
            ("filename", []) => Node::string(doc.name),
            ("parent", [] | [_]) => {
                let depth = match args.first() {
                    None => 1,
                    Some(expr) => self
                        .one(expr, &row)?
                        .text()
                        .and_then(|n| n.parse().ok())
                        .ok_or("expected a parent depth")?,
                };
                out.extend(row.parent(depth));
                return Ok(());
            }
            ("path", []) => {
                let first = row.partition.as_ref().and_then(|p| p.key.clone());
                Node::seq(
                    first
                        .into_iter()
                        .chain(row.path.iter().map(Step::value))
                        .collect(),
                )
            }
            ("is_key", []) => Node::bool(row.is_key),
            ("key", []) => {
                if row.path.is_empty()
                    && let Some(key) = row.partition.as_ref().and_then(|p| p.key.clone())
                {
                    out.push(Row::standalone(key));
                } else {
                    out.extend(row.key_node());
                }
                return Ok(());
            }
            ("min" | "max", []) => {
                out.extend(row.extreme(name == "max")?);
                return Ok(());
            }
            ("setpath", [path, value]) => {
                out.push(self.set_path(row, path, value)?);
                return Ok(());
            }
            ("with", [select, body]) => {
                out.push(self.with(row, select, body)?);
                return Ok(());
            }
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
                match self.eval(expr, vec![row]) {
                    Ok(values) => out.extend(values),
                    Err(error) if error.starts_with("cannot index array with ") => {}
                    Err(error) => return Err(error),
                }
                return Ok(());
            }
            ("all" | "any", []) | ("all_c" | "any_c", [_]) => {
                let all = name.starts_with("all");
                if !matches!(row.node.kind, Kind::Seq(_)) {
                    return Err(format!(
                        "{} only supports arrays, was {}",
                        if all { "all" } else { "any" },
                        row.node.tag()
                    ));
                }
                let mut context = self.clone();
                context.read_only = true;
                let mut value = all;
                for child in row.children()? {
                    let found = if let Some(expr) = args.first() {
                        let evaluated = context.eval(expr, vec![child])?;
                        let Some(item) = evaluated.first() else {
                            continue;
                        };
                        item.node.truthy()
                    } else {
                        child.node.truthy()
                    };
                    if found != all {
                        value = !all;
                        break;
                    }
                }
                Node::bool(value)
            }
            ("first", []) => return Err("'|' expects 2 args but there is 1".into()),
            ("first" | "filter", [expr]) => {
                let mut selected = Vec::new();
                let mut context = self.clone();
                context.read_only = name == "filter" || self.read_only;
                for child in row.children()? {
                    if context
                        .eval(expr, vec![child.clone()])?
                        .iter()
                        .any(|item| item.node.truthy())
                    {
                        if name == "first" {
                            out.push(child);
                            return Ok(());
                        }
                        selected.push(child.node);
                    }
                }
                if name == "first" {
                    return Ok(());
                }
                let mut result = row.node.clone();
                result.kind = Kind::Seq(selected);
                result
            }
            ("group_by", [expr]) => {
                let mut groups: Vec<Vec<Node>> = Vec::new();
                let mut positions = HashMap::new();
                for item in row.children()? {
                    let key = output::json(&self.one(expr, &item)?, 0)?;
                    let index = *positions.entry(key).or_insert_with(|| {
                        groups.push(Vec::new());
                        groups.len() - 1
                    });
                    groups[index].push(item.node);
                }
                Node::seq(groups.into_iter().map(Node::seq).collect())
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
            ("sort_keys" | "sortKeys", [expr]) => {
                let mut node = row.node.clone();
                let outer = Row::input(row.doc, node.clone());
                for target in self.eval(expr, vec![outer])? {
                    let mut value = target.node.clone();
                    if let Kind::Map(map) = &mut value.kind {
                        map.sort_by(|(a, _), (b, _)| ops::order(a, b));
                        edit(
                            &mut node,
                            target.source_path().ok_or("expected a path")?,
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
            ("to_string" | "tostring", []) if row.node.text().is_none() => {
                let yaml =
                    output::encode(&row.node, Format::Yaml, self.options, self.options.indent)?;
                Node::string(yaml.text().unwrap_or_default().trim_end_matches('\n'))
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
            ("envsubst", _) => {
                if self.options.no_env {
                    return Err("env operations have been disabled".into());
                }
                super::strings::envsubst(&row.node, args)?
            }
            ("match" | "capture" | "test", [pattern] | [pattern, _]) => {
                let regex = self.one(pattern, &row)?;
                let flags = args.get(1).map(|arg| self.one(arg, &row)).transpose()?;
                let matches = super::strings::matches(name, &row.node, &regex, flags.as_ref())?;
                out.extend(matches.into_iter().map(|item| row.derived(item)));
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
            ("load" | "load_str" | "load_base64" | "loadbase64", [expr]) => {
                if self.options.no_files {
                    return Err("file operations have been disabled".into());
                }
                let path = self.one(expr, &row)?;
                let path = path.text().ok_or("expected a file name")?;
                let text =
                    read_file(path).map_err(|error| format!("failed to load {path}: {error}"))?;
                if name == "load_str" {
                    Node::string(text)
                } else {
                    let format = if name == "load" {
                        Format::Auto.for_path(path)
                    } else {
                        Format::Base64
                    };
                    let docs = input::documents(&text, format, false)
                        .map_err(|e| format!("failed to load {path}: bad file '{path}': {e}"))?;
                    out.extend(docs.into_iter().map(|(v, _)| row.value(v)));
                    return Ok(());
                }
            }
            ("pick" | "omit", [_]) if matches!(row.node.kind, Kind::Scalar(..)) => {
                let key = row.path.last().map(Step::value);
                return Err(format!(
                    "cannot {name} indices from type {} ({})",
                    row.node.tag(),
                    key.as_ref().and_then(|n| n.text()).unwrap_or_default()
                ));
            }
            _ => {
                let values = args
                    .iter()
                    .map(|arg| self.one(arg, &row))
                    .collect::<Result<Vec<_>>>()?;
                ops::function(name, &row.node, &values)?
            }
        };
        let result = match name {
            "keys" => Row::standalone(value),
            "length" | "tag" | "kind" | "type" | "path" | "is_key" | "di" | "documentIndex"
            | "document_index" | "file_index" | "line" | "column" | "fi" | "fileIndex"
            | "filename" | "sort" | "reverse" | "upcase" | "downcase" => row.derived(value),
            _ if row.partition.is_some() => row.derived(value),
            _ => row.value(value),
        };
        out.push(result);
        Ok(())
    }

    fn update(&self, mut row: Row, lhs: &Expr, rhs: Option<(&str, &Expr)>) -> Result<Row> {
        let mut targets = self.targets(&row, lhs)?;
        if rhs.is_none() {
            // Delete higher indices before lower ones, even if the selector
            // visited the sequence out of order. Keep repeated selectors.
            targets.sort_by(|a, b| b.path.cmp(&a.path));
        } else if targets.iter().any(|row| row.is_key) {
            // Rename descendants while their ancestors still have the names
            // used to select them.
            targets.sort_by_key(|row| std::cmp::Reverse(row.path.len()));
        }
        let assigned = match rhs {
            Some(("=", expr)) if !targets.is_empty() => Some(self.one(expr, &row)?),
            _ => None,
        };
        for target in targets {
            if target.doc != row.doc {
                continue;
            }
            let Some(path) = target.source_path() else {
                // A computed value has its own indices, but no writable
                // position in the original input.
                continue;
            };
            let value = match rhs {
                None => None,
                Some(("=", _)) => assigned.clone(),
                Some(("|=", expr)) => Some(self.one(expr, &target)?),
                Some((op, expr)) => {
                    let operand = self.eval(expr, vec![row.clone()])?.into_iter().next();
                    Some(match operand {
                        Some(right) => target.binary(&op[..1], &right)?,
                        None if op == "+=" => target.node.clone(),
                        None => target.binary(&op[..1], &Row::standalone(Node::null()))?,
                    })
                }
            };
            if target.is_key
                && let Some(key) = &value
            {
                // Sequence indices are computed keys. A map key is part of
                // the input document and can be renamed in place.
                if matches!(path.last(), Some(Step::Key(_))) {
                    if key.text().is_none() {
                        return Err("mapping keys must be scalars".into());
                    }
                    target_mut(&mut row.node, &target)?.replace(key.clone());
                }
            } else {
                edit(&mut row.node, path, value)?;
            }
        }
        super::anchors::after_edit(&mut row.node)?;
        Ok(row)
    }
}

fn check_count(count: usize) -> Result<()> {
    if count > MAX_ITEMS {
        return Err("too many matching nodes".into());
    }
    Ok(())
}

fn target_mut<'a>(node: &'a mut Node, item: &Row) -> Result<&'a mut Node> {
    let path = item.source_path().ok_or("expected an update path")?;
    at_path(node, path, item.is_key)
}

fn at_path<'a>(mut node: &'a mut Node, path: &[Step], is_key: bool) -> Result<&'a mut Node> {
    for (index, step) in path.iter().enumerate() {
        node = match (step, &mut node.kind) {
            (Step::Key(key), Kind::Map(entries)) => entries
                .iter_mut()
                .find(|(k, _)| k.text() == Some(key))
                .map(|(k, v)| {
                    if is_key && index + 1 == path.len() {
                        k
                    } else {
                        v
                    }
                }),
            (Step::Index(index), Kind::Seq(items)) => items.get_mut(*index),
            _ => None,
        }
        .ok_or("property target does not exist")?;
    }
    Ok(node)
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
    if value.is_some() && input.style == super::node::Style::Flow && input.length() == 0 {
        input.style = super::node::Style::Plain;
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
