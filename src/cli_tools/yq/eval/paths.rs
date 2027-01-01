//! Operations whose results retain their position in the source document.
use super::super::{MAX_DEPTH, MAX_ITEMS, anchors};
use super::{Context, Expr, Kind, Node, Result, Row, Step, at_path, edit, ops};

fn delete_at(node: &mut Node, steps: &[Node], growth: &mut usize) -> Result<()> {
    let Some((step, rest)) = steps.split_first() else {
        return Ok(());
    };
    match &mut node.kind {
        Kind::Map(fields) => {
            let Some(i) = fields.iter().position(|(k, _)| k.text() == step.text()) else {
                return Ok(());
            };
            if rest.is_empty() {
                fields.remove(i);
            } else {
                delete_at(&mut fields[i].1, rest, growth)?;
            }
        }
        Kind::Seq(items) => {
            let index = step.array_index(items.len())?;
            if index >= items.len() {
                // The reference materializes holes before deleting the tail.
                // Share the same allocation limit across all paths.
                let length = index.saturating_add(usize::from(!rest.is_empty()));
                *growth = growth.saturating_add(length.saturating_sub(items.len()));
                if index >= MAX_ITEMS || *growth > MAX_ITEMS {
                    return Err("array index is too large".into());
                }
                items.resize(length, Node::null());
            } else if rest.is_empty() {
                items.remove(index);
            } else {
                delete_at(&mut items[index], rest, growth)?;
            }
        }
        Kind::Scalar(..) => {}
    }
    Ok(())
}

impl Row {
    pub(super) fn parents(&self) -> Node {
        let mut nodes = Vec::with_capacity(self.path.len());
        if let Some(root) = &self.root {
            let mut node = root.clone();
            for step in &self.path {
                nodes.push(if node.is_null() {
                    match step {
                        Step::Key(_) => Node::map(Vec::new()),
                        Step::Index(_) => Node::seq(Vec::new()),
                    }
                } else {
                    node.clone()
                });
                node = match (step, &node.kind) {
                    (Step::Key(name), Kind::Map(fields)) => fields
                        .iter()
                        .find(|(key, _)| key.text() == Some(name))
                        .map(|(_, value)| value),
                    (Step::Index(i), Kind::Seq(items)) => items.get(*i),
                    _ => None,
                }
                .cloned()
                .unwrap_or_else(Node::null);
            }
        }
        nodes.reverse();
        Node::seq(nodes)
    }

    pub(super) fn display_path(&self) -> String {
        let mut out = String::new();
        for step in &self.path {
            match step {
                Step::Key(name) if !name.contains('.') => {
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push_str(name);
                }
                _ => {
                    out.push('[');
                    out.push_str(step.value().text().unwrap_or_default());
                    out.push(']');
                }
            }
        }
        out
    }

    pub(super) fn binary(&self, op: &str, right: &Row) -> Result<Node> {
        if op == "+" && !self.node.is_null() {
            // No RHS match is different from an explicit YAML null.
            if right.node.is_null()
                && right.attached
                && let Some(step) = right.path.last()
            {
                let exists = match right.parent(1) {
                    Some(parent) => parent.index(&step.value(), false)?.is_some(),
                    None => false,
                };
                if !exists {
                    return Ok(self.node.clone());
                }
            }
            if matches!(
                (&self.node.kind, &right.node.kind),
                (Kind::Map(_), Kind::Scalar(..) | Kind::Seq(_))
                    | (Kind::Scalar(..), Kind::Map(_) | Kind::Seq(_))
            ) {
                return Err(format!(
                    "{} ({}) cannot be added to a {} ({})",
                    right.node.tag(),
                    right.display_path(),
                    self.node.tag(),
                    self.display_path()
                ));
            }
        }
        let mut value = ops::binary(op, &self.node, &right.node, || {
            [self.display_path(), right.display_path()]
        })?;
        if matches!(op, "+" | "-" | "*" | "/" | "%") && !self.node.is_null() {
            // Repetition inherits the string operand's quoting and comments
            // even when the multiplier is on the left.
            let source = if op == "*" && right.node.tag() == "!!str" {
                &right.node
            } else {
                &self.node
            };
            value.locate(source.location);
            if source.tag() == "!!str" && value.tag() == "!!str" {
                value.style = source.style;
            }
            if let Some(original) = source.notes.as_ref()
                && matches!(value.kind, Kind::Scalar(..))
                && (!original.head.is_empty()
                    || original.line.is_some()
                    || !original.foot.is_empty())
            {
                let notes = value.notes_mut();
                notes.head.clone_from(&original.head);
                notes.line.clone_from(&original.line);
                notes.foot.clone_from(&original.foot);
            }
        }
        Ok(value)
    }

    // Assignments already preserve comments and styles on the target node.
    // Replacing only the selected slot avoids applying those rules twice.
    fn apply(&self, base: &[Step], tree: &mut Node) -> Result<bool> {
        let Some(path) = self.source_path().and_then(|p| p.strip_prefix(base)) else {
            return Ok(false);
        };
        if self.is_key && matches!(path.last(), Some(Step::Index(_))) {
            return Ok(false);
        }
        if let Ok(slot) = at_path(tree, path, self.is_key) {
            *slot = self.node.clone();
        } else if !self.is_key {
            edit(tree, path, Some(self.node.clone()))?;
        }
        Ok(true)
    }

    pub(super) fn key_node(mut self) -> Option<Self> {
        if self.is_key {
            return None;
        }
        let step = self.path.last()?;
        self.node = match step {
            Step::Key(name) => {
                // Keep the style and comments of an existing YAML key.
                let parent = self.parent(1)?;
                let Kind::Map(entries) = &parent.node.kind else {
                    return None;
                };
                entries
                    .iter()
                    .find(|(k, _)| k.text() == Some(name))?
                    .0
                    .clone()
            }
            Step::Index(i) => Node::int(i),
        };
        self.is_key = true;
        Some(self)
    }

    // Keep the first equal child, including its original key and parent.
    pub(super) fn extreme(self, maximum: bool) -> Result<Option<Self>> {
        let mut children = self.children()?.into_iter();
        let Some(mut best) = children.next() else {
            return Ok(None);
        };
        for item in children {
            let a = &item.node;
            let b = &best.node;
            if a.is_null() || b.is_null() {
                continue;
            }
            let order = ops::compare(a, b)?;
            let better = if maximum {
                order.is_gt()
            } else {
                order.is_lt()
            };
            if better {
                best = item;
            }
        }
        Ok(Some(best))
    }
}

impl Context<'_> {
    pub(super) fn set_path(&self, mut row: Row, path: &Expr, value: &Expr) -> Result<Row> {
        let paths = self.eval(path, vec![row.clone()])?;
        let [path] = paths.as_slice() else {
            return Err(format!(
                "SETPATH: expected single path but found {} results instead",
                paths.len()
            ));
        };
        let Kind::Seq(steps) = &path.node.kind else {
            return Err(format!(
                "SETPATH: expected path array, but got {} instead",
                path.node.tag()
            ));
        };
        if steps.len() > MAX_DEPTH {
            return Err("path is too deep".into());
        }
        let values = self.eval(value, vec![row.clone()])?;
        let [value] = values.as_slice() else {
            return Err(format!(
                "SETPATH: expected single value on RHS but found {}",
                values.len()
            ));
        };
        let mut target = Row::input(row.doc, row.node.clone());
        let mut growth = 0usize;
        for step in steps {
            if !matches!(step.tag(), "!!int" | "!!str") {
                return Err(format!(
                    "SETPATH: expected either a !!str or !!int in the path, found {} instead",
                    step.tag()
                ));
            }
            let Some(child) = target.index(step, true)? else {
                return Ok(row);
            };
            // Bound the total number of holes across all new arrays before
            // resizing any of them. The limit for a single index is insufficient.
            if let Some(Step::Index(i)) = child.path.last() {
                let len = if let Kind::Seq(items) = &target.node.kind {
                    items.len()
                } else {
                    0
                };
                growth = growth.saturating_add(i.saturating_add(1).saturating_sub(len));
                if growth > MAX_ITEMS {
                    return Err("array index is too large".into());
                }
            }
            target = child;
        }
        edit(&mut row.node, &target.path, Some(value.node.clone()))?;
        anchors::after_edit(&mut row.node)?;
        Ok(row)
    }

    pub(super) fn delete_paths(&self, mut rows: Vec<Row>, expr: &Expr) -> Result<Vec<Row>> {
        let mut reader = self.clone();
        reader.read_only = true;
        let found = reader.eval(expr, rows.clone())?;
        let [value] = found.as_slice() else {
            return Err(format!(
                "DELPATHS: expected single value but found {}",
                found.len()
            ));
        };
        let paths = &value.node;
        let Kind::Seq(entries) = &paths.kind else {
            return Err(format!(
                "DELPATHS: expected a sequence of sequences, but found {}",
                paths.tag()
            ));
        };
        let mut growth = 0;
        // Unlike del(selector), paths are applied in input order and the next
        // path indexes the array left by the preceding removal.
        for (i, entry) in entries.iter().enumerate() {
            let Kind::Seq(steps) = &entry.kind else {
                return Err(format!(
                    r#"DELPATHS: expected entry [{i}] to be a sequence, but its a {}. Note that delpaths takes an array of path arrays, e.g. [["a", "b"]]"#,
                    entry.tag()
                ));
            };
            if steps.is_empty() {
                rows.clear();
                continue;
            }
            if steps.len() > MAX_DEPTH {
                return Err("path is too deep".into());
            }
            for step in steps {
                if !matches!(step.tag(), "!!int" | "!!str") {
                    return Err(format!(
                        "DELPATHS: expected either a !!str or !!int in the path, found {} instead",
                        step.tag()
                    ));
                }
            }
            for row in &mut rows {
                delete_at(&mut row.node, steps, &mut growth)?;
            }
        }
        for row in &mut rows {
            anchors::after_edit(&mut row.node)?;
        }
        Ok(rows)
    }

    pub(super) fn with(&self, mut row: Row, select: &Expr, body: &Expr) -> Result<Row> {
        if matches!(select, Expr::Binary(op, _, _) if op == ",") {
            return Err("with must be given a block (;), got UNION instead".into());
        }
        // Lookups and RHS expressions within the block see absolute paths.
        // Apply only changes rooted in the selected subtree.
        let mut scope = row.clone();
        scope.attached = true;
        let base = &row.path;
        for item in self.eval(select, vec![scope])? {
            if item.apply(base, &mut row.node)? {
                self.block(body, vec![item], base, &mut row.node)?;
            }
        }
        anchors::after_edit(&mut row.node)?;
        Ok(row)
    }

    // with() keeps edits made along a pipeline and ignores its final value.
    // A projection or a filter after an assignment must not undo the assignment.
    fn block(
        &self,
        expr: &Expr,
        rows: Vec<Row>,
        base: &[Step],
        tree: &mut Node,
    ) -> Result<Vec<Row>> {
        if let Expr::Binary(op, a, b) = expr
            && op == "|"
        {
            let rows = self.block(a, rows, base, tree)?;
            return self.block(b, rows, base, tree);
        }
        if let Expr::Binary(op, left, right) = expr
            && op == ","
        {
            let mut next = rows.clone();
            let mut results = self.block(left, rows, base, tree)?;
            for input in &mut next {
                if let Some(path) = input.source_path().and_then(|p| p.strip_prefix(base))
                    && let Ok(updated) = at_path(tree, path, input.is_key)
                {
                    input.node = updated.clone();
                }
            }
            results.extend(self.block(right, next, base, tree)?);
            super::check_count(results.len())?;
            return Ok(results);
        }
        let results = self.eval(expr, rows)?;
        for result in &results {
            result.apply(base, tree)?;
        }
        Ok(results)
    }
}
