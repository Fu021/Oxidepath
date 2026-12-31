//! A ref retains the path into the document. A variable bound with as is a
//! snapshot, so writes to it must not be redirected to the original input.
use super::{Context, Expr, Node, Result, Row, Step, check_count};
use std::collections::HashMap;

impl Row {
    pub(super) fn resolve(&self, rows: &[Self]) -> Self {
        if !self.attached {
            return self.clone();
        }
        match rows.iter().find(|r| r.attached && r.doc == self.doc) {
            Some(row) => self.rebind(row),
            None => self.clone(),
        }
    }

    fn rebind(&self, current: &Self) -> Self {
        if !self.attached || !current.attached || current.doc != self.doc {
            return self.clone();
        }
        let (mut row, path) = match self.path.strip_prefix(&current.path[..]) {
            Some(path) => (current.clone(), path),
            None => (
                Self::input(
                    self.doc,
                    current.root.as_ref().unwrap_or(&current.node).clone(),
                ),
                self.path.as_slice(),
            ),
        };
        row.partition = self.partition.clone();
        for step in path {
            let child = match step {
                Step::Key(key) => row.key(key, true),
                Step::Index(i) => row.index(&Node::int(i), true).ok().flatten(),
            };
            let Some(next) = child else {
                return self.clone();
            };
            row = next;
        }
        if self.is_key {
            row.key_node().unwrap_or_else(|| self.clone())
        } else {
            row
        }
    }
}

impl Context<'_> {
    /// Edit paths are relative to the selected value. Variable reads still
    /// need the absolute path for key, parent and root.
    pub(super) fn targets(&self, row: &Row, expr: &Expr) -> Result<Vec<Row>> {
        let outer = Row::input(row.doc, row.node.clone());
        if row.path.is_empty() || self.variables.is_empty() {
            return self.eval(expr, vec![outer]);
        }
        let mut scope = self.clone();
        for var in scope.variables.values_mut().flatten() {
            if var.attached && var.doc == row.doc {
                if var.path.starts_with(&row.path) {
                    var.path.drain(..row.path.len());
                    var.root = Some(row.node.clone());
                } else {
                    var.attached = false;
                }
            }
        }
        scope.eval(expr, vec![outer])
    }

    pub(super) fn bind_references(
        &self,
        source: &Expr,
        name: &str,
        body: &Expr,
        mut inputs: Vec<Row>,
    ) -> Result<Vec<Row>> {
        if inputs.len() > 1 && !self.together(&inputs) {
            let mut output = Vec::new();
            for row in inputs {
                let results = self.bind_references(source, name, body, vec![row])?;
                check_count(output.len().saturating_add(results.len()))?;
                output.extend(results);
            }
            return Ok(output);
        }
        let mut scope = self.clone();
        let mut items = self.eval(source, inputs.clone())?;
        // A missing map key produces an empty binding. Explicit nulls and new
        // numeric sequence positions are still addressable.
        items.retain(|r| {
            !r.attached
                || !r.node.is_null()
                || !matches!(r.path.last(), Some(Step::Key(_)))
                || r.clone().key_node().is_some()
        });
        if items.len() <= 1 {
            scope.variables.insert(name.to_owned(), items.pop());
            return scope.eval(body, inputs);
        }
        // A later match must see writes through earlier references, even
        // when the last expression produces a detached array or scalar.
        let mut stages = vec![body];
        while let Some(Expr::Binary(op, left, right)) = stages.last().copied()
            && op == "|"
        {
            stages.pop();
            stages.push(right);
            stages.push(left);
        }
        let documents: HashMap<_, _> = inputs.iter().enumerate().map(|(i, r)| (r.doc, i)).collect();
        let mut output = Vec::new();
        for item in items {
            scope.variables.insert(name.to_owned(), Some(item));
            let mut results = inputs.clone();
            for stage in stages.iter().rev() {
                results = scope.eval(stage, results)?;
                for row in results.iter().filter(|r| r.attached) {
                    if let Some(&index) = documents.get(&row.doc) {
                        let input = &mut inputs[index];
                        *input = input.rebind(row);
                    }
                }
                if let Some(Some(bound)) = scope.variables.get_mut(name)
                    && let Some(&index) = documents.get(&bound.doc)
                {
                    *bound = bound.rebind(&inputs[index]);
                }
            }
            check_count(output.len().saturating_add(results.len()))?;
            // Retain a path for each live selection, not an entire previous
            // copy of the document per write. Calculated values are snapshots.
            for row in results
                .iter_mut()
                .filter(|r| r.attached && documents.contains_key(&r.doc))
            {
                row.node = Node::null();
                row.root = None;
            }
            output.extend(results);
        }
        for row in output.iter_mut().filter(|r| r.attached) {
            if let Some(&index) = documents.get(&row.doc) {
                *row = row.rebind(&inputs[index]);
            }
        }
        Ok(output)
    }
}
