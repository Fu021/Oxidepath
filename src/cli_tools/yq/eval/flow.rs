//! Stream operators for conditionals, dynamic paths and document boundaries.
use super::{Context, Expr, Partition, Rc, Result, Row, check_count, expression};

pub(super) fn split_documents(mut rows: Vec<Row>) -> Vec<Row> {
    for (index, row) in rows.iter_mut().enumerate() {
        let key = row
            .path
            .last()
            .map(super::Step::value)
            .or_else(|| row.partition.as_ref()?.key.clone());
        row.partition = Some(Rc::new(Partition { index, key }));
        row.path.clear();
        row.root = None;
        row.is_key = false;
        row.attached = false;
    }
    rows
}

impl Context<'_> {
    pub(super) fn branch(
        &self,
        branches: &[(Expr, Expr)],
        fallback: &Expr,
        row: Row,
        out: &mut Vec<Row>,
    ) -> Result<()> {
        let mut test = self.clone();
        test.read_only = true;
        // A condition may yield more than one boolean. Each false result
        // continues with the next elif, in place, before the next result.
        let mut pending = vec![(0, None)];
        let mut visited = 0usize;
        while let Some((index, action)) = pending.pop() {
            visited += 1;
            check_count(visited.saturating_add(pending.len()))?;
            if let Some(action) = action {
                out.extend(self.eval(action, vec![row.clone()])?);
                check_count(out.len())?;
                continue;
            }
            let Some((condition, value)) = branches.get(index) else {
                pending.push((index, Some(fallback)));
                continue;
            };
            let results = test.eval(condition, vec![row.clone()])?;
            if results.is_empty() {
                pending.push((index + 1, None));
            } else {
                check_count(pending.len().saturating_add(results.len()))?;
                pending.extend(
                    results
                        .into_iter()
                        .rev()
                        .map(|result| (index + 1, result.node.truthy().then_some(value))),
                );
            }
        }
        Ok(())
    }

    pub(super) fn dynamic(&self, source: &Expr, rows: Vec<Row>) -> Result<Vec<Row>> {
        // Parsing new text must not reset the limits, caller's variables or
        // disabled file/environment operations. Account for a complete stream
        // at a time, including empty results and recursive evaluations.
        if self.dynamic_depth >= 8 {
            return Err("expression is too deeply nested".into());
        }
        let mut scope = self.clone();
        scope.dynamic_depth += 1;
        scope.read_only = true;
        let programs = scope.eval(source, rows.clone())?;
        scope.read_only = self.read_only;
        let work = rows
            .len()
            .saturating_mul(programs.len())
            .saturating_mul(rows.len());
        let charged = self.dynamic_work.get().saturating_add(work);
        check_count(charged)?;
        self.dynamic_work.set(charged);

        // The reference applies every selected expression to the entire
        // stream, in order, once per input row. Bound the product above.
        let mut out = Vec::new();
        for _ in &rows {
            for program in &programs {
                let text = program.node.text().unwrap_or_default().trim();
                let expr = if text.is_empty() {
                    Expr::Input
                } else {
                    expression::parse(text)?
                };
                let result = scope.eval(&expr, rows.clone())?;
                check_count(out.len().saturating_add(result.len()))?;
                out.extend(result);
            }
        }
        Ok(out)
    }
}
