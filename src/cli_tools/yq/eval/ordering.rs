//! Collection order and identity for the query language. Sorting uses typed
//! comparisons. Grouping and de-duplication use the source spelling instead.
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use super::{Context, Expr, Format, Kind, Node, Result, Row, Step, check_count, ops, output};

fn compare_keys(a: &[Node], b: &[Node]) -> Ordering {
    for (a, b) in a.iter().zip(b) {
        let order = ops::order(a, b);
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

// Numeric pairs compare by value, but a number and a string compare
// lexically. A mixture such as 2, 10, "11" can form a cycle. Rust's slice
// sort requires a total order. Sort short runs by insertion and merge them
// with bounded passes, so a mixed input can't panic or loop indefinitely.
fn indices(len: usize, cmp: impl Fn(usize, usize) -> Ordering) -> Vec<usize> {
    const RUN: usize = 20;
    let mut order: Vec<_> = (0..len).collect();
    for run in order.chunks_mut(RUN) {
        for i in 1..run.len() {
            let mut j = i;
            while j > 0 && cmp(run[j], run[j - 1]).is_lt() {
                run.swap(j - 1, j);
                j -= 1;
            }
        }
    }
    let mut width = RUN;
    let mut buffer = Vec::new();
    while width < len {
        buffer.clear();
        for pair in order.chunks(2 * width) {
            let (mut left, mut right) = pair.split_at(width.min(pair.len()));
            while !left.is_empty() && !right.is_empty() {
                let next = if cmp(right[0], left[0]).is_lt() {
                    &mut right
                } else {
                    &mut left
                };
                buffer.push(next[0]);
                *next = &next[1..];
            }
            buffer.extend_from_slice(left);
            buffer.extend_from_slice(right);
        }
        std::mem::swap(&mut order, &mut buffer);
        width *= 2;
    }
    order
}

pub(super) fn sort_keys(map: &mut Vec<(Node, Node)>) {
    let order = indices(map.len(), |i, j| ops::order(&map[i].0, &map[j].0));
    *map = order.into_iter().map(|i| map[i].clone()).collect();
}

impl Context<'_> {
    pub(super) fn sorted(&self, row: &Row, expr: Option<&Expr>) -> Result<Node> {
        let order = match (&row.node.kind, expr) {
            (Kind::Scalar(..), _) => {
                return Err(format!(
                    "node at path [{}] is not an array or map (it's a {})",
                    row.display_path(),
                    row.node.tag()
                ));
            }
            (Kind::Seq(items), None) => {
                indices(items.len(), |i, j| ops::order(&items[i], &items[j]))
            }
            (Kind::Map(entries), None) => indices(entries.len(), |i, j| {
                ops::order(&entries[i].1, &entries[j].1)
            }),
            (_, Some(expr)) => {
                let mut reader = self.clone();
                reader.read_only = true;
                let mut keys = Vec::new();
                let mut ranges = Vec::new();
                for item in row.children()? {
                    let start = keys.len();
                    keys.extend(reader.eval(expr, vec![item])?.into_iter().map(|r| r.node));
                    check_count(keys.len())?;
                    ranges.push(start..keys.len());
                }
                indices(ranges.len(), |i, j| {
                    compare_keys(&keys[ranges[i].clone()], &keys[ranges[j].clone()])
                })
            }
        };
        let mut result = row.node.clone();
        result.kind = match &row.node.kind {
            Kind::Seq(values) => Kind::Seq(order.into_iter().map(|i| values[i].clone()).collect()),
            Kind::Map(entries) => {
                Kind::Map(order.into_iter().map(|i| entries[i].clone()).collect())
            }
            _ => unreachable!(),
        };
        Ok(result)
    }

    pub(super) fn unique(&self, row: &Row, expr: Option<&Expr>) -> Result<Node> {
        let Kind::Seq(items) = &row.node.kind else {
            return Err("only arrays are supported for unique".into());
        };
        let mut reader = self.clone();
        reader.read_only = true;
        let mut seen = HashSet::new();
        let mut kept = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let key = match expr {
                Some(selector) => {
                    reader.one(selector, &row.child(Step::Index(index), item.clone()))?
                }
                None => item.clone(),
            };
            // Only scalars use their literal value. The YAML spelling of an
            // alias or collection (including its newline) is a distinct key.
            let text = if key.alias().is_none() && key.text().is_some() {
                key.value_text().to_owned()
            } else {
                let yaml = output::encode(&key, Format::Yaml, self.options, self.options.indent)?;
                yaml.text().unwrap_or_default().to_owned()
            };
            if seen.insert(text) {
                kept.push(item.clone());
            }
        }
        let mut result = row.node.clone();
        result.kind = Kind::Seq(kept);
        Ok(result)
    }

    pub(super) fn grouped(&self, row: &Row, expr: &Expr) -> Result<Node> {
        let Kind::Seq(items) = &row.node.kind else {
            return Err("only arrays are supported for group by".into());
        };
        let mut reader = self.clone();
        reader.read_only = true;
        let mut groups: Vec<Vec<Node>> = Vec::new();
        let mut positions = HashMap::new();
        for (position, item) in items.iter().enumerate() {
            let key = reader.one(expr, &row.child(Step::Index(position), item.clone()))?;
            let index = *positions
                .entry(key.value_text().to_owned())
                .or_insert_with(|| {
                    groups.push(Vec::new());
                    groups.len() - 1
                });
            groups[index].push(item.clone());
        }
        Ok(Node::seq(groups.into_iter().map(Node::seq).collect()))
    }
}
