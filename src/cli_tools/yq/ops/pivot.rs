//! Transpose rows in first-key order, padding missing cells with empty nulls.
use super::{super::MAX_ITEMS, HashMap, Kind, Node, Result};

fn untagged(mut node: Node) -> Node {
    node.notes_mut().untagged = true;
    node
}

fn columns(width: usize, height: usize) -> Result<Vec<Vec<Node>>> {
    if width.saturating_mul(height.saturating_add(1)) >= MAX_ITEMS {
        return Err("sequence result is too large".into());
    }
    let empty = Node::scalar("!!null", "");
    Ok(vec![vec![empty; height]; width])
}

pub(super) fn transpose(node: &Node) -> Result<Node> {
    let Kind::Seq(rows) = &node.kind else {
        return Err(format!("cannot pivot node of type {}", node.reported_tag()));
    };
    let tag = rows.first().map_or("", Node::reported_tag);
    if let Some(other) = rows.iter().find(|row| row.reported_tag() != tag) {
        return Err(format!(
            "sequence contains elements of {tag} and {} types",
            other.reported_tag()
        ));
    }
    match tag {
        "!!seq" => {
            let width = rows.iter().map(Node::length).max().unwrap_or_default();
            let mut data = columns(width, rows.len())?;
            for (y, row) in rows.iter().enumerate() {
                let Kind::Seq(items) = &row.kind else {
                    return Err("expected a sequence".into());
                };
                for (column, item) in data.iter_mut().zip(items) {
                    column[y] = item.clone();
                }
            }
            Ok(untagged(Node::seq(
                data.into_iter().map(Node::seq).map(untagged).collect(),
            )))
        }
        "!!map" => {
            let mut keys = Vec::new();
            let mut indices = HashMap::new();
            // Check the size of the complete matrix before allocating
            // columns for an input with many sparse, disjoint mappings.
            for row in rows {
                let Kind::Map(entries) = &row.kind else {
                    return Err("expected a mapping".into());
                };
                for (key, _) in entries {
                    let name = key.text().ok_or("expected a scalar key")?;
                    indices.entry(name).or_insert_with(|| {
                        keys.push(key.clone());
                        keys.len() - 1
                    });
                }
            }
            let mut data = columns(keys.len(), rows.len())?;
            for (y, row) in rows.iter().enumerate() {
                if let Kind::Map(entries) = &row.kind {
                    for (key, value) in entries {
                        let name = key.text().ok_or("expected a scalar key")?;
                        data[indices[name]][y] = value.clone();
                    }
                }
            }
            let pairs = keys
                .into_iter()
                .zip(data)
                .map(|(key, column)| (key, untagged(Node::seq(column))));
            Ok(untagged(Node::map(pairs.collect())))
        }
        _ => Err(format!(
            "can only pivot elements of !!seq or !!map types, received {tag}"
        )),
    }
}
