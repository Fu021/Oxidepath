//! Expansion for explode() and the JSON encoders. YAML queries keep the
//! original anchors and perform their own traversal in eval/traversal.rs.
use std::{collections::HashMap, rc::Rc};

use chrono::{SecondsFormat, Utc};
use indexmap::IndexMap;

use super::{
    Options, Result,
    node::{Kind, Node},
};

impl Options {
    pub(super) fn warn_merge(&self, traversal: bool) {
        if self.strict_merge || self.warned_merge.replace(true) {
            return;
        }
        let link = if traversal {
            " See https://mikefarah.gitbook.io/yq/operators/traverse-read for more details."
        } else {
            ""
        };
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        eprintln!(
            "time={now} level=WARN msg=\"--yaml-fix-merge-anchor-to-spec is false; causing merge anchors to override the existing values which isn't to the yaml spec. This flag will default to true in late 2025.{link}\""
        );
    }
}

/// Only rewrite collections on the path to a link or a merge. Plain JSON and
/// YAML inputs should keep their shared representation when exported.
pub(super) fn expanded(node: &Node, options: &Options) -> Result<Node> {
    Expansion {
        options,
        sources: HashMap::new(),
    }
    .visit(node)
}

// Traversal is ordered. An alias can refer to a declaration already expanded
// in the selected subtree, or to an unvisited template outside that subtree.
struct Expansion<'a> {
    options: &'a Options,
    sources: HashMap<*const [usize], Node>,
}

fn link(node: &Node) -> Option<*const [usize]> {
    node.notes.as_ref()?.anchor_path.as_ref().map(Rc::as_ptr)
}

/// 对照重新解析的 YAML。别名携带的是输入时的值，修改模板后可能已经
/// 过时。逐个检查声明和引用的名称，再核对每个引用是否仍指向原声明。
pub(super) fn same_yaml(expected: &Node, parsed: &Node) -> bool {
    fn same<'a>(
        expected: &'a Node,
        parsed: &Node,
        visible: &mut HashMap<&'a str, &'a Node>,
    ) -> bool {
        if expected.anchor() != parsed.anchor()
            || expected.alias() != parsed.alias()
            || expected.explicit_tag() != parsed.explicit_tag()
        {
            return false;
        }
        if let Some(alias) = expected.alias() {
            let Some(source) = alias.strip_prefix('*').and_then(|name| visible.get(name)) else {
                return false;
            };
            // 显式设置的新别名按名字绑定。已有别名即使同名也不能换模板。
            return link(expected).is_none() || link(expected) == link(source);
        }
        let valid = match (&expected.kind, &parsed.kind) {
            (Kind::Seq(a), Kind::Seq(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y, visible))
            }
            (Kind::Map(a), Kind::Map(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b)
                        .all(|((ak, av), (bk, bv))| same(ak, bk, visible) && same(av, bv, visible))
            }
            // Division returns a float, but the YAML spelling of an integral
            // result (such as 80 / 2) is "40". Require exactly the original
            // decimal digits, and never relax the explicit-tag checks above.
            (Kind::Scalar("!!float", a), Kind::Scalar("!!int", b)) => {
                expected.explicit_tag().is_none()
                    && a == b
                    && a.parse::<i64>().is_ok_and(|n| n.to_string() == *a)
            }
            _ => expected.equal(parsed),
        };
        if let Some(name) = expected.anchor() {
            visible.insert(name, expected);
        }
        valid
    }

    same(expected, parsed, &mut HashMap::new()) && expected.comments() == parsed.comments()
}

impl Expansion<'_> {
    fn visit(&mut self, node: &Node) -> Result<Node> {
        if node.alias().is_some() {
            return Ok(self.target(node));
        }
        let mut result = unmarked(node);
        if let Kind::Map(entries) = &node.kind
            && entries.iter().any(|(key, _)| is_merge(key, self.options))
        {
            self.options.warn_merge(false);
            result.kind = Kind::Map(self.expand_map(entries)?);
        } else {
            map_children(&mut result, |_, child| self.visit(child))?;
        }
        if let Some(key) = link(node) {
            self.sources.insert(key, result.clone());
        }
        Ok(result)
    }

    fn target(&self, node: &Node) -> Node {
        link(node)
            .and_then(|key| self.sources.get(&key).cloned())
            .unwrap_or_else(|| unmarked(node))
    }
}

fn unmarked(node: &Node) -> Node {
    let mut result = node.clone();
    if node.anchor().is_some() || node.alias().is_some() {
        let notes = result.notes_mut();
        notes.anchor = None;
        notes.alias = None;
        notes.anchor_path = None;
    }
    result
}

// Keep references tied to their original anchor across edits, including when
// two declarations share a name or a preceding sequence item was removed.
pub(super) fn after_edit(root: &mut Node) -> Result<()> {
    let mut budget = super::node::Budget::default();
    budget.visit(root, 0)?;
    if budget.has_aliases {
        *root = relink(root, &mut Vec::new(), &mut HashMap::new())?;
        super::node::Budget::default().visit(root, 0)?;
    }
    Ok(())
}

fn relink(
    node: &Node,
    path: &mut Vec<usize>,
    anchors: &mut HashMap<*const [usize], Node>,
) -> Result<Node> {
    let link = node.notes.as_ref().and_then(|n| n.anchor_path.as_ref());
    if node.alias().is_some() {
        if let Some(target) = link.and_then(|id| anchors.get(&Rc::as_ptr(id))) {
            let mut result = target.clone();
            result.notes = node.notes.clone();
            result.notes_mut().anchor_path =
                target.notes.as_ref().and_then(|n| n.anchor_path.clone());
            return Ok(result);
        }
        return Ok(node.clone());
    }
    let mut result = node.clone();
    map_children(&mut result, |offset, child| {
        path.push(offset);
        let value = relink(child, path, anchors)?;
        path.pop();
        Ok(value)
    })?;
    if let Some(old) = link
        && node.anchor().is_some()
    {
        if old.as_ref() != path.as_slice() {
            result.notes_mut().anchor_path = Some(Rc::from(path.as_slice()));
        }
        // Only the identity of the original path matters here. Its allocation
        // stays alive in the original tree for this entire pass.
        anchors.insert(Rc::as_ptr(old), result.clone());
    }
    Ok(result)
}

fn map_children(
    result: &mut Node,
    mut transform: impl FnMut(usize, &Node) -> Result<Node>,
) -> Result<()> {
    match &result.clone().kind {
        Kind::Scalar(..) => {}
        Kind::Seq(items) => {
            for (index, item) in items.iter().enumerate() {
                let child = transform(index, item)?;
                if !child.same_node(item)
                    && let Kind::Seq(values) = &mut result.kind
                {
                    values[index] = child;
                }
            }
        }
        Kind::Map(entries) => {
            for (index, (key, item)) in entries.iter().enumerate() {
                let new_key = transform(index * 2, key)?;
                let new_item = transform(index * 2 + 1, item)?;
                if (!new_key.same_node(key) || !new_item.same_node(item))
                    && let Kind::Map(values) = &mut result.kind
                {
                    values[index] = (new_key, new_item);
                }
            }
        }
    }
    Ok(())
}

fn is_merge(key: &Node, options: &Options) -> bool {
    if options.strict_merge {
        key.tag() == "!!merge"
    } else {
        key.text() == Some("<<")
    }
}

impl Expansion<'_> {
    fn expand_map(&mut self, entries: &[(Node, Node)]) -> Result<Vec<(Node, Node)>> {
        let options = self.options;
        let explicit: HashMap<_, _> = entries
            .iter()
            .enumerate()
            .filter(|(_, (key, _))| !is_merge(key, options))
            .filter_map(|(i, (key, _))| key.text().map(|key| (key, i)))
            .collect();
        let mut fields = IndexMap::<String, (Node, Node)>::new();
        for (index, (key, value)) in entries.iter().enumerate() {
            if !is_merge(key, options) {
                let name = key.text().ok_or("mapping keys must be scalars")?;
                fields.insert(name.to_string(), (self.visit(key)?, self.visit(value)?));
                continue;
            }
            // Legacy expansion visits lists of aliases in reverse. In spec mode
            // the first occurrence wins and explicit fields keep their position.
            let mut inherit = |source: &Node| -> Result<()> {
                if !options.strict_merge && source.alias().is_none() {
                    return Ok(());
                }
                let mut resolved = self.target(source);
                if options.strict_merge {
                    resolved = self.visit(&resolved)?;
                } else {
                    // The legacy operator expands the inherited values individually.
                    // It preserves a nested merge key if its template was not visited.
                    map_children(&mut resolved, |_, child| self.visit(child))?;
                    if let Some(key) = link(source) {
                        self.sources.insert(key, resolved.clone());
                    }
                }
                let source = resolved;
                let Kind::Map(map) = &source.kind else {
                    return Err(format!(
                        "can only use merge anchors with maps (!!map) or sequences (!!seq) of maps, but got sequence containing {}",
                        source.tag()
                    ));
                };
                for (key, item) in map {
                    let name = key.text().ok_or("mapping keys must be scalars")?;
                    if options.strict_merge {
                        if fields.contains_key(name) || explicit.contains_key(name) {
                            continue;
                        }
                    } else if explicit.get(name).is_some_and(|position| *position > index) {
                        continue;
                    }
                    fields.insert(name.to_owned(), (key.clone(), item.clone()));
                }
                Ok(())
            };
            match &value.kind {
                Kind::Seq(items) if options.strict_merge => {
                    for source in items {
                        inherit(source)?;
                    }
                }
                Kind::Seq(items) if value.alias().is_none() => {
                    for source in items.iter().rev() {
                        inherit(source)?;
                    }
                }
                _ => inherit(value)?,
            }
        }
        Ok(fields.into_values().collect())
    }
}
