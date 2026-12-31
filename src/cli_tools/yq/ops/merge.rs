//! A yq product walks maps field by field. Flags for lists are independent:
//! append first, then visit matching indices when both flags are present.
use super::super::{
    MAX_ITEMS, Result,
    node::{Kind, Node, Style},
};

struct Merge {
    existing_only: bool,
    new_only: bool,
    append: bool,
    by_index: bool,
    clobber_tag: bool,
    paths: [String; 2],
    remaining_growth: usize,
}

pub(super) fn product(
    op: &str,
    left: &Node,
    right: &Node,
    paths: impl FnOnce() -> [String; 2],
) -> Result<Node> {
    if right.is_null() {
        return Ok(left.clone());
    }
    if !(matches!(&right.kind, Kind::Seq(_) | Kind::Map(_))
        && (left.is_null() || left.tag() == right.tag()))
    {
        return Err(format!(
            "cannot multiply {} with {}",
            left.tag(),
            right.tag()
        ));
    }
    let mut merge = Merge {
        remaining_growth: MAX_ITEMS,
        existing_only: op.contains('?'),
        new_only: op.contains('n'),
        append: op.contains('+'),
        by_index: op.contains('d'),
        clobber_tag: op.contains('c'),
        paths: if op.contains('+') {
            paths()
        } else {
            Default::default()
        },
    };
    let mut output = left.clone();
    merge.apply(&mut output, right)?;
    Ok(output)
}

// The left side supplies the scalar quoting style. Only a comment present
// on the incoming node supersedes one on the original node.
fn inherit(old: &Node, new: &mut Node, clobber_tag: bool) {
    new.locate(old.location);
    if old.alias().is_none() && old.tag() == new.tag() && old.style != Style::Plain {
        new.style = old.style;
    }
    if old.alias().is_some() || new.alias().is_some() {
        return;
    }
    if let Some(previous) = &old.notes {
        let implicit = new.tag();
        let notes = new.notes_mut();
        if let Some(tag) = &previous.explicit_tag {
            if clobber_tag {
                notes
                    .explicit_tag
                    .get_or_insert_with(|| implicit.to_owned());
            } else {
                notes.explicit_tag = Some(tag.clone());
            }
        }
        if notes.head.is_empty() {
            notes.head.clone_from(&previous.head);
        }
        if notes.line.is_none() {
            notes.line.clone_from(&previous.line);
        }
        if notes.foot.is_empty() {
            notes.foot.clone_from(&previous.foot);
        }
    }
}

fn replace(target: &mut Node, value: &Node, clobber_tag: bool) {
    let mut updated = value.clone();
    inherit(target, &mut updated, clobber_tag);
    *target = updated;
}

impl Merge {
    fn apply(&mut self, target: &mut Node, source: &Node) -> Result<()> {
        let writable = !self.new_only || target.is_null();
        match &source.kind {
            Kind::Map(fields) if source.alias().is_none() => {
                if !matches!(target.kind, Kind::Map(_)) || target.alias().is_some() {
                    if !writable {
                        if matches!(target.kind, Kind::Seq(_)) && target.alias().is_none() {
                            return self.index_fields(target, fields);
                        }
                        return Ok(());
                    }
                    *target = Node::map(Vec::new());
                }
                if writable {
                    self.collection(target, source);
                } else if target.length() == 0 {
                    target.style = Style::Plain;
                }
                for (key, value) in fields {
                    self.field(target, key, value)?;
                }
            }
            Kind::Seq(items) if source.alias().is_none() => {
                if self.append && !target.is_null() && !matches!(target.kind, Kind::Seq(_)) {
                    let [left, right] = &self.paths;
                    return Err(format!(
                        "!!seq ({right}) cannot be added to a {} ({left})",
                        target.tag()
                    ));
                }
                if self.append && writable {
                    if target.is_null() {
                        *target = source.clone();
                    } else {
                        if target.length() == 0 {
                            target.style = Style::Plain;
                        }
                        let Kind::Seq(values) = &mut target.kind else {
                            unreachable!()
                        };
                        if values.len().saturating_add(items.len()) > MAX_ITEMS {
                            return Err("sequence result is too large".into());
                        }
                        values.extend(items.iter().cloned());
                    }
                }
                if self.by_index {
                    self.indexed(target, source, items, writable)?;
                } else if !self.append && writable {
                    replace(target, source, self.clobber_tag);
                }
            }
            _ if writable => replace(target, source, self.clobber_tag),
            _ => {}
        }
        Ok(())
    }

    fn collection(&self, target: &mut Node, source: &Node) {
        let mut metadata = match source.kind {
            Kind::Seq(_) => Node::seq(Vec::new()),
            _ => Node::map(Vec::new()),
        };
        metadata.style = source.style;
        metadata.notes = source.notes.clone();
        inherit(target, &mut metadata, self.clobber_tag);
        target.style = if target.length() == 0 {
            Style::Plain
        } else {
            metadata.style
        };
        target.notes = metadata.notes.take();
    }

    fn field(&mut self, target: &mut Node, key: &Node, value: &Node) -> Result<()> {
        let label = key.text().unwrap_or_default();
        let Kind::Map(entries) = &mut target.kind else {
            unreachable!()
        };
        let slot = if let Some((k, old)) = entries.iter_mut().rev().find(|(k, _)| k.equal(key)) {
            if !self.new_only {
                replace(k, key, self.clobber_tag);
            }
            old
        } else if self.existing_only {
            return Ok(());
        } else {
            if entries.len() >= MAX_ITEMS {
                return Err("mapping result is too large".into());
            }
            let key = if self.new_only {
                Node::string(label)
            } else {
                key.clone()
            };
            entries.push((key, Node::null()));
            &mut entries.last_mut().unwrap().1
        };
        if !self.append {
            return self.apply(slot, value);
        }
        let lengths = self.paths.each_ref().map(String::len);
        for path in &mut self.paths {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(label);
        }
        self.apply(slot, value)?;
        for (path, len) in self.paths.iter_mut().zip(lengths) {
            path.truncate(len);
        }
        Ok(())
    }

    fn indexed(
        &mut self,
        target: &mut Node,
        source: &Node,
        items: &[Node],
        writable: bool,
    ) -> Result<()> {
        if !matches!(target.kind, Kind::Seq(_)) || target.alias().is_some() {
            if !writable {
                if matches!(target.kind, Kind::Map(_)) && target.alias().is_none() {
                    for (idx, item) in items.iter().enumerate() {
                        self.field(target, &Node::string(idx.to_string()), item)?;
                    }
                }
                return Ok(());
            }
            *target = Node::seq(Vec::new());
        }
        if writable && !self.append {
            self.collection(target, source);
        } else if target.length() == 0 {
            target.style = Style::Plain;
        }
        let Kind::Seq(values) = &mut target.kind else {
            unreachable!()
        };
        for (index, value) in items.iter().enumerate() {
            if index == values.len() {
                values.push(Node::null());
            }
            self.apply(&mut values[index], value)?;
        }
        Ok(())
    }

    fn index_fields(&mut self, target: &mut Node, fields: &[(Node, Node)]) -> Result<()> {
        let Kind::Seq(values) = &mut target.kind else {
            unreachable!()
        };
        for (key, item) in fields {
            let ix = key.array_index(values.len())?;
            // A single merge can extend several sparse arrays. Limit the
            // combined allocation before constructing the expanded document.
            if ix >= values.len() {
                let growth = ix + 1 - values.len();
                self.remaining_growth = self
                    .remaining_growth
                    .checked_sub(growth)
                    .ok_or("sequence result is too large")?;
                values.resize(ix + 1, Node::null());
            }
            self.apply(&mut values[ix], item)?;
        }
        Ok(())
    }
}
