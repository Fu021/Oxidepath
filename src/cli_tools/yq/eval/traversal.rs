//! A lookup through an alias or a merge retains the physical path of the
//! selected field. That path is used by path, parent, assignment and deletion.
use indexmap::IndexMap;

use super::{Kind, Node, Options, Result, Row, Step};

impl Row {
    fn anchor_target(&self) -> Option<Self> {
        let notes = self.node.notes.as_ref()?;
        notes.alias.as_ref()?;
        let path = notes.anchor_path.as_ref()?;
        let mut row = Self::input(self.doc, self.root.clone()?);
        row.attached = self.attached;
        for &offset in path.iter() {
            row = match &row.node.kind {
                Kind::Map(entries) => {
                    let (key, value) = entries.get(offset / 2)?;
                    row.child(Step::Key(key.text()?.into()), value.clone())
                }
                Kind::Seq(entries) => row.child(Step::Index(offset), entries.get(offset)?.clone()),
                _ => return None,
            };
        }
        let current = row.node.notes.as_ref()?.anchor_path.as_ref()?;
        (row.node.anchor().is_some() && std::rc::Rc::ptr_eq(current, path)).then_some(row)
    }

    pub(super) fn resolved(&self) -> Self {
        self.anchor_target().unwrap_or_else(|| self.clone())
    }

    pub(super) fn lookup(
        &self,
        key: &Node,
        create: bool,
        options: &Options,
    ) -> Result<Option<Self>> {
        let row = self.resolved();
        let name = key.text().unwrap_or_default();
        if name != "<<" && row.has_merges() {
            let mut fields = IndexMap::new();
            row.collect_fields(Some(name), options, &mut fields, 0)?;
            if let Some(found) = fields.swap_remove(name) {
                return Ok(Some(found));
            }
        }
        row.index(key, create)
    }

    pub(super) fn values(&self, options: &Options) -> Result<Vec<Self>> {
        let row = self.resolved();
        if !row.has_merges() {
            return row.children();
        }
        let mut fields = IndexMap::new();
        row.collect_fields(None, options, &mut fields, 0)?;
        Ok(fields.into_values().collect())
    }

    fn has_merges(&self) -> bool {
        matches!(&self.node.kind,Kind::Map(entries) if entries.iter().any(|(key,_)| key.tag()=="!!merge"))
    }

    fn collect_fields(
        &self,
        wanted: Option<&str>,
        options: &Options,
        fields: &mut IndexMap<String, Self>,
        depth: usize,
    ) -> Result<()> {
        if depth > super::super::MAX_DEPTH {
            return Err("document is too deeply nested".into());
        }
        let Kind::Map(entries) = &self.node.kind else {
            return Ok(());
        };
        if options.strict_merge {
            for (key, value) in entries.iter().rev() {
                if key.tag() == "!!merge" {
                    self.inherit(value, wanted, options, fields, depth)?;
                }
            }
        }
        for (key, value) in entries {
            let name = key.text().ok_or("mapping keys must be scalars")?;
            if key.tag() == "!!merge" {
                if !options.strict_merge {
                    options.warn_merge(true);
                    self.inherit(value, wanted, options, fields, depth)?;
                }
            } else if wanted.is_none_or(|w| w == name) {
                fields.insert(
                    name.into(),
                    self.child(Step::Key(name.into()), value.clone()),
                );
            }
        }
        Ok(())
    }

    fn inherit(
        &self,
        value: &Node,
        wanted: Option<&str>,
        options: &Options,
        fields: &mut IndexMap<String, Self>,
        depth: usize,
    ) -> Result<()> {
        let row = self.child(Step::Key("<<".into()), value.clone()).resolved();
        if let Kind::Seq(items) = &row.node.kind {
            for i in 0..items.len() {
                let index = if options.strict_merge {
                    items.len() - 1 - i
                } else {
                    i
                };
                let item = row
                    .child(Step::Index(index), items[index].clone())
                    .resolved();
                item.collect_fields(wanted, options, fields, depth + 1)?;
            }
        } else {
            row.collect_fields(wanted, options, fields, depth + 1)?;
        }
        Ok(())
    }
}
