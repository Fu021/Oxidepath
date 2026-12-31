//! Translate parser offsets to the start of each YAML token as seen by yq.
use granit_parser::Marker;

use super::{Collection, Location, Style};

impl Location {
    pub(super) fn token(mark: Marker) -> Self {
        // Both coordinates fit in u32 because input is bounded by MAX_BYTES.
        Self {
            line: mark.line() as u32,
            column: mark.col() as u32 + 1,
        }
    }

    // The parser spans a block scalar's contents, excluding the indicator,
    // chomping mode and any leading blank lines.
    pub(super) fn block(&mut self, input: &str, mark: Marker, indicator: char) {
        let Some(offset) = mark.byte_offset() else {
            return;
        };
        let prefix = &input[..offset];
        let header = prefix.trim_end_matches([' ', '\r', '\n', '\t']);
        let line = header.rsplit('\n').next().unwrap_or_default();
        for (index, _) in line.match_indices(indicator) {
            let suffix = line[index + 1..]
                .trim_start_matches(['+', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9']);
            let comment = suffix.trim_start();
            if comment.is_empty() || (suffix.len() > comment.len() && comment.starts_with('#')) {
                self.column = line[..index].chars().count() as u32 + 1;
                self.line = self.line.saturating_sub(
                    prefix[header.len()..]
                        .bytes()
                        .filter(|&b| b == b'\n')
                        .count() as u32,
                );
                break;
            }
        }
    }

    // With no extra indent after a mapping key, the sequence event starts
    // at the first item instead of its dash. The dash lines up with the key.
    pub(super) fn sequence(&mut self, input: &str, mark: Marker, parent: &Collection) {
        let Some(offset) = mark.byte_offset() else {
            return;
        };
        if parent.mapping && mark.col() > parent.column {
            let line = input[..offset].rsplit('\n').next().unwrap_or_default();
            if line.as_bytes().get(parent.column) == Some(&b'-') {
                self.column = parent.column as u32 + 1;
            }
        }
    }

    // Empty values have zero-length spans. A block mapping points just past
    // its colon. A flow mapping points to the following delimiter.
    pub(super) fn empty(&mut self, input: &str, mark: Marker, parent: &mut Collection) {
        let Some(offset) = mark.byte_offset() else {
            return;
        };
        if !parent.mapping {
            if !parent.flow {
                self.column = parent.column as u32 + 2;
            }
            return;
        }
        let Some(after) = input[offset..].strip_prefix(':') else {
            return;
        };
        self.column += 1;
        if parent.flow {
            let rest = after.trim_start_matches([' ', '\t']);
            self.column += (after.len() - rest.len()) as u32;
            // In flow style an immediate comma or brace terminates a plain
            // key including its colon. A quoted key has already ended.
            if after.starts_with([',', '}'])
                && !input[..offset].ends_with(char::is_whitespace)
                && let Some(key) = parent.nodes.last_mut()
                && key.style == Style::Plain
                && key.alias().is_none()
                && let Some(name) = key.text()
            {
                key.kind = super::super::node::Kind::Scalar("!!str", format!("{name}:"));
            }
        }
    }

    pub(super) fn empty_document(&mut self, input: &str, mark: Marker) {
        let Some(offset) = mark.byte_offset() else {
            return;
        };
        let suffix = &input[offset..];
        let mut next = suffix.lines();
        next.next();
        self.line += 1;
        for line in next {
            if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
                break;
            }
            self.line += 1;
        }
        self.column = 1;
    }
}
