//! Backtracking interpreter, ported from regexp2 `runner.go` and the capture bookkeeping
//! in `match.go`. Only the existence of a match is reported.

use super::{
    charclass::{is_word_char, to_lower},
    code::{self, Code},
};

/// Go's track and stack grow downwards and read popped slots back with `Peek`; this
/// keeps popped values in place until they are overwritten so the reads match.
#[derive(Default)]
struct Stack {
    data: Vec<i32>,
    len: usize,
}

impl Stack {
    fn push(&mut self, value: i32) {
        if self.len == self.data.len() {
            self.data.push(value);
        } else {
            self.data[self.len] = value;
        }
        self.len += 1;
    }

    fn pop(&mut self, count: usize) {
        self.len -= count;
    }

    /// `Peek()` after a pop: the oldest of the popped values comes first.
    fn peek(&self, offset: usize) -> i32 {
        self.data[self.len + offset]
    }
}

#[derive(Default)]
struct Matches {
    counts: Vec<usize>,
    matches: Vec<Vec<i32>>,
}

impl Matches {
    fn new(capsize: usize) -> Self {
        Self {
            counts: vec![0; capsize],
            matches: vec![Vec::new(); capsize],
        }
    }

    fn is_matched(&self, cap: i32) -> bool {
        let cap = cap as usize;
        cap < self.counts.len()
            && self.counts[cap] > 0
            && self.matches[cap][self.counts[cap] * 2 - 1] != -2
    }

    fn resolve(&self, cap: usize, value: i32) -> i32 {
        if value >= 0 {
            value
        } else {
            self.matches[cap][(-3 - value) as usize]
        }
    }

    fn index(&self, cap: i32) -> i32 {
        let cap = cap as usize;
        self.resolve(cap, self.matches[cap][self.counts[cap] * 2 - 2])
    }

    fn length(&self, cap: i32) -> i32 {
        let cap = cap as usize;
        self.resolve(cap, self.matches[cap][self.counts[cap] * 2 - 1])
    }

    fn add(&mut self, cap: i32, start: i32, length: i32) {
        let cap = cap as usize;
        let count = self.counts[cap];
        let slots = &mut self.matches[cap];
        if slots.len() < count * 2 + 2 {
            slots.resize(count * 2 + 2, 0);
        }
        slots[count * 2] = start;
        slots[count * 2 + 1] = length;
        self.counts[cap] = count + 1;
    }

    fn balance(&mut self, cap: i32) {
        let slot = cap as usize;
        let count = self.counts[slot] as i32;
        let mut target = count * 2 - 2;
        if self.matches[slot][target as usize] < 0 {
            target = -3 - self.matches[slot][target as usize];
        }
        target -= 2;
        if target >= 0 && self.matches[slot][target as usize] < 0 {
            let (start, length) = (
                self.matches[slot][target as usize],
                self.matches[slot][target as usize + 1],
            );
            self.add(cap, start, length);
        } else {
            self.add(cap, -3 - target, -4 - target);
        }
    }

    fn remove(&mut self, cap: i32) {
        self.counts[cap as usize] -= 1;
    }

    /// `Match.tidy`: drops balanced-away captures so each group's last entry is real.
    /// Without balancing groups no slot is negative and nothing moves.
    fn tidy(&mut self) {
        for (count, slots) in self.counts.iter_mut().zip(&mut self.matches) {
            let limit = *count * 2;
            let mut i = slots[..limit]
                .iter()
                .position(|&slot| slot < 0)
                .unwrap_or(limit);
            let mut j = i;
            while i < limit {
                if slots[i] < 0 {
                    j -= 1;
                } else {
                    if i != j {
                        slots[j] = slots[i];
                    }
                    j += 1;
                }
                i += 1;
            }
            *count = j / 2;
        }
    }
}

struct Runner<'a> {
    code: &'a Code,
    text: &'a [u32],
    text_start: i32,
    pos: i32,
    track: Stack,
    stack: Stack,
    crawl: Vec<i32>,
    matches: Matches,
    operator: i32,
    codepos: usize,
    right_to_left: bool,
    case_insensitive: bool,
}

/// A successful match: its span, where the next search resumes, and the last capture of
/// every group after balancing groups are compacted.
pub(super) struct Found {
    pub(super) index: usize,
    pub(super) length: usize,
    pub(super) end: usize,
    pub(super) groups: Vec<Option<(usize, usize)>>,
}

/// `scan` from `start`: without the first-character prefix every position is tried through
/// the end of the text, and `\G` matches only at `start`.
pub(super) fn find(code: &Code, text: &[u32], start: usize) -> Option<Found> {
    let mut runner = Runner {
        code,
        text,
        text_start: start as i32,
        pos: 0,
        track: Stack::default(),
        stack: Stack::default(),
        crawl: Vec::new(),
        matches: Matches::new(code.capsize),
        operator: 0,
        codepos: 0,
        right_to_left: false,
        case_insensitive: false,
    };
    for position in start as i32..=text.len() as i32 {
        runner.reset(position);
        runner.execute();
        if runner.matches.counts[0] > 0 {
            runner.matches.tidy();
            let groups = runner
                .matches
                .counts
                .iter()
                .zip(&runner.matches.matches)
                .map(|(&count, slots)| {
                    (count > 0).then(|| {
                        (
                            slots[(count - 1) * 2] as usize,
                            slots[count * 2 - 1] as usize,
                        )
                    })
                })
                .collect::<Vec<_>>();
            let (index, length) = groups[0].unwrap_or_default();
            return Some(Found {
                index,
                length,
                end: runner.pos as usize,
                groups,
            });
        }
    }
    None
}

impl Runner<'_> {
    fn reset(&mut self, start: i32) {
        self.matches.counts.iter_mut().for_each(|count| *count = 0);
        self.track.len = 0;
        self.stack.len = 0;
        self.crawl.clear();
        self.pos = start;
    }

    fn end(&self) -> i32 {
        self.text.len() as i32
    }

    fn operand(&self, index: usize) -> i32 {
        self.code.codes[self.codepos + index + 1]
    }

    fn set_operator(&mut self, op: i32) {
        self.case_insensitive = op & code::CI != 0;
        self.right_to_left = op & code::RTL != 0;
        self.operator = op & !(code::RTL | code::CI);
    }

    fn advance(&mut self, count: usize) {
        self.codepos += count + 1;
        self.set_operator(self.code.codes[self.codepos]);
    }

    fn go_to(&mut self, position: i32) {
        self.codepos = position as usize;
        self.set_operator(self.code.codes[self.codepos]);
    }

    fn track_push(&mut self, values: &[i32]) {
        for &value in values {
            self.track.push(value);
        }
        self.track.push(self.codepos as i32);
    }

    fn track_push_neg(&mut self, values: &[i32]) {
        for &value in values {
            self.track.push(value);
        }
        self.track.push(-(self.codepos as i32));
    }

    fn backtrack(&mut self) {
        self.track.pop(1);
        let mut position = self.track.peek(0);
        if position < 0 {
            position = -position;
            self.set_operator(self.code.codes[position as usize] | code::BACK2);
        } else {
            self.set_operator(self.code.codes[position as usize] | code::BACK);
        }
        self.codepos = position as usize;
    }

    fn left_chars(&self) -> i32 {
        self.pos
    }

    fn right_chars(&self) -> i32 {
        self.end() - self.pos
    }

    fn bump(&self) -> i32 {
        if self.right_to_left { -1 } else { 1 }
    }

    fn forward_chars(&self) -> i32 {
        if self.right_to_left {
            self.pos
        } else {
            self.end() - self.pos
        }
    }

    fn forward_char_next(&mut self) -> u32 {
        let ch = if self.right_to_left {
            self.pos -= 1;
            self.text[self.pos as usize]
        } else {
            let ch = self.text[self.pos as usize];
            self.pos += 1;
            ch
        };
        if self.case_insensitive {
            to_lower(ch)
        } else {
            ch
        }
    }

    fn backward_next(&mut self) {
        if self.right_to_left {
            self.pos += 1;
        } else {
            self.pos -= 1;
        }
    }

    fn string_match(&mut self, string: &[u32]) -> bool {
        let count = string.len() as i32;
        let mut pos = if !self.right_to_left {
            if self.end() - self.pos < count {
                return false;
            }
            self.pos + count
        } else {
            if self.pos < count {
                return false;
            }
            self.pos
        };
        for &expected in string.iter().rev() {
            pos -= 1;
            let mut ch = self.text[pos as usize];
            if self.case_insensitive {
                ch = to_lower(ch);
            }
            if expected != ch {
                return false;
            }
        }
        if !self.right_to_left {
            pos += count;
        }
        self.pos = pos;
        true
    }

    fn ref_match(&mut self, index: i32, length: i32) -> bool {
        let mut pos = if !self.right_to_left {
            if self.end() - self.pos < length {
                return false;
            }
            self.pos + length
        } else {
            if self.pos < length {
                return false;
            }
            self.pos
        };
        let mut compare = index + length;
        for _ in 0..length {
            compare -= 1;
            pos -= 1;
            let (mut left, mut right) = (self.text[compare as usize], self.text[pos as usize]);
            if self.case_insensitive {
                left = to_lower(left);
                right = to_lower(right);
            }
            if left != right {
                return false;
            }
        }
        if !self.right_to_left {
            pos += length;
        }
        self.pos = pos;
        true
    }

    fn is_boundary(&self, index: i32) -> bool {
        (index > 0 && is_word_char(self.text[index as usize - 1]))
            != (index < self.end() && is_word_char(self.text[index as usize]))
    }

    fn capture(&mut self, cap: i32, mut start: i32, mut end: i32) {
        if end < start {
            std::mem::swap(&mut start, &mut end);
        }
        self.crawl.push(cap);
        self.matches.add(cap, start, end - start);
    }

    fn transfer_capture(&mut self, cap: i32, uncap: i32, mut start: i32, mut end: i32) {
        if end < start {
            std::mem::swap(&mut start, &mut end);
        }
        let start2 = self.matches.index(uncap);
        let end2 = start2 + self.matches.length(uncap);
        if start >= end2 {
            end = start;
            start = end2;
        } else if end <= start2 {
            start = start2;
        } else {
            end = end.min(end2);
            start = start.max(start2);
        }
        self.crawl.push(uncap);
        self.matches.balance(uncap);
        if cap != -1 {
            self.crawl.push(cap);
            self.matches.add(cap, start, end - start);
        }
    }

    fn uncapture(&mut self) {
        let cap = self.crawl.pop().expect("crawl");
        self.matches.remove(cap);
    }

    fn set(&self, index: i32) -> &super::charclass::CharSet {
        &self.code.sets[index as usize]
    }

    #[allow(clippy::too_many_lines)]
    fn execute(&mut self) {
        self.go_to(0);
        loop {
            let matched = match self.operator {
                code::STOP => return,
                code::NOTHING => false,
                code::GOTO => {
                    self.go_to(self.operand(0));
                    continue;
                }
                code::TESTREF => {
                    if !self.matches.is_matched(self.operand(0)) {
                        false
                    } else {
                        self.advance(1);
                        continue;
                    }
                }
                code::LAZYBRANCH => {
                    self.track_push(&[self.pos]);
                    self.advance(1);
                    continue;
                }
                op if op == code::LAZYBRANCH | code::BACK => {
                    self.track.pop(1);
                    self.pos = self.track.peek(0);
                    self.go_to(self.operand(0));
                    continue;
                }
                code::SETMARK => {
                    self.stack.push(self.pos);
                    self.track_push(&[]);
                    self.advance(0);
                    continue;
                }
                code::NULLMARK => {
                    self.stack.push(-1);
                    self.track_push(&[]);
                    self.advance(0);
                    continue;
                }
                op if op == code::SETMARK | code::BACK || op == code::NULLMARK | code::BACK => {
                    self.stack.pop(1);
                    false
                }
                code::GETMARK => {
                    self.stack.pop(1);
                    let mark = self.stack.peek(0);
                    self.track_push(&[mark]);
                    self.pos = mark;
                    self.advance(0);
                    continue;
                }
                op if op == code::GETMARK | code::BACK => {
                    self.track.pop(1);
                    self.stack.push(self.track.peek(0));
                    false
                }
                code::CAPTUREMARK => {
                    if self.operand(1) != -1 && !self.matches.is_matched(self.operand(1)) {
                        false
                    } else {
                        self.stack.pop(1);
                        let mark = self.stack.peek(0);
                        if self.operand(1) != -1 {
                            self.transfer_capture(self.operand(0), self.operand(1), mark, self.pos);
                        } else {
                            self.capture(self.operand(0), mark, self.pos);
                        }
                        self.track_push(&[mark]);
                        self.advance(2);
                        continue;
                    }
                }
                op if op == code::CAPTUREMARK | code::BACK => {
                    self.track.pop(1);
                    self.stack.push(self.track.peek(0));
                    self.uncapture();
                    if self.operand(0) != -1 && self.operand(1) != -1 {
                        self.uncapture();
                    }
                    false
                }
                code::BRANCHMARK => {
                    self.stack.pop(1);
                    let mark = self.stack.peek(0);
                    if self.pos != mark {
                        self.track_push(&[mark, self.pos]);
                        self.stack.push(self.pos);
                        self.go_to(self.operand(0));
                    } else {
                        self.track_push_neg(&[mark]);
                        self.advance(1);
                    }
                    continue;
                }
                op if op == code::BRANCHMARK | code::BACK => {
                    self.track.pop(2);
                    self.stack.pop(1);
                    self.pos = self.track.peek(1);
                    self.track_push_neg(&[self.track.peek(0)]);
                    self.advance(1);
                    continue;
                }
                op if op == code::BRANCHMARK | code::BACK2 => {
                    self.track.pop(1);
                    self.stack.push(self.track.peek(0));
                    false
                }
                code::LAZYBRANCHMARK => {
                    self.stack.pop(1);
                    let old_mark = self.stack.peek(0);
                    if self.pos != old_mark {
                        if old_mark != -1 {
                            self.track_push(&[old_mark, self.pos]);
                        } else {
                            self.track_push(&[self.pos, self.pos]);
                        }
                    } else {
                        self.track_push_neg(&[old_mark, 0]);
                    }
                    self.advance(1);
                    continue;
                }
                op if op == code::LAZYBRANCHMARK | code::BACK => {
                    self.track.pop(2);
                    let pos = self.track.peek(1);
                    self.track_push_neg(&[self.track.peek(0), 1]);
                    self.stack.push(pos);
                    self.pos = pos;
                    self.go_to(self.operand(0));
                    continue;
                }
                op if op == code::LAZYBRANCHMARK | code::BACK2 => {
                    self.track.pop(2);
                    let old_mark = self.track.peek(0);
                    if self.track.peek(1) != 0 {
                        self.stack.pop(1);
                    }
                    self.stack.push(old_mark);
                    false
                }
                code::SETCOUNT => {
                    self.stack.push(self.pos);
                    self.stack.push(self.operand(0));
                    self.track_push(&[]);
                    self.advance(1);
                    continue;
                }
                code::NULLCOUNT => {
                    self.stack.push(-1);
                    self.stack.push(self.operand(0));
                    self.track_push(&[]);
                    self.advance(1);
                    continue;
                }
                op if op == code::SETCOUNT | code::BACK || op == code::NULLCOUNT | code::BACK => {
                    self.stack.pop(2);
                    false
                }
                code::BRANCHCOUNT => {
                    self.stack.pop(2);
                    let mark = self.stack.peek(0);
                    let count = self.stack.peek(1);
                    let matched = self.pos - mark;
                    if count >= self.operand(1) || (matched == 0 && count >= 0) {
                        self.track_push_neg(&[mark, count]);
                        self.advance(2);
                    } else {
                        self.track_push(&[mark]);
                        self.stack.push(self.pos);
                        self.stack.push(count + 1);
                        self.go_to(self.operand(0));
                    }
                    continue;
                }
                op if op == code::BRANCHCOUNT | code::BACK => {
                    self.track.pop(1);
                    self.stack.pop(2);
                    if self.stack.peek(1) > 0 {
                        self.pos = self.stack.peek(0);
                        let count = self.stack.peek(1) - 1;
                        self.track_push_neg(&[self.track.peek(0), count]);
                        self.advance(2);
                        continue;
                    }
                    let (mark, count) = (self.track.peek(0), self.stack.peek(1) - 1);
                    self.stack.push(mark);
                    self.stack.push(count);
                    false
                }
                op if op == code::BRANCHCOUNT | code::BACK2 => {
                    self.track.pop(2);
                    let (mark, count) = (self.track.peek(0), self.track.peek(1));
                    self.stack.push(mark);
                    self.stack.push(count);
                    false
                }
                code::LAZYBRANCHCOUNT => {
                    self.stack.pop(2);
                    let mark = self.stack.peek(0);
                    let count = self.stack.peek(1);
                    if count < 0 {
                        self.track_push_neg(&[mark]);
                        self.stack.push(self.pos);
                        self.stack.push(count + 1);
                        self.go_to(self.operand(0));
                    } else {
                        self.track_push(&[mark, count, self.pos]);
                        self.advance(2);
                    }
                    continue;
                }
                op if op == code::LAZYBRANCHCOUNT | code::BACK => {
                    self.track.pop(3);
                    let mark = self.track.peek(0);
                    let textpos = self.track.peek(2);
                    if self.track.peek(1) < self.operand(1) && textpos != mark {
                        self.pos = textpos;
                        let count = self.track.peek(1) + 1;
                        self.stack.push(textpos);
                        self.stack.push(count);
                        self.track_push_neg(&[mark]);
                        self.go_to(self.operand(0));
                        continue;
                    }
                    let (mark, count) = (self.track.peek(0), self.track.peek(1));
                    self.stack.push(mark);
                    self.stack.push(count);
                    false
                }
                op if op == code::LAZYBRANCHCOUNT | code::BACK2 => {
                    self.track.pop(1);
                    self.stack.pop(2);
                    let (mark, count) = (self.track.peek(0), self.stack.peek(1) - 1);
                    self.stack.push(mark);
                    self.stack.push(count);
                    false
                }
                code::SETJUMP => {
                    self.stack.push(self.track.len as i32);
                    self.stack.push(self.crawl.len() as i32);
                    self.track_push(&[]);
                    self.advance(0);
                    continue;
                }
                op if op == code::SETJUMP | code::BACK => {
                    self.stack.pop(2);
                    false
                }
                code::BACKJUMP => {
                    self.stack.pop(2);
                    self.track.len = self.stack.peek(0) as usize;
                    while self.crawl.len() as i32 != self.stack.peek(1) {
                        self.uncapture();
                    }
                    false
                }
                code::FOREJUMP => {
                    self.stack.pop(2);
                    self.track.len = self.stack.peek(0) as usize;
                    self.track_push(&[self.stack.peek(1)]);
                    self.advance(0);
                    continue;
                }
                op if op == code::FOREJUMP | code::BACK => {
                    self.track.pop(1);
                    while self.crawl.len() as i32 != self.track.peek(0) {
                        self.uncapture();
                    }
                    false
                }
                code::BOL => {
                    if self.left_chars() > 0 && self.text[self.pos as usize - 1] != u32::from('\n')
                    {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::EOL => {
                    if self.right_chars() > 0 && self.text[self.pos as usize] != u32::from('\n') {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::BOUNDARY | code::NONBOUNDARY => {
                    if self.is_boundary(self.pos) != (self.operator == code::BOUNDARY) {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::BEGINNING => {
                    if self.left_chars() > 0 {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::START => {
                    if self.pos != self.text_start {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::END_Z => {
                    let right = self.right_chars();
                    if right > 1 || (right == 1 && self.text[self.pos as usize] != u32::from('\n'))
                    {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::END => {
                    if self.right_chars() > 0 {
                        false
                    } else {
                        self.advance(0);
                        continue;
                    }
                }
                code::ONE | code::NOTONE => {
                    let expected = self.operand(0) as u32;
                    let wanted = self.operator == code::ONE;
                    if self.forward_chars() < 1 || (self.forward_char_next() == expected) != wanted
                    {
                        false
                    } else {
                        self.advance(1);
                        continue;
                    }
                }
                code::SET => {
                    if self.forward_chars() < 1 {
                        false
                    } else {
                        let ch = self.forward_char_next();
                        if !self.set(self.operand(0)).char_in(ch) {
                            false
                        } else {
                            self.advance(1);
                            continue;
                        }
                    }
                }
                code::MULTI => {
                    let string = &self.code.strings[self.operand(0) as usize];
                    if !self.string_match(string) {
                        false
                    } else {
                        self.advance(1);
                        continue;
                    }
                }
                code::REF => {
                    let cap = self.operand(0);
                    if self.matches.is_matched(cap) {
                        let (index, length) = (self.matches.index(cap), self.matches.length(cap));
                        if !self.ref_match(index, length) {
                            false
                        } else {
                            self.advance(1);
                            continue;
                        }
                    } else {
                        false
                    }
                }
                code::ONEREP | code::NOTONEREP | code::SETREP => {
                    let count = self.operand(1);
                    if self.forward_chars() < count {
                        false
                    } else {
                        let operand = self.operand(0);
                        let mut ok = true;
                        for _ in 0..count {
                            let ch = self.forward_char_next();
                            let hit = match self.operator {
                                code::ONEREP => ch == operand as u32,
                                code::NOTONEREP => ch != operand as u32,
                                _ => self.set(operand).char_in(ch),
                            };
                            if !hit {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            self.advance(2);
                            continue;
                        }
                        false
                    }
                }
                code::ONELOOP | code::NOTONELOOP | code::SETLOOP => {
                    let count = self.operand(1).min(self.forward_chars());
                    let operand = self.operand(0);
                    let mut remaining = count;
                    while remaining > 0 {
                        let ch = self.forward_char_next();
                        let hit = match self.operator {
                            code::ONELOOP => ch == operand as u32,
                            code::NOTONELOOP => ch != operand as u32,
                            _ => self.set(operand).char_in(ch),
                        };
                        if !hit {
                            self.backward_next();
                            break;
                        }
                        remaining -= 1;
                    }
                    if count > remaining {
                        self.track_push(&[count - remaining - 1, self.pos - self.bump()]);
                    }
                    self.advance(2);
                    continue;
                }
                op if op == code::ONELOOP | code::BACK
                    || op == code::NOTONELOOP | code::BACK
                    || op == code::SETLOOP | code::BACK =>
                {
                    self.track.pop(2);
                    let remaining = self.track.peek(0);
                    let pos = self.track.peek(1);
                    self.pos = pos;
                    if remaining > 0 {
                        self.track_push(&[remaining - 1, pos - self.bump()]);
                    }
                    self.advance(2);
                    continue;
                }
                code::ONELAZY | code::NOTONELAZY | code::SETLAZY => {
                    let count = self.operand(1).min(self.forward_chars());
                    if count > 0 {
                        self.track_push(&[count - 1, self.pos]);
                    }
                    self.advance(2);
                    continue;
                }
                op if op == code::ONELAZY | code::BACK
                    || op == code::NOTONELAZY | code::BACK
                    || op == code::SETLAZY | code::BACK =>
                {
                    self.track.pop(2);
                    let pos = self.track.peek(1);
                    self.pos = pos;
                    let ch = self.forward_char_next();
                    let operand = self.operand(0);
                    let base = self.operator & !code::BACK;
                    let hit = match base {
                        code::ONELAZY => ch == operand as u32,
                        code::NOTONELAZY => ch != operand as u32,
                        _ => self.set(operand).char_in(ch),
                    };
                    if !hit {
                        false
                    } else {
                        let remaining = self.track.peek(0);
                        if remaining > 0 {
                            self.track_push(&[remaining - 1, pos + self.bump()]);
                        }
                        self.advance(2);
                        continue;
                    }
                }
                op => unreachable!("unknown regexp2 opcode {op}"),
            };
            debug_assert!(!matched);
            self.backtrack();
        }
    }
}
