//! Syntax tree and its reductions, ported from regexp2 `syntax/tree.go`.

use std::collections::VecDeque;

use super::{IGNORE_CASE, RIGHT_TO_LEFT, charclass::CharSet, code};

pub(super) const ONELOOP: i32 = 3;
pub(super) const NOTONELOOP: i32 = 4;
pub(super) const SETLOOP: i32 = 5;
pub(super) const ONELAZY: i32 = 6;
pub(super) const NOTONELAZY: i32 = 7;
pub(super) const SETLAZY: i32 = 8;
pub(super) const ONE: i32 = 9;
pub(super) const NOTONE: i32 = 10;
pub(super) const SET: i32 = 11;
pub(super) const MULTI: i32 = 12;
pub(super) const REF: i32 = 13;
pub(super) const BOL: i32 = 14;
pub(super) const EOL: i32 = 15;
pub(super) const BOUNDARY: i32 = 16;
pub(super) const NONBOUNDARY: i32 = 17;
pub(super) const BEGINNING: i32 = 18;
pub(super) const START: i32 = 19;
pub(super) const END_Z: i32 = 20;
pub(super) const END: i32 = 21;
pub(super) const NOTHING: i32 = 22;
pub(super) const EMPTY: i32 = 23;
pub(super) const ALTERNATE: i32 = 24;
pub(super) const CONCATENATE: i32 = 25;
pub(super) const LOOP: i32 = 26;
pub(super) const LAZYLOOP: i32 = 27;
pub(super) const CAPTURE: i32 = 28;
pub(super) const GROUP: i32 = 29;
pub(super) const REQUIRE: i32 = 30;
pub(super) const PREVENT: i32 = 31;
pub(super) const GREEDY: i32 = 32;
pub(super) const TESTREF: i32 = 33;
pub(super) const TESTGROUP: i32 = 34;

pub(super) const INFINITE: i32 = i32::MAX;

#[derive(Clone, Debug)]
pub(super) struct Node {
    pub(super) t: i32,
    pub(super) children: Vec<Node>,
    pub(super) str: Vec<u32>,
    pub(super) set: Option<CharSet>,
    pub(super) ch: u32,
    pub(super) m: i32,
    pub(super) n: i32,
    pub(super) options: u32,
}

impl Node {
    pub(super) fn new(t: i32, options: u32) -> Self {
        Self {
            t,
            children: Vec::new(),
            str: Vec::new(),
            set: None,
            ch: 0,
            m: 0,
            n: 0,
            options,
        }
    }

    pub(super) fn with_ch(t: i32, options: u32, ch: u32) -> Self {
        Self {
            ch,
            ..Self::new(t, options)
        }
    }

    pub(super) fn with_str(t: i32, options: u32, str: Vec<u32>) -> Self {
        Self {
            str,
            ..Self::new(t, options)
        }
    }

    pub(super) fn with_set(t: i32, options: u32, set: CharSet) -> Self {
        Self {
            set: Some(set),
            ..Self::new(t, options)
        }
    }

    pub(super) fn with_m(t: i32, options: u32, m: i32) -> Self {
        Self {
            m,
            ..Self::new(t, options)
        }
    }

    pub(super) fn with_mn(t: i32, options: u32, m: i32, n: i32) -> Self {
        Self {
            m,
            n,
            ..Self::new(t, options)
        }
    }

    pub(super) fn add_child(&mut self, child: Node) {
        self.children.push(child.reduce());
    }

    fn make_rep(&mut self, op: i32, min: i32, max: i32) {
        self.t += op - ONE;
        self.m = min;
        self.n = max;
    }

    fn reduce(self) -> Node {
        match self.t {
            ALTERNATE => self.reduce_alternation(),
            CONCATENATE => self.reduce_concatenation(),
            LOOP | LAZYLOOP => self.reduce_rep(),
            GROUP => self.reduce_group(),
            SET | SETLOOP => self.reduce_set(),
            _ => self,
        }
    }

    fn reduce_alternation(mut self) -> Node {
        if self.children.is_empty() {
            return Node::new(NOTHING, self.options);
        }
        let mut queue: VecDeque<Node> = std::mem::take(&mut self.children).into();
        let mut out: Vec<Node> = Vec::new();
        let mut was_last_set = false;
        let mut last_cannot_merge = false;
        let mut options_last = 0;
        while let Some(at) = queue.pop_front() {
            match at.t {
                ALTERNATE => {
                    for child in at.children.into_iter().rev() {
                        queue.push_front(child);
                    }
                }
                SET | ONE => {
                    let options_at = at.options & (RIGHT_TO_LEFT | IGNORE_CASE);
                    let starts_run = if at.t == SET {
                        let mergeable = at.set.as_ref().is_some_and(CharSet::is_mergeable);
                        if !was_last_set
                            || options_last != options_at
                            || last_cannot_merge
                            || !mergeable
                        {
                            last_cannot_merge = !mergeable;
                            true
                        } else {
                            false
                        }
                    } else if !was_last_set || options_last != options_at || last_cannot_merge {
                        last_cannot_merge = false;
                        true
                    } else {
                        false
                    };
                    if starts_run {
                        was_last_set = true;
                        options_last = options_at;
                        out.push(at);
                        continue;
                    }
                    let previous = out.last_mut().expect("a mergeable node precedes");
                    let mut class = if previous.t == ONE {
                        let mut class = CharSet::default();
                        class.add_char(previous.ch);
                        class
                    } else {
                        previous.set.take().unwrap_or_default()
                    };
                    if at.t == ONE {
                        class.add_char(at.ch);
                    } else if let Some(set) = &at.set {
                        class.add_set(set);
                    }
                    previous.t = SET;
                    previous.set = Some(class);
                }
                NOTHING => {}
                _ => {
                    was_last_set = false;
                    last_cannot_merge = false;
                    out.push(at);
                }
            }
        }
        self.children = out;
        self.strip_enation(NOTHING)
    }

    fn reduce_concatenation(mut self) -> Node {
        if self.children.is_empty() {
            return Node::new(EMPTY, self.options);
        }
        let mut queue: VecDeque<Node> = std::mem::take(&mut self.children).into();
        let mut out: Vec<Node> = Vec::new();
        let mut was_last_string = false;
        let mut options_last = 0;
        while let Some(at) = queue.pop_front() {
            if at.t == CONCATENATE && (at.options & RIGHT_TO_LEFT) == (self.options & RIGHT_TO_LEFT)
            {
                for child in at.children.into_iter().rev() {
                    queue.push_front(child);
                }
            } else if at.t == MULTI || at.t == ONE {
                let options_at = at.options & (RIGHT_TO_LEFT | IGNORE_CASE);
                if !was_last_string || options_last != options_at {
                    was_last_string = true;
                    options_last = options_at;
                    out.push(at);
                    continue;
                }
                let previous = out.last_mut().expect("a string node precedes");
                if previous.t == ONE {
                    previous.t = MULTI;
                    previous.str = vec![previous.ch];
                }
                if options_at & RIGHT_TO_LEFT == 0 {
                    if at.t == ONE {
                        previous.str.push(at.ch);
                    } else {
                        previous.str.extend_from_slice(&at.str);
                    }
                } else if at.t == ONE {
                    previous.str.insert(0, at.ch);
                } else {
                    let mut merged = at.str;
                    merged.extend_from_slice(&previous.str);
                    previous.str = merged;
                }
            } else if at.t != EMPTY {
                was_last_string = false;
                out.push(at);
            }
        }
        self.children = out;
        self.strip_enation(EMPTY)
    }

    fn reduce_rep(self) -> Node {
        let t = self.t;
        let min = i64::from(self.m);
        let max = i64::from(self.n);
        let options = self.options;
        let mut u = self;
        while let Some(child) = u.children.first() {
            if child.t != t
                && !((ONELOOP..=SETLOOP).contains(&child.t) && t == LOOP
                    || (ONELAZY..=SETLAZY).contains(&child.t) && t == LAZYLOOP)
            {
                break;
            }
            if u.m == 0 && child.m > 1 || i64::from(child.n) < i64::from(child.m) * 2 {
                break;
            }
            u = u.children.swap_remove(0);
            let limit = i64::from(i32::MAX) - 1;
            if u.m > 0 {
                u.m = if limit / i64::from(u.m) < min {
                    i32::MAX
                } else {
                    (i64::from(u.m) * min) as i32
                };
            }
            if u.n > 0 {
                u.n = if limit / i64::from(u.n) < max {
                    i32::MAX
                } else {
                    (i64::from(u.n) * max) as i32
                };
            }
        }
        if min == i64::from(i32::MAX) {
            return Node::new(NOTHING, options);
        }
        u
    }

    fn strip_enation(mut self, empty: i32) -> Node {
        match self.children.len() {
            0 => Node::new(empty, self.options),
            1 => self.children.pop().expect("one child"),
            _ => self,
        }
    }

    fn reduce_group(self) -> Node {
        let mut u = self;
        while u.t == GROUP {
            u = u.children.swap_remove(0);
        }
        u
    }

    fn reduce_set(mut self) -> Node {
        match &self.set {
            None => self.t = NOTHING,
            Some(set) if set.is_singleton() => {
                self.ch = set.singleton_char();
                self.set = None;
                self.t += ONE - SET;
            }
            Some(set) if set.is_singleton_inverse() => {
                self.ch = set.singleton_char();
                self.set = None;
                self.t += NOTONE - SET;
            }
            Some(_) => {}
        }
        self
    }

    pub(super) fn reverse_left(mut self) -> Node {
        if self.options & RIGHT_TO_LEFT != 0 && self.t == CONCATENATE && !self.children.is_empty() {
            self.children.reverse();
        }
        self
    }

    pub(super) fn make_quantifier(mut self, lazy: bool, min: i32, max: i32) -> Node {
        if min == 0 && max == 0 {
            return Node::new(EMPTY, self.options);
        }
        if min == 1 && max == 1 {
            return self;
        }
        match self.t {
            ONE | NOTONE | SET => {
                self.make_rep(if lazy { code::ONELAZY } else { code::ONELOOP }, min, max);
                self
            }
            _ => {
                let mut result =
                    Node::with_mn(if lazy { LAZYLOOP } else { LOOP }, self.options, min, max);
                result.add_child(self);
                result
            }
        }
    }
}
