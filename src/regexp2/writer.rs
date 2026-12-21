//! Code generation, ported from regexp2 `syntax/writer.go`. The first-character and
//! Boyer-Moore prefixes are search optimizations and are not generated; the runner tries
//! every start position instead, which finds the same matches.

use std::collections::HashMap;

use super::{
    IGNORE_CASE, RIGHT_TO_LEFT,
    code::{self, Code},
    parser::Tree,
    tree::{self, Node},
};

const BEFORE_CHILD: i32 = 64;
const AFTER_CHILD: i32 = 128;

struct Writer {
    emitted: Vec<i32>,
    stack: Vec<usize>,
    strings: Vec<Vec<u32>>,
    sets: Vec<super::charclass::CharSet>,
    caps: Option<HashMap<i32, i32>>,
}

pub(super) fn write(tree: Tree) -> Code {
    let (capsize, caps) = match &tree.capnumlist {
        Some(list) if tree.captop as usize != list.len() => (
            list.len(),
            Some(
                list.iter()
                    .enumerate()
                    .map(|(index, &capture)| (capture, index as i32))
                    .collect(),
            ),
        ),
        _ => (tree.captop as usize, None),
    };
    let mut writer = Writer {
        emitted: Vec::new(),
        stack: Vec::new(),
        strings: Vec::new(),
        sets: Vec::new(),
        caps,
    };
    writer.emit1(code::LAZYBRANCH, 0);
    writer.emit_node(&tree.root);
    let end = writer.emitted.len();
    writer.patch_jump(0, end);
    writer.emit(code::STOP);
    Code {
        codes: writer.emitted,
        strings: writer.strings,
        sets: writer.sets,
        capsize,
        caps: writer.caps,
        capnames: tree.capnames,
    }
}

impl Writer {
    fn emit_node(&mut self, node: &Node) {
        if node.children.is_empty() {
            self.emit_fragment(node.t, node, 0);
            return;
        }
        for (index, child) in node.children.iter().enumerate() {
            self.emit_fragment(node.t | BEFORE_CHILD, node, index);
            self.emit_node(child);
            self.emit_fragment(node.t | AFTER_CHILD, node, index);
        }
    }

    fn emit_fragment(&mut self, nodetype: i32, node: &Node, index: usize) {
        let mut bits = 0;
        if nodetype <= tree::REF {
            if node.options & RIGHT_TO_LEFT != 0 {
                bits |= code::RTL;
            }
            if node.options & IGNORE_CASE != 0 {
                bits |= code::CI;
            }
        }
        let last = node.children.len().saturating_sub(1);
        match nodetype {
            t if t == tree::ALTERNATE | BEFORE_CHILD && index < last => {
                self.stack.push(self.emitted.len());
                self.emit1(code::LAZYBRANCH, 0);
            }
            t if t == tree::ALTERNATE | AFTER_CHILD => {
                if index < last {
                    let branch = self.stack.pop().expect("branch");
                    self.stack.push(self.emitted.len());
                    self.emit1(code::GOTO, 0);
                    self.patch_here(branch);
                } else {
                    for _ in 0..index {
                        let jump = self.stack.pop().expect("jump");
                        self.patch_here(jump);
                    }
                }
            }
            t if t == tree::TESTREF | BEFORE_CHILD && index == 0 => {
                self.emit(code::SETJUMP);
                self.stack.push(self.emitted.len());
                self.emit1(code::LAZYBRANCH, 0);
                let capture = self.map_capnum(node.m);
                self.emit1(code::TESTREF, capture);
                self.emit(code::FOREJUMP);
            }
            t if t == tree::TESTREF | AFTER_CHILD => {
                if index == 0 {
                    let branch = self.stack.pop().expect("branch");
                    self.stack.push(self.emitted.len());
                    self.emit1(code::GOTO, 0);
                    self.patch_here(branch);
                    self.emit(code::FOREJUMP);
                    if node.children.len() <= 1 {
                        let jump = self.stack.pop().expect("jump");
                        self.patch_here(jump);
                    }
                } else if index == 1 {
                    let jump = self.stack.pop().expect("jump");
                    self.patch_here(jump);
                }
            }
            t if t == tree::TESTGROUP | BEFORE_CHILD && index == 0 => {
                self.emit(code::SETJUMP);
                self.emit(code::SETMARK);
                self.stack.push(self.emitted.len());
                self.emit1(code::LAZYBRANCH, 0);
            }
            t if t == tree::TESTGROUP | AFTER_CHILD => {
                if index == 0 {
                    self.emit(code::GETMARK);
                    self.emit(code::FOREJUMP);
                } else if index == 1 {
                    let branch = self.stack.pop().expect("branch");
                    self.stack.push(self.emitted.len());
                    self.emit1(code::GOTO, 0);
                    self.patch_here(branch);
                    self.emit(code::GETMARK);
                    self.emit(code::FOREJUMP);
                    if node.children.len() <= 2 {
                        let jump = self.stack.pop().expect("jump");
                        self.patch_here(jump);
                    }
                } else if index == 2 {
                    let jump = self.stack.pop().expect("jump");
                    self.patch_here(jump);
                }
            }
            t if t == tree::LOOP | BEFORE_CHILD || t == tree::LAZYLOOP | BEFORE_CHILD => {
                if node.n < tree::INFINITE || node.m > 1 {
                    if node.m == 0 {
                        self.emit1(code::NULLCOUNT, 0);
                    } else {
                        self.emit1(code::SETCOUNT, 1 - node.m);
                    }
                } else if node.m == 0 {
                    self.emit(code::NULLMARK);
                } else {
                    self.emit(code::SETMARK);
                }
                if node.m == 0 {
                    self.stack.push(self.emitted.len());
                    self.emit1(code::GOTO, 0);
                }
                self.stack.push(self.emitted.len());
            }
            t if t == tree::LOOP | AFTER_CHILD || t == tree::LAZYLOOP | AFTER_CHILD => {
                let start_jump = self.emitted.len();
                let lazy = nodetype - (tree::LOOP | AFTER_CHILD);
                let target = self.stack.pop().expect("loop") as i32;
                if node.n < tree::INFINITE || node.m > 1 {
                    let limit = if node.n == tree::INFINITE {
                        tree::INFINITE
                    } else {
                        node.n - node.m
                    };
                    self.emit2(code::BRANCHCOUNT + lazy, target, limit);
                } else {
                    self.emit1(code::BRANCHMARK + lazy, target);
                }
                if node.m == 0 {
                    let jump = self.stack.pop().expect("jump");
                    self.patch_jump(jump, start_jump);
                }
            }
            t if t == tree::CAPTURE | BEFORE_CHILD => self.emit(code::SETMARK),
            t if t == tree::CAPTURE | AFTER_CHILD => {
                let capture = self.map_capnum(node.m);
                let uncapture = self.map_capnum(node.n);
                self.emit2(code::CAPTUREMARK, capture, uncapture);
            }
            t if t == tree::REQUIRE | BEFORE_CHILD => {
                self.emit(code::SETJUMP);
                self.emit(code::SETMARK);
            }
            t if t == tree::REQUIRE | AFTER_CHILD => {
                self.emit(code::GETMARK);
                self.emit(code::FOREJUMP);
            }
            t if t == tree::PREVENT | BEFORE_CHILD => {
                self.emit(code::SETJUMP);
                self.stack.push(self.emitted.len());
                self.emit1(code::LAZYBRANCH, 0);
            }
            t if t == tree::PREVENT | AFTER_CHILD => {
                self.emit(code::BACKJUMP);
                let jump = self.stack.pop().expect("jump");
                self.patch_here(jump);
                self.emit(code::FOREJUMP);
            }
            t if t == tree::GREEDY | BEFORE_CHILD => self.emit(code::SETJUMP),
            t if t == tree::GREEDY | AFTER_CHILD => self.emit(code::FOREJUMP),
            tree::ONE | tree::NOTONE => self.emit1(node.t | bits, node.ch as i32),
            tree::NOTONELOOP | tree::NOTONELAZY | tree::ONELOOP | tree::ONELAZY => {
                if node.m > 0 {
                    let rep = if node.t == tree::ONELOOP || node.t == tree::ONELAZY {
                        code::ONEREP
                    } else {
                        code::NOTONEREP
                    };
                    self.emit2(rep | bits, node.ch as i32, node.m);
                }
                if node.n > node.m {
                    let count = if node.n == tree::INFINITE {
                        tree::INFINITE
                    } else {
                        node.n - node.m
                    };
                    self.emit2(node.t | bits, node.ch as i32, count);
                }
            }
            tree::SETLOOP | tree::SETLAZY => {
                if node.m > 0 {
                    let set = self.set_code(node);
                    self.emit2(code::SETREP | bits, set, node.m);
                }
                if node.n > node.m {
                    let count = if node.n == tree::INFINITE {
                        tree::INFINITE
                    } else {
                        node.n - node.m
                    };
                    let set = self.set_code(node);
                    self.emit2(node.t | bits, set, count);
                }
            }
            tree::MULTI => {
                let index = self.strings.len() as i32;
                self.strings.push(node.str.clone());
                self.emit1(node.t | bits, index);
            }
            tree::SET => {
                let set = self.set_code(node);
                self.emit1(node.t | bits, set);
            }
            tree::REF => {
                let capture = self.map_capnum(node.m);
                self.emit1(node.t | bits, capture);
            }
            tree::NOTHING
            | tree::BOL
            | tree::EOL
            | tree::BOUNDARY
            | tree::NONBOUNDARY
            | tree::BEGINNING
            | tree::START
            | tree::END_Z
            | tree::END => self.emit(node.t),
            // Concatenation, empty and plain groups emit nothing.
            _ => {}
        }
    }

    fn set_code(&mut self, node: &Node) -> i32 {
        let index = self.sets.len() as i32;
        self.sets.push(node.set.clone().unwrap_or_default());
        index
    }

    fn map_capnum(&self, capnum: i32) -> i32 {
        if capnum == -1 {
            return -1;
        }
        match &self.caps {
            Some(caps) => caps.get(&capnum).copied().unwrap_or(0),
            None => capnum,
        }
    }

    fn patch_jump(&mut self, offset: usize, destination: usize) {
        self.emitted[offset + 1] = destination as i32;
    }

    fn patch_here(&mut self, offset: usize) {
        let here = self.emitted.len();
        self.patch_jump(offset, here);
    }

    fn emit(&mut self, op: i32) {
        self.emitted.push(op);
    }

    fn emit1(&mut self, op: i32, operand: i32) {
        self.emitted.extend([op, operand]);
    }

    fn emit2(&mut self, op: i32, first: i32, second: i32) {
        self.emitted.extend([op, first, second]);
    }
}
