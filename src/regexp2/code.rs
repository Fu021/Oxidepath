//! Opcodes, ported from regexp2 `syntax/code.go`.

pub(super) const ONEREP: i32 = 0;
pub(super) const NOTONEREP: i32 = 1;
pub(super) const SETREP: i32 = 2;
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
pub(super) const LAZYBRANCH: i32 = 23;
pub(super) const BRANCHMARK: i32 = 24;
pub(super) const LAZYBRANCHMARK: i32 = 25;
pub(super) const NULLCOUNT: i32 = 26;
pub(super) const SETCOUNT: i32 = 27;
pub(super) const BRANCHCOUNT: i32 = 28;
pub(super) const LAZYBRANCHCOUNT: i32 = 29;
pub(super) const NULLMARK: i32 = 30;
pub(super) const SETMARK: i32 = 31;
pub(super) const CAPTUREMARK: i32 = 32;
pub(super) const GETMARK: i32 = 33;
pub(super) const SETJUMP: i32 = 34;
pub(super) const BACKJUMP: i32 = 35;
pub(super) const FOREJUMP: i32 = 36;
pub(super) const TESTREF: i32 = 37;
pub(super) const GOTO: i32 = 38;
pub(super) const STOP: i32 = 40;

pub(super) const RTL: i32 = 64;
pub(super) const BACK: i32 = 128;
pub(super) const BACK2: i32 = 256;
pub(super) const CI: i32 = 512;

use std::collections::HashMap;

use super::charclass::CharSet;

pub(super) struct Code {
    pub(super) codes: Vec<i32>,
    pub(super) strings: Vec<Vec<u32>>,
    pub(super) sets: Vec<CharSet>,
    pub(super) capsize: usize,
    /// Capture number to slot when the numbers are sparse.
    pub(super) caps: Option<HashMap<i32, i32>>,
    /// Group name, including the numbers of unnamed groups, to capture number.
    pub(super) capnames: HashMap<String, i32>,
}
