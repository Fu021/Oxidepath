//! .NET-style regular expressions, ported from `github.com/dlclark/regexp2` v1.12.0.
//!
//! The reference compiles `DOMAIN-REGEX`, `PROCESS-*-REGEX`, proxy group and provider
//! filters with regexp2, whose syntax (lookbehind, balancing groups, conditionals, class
//! subtraction, inline options) and Unicode data differ from other engines. Only the
//! default .NET mode is kept, and matching reports whether any match exists.

mod charclass;
mod code;
mod parser;
mod replace;
mod runner;
mod tree;
pub(crate) mod unicode_tables;
mod writer;

use std::fmt;

pub(crate) const IGNORE_CASE: u32 = 0x0001;
const MULTILINE: u32 = 0x0002;
const EXPLICIT_CAPTURE: u32 = 0x0004;
const SINGLELINE: u32 = 0x0010;
const IGNORE_PATTERN_WHITESPACE: u32 = 0x0020;
const RIGHT_TO_LEFT: u32 = 0x0040;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Error {
    message: String,
    pattern: String,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "error parsing regexp: {} in `{}`",
            self.message, self.pattern
        )
    }
}

impl std::error::Error for Error {}

pub(crate) struct Regex {
    code: code::Code,
    pattern: String,
}

impl Regex {
    pub(crate) fn new(pattern: &str, options: u32) -> Result<Self, Error> {
        let tree = parser::parse(pattern, options)?;
        Ok(Self {
            code: writer::write(tree),
            pattern: pattern.to_owned(),
        })
    }

    pub(crate) fn is_match(&self, text: &str) -> bool {
        let text = text.chars().map(u32::from).collect::<Vec<_>>();
        runner::find(&self.code, &text, 0).is_some()
    }

    /// `Replace(input, replacement, 0, -1)`: every match, with .NET `$` substitutions.
    pub(crate) fn replace_all(&self, input: &str, replacement: &str) -> Result<String, Error> {
        replace::replace(&self.code, input, replacement)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.pattern
    }
}

impl fmt::Debug for Regex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("Regex").field(&self.pattern).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{IGNORE_CASE, Regex};

    fn matches(pattern: &str, options: u32, text: &str) -> bool {
        Regex::new(pattern, options)
            .unwrap_or_else(|error| panic!("{error}"))
            .is_match(text)
    }

    #[test]
    fn matches_dotnet_syntax() {
        for (pattern, text, expected) in [
            (r"^a.*b$", "axxb", true),
            (r"(?<=ab+)c", "abbbc", true),
            (r"(?<!a)c", "ac", false),
            (r"^(?<o>\()*[^()]*(?<-o>\))*(?(o)(?!))$", "((x))", true),
            (r"^(?<o>\()*[^()]*(?<-o>\))*(?(o)(?!))$", "((x)", false),
            (r"^(q)?(?(1)x|y)$", "qx", true),
            (r"^(q)?(?(1)x|y)$", "qy", false),
            (r"^[a-z-[b]]$", "b", false),
            (r"^[a-z-[b]]$", "c", true),
            (r"^x{,2}$", "x{,2}", true),
            (r"^[[:alpha:]]", "[", true),
            (r"^\101$", "A", true),
            (r"^(?>a+)a$", "aaa", false),
            (r"^\p{Greek}+$", "αβ", true),
            (r"^(\w+)\s\1$", "hello hello", true),
            (r"\bfoo\b", "a foo b", true),
            (r"(?i)^ÄB$", "äb", true),
            (r"^(?-i:CS)$", "cs", false),
            (r"^\d+$", "١٢", true),
            (r"^(a|ab)(c|bcd)(d*)$", "abcd", true),
            (r"^(?:(a)|b)+\1$", "aba", true),
        ] {
            assert_eq!(
                matches(pattern, IGNORE_CASE, text),
                expected,
                "{pattern} {text}"
            );
        }
        assert!(!matches(r"^(?-i:CS)$", 0, "cs"));
        assert!(matches(r"^CS$", IGNORE_CASE, "cs"));
        assert!(!matches(r"^CS$", 0, "cs"));
    }

    #[test]
    fn replaces_like_reference() {
        for (pattern, input, replacement, expected) in [
            (r"(\w+)-(\w+)", "ab-cd x-y", "$2-$1", "cd-ab y-x"),
            (r"(?<n>\d)", "a1b2", "<${n}>", "a<1>b<2>"),
            (
                r"b",
                "abc",
                "[$`|$&|$'|$_|$$|$9|${x}]",
                "a[a|b|c|abc|$|$9|${x}]c",
            ),
            (r"x*", "ab", "-", "-a-b-"),
            (r"(a)|(b)", "ab", "$+", "b"),
            (r"^(?<o>\()*[^()]*(?<-o>\))*$", "((x))", "[$1]", "[]"),
            (r"(?<o>a)(?<-o>b)?", "ab a", "[$1]", "[] [a]"),
            (r"(\d)(?<x>z)", "1z", "$2$1", "z1"),
            (r"🇺🇸\s*", "🇺🇸 US", "", "US"),
        ] {
            let regex = Regex::new(pattern, 0).unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(
                regex.replace_all(input, replacement).unwrap(),
                expected,
                "{pattern}"
            );
        }
    }

    #[test]
    fn rejects_like_reference() {
        for pattern in [
            "a++",
            "(?P<name>a)",
            r"\K",
            r"\p{IsGreekandCoptic}",
            "(",
            "[b-a]",
            "a{2,1}",
        ] {
            assert!(Regex::new(pattern, IGNORE_CASE).is_err(), "{pattern}");
        }
        assert_eq!(
            Regex::new("(", 0).unwrap_err().to_string(),
            "error parsing regexp: missing closing ) in `(`"
        );
    }
}
