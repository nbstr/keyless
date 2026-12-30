//! The tables and patterns [`super::argv_exec`] reads a script with, as the
//! Python pack's `argv_exec` spells them, each lookbehind removed for the
//! caller to test by hand.

use std::sync::LazyLock;

use regex::Regex;

use super::patterns::{Pattern, SPACE};

/// Short options whose value is attached or next and is not code.
pub(super) const VALUED: &[(&str, &str)] = &[
    ("perl", "MmIxCF"),
    ("ruby", "rICEFKW"),
    ("python", "WXm"),
    ("python2", "WXm"),
    ("python3", "WXm"),
    ("node", "r"),
    ("php", "dcfz"),
];
pub(super) const LONG_CODE: &[&str] = &["--eval", "--print"];

/// The language each head's script is written in.
pub(super) const LANGUAGE: &[(&str, Lang)] = &[
    ("python", Lang::Python),
    ("python2", Lang::Python),
    ("python3", Lang::Python),
    ("perl", Lang::Perl),
    ("ruby", Lang::Ruby),
    ("node", Lang::Js),
    ("bun", Lang::Js),
    ("php", Lang::Php),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lang {
    Python,
    Perl,
    Ruby,
    Js,
    Php,
}

impl Lang {
    /// What the first argument is called: `argv[0]` names the script in
    /// Python, Node and PHP, and is the first argument in Perl and Ruby.
    pub(super) fn first(self) -> usize {
        match self {
            Lang::Perl | Lang::Ruby => 0,
            Lang::Python | Lang::Js | Lang::Php => 1,
        }
    }

    /// The characters a lookbehind refuses before a process call's name.
    pub(super) fn call_refuses(self) -> &'static str {
        match self {
            Lang::Perl => "$@%&>-",
            Lang::Ruby => "$@:",
            Lang::Js => "$",
            Lang::Python => "",
            Lang::Php => "$>:",
        }
    }
}

/// A script that skips more of its arguments than this is not one this idiom
/// has.
pub(super) const MAX_SKIP: usize = 8;
/// How far before an alias's `=` its targets are looked for, in characters.
pub(super) const TARGETS: usize = 200;

pub(super) const GAP: &str = "{0,200}";
pub(super) const ARGV_N: &str = r"ARGV\s*(?:\[\s*(\d+))?";

pub(super) static SPACES: Pattern = LazyLock::new(|| Regex::new(&format!("[{SPACE}]+")).ok());
pub(super) static PERL_SHIFT: Pattern = LazyLock::new(|| Regex::new(r"shift\b").ok());
pub(super) static PERL_SHIFT_ARRAY: Pattern =
    LazyLock::new(|| Regex::new(&format!(r"^[{SPACE}]*\(?[{SPACE}]*@")).ok());
pub(super) static RUBY_SKIP: Pattern = LazyLock::new(|| Regex::new(r"\bARGV\s*\.\s*shift\b").ok());
pub(super) static JS_SKIP: Pattern =
    LazyLock::new(|| Regex::new(r"\bprocess\s*\.\s*argv\s*\.\s*shift\b").ok());
pub(super) static PY_SKIP: Pattern = LazyLock::new(|| {
    Regex::new(r"\bargv\s*\.\s*pop\s*\(\s*[01]\s*\)|\bdel\s+(?:sys\.)?argv\b").ok()
});
pub(super) static PHP_SKIP: Pattern =
    LazyLock::new(|| Regex::new(r"\barray_shift\s*\(\s*\$argv\b").ok());
pub(super) static PY_ARGV: Pattern = LazyLock::new(|| Regex::new(r"\b(?:sys\s*\.\s*)?argv\b").ok());
pub(super) static JS_ARGV: Pattern = LazyLock::new(|| Regex::new(r"\bprocess\s*\.\s*argv\b").ok());
pub(super) static PERL_CALL: Pattern = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?:exec|system)\b\s*\(?\s*(?:\{{[^{{}}]{GAP}\}}\s*)?(?:"|join\b[^,;]{GAP},\s*)?(?:@ARGV\b\s*(?:\[\s*(\d+)\s*\.\.)?|\$ARGV\s*\[\s*(\d+))|open\b[^;|]{GAP}\|[^;@]{GAP},\s*@ARGV\b()()"#
    ))
    .ok()
});
pub(super) static RUBY_CALL: Pattern = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?:exec|system|spawn|popen\w*|capture\w*)\b\s*\(?\s*\[?\s*\*?{ARGV_N}"
    ))
    .ok()
});
pub(super) static JS_CALL: Pattern = LazyLock::new(|| {
    Regex::new(
        r"(?:spawn(?:Sync)?|exec(?:File)?(?:Sync)?|Command)\s*\(\s*(?:\[\s*)?(?:\.\.\.)?ARGV(?:\s*\[\s*(\d+)|\s*\.\s*slice\s*\(\s*(\d+))?",
    )
    .ok()
});
pub(super) static PY_CALL: Pattern = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?:exec[lv]p?e?|spawn[lv]p?e?|spawn|posix_spawnp?|run|call|check_call|check_output|Popen|system|popen|getoutput|getstatusoutput|create_subprocess_(?:exec|shell))\s*\(\s*(?:os\s*\.\s*P_\w+\s*,\s*)?(?:args\s*=\s*)?(?:\*|list\s*\(\s*|(?:['"] ['"]|shlex)\s*\.\s*join\s*\(\s*)?{ARGV_N}\s*:?\s*\]?\s*(?:\[\s*(\d+))?"#
    ))
    .ok()
});
pub(super) static PHP_CALL: Pattern = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?:exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:(?:implode|join)\s*\([^,()]{GAP},\s*)?(?:array_slice\s*\(\s*\$argv\s*,\s*(\d+)|\$argv\s*\[\s*(\d+))"
    ))
    .ok()
});
pub(super) static ALIASED: Pattern =
    LazyLock::new(|| Regex::new(r"=\s*@?ARGV\b(?:\s*\.\s*slice\s*\(\s*(\d+)|\s*\[\s*(\d+))?").ok());
pub(super) static WORD_CHAR: Pattern = LazyLock::new(|| Regex::new(r"^\w$").ok());
