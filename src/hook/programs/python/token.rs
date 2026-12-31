//! The tokens the lexer hands the parser, and the one error both raise.

/// A program CPython would not parse, or one this port declines to read: a
/// lone surrogate, a `\N{…}` escape, a non-ASCII identifier, nesting past the
/// bound. Either way the program "does not parse", which `writes` answers True.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bad;

/// One token. Positions are not kept: nothing downstream reports a line.
#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// An identifier or a keyword; the parser tells them apart.
    Name(String),
    /// A number literal: whether its value `== 0`, and whether it is imaginary.
    Num {
        zero: bool,
        imag: bool,
    },
    Str(StrTok),
    Op(&'static str),
    Newline,
    Indent,
    Dedent,
    End,
}

/// One string literal, before implicit concatenation.
#[derive(Debug, Clone, PartialEq)]
pub enum StrTok {
    /// A `str` literal, escapes decoded as Python decodes them.
    Plain(String),
    /// A `bytes` literal. Its value is never a `str` constant, so it is not kept.
    Bytes,
    /// An f-string, or a t-string when `template`.
    Fmt { template: bool, parts: Vec<FPart> },
}

/// One piece of an f-string: literal text, or a replacement field.
#[derive(Debug, Clone, PartialEq)]
pub enum FPart {
    Lit(String),
    Field(Field),
}

/// `{expr=!c:spec}`: the expression's own tokens, ending in [`Tok::End`].
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub toks: Vec<Tok>,
    /// The text before a `=` debug specifier, `=` and spaces included.
    pub debug: Option<String>,
    /// `-1`, or the code point of `s`, `r` or `a`.
    pub conversion: i32,
    pub spec: Option<Vec<FPart>>,
}

/// Python 3.14's hard keywords. `match`, `case`, `type` and `_` are soft, and
/// names everywhere the parser does not ask for them.
const KEYWORDS: [&str; 35] = [
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

#[must_use]
pub fn is_keyword(s: &str) -> bool {
    KEYWORDS.contains(&s)
}
