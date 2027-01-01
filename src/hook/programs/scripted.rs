//! Does a Perl, Ruby, JavaScript or PHP program write anything at all?
//!
//! These languages are not parsed, so the question is narrower than Python's:
//! does the program contain a write, an `open` that cannot be read as a read,
//! or something that decides at run time what it runs. This is
//! `hooks/keyless_hooks/programs/scripted.py`, where the reasoning is argued.
//!
//! Python's patterns hold lookarounds, which the `regex` crate has none of.
//! Each is rewritten as a match plus an explicit test, and every one of them
//! is only ever asked whether it matches ANYWHERE (or, for an opener, where
//! each match ends), which is what makes each rewrite exact:
//!
//! - `(?<![\w$.])WORD` is `(?:^|[^\w$.])WORD`: a match exists at a position
//!   exactly when the character before it is not one of those, or there is
//!   none. The consumed character is never part of a word match, so an opener's
//!   end is unchanged.
//! - `(?<!\$stdout)…\.write\b` tests the text before each `.write` match.
//! - `open\s*(?=\()` matches the `(` and ends one character earlier.
//! - JavaScript's computed member access tests the text after each `x[` match
//!   against the literal key the lookahead excluded.

use std::sync::LazyLock;

use regex::Regex;

use super::scripted_open::{call_args, open_reads};
use crate::hook::shell::program_source::Language;
use crate::hook::shell::text::{from, sub};

/// Python's `\s` on a `str`.
const S: &str = r"[\s\x1C-\x1F]";

type Pattern = LazyLock<Option<Regex>>;

fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(&pattern.replace(r"\s", S)).ok()
}

/// `_W`, rewritten as a consumed non-word character or the start.
const W: &str = r"(?:^|[^\w$.])";

static PERL_WRITES: Pattern = LazyLock::new(|| {
    compile(&format!(
        r"{W}(?:sysopen|rename|unlink|truncate|link|symlink|chmod|chown|utime|rmdir|copy|move|cp|mv|rmtree|remove_tree|write_file|append_file)\b|\$\^I|->\s*(?:spew\w*|append\w*|remove|move|copy)\b"
    ))
});
static RUBY_WRITES: Pattern = LazyLock::new(|| {
    compile(
        r"\b(?:File|IO)\.(?:write|binwrite|rename|delete|unlink|truncate|symlink|link|chmod|lchmod|chown|lchown|utime|mkfifo)\b|\bFileUtils\b|\bDir\.(?:rmdir|delete|unlink)\b|\.(?:binwrite|delete|unlink|rename|truncate|make_symlink|make_link|chmod|chown|utime)\b",
    )
});
/// Ruby's last alternative, `.write` not on a standard stream; see
/// [`ruby_stream_write`].
static RUBY_WRITE: Pattern = LazyLock::new(|| compile(r"\.write\b"));
static JS_WRITES: Pattern = LazyLock::new(|| {
    compile(
        r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|rename|renameSync|copyFile|copyFileSync|cp|cpSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|truncate|truncateSync|ftruncate|ftruncateSync|symlink|symlinkSync|link|linkSync|chmod|chmodSync|lchmod|lchmodSync|chown|chownSync|lchown|lchownSync|utimes|utimesSync|lutimes|lutimesSync|futimes|futimesSync)\s*\(|\bDeno\.(?:writeTextFile|writeTextFileSync|writeFile|writeFileSync|remove|removeSync|rename|renameSync|copyFile|copyFileSync|truncate|truncateSync|symlink|symlinkSync|link|linkSync|chmod|chmodSync|chown|chownSync|create|createSync|open|openSync|utime|utimeSync)\b|\bBun\.write\b",
    )
});
static PHP_WRITES: Pattern = LazyLock::new(|| {
    compile(
        r"\b(?:file_put_contents|rename|unlink|copy|touch|chmod|chown|chgrp|symlink|link|rmdir|ftruncate|tempnam|move_uploaded_file)\s*\(|\bSplFileObject\b",
    )
});

static PERL_AMBIGUOUS: Pattern = LazyLock::new(|| {
    compile(&format!(
        r#"{W}(?:system|exec|qx|eval|do|syscall|fork|pipe)\b|`|\brequire\s*[$"']|&\s*[${{]|->\s*\$|\*\{{"#
    ))
});
static RUBY_AMBIGUOUS: Pattern = LazyLock::new(|| {
    compile(
        r#"\b(?:system|exec|spawn|eval|instance_eval|class_eval|module_eval|send|public_send|__send__|method|define_method|syscall|fork|load|binding|const_get|Open3|Kernel|ObjectSpace)\b|\bIO\.popen\b|`|%x|\brequire\s*\(?\s*[^'"\s(]"#,
    )
});
static JS_AMBIGUOUS: Pattern = LazyLock::new(|| {
    compile(
        r#"\b(?:child_process|execSync|execFileSync|exec|execFile|spawn|spawnSync|fork|eval|Function|vm|dlopen|binding|Reflect|globalThis|Proxy|WebAssembly)\b|\bimport\s*\(|\brequire\s*\(\s*[^'"\s)]|\bDeno\.(?:run|Command)\b|\bBun\.(?:spawn|spawnSync|\$)"#,
    )
});
/// JavaScript's computed member access, before its lookahead.
static JS_MEMBER: Pattern = LazyLock::new(|| compile(r"[\w$)\]]\s*\["));
/// What the lookahead excluded: one plain literal key and the closing `]`.
static JS_LITERAL_KEY: Pattern =
    LazyLock::new(|| compile(r#"^\s*(?:\d+|'[^'\\]*'|"[^"\\]*")\s*\]"#));
static PHP_AMBIGUOUS: Pattern = LazyLock::new(|| {
    compile(
        r"\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec|eval|assert|create_function|call_user_func|call_user_func_array|include|require|include_once|require_once|ReflectionFunction)\b|`|\$\w+\s*\(",
    )
});

static PERL_OPEN: Pattern = LazyLock::new(|| compile(&format!(r"{W}open\b")));
static RUBY_OPEN: Pattern =
    LazyLock::new(|| compile(r"\b(?:File\.open|File\.new|IO\.open|IO\.new|open)\b"));
static JS_OPEN: Pattern = LazyLock::new(|| compile(r"\bopen(?:Sync)?\s*\("));
static PHP_OPEN: Pattern = LazyLock::new(|| compile(r"\bfopen\s*\("));

fn found(p: &'static Pattern, text: &str) -> bool {
    p.as_ref().is_some_and(|re| re.is_match(text))
}

/// `(?<!\$stdout)(?<!\$stderr)(?<!STDOUT)(?<!STDERR)\.write\b`.
fn ruby_stream_write(text: &str) -> bool {
    let Some(re) = RUBY_WRITE.as_ref() else {
        return false;
    };
    re.find_iter(text).any(|m| {
        let before = sub(text, 0, m.start());
        !["$stdout", "$stderr", "STDOUT", "STDERR"]
            .iter()
            .any(|s| before.ends_with(s))
    })
}

/// `[\w$)\]]\s*\[(?!\s*(?:\d+|'[^'\\]*'|"[^"\\]*")\s*\])`.
fn js_computed_member(text: &str) -> bool {
    let (Some(member), Some(key)) = (JS_MEMBER.as_ref(), JS_LITERAL_KEY.as_ref()) else {
        return false;
    };
    member
        .find_iter(text)
        .any(|m| !key.is_match(from(text, m.end())))
}

fn ambiguous(language: Language, text: &str) -> bool {
    match language {
        Language::Perl => found(&PERL_AMBIGUOUS, text),
        Language::Ruby => found(&RUBY_AMBIGUOUS, text),
        Language::Js => found(&JS_AMBIGUOUS, text) || js_computed_member(text),
        _ => found(&PHP_AMBIGUOUS, text),
    }
}

fn writer(language: Language, text: &str) -> bool {
    match language {
        Language::Perl => found(&PERL_WRITES, text),
        Language::Ruby => found(&RUBY_WRITES, text) || ruby_stream_write(text),
        Language::Js => found(&JS_WRITES, text),
        _ => found(&PHP_WRITES, text),
    }
}

/// Where each `open` of the language ends, as Python's `m.end()`.
fn opener_ends(language: Language, text: &str) -> Vec<usize> {
    let (pattern, lookahead) = match language {
        Language::Perl => (&PERL_OPEN, false),
        Language::Ruby => (&RUBY_OPEN, false),
        Language::Js => (&JS_OPEN, true),
        _ => (&PHP_OPEN, true),
    };
    let Some(re) = pattern.as_ref() else {
        return Vec::new();
    };
    re.find_iter(text)
        .map(|m| if lookahead { m.end() - 1 } else { m.end() })
        .collect()
}

/// `writes`: true when the program contains a write, an `open` this cannot
/// read as a read, or anything that decides at run time what it runs.
#[must_use]
pub fn writes(language: Language, text: &str) -> bool {
    if !matches!(
        language,
        Language::Perl | Language::Ruby | Language::Js | Language::Php
    ) {
        return true;
    }
    if ambiguous(language, text) || writer(language, text) {
        return true;
    }
    opener_ends(language, text)
        .into_iter()
        .any(|end| !open_reads(language, &call_args(text, end)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
#[path = "scripted_tests.rs"]
mod tests;
