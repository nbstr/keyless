//! The text a literal printer, `echo` or `printf`, prints: the program a shell
//! fed from it runs.

use crate::hook::shell::raw_words;
use crate::hook::shell::unquote;

const PRINTERS: &[&str] = &["echo", "printf"];

/// `_expands`: the shell substitutes something into this word.
fn expands(tok: &str) -> bool {
    if tok.len() >= 2 && tok.starts_with('\'') && tok.ends_with('\'') {
        return false;
    }
    tok.contains(['$', '`'])
}

/// `_unquoted`.
fn unquoted(tok: &str) -> String {
    let wholly = tok.chars().count() >= 2
        && tok.chars().next().is_some_and(|c| c == '\'' || c == '"')
        && tok.chars().next() == tok.chars().next_back();
    if wholly {
        let mut chars = tok.chars();
        chars.next();
        chars.next_back();
        return chars.as_str().to_owned();
    }
    unquote(tok).replace('\\', "")
}

/// `_printf`: `printf FMT ARGS…` for `%s` and `%%`, the format reused while
/// arguments remain, as printf does.
fn printf(fmt: &str, args: &[String]) -> String {
    let slots = fmt.matches("%s").count();
    if slots == 0 || args.is_empty() {
        return fmt.replace("%%", "%").replace("%s", "");
    }
    let mut out = String::new();
    for chunk in args.chunks(slots) {
        let mut piece = fmt.replace("%%", "\0");
        for k in 0..slots {
            let value = chunk.get(k).map_or("", String::as_str);
            piece = piece.replacen("%s", value, 1);
        }
        out.push_str(&piece.replace('\0', "%"));
    }
    out
}

/// `_literal_programs`: the texts `echo`/`printf` prints, or `None` when the
/// statement is not one or its arguments expand. Two readings when escapes are
/// present, `\n` as a newline and as written, since `echo` differs by shell.
pub(super) fn literal_programs(stmt: &str, head: &str) -> Option<Vec<String>> {
    if !PRINTERS.contains(&head) {
        return None;
    }
    let raw = raw_words(stmt);
    let args = match raw.iter().position(|w| *w == head) {
        Some(at) => raw.get(at + 1..).unwrap_or_default(),
        None => raw.get(1..).unwrap_or_default(),
    };
    if args.iter().any(|t| expands(t)) {
        return None;
    }
    let mut toks: Vec<String> = args.iter().map(|t| unquoted(t)).collect();
    let text = if head == "echo" {
        let flags = toks
            .iter()
            .take_while(|t| matches!(t.as_str(), "-n" | "-e" | "-E" | "-ne" | "-en"))
            .count();
        toks.drain(..flags);
        toks.join(" ")
    } else {
        let (fmt, rest) = toks.split_first()?;
        printf(fmt, rest)
    };
    let escaped = text.replace("\\n", "\n").replace("\\t", "\t");
    let mut readings = vec![text.clone()];
    if escaped != text {
        readings.push(escaped);
    }
    Some(readings)
}
