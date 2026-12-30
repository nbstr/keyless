//! The idioms a script uses to name its OWN directory, made literal.
//!
//! Inside a script read from a known path they are static, and leaving them
//! unresolved made `cd "$(dirname "${BASH_SOURCE[0]}")/.."; source
//! scripts/lib.sh` unreadable: keyless's own `verify.sh` never saw the `pass()`
//! its library defines, and read its calls as the `pass` vault verb.

use std::sync::LazyLock;

use regex::{NoExpand, Regex};

use crate::hook::pyos;
use crate::hook::shell::patterns::SPACE;

/// `$(dirname "$0")` and its siblings, and `${0%/*}`.
static SCRIPT_DIR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"\$\([{SPACE}]*dirname[{SPACE}]+(?:--[{SPACE}]+)?"?\$(?:0|\{{0\}}|\{{BASH_SOURCE(?:\[0\])?\}}|BASH_SOURCE)"?[{SPACE}]*\)|\$\{{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}}"#
    ))
    .ok()
});

/// `$(cd "DIR" && pwd)`, whose output is `DIR` once `DIR` is literal.
static CD_PWD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"\$\([{SPACE}]*cd[{SPACE}]+"?([^"$`()]+?)"?[{SPACE}]*(?:&&|;)[{SPACE}]*pwd(?:[{SPACE}]+-P)?[{SPACE}]*\)"#
    ))
    .ok()
});

/// Both patterns, for the test that holds them compilable.
#[cfg(test)]
pub(super) fn all() -> [(&'static str, &'static LazyLock<Option<Regex>>); 2] {
    [("SCRIPT_DIR", &SCRIPT_DIR), ("CD_PWD", &CD_PWD)]
}

/// `_script_dir`: `text` with its own-directory idioms replaced by the literal
/// directory of `origin`, the path it was read from.
///
/// Each pattern is built only for a text holding a word every match of it
/// needs, so a script that uses neither idiom pays for neither.
pub(super) fn script_dir(text: &str, origin: Option<&str>) -> String {
    let Some(origin) = origin.filter(|o| !o.is_empty()) else {
        return text.to_owned();
    };
    if !text.contains('$') {
        return text.to_owned();
    }
    let here = pyos::dirname(origin);
    let mut out = text.to_owned();
    if (out.contains("dirname") || out.contains("%/*}"))
        && let Some(re) = SCRIPT_DIR.as_ref()
    {
        out = re.replace_all(&out, NoExpand(&here)).into_owned();
    }
    if out.contains("pwd")
        && let Some(re) = CD_PWD.as_ref()
    {
        out = re.replace_all(&out, "${1}").into_owned();
    }
    out
}
