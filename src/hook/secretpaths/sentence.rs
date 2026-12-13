//! The sentence a refusal prints about how a candidate matched.

use super::{Origin, Protection};
use crate::hook::pyos;

/// `candidate.strip().strip("'\"")`.
fn cleaned(candidate: &str) -> &str {
    pyos::strip_chars(pyos::strip(candidate), "'\"")
}

/// One sentence saying how `candidate` reached `protection.pattern`.
#[must_use]
pub fn match_sentence(protection: &Protection, candidate: &str) -> String {
    let cand = cleaned(candidate);
    let Protection {
        pattern,
        path,
        origin,
        via,
    } = protection;
    let via = via.as_deref().unwrap_or("None");
    if origin.expanded() {
        let tail = if *origin == Origin::GlobSymlink {
            format!("a match of that expansion resolves to `{path}`")
        } else {
            format!("that expansion matched `{path}`")
        };
        return format!(
            "`{cand}` did NOT match `{pattern}` literally. It was expanded as a glob — \
             `{via}` — and {tail}."
        );
    }
    match origin {
        Origin::Home => format!(
            "`{cand}` matched `{pattern}` literally, once its leading home directory \
             was expanded: it names `{path}`."
        ),
        Origin::Cwd => format!(
            "`{cand}` matched `{pattern}` literally, as `{path}` — resolved against the \
             working directory `{via}`."
        ),
        Origin::Symlink => format!(
            "`{cand}` matched `{pattern}` literally, through a symlink: `{via}` resolves \
             to `{path}`."
        ),
        _ => format!("`{cand}` matched `{pattern}` literally, as written."),
    }
}
