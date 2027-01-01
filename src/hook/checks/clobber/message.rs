//! KL-CLOBBER's refusals, byte for byte with `clobber.py`'s. Each names the
//! path and the pattern it matched, never its content.

use super::CHECK;
use crate::hook::secretpaths::ALLOW_LIST_REMEDY;

const SAFE_LINK: &str = "To hand a worktree the main checkout's file, link where nothing exists yet, \
and join the `cd` with `&&` so a failed `cd` stops the link instead of \
running it where the call started:\n\
\x20   cd <worktree> && ln -s <main checkout>/<file> <file>\n\
A link created where nothing exists is never refused.";

/// `_PERSON`: whose decision this is, and the allow-list entry that lifts it.
fn person() -> String {
    format!(
        "Replacing or deleting a credential file loses values that may exist nowhere \
         else, so it is the decision of the person running this session, made at a \
         terminal. If this path holds no real secret — a fixture, a template — \
         add it to {ALLOW_LIST_REMEDY}, and this refusal stops for it."
    )
}

pub(super) fn replace_message(verb: &str, path: &str, pattern: &str) -> String {
    format!(
        "[{CHECK}] `{verb} -f` would replace {path}, which matched the protected pattern \
         `{pattern}` and is a real file, not a link. Its content would be gone, and nothing \
         keeps a copy. Refused.\n\n{SAFE_LINK}\n\n{person}",
        person = person()
    )
}

pub(super) fn remove_message(verb: &str, path: &str, pattern: &str) -> String {
    format!(
        "[{CHECK}] `{verb}` would destroy {path}, which matched the protected pattern \
         `{pattern}` and is a real file, not a link. Its content would be gone, and nothing \
         keeps a copy. Refused.\n\n{person}",
        person = person()
    )
}

pub(super) fn self_message(path: &str) -> String {
    format!(
        "[{CHECK}] This link would point at its own path, {path}. A link that resolves to \
         itself reads as nothing, and with `-f` it first destroys the file that is there, and \
         nothing keeps a copy: that is how a real credential file was lost. Refused.\n\n\
         {SAFE_LINK}"
    )
}
