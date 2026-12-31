//! KL-WRITE's messages, byte for byte with `literal_write.py`'s. Each names
//! the file, the shapes, the fields and the lines, never a value.

use super::literal::CHECK;

const RUN_LINE: &str = "    keyless run -s <NAME> -- <the command that reads this file>";

/// `_named(target)`.
fn named(target: &str) -> &str {
    if target.is_empty() {
        "the file being written"
    } else {
        target
    }
}

fn joined_or_unknown(items: &[String]) -> String {
    if items.is_empty() {
        "unknown".to_owned()
    } else {
        items.join("; ")
    }
}

pub fn rewrite_message(
    target: &str,
    count: usize,
    shapes: &[String],
    fields: &[String],
    sites: &[String],
    guess_sites: &[String],
) -> String {
    let tail = if guess_sites.is_empty() {
        String::new()
    } else {
        format!(
            "\n\nAlso reported and NOT changed: {} value(s) matched only because \
             the field NAME reads like a credential. That rule cannot tell a \
             literal from an identifier, so those bytes were left exactly as you \
             wrote them — at {}. If one of them IS a credential, it is on disk \
             now.\n",
            guess_sites.len(),
            guess_sites.join("; ")
        )
    };
    let file = named(target);
    format!(
        "[{CHECK}] This write was CHANGED before it reached disk: {count} credential-shaped \
         literal(s) were replaced with `${{NAME}}` references. You did not ask for \
         that substitution — read it before you build on it.\n\n\
         \x20 file      {file}\n\
         \x20 shapes    {shapes}\n\
         \x20 fields    {fields}\n\
         \x20 at        {at}\n\n\
         {file} now holds `${{NAME}}` where those values were. To make it work, supply \
         the value at run time instead of storing it:\n\
         {RUN_LINE}\n\n\
         If a match was NOT a credential — a variable NAME, a fixture, a test \
         vector, a public identifier — then the substitution is wrong and the file \
         on disk is now wrong. Re-write it with that value spelled so it is not \
         credential-shaped, or add its path to `allowed` in \
         ~/.config/keyless/hooks.json, which stops the substitution for that file.\
         {tail}",
        shapes = shapes.join(", "),
        fields = fields.join(", "),
        at = joined_or_unknown(sites),
    )
}

pub fn unsound_message(target: &str, fields: &[String]) -> String {
    format!(
        "[{CHECK}] Refused. A credential-shaped literal is in this write, and the \
         substitution that would remove it does not preserve the file's line \
         structure — so applying it would edit text this check did not match.\n\n\
         \x20 file      {file}\n\
         \x20 fields    {fields}\n\n\
         Nothing was written and nothing was changed. This check may rewrite a \
         VALUE; it may never reshape a file, and it refuses rather than guessing \
         which of the two it is about to do.\n\n\
         This is a defect in the scanner, not in your write. What to do now:\n\n\
         \x20 * if the value IS a credential, supply it at run time instead:\n\
         {RUN_LINE}\n\
         \x20 * if it is not, spell it so it is not credential-shaped, or add this \
         path to `allowed` in ~/.config/keyless/hooks.json.\n\n\
         Either way the scanner should be reported: this message means a pattern \
         matched across a line boundary, which `fingerprint._one_line` exists to \
         prevent.",
        file = named(target),
        fields = fields.join(", "),
    )
}

pub fn deny_message(target: &str, count: usize, shapes: &[String]) -> String {
    format!(
        "[{CHECK}] {count} credential-shaped literal(s) are being written into {file}, and that \
         file's reader does not expand `${{NAME}}`. Shape(s) matched: {shapes}. Refused.\n\n\
         This is refused rather than rewritten because both alternatives are \
         wrong here. Letting it through puts the credential on disk. Substituting \
         `${{NAME}}` puts a reference nothing resolves into a file that has to \
         parse — you would get a broken file and be told it was repaired.\n\n\
         Refusing does not un-print it: the value is already in this transcript. \
         What it still prevents is the value reaching disk, the repository, and \
         everything that reads the file. If the credential is real, treat it as \
         exposed and rotate it.\n\n\
         What to do instead:\n\n\
         \x20 * read it at run time from the environment, and supply it with\n\
         {RUN_LINE}\n\
         \x20 * or put the value in a file whose reader DOES expand a reference — a \
         `.env`, a shell script, a compose or CI file — where this pack \
         substitutes it for you and the write proceeds.\n\n\
         `keyless items` lists what it can bind. If this value is not a \
         credential — a fixture, a decoy, a public identifier — spell it so it is \
         not credential-shaped, or add this path to `allowed` in \
         ~/.config/keyless/hooks.json (or `.keyless-hooks.json` in the project), \
         which downgrades this refusal to a note. An operator can disable the \
         pack for a session with KEYLESS_HOOKS_DISABLE=1 in the settings file's \
         `env` block.",
        file = named(target),
        shapes = shapes.join(", "),
    )
}

pub fn warn_message(target: &str, count: usize, sites: &[String]) -> String {
    format!(
        "[{CHECK}] {count} value(s) in this write sit behind a field NAME that reads like a \
         credential. The write proceeded UNCHANGED — nothing was substituted and \
         nothing was refused.\n\n\
         \x20 file      {file}\n\
         \x20 at        {at}\n\n\
         This is a question rather than a verdict, and the reason is the EVIDENCE \
         rather than the file type. The match came from the name on the left of \
         the assignment, which you chose, so it says nothing about the value on \
         the right: `X_TOKEN=\"<a public URL>\"` and `X_TOKEN=\"<a real token>\"` \
         are the same three tokens in the same order.\n\n\
         Substituting on that evidence is how this check once wrote \
         `X_TOKEN=\"${{X_TOKEN}}\"` over a public URL in a shell script — the name \
         it inserts is the assignment's OWN key, so the line came to read its own \
         unset variable and the script died on every invocation while still \
         parsing cleanly. It will not do that again, in any file type.\n\n\
         If the value IS a credential, it is now on disk and in this transcript: \
         remove it from the file, read it at run time instead, and rotate it. \
         Supply it with\n\
         {RUN_LINE}\n\n\
         If it is a URL, a variable name, a fixture or a public identifier, \
         nothing needs doing.",
        file = named(target),
        at = joined_or_unknown(sites),
    )
}

pub fn allowed_message(target: &str, shapes: &[String], allowed: &str) -> String {
    format!(
        "[{CHECK}] A credential-shaped literal is being written into {file}. Shape(s) \
         matched: {shapes}. This would be refused, and is not: the path matches \
         `{allowed}` in the `allowed` list, which marks it as a place examples live.\n\n\
         The write proceeded unchanged. If this value is real rather than an \
         example, the allow list is wrong for this file — remove the value, and \
         rotate it.",
        file = named(target),
        shapes = shapes.join(", "),
    )
}
