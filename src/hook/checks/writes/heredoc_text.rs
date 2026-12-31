//! KL-HEREDOC's messages, byte for byte with `heredoc_write.py`'s. Each names
//! the destination and the shapes matched, never a value.

use super::heredoc::CHECK;

pub fn deny_message(target: &str, shapes: &[&str]) -> String {
    format!(
        "[{CHECK}] A credential-shaped literal is being written into {target} through a \
         here-document. Shape(s) matched: {shapes}. Refused.\n\n\
         Refusing does not un-print it: the value is already in this transcript, \
         and no hook can remove it from one. What it still prevents is the value \
         reaching disk, the repository, and everything that reads that file. If \
         the credential is real, treat it as exposed and rotate it.\n\n\
         The answer here is NOT to pass the value in another way — it is that the \
         file should not hold the literal at all:\n\n\
         \x20 * write the file with a REFERENCE where the secret was, and supply the \
         value when the file is read:\n\n\
         \x20       keyless run -s <NAME> -- <the command that reads this file>\n\n\
         \x20 * if you want that reference written for you, use the `Write` tool \
         instead of a here-document. This pack substitutes the literal there and \
         lets the write through; it cannot do that to a command, because a \
         command runs the moment it is rewritten and `${{NAME}}` inside an \
         unquoted here-document expands to an EMPTY value before it reaches \
         the file.\n\n\
         `keyless items` names what it can resolve. If this value is not a \
         credential — a fixture, a decoy, a public identifier — spell it so it is \
         not credential-shaped, or add this path to `allowed` in \
         ~/.config/keyless/hooks.json (or `.keyless-hooks.json` in the project), \
         which downgrades this refusal to a note. An operator can disable the \
         pack for a session with KEYLESS_HOOKS_DISABLE=1 in the settings file's \
         `env` block.",
        shapes = shapes.join(", ")
    )
}

pub fn opaque_message(target: &str, shapes: &[&str]) -> String {
    format!(
        "[{CHECK}] A credential-shaped value is being written into {target} through a \
         here-document. Shape(s) matched: {shapes}. The command was NOT refused.\n\n\
         That match came from the value's NAME rather than from its own shape, \
         and that rule cannot tell a literal from an identifier that merely looks \
         opaque — so this is a question rather than a verdict. If it IS a \
         credential it is now on disk and in this transcript: remove it from the \
         file, read it at run time instead, and rotate it.",
        shapes = shapes.join(", ")
    )
}

pub fn stdin_message(shapes: &[&str]) -> String {
    format!(
        "[{CHECK}] A here-document carrying a credential-shaped literal is being fed \
         to a command's standard input. Shape(s) matched: {shapes}. Nothing was \
         refused: the body is not being redirected into a file, so it is a \
         program, a query or a manifest rather than a file's content, and the \
         destination is not something a hook can name.\n\n\
         It is still a leak. The value is in this transcript, in that process's \
         input, and in whatever the process does with it. Supply it from the \
         environment instead:\n\n\
         \x20   keyless run -s <NAME> -- sh -c '<the command you were going to run>'\n\n\
         Keep the body inside `sh -c` and SINGLE-QUOTE it: only the inner shell \
         expands from the environment.\n\n\
         Inside it, let the command READ the variable rather than receive it: \
         `curl --variable %NAME --expand-header 'Authorization: Bearer {{{{NAME}}}}'`, \
         libpq's PG* variables, or `printf '%s' \"$NAME\" | cmd --password-stdin`. \
         `cmd \"$NAME\"` puts the value in that process's argv, which `ps` shows \
         to every process on the machine.",
        shapes = shapes.join(", ")
    )
}

pub fn allowed_message(target: &str, shapes: &[&str], allowed: &str) -> String {
    format!(
        "[{CHECK}] A credential-shaped literal is being written into {target} through a \
         here-document. Shape(s) matched: {shapes}. This would be refused, and is not: \
         the path matches `{allowed}` in the `allowed` list, which marks it as a place \
         examples live.\n\n\
         If this value is real rather than an example, the allow list is wrong \
         for this file — remove the value, and rotate it.",
        shapes = shapes.join(", ")
    )
}
