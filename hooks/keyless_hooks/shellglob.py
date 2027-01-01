"""Whether the SHELL pathname-expands a word, and which programs glob on their own.

A shell expands only the glob metacharacters `*`, `?` and `[` that stand outside
every quote and are not backslash-escaped. `'.*'`, `".*"` and `\\.\\*` reach the
program as the two characters `.*`, whatever the directory holds. That is how a
PromQL matcher `'{path=~"(?i).*webhook.*"}'` reaches a query script intact — and
expanding that word against the cwd, as KL-FILE did, matched `.npmrc` and refused
a read the shell never performs.

The quoted glob is still a glob to a program that expands its OWN arguments.
`find . -name '.e*' -exec cat {} +` prints `.env`, and the quotes are there
precisely so the shell leaves the pattern for `find`. Those programs are the
closed side of this rule and are listed below; for them a quoted glob keeps its
expansion.

debt: `SELF_GLOBBING` is a fixed list. A program missing from it that globs its
      own argument AND prints the matches is read as receiving a literal string,
      so a quoted glob that does not ALSO match a protected pattern as text
      (`'.e*'` against `.env`) is not expanded for it. The literal match is
      unaffected, so `'.env'` and `'*.env'` are refused for every program.
      Ceiling: a self-globbing reader outside this list, handed a quoted glob
      that only filesystem expansion connects to a credential file.
      Upgrade trigger: a transcript scan finds credential content printed by such
      a call, or a program on this list is found to be missing.
"""

__all__ = ["SELF_GLOBBING", "LOCAL_SHELLS", "STRING_WRAPPERS", "REMOTE_FS", "shell_globs",
           "keeps_glob", "runs_local_shell_code", "local_shell_payloads",
           "may_hand_a_string"]

import re

from .dollar_quotes import quoted_text, shell_value
from .shellview import (code_words, head_of, rest_after_head, statements, tokens,
                        unquote, words, wrapper_command_strings)
from .wrappers import GRAMMAR, STRING

# Programs that interpret glob metacharacters in their own arguments — a path
# filter, a pathspec, an include rule — and can emit the content of what matched.
SELF_GLOBBING = frozenset([
    "find", "fd", "fdfind", "git", "rsync", "tar", "bsdtar", "zip", "unzip",
    "7z", "scp", "rg", "ag", "ack", "grep", "egrep", "fgrep",
    "rclone", "aws", "gsutil", "gcloud", "jj", "hg",
])


# Shells that run their code argument HERE, in this working directory. Their
# `-c` payload is shell source that a SECOND shell parses, so a glob the outer
# shell protected with quotes may be expanded by the inner one: `bash -c 'cat
# .e*'` prints `.env`. `eval` re-reads its arguments the same way. The payload is
# therefore scanned as a command of its own, with its own quoting — see
# `local_shell_payloads`. `ssh`, `docker` and `kubectl` also run shell code, on a
# filesystem this cwd says nothing about, so they are not here.
LOCAL_SHELLS = frozenset(["bash", "sh", "zsh", "dash", "ksh", "mksh", "fish",
                          "csh", "tcsh", "eval"])

# Wrappers that hand a local shell a command STRING: `su -c`, `script -c`,
# `flock -c`, `env -S`, and `watch` and `parallel`, which join their words and
# run them through `sh -c`. The string is shell code run here, exactly as a
# `bash -c` payload is, so it is one of `local_shell_payloads`' texts.
STRING_WRAPPERS = frozenset(
    name for name, g in GRAMMAR.items()
    if g.args_are_string or STRING in g.short.values() or STRING in g.long.values())


def may_hand_a_string(text):
    """A cheap test that only ever skips: can `text` hand a shell a string?"""
    return any(name in text for name in LOCAL_SHELLS | STRING_WRAPPERS)


# Heads that run their argument somewhere this cwd does not describe. A glob in
# one of their arguments IS expanded by this shell, so the expansion is real —
# and what it produces is a NAME sent to another filesystem, not a file opened
# here. `ssh host ls .n*` lists the remote directory and `kubectl exec pod -- ls
# .n*` lists the container's; matching that expansion against this directory's
# `.npmrc` refuses a call that reads nothing, on either machine.
#
# The complement of `LOCAL_SHELLS` within the interpreter list, by the same
# argument that keeps these three off it. It is the WITHHOLDING set, so a head
# missing from it is merely expanded as the shell expands it — the direction that
# fails toward blocking.
#
# debt: `docker` is listed whole, so `docker run -v .e*:/x img` — a LOCAL file
#       mounted into the container — has its expansion withheld too. That path
#       is not refused today in its literal spelling either (`docker run -v
#       .env:/x img` is silent), so the ceiling is the pre-existing one and not
#       a new gap.
#       Upgrade trigger: `docker` gains a literal refusal for a mount operand.
REMOTE_FS = frozenset(["ssh", "docker", "kubectl"])


def runs_local_shell_code(head, toks):
    """True when `head` is a local shell handed inline CODE, so its quoted words
    are globbed by that shell. `eval` always is; the others only with a `-c`
    (alone or bundled — `-lc`, `-ec`). Without one, a shell's quoted argument is
    a script's `argv`: `bash pq.sh '.*'` hands the script two characters."""
    if head not in LOCAL_SHELLS:
        return False
    if head == "eval":
        return True
    for tok in toks:
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            return True
    return False


_GLOB_OR_QUOTE = re.compile(
    r"""[*?\[]|\\.?|'[^']*'?|"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)""", re.S)


def shell_globs(tok):
    """True when the shell would pathname-expand this word.

    `$'…'` is ANSI-C quoting and expands nothing. Inside double quotes a
    backslash escapes; inside single quotes nothing does. Unterminated quoting is
    read as quoted to the end, which is what the shell would wait for.
    """
    # Every candidate path of a word asks this of the whole word, and the word
    # can be a program of many kilobytes, so quoted spans are skipped by search.
    pos = 0
    while True:
        m = _GLOB_OR_QUOTE.search(tok or "", pos)
        if not m:
            return False
        if m.group(0) in ("*", "?", "["):
            return True
        pos = m.end()


def keeps_glob(word, heads):
    """True when a candidate carved out of `word` may be filesystem-expanded.

    `heads` are every program name the statement runs the word through — the
    statement's own head and any program it delegates to — because `find …
    -exec cat` is judged by `cat` while `find` is what expands the pattern.

    An EMPTY word means the caller could not recover the token, and that answers
    True: an unknown is not evidence the shell would leave it alone.
    """
    if not word:
        return True
    if shell_globs(word):
        return True
    return any(h in SELF_GLOBBING for h in heads if h)


def local_shell_payloads(cmd, depth=2):
    """The code a LOCAL shell is handed, as command text to be scanned on its own.

    A wrapper's command string (`STRING_WRAPPERS`: `script -c '<code>'`, `watch
    '<code>'`) contributes `<code>`, as `interpreter_payloads` reads it.
    `bash -c '<code>'` contributes `<code>` — every wholly quoted word, which is
    how the payload is spelled. `eval <words>` contributes its words with one
    level of quoting removed, which is what `eval` itself does before it runs
    them: `eval 'cat .e*'` runs `cat .e*`. Nested shells are followed to `depth`.
    """
    out = []
    if not cmd or depth <= 0:
        return out
    for stmt in statements(cmd):
        for scripted in wrapper_command_strings(stmt):
            if scripted.strip():
                out.append(scripted)
                out.extend(local_shell_payloads(scripted, depth - 1))
        head = head_of(stmt)
        if not runs_local_shell_code(head, tokens(stmt)):
            continue
        if head == "eval":
            rest = rest_after_head(stmt)
            spans = words(rest)
            inner = " ".join(quoted_text(rest[a:b]) or unquote(rest[a:b]) for a, b in spans)
            # `eval 'e''nv'` runs `env`: the words joined as the shell joins them.
            joined = " ".join(shell_value(rest[a:b]) or rest[a:b] for a, b in spans)
            found = [t for t in dict.fromkeys((inner, joined)) if t.strip()]
        else:
            found = code_words(stmt, words(stmt))
        for inner in found:
            out.append(inner)
            out.extend(local_shell_payloads(inner, depth - 1))
    return out
