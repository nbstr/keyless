"""An option's value that is a PATTERN or a MESSAGE, and never a path.

The operand walk carves candidates out of every word, which is right for a
program nobody has read. For four programs the grammar says more:

    grep --regexp=RE  -e RE           a pattern. grep opens no file it names
    grep --exclude=GLOB               files grep is told NOT to read
    git log --grep=RE --author=RE     a filter on commits
    git commit -m TEXT, gh … --title  prose

A pattern or an exclusion loses only its filesystem EXPANSION: `--exclude='.*'`
matched `.npmrc` in the working directory and was refused as a read of it. Its
literal match stays, so `--regexp=.npmrc` is refused — the asymmetry
`checks/file_read` argues for the positional pattern, for the same reason: a
word mis-read as a pattern then costs a refusal and never a credential.

A message loses both, because the whole of it is printed text to the program
that takes it and no program here opens a file it names. A `$( … )` inside one
still runs, and is judged as the command it is.

An unquoted glob is the shell's before it is anybody's. Standing alone after its
option — `--regexp .*rc` — it expands to every match, the first becomes the
pattern and the rest are FILES, so it keeps its expansion. Glued to the option
the shell matches the whole word `--regexp=.*rc`, which names no file.
"""

from .shellglob import shell_globs
from .shellview import rest_after_head, strip_heredocs, tokens, words

__all__ = ["PATTERN", "MESSAGE", "option_value_roles"]

PATTERN = "pattern"
MESSAGE = "message"

# (long options, the short option letters that take such a value, the other
# short letters that take a value — which end a cluster)
_GREP = (frozenset(["--regexp", "--exclude", "--exclude-dir"]), "e", "fmABCdD")
_RG = (frozenset(["--regexp"]), "e", "fgmABCEtTjMr")
_GIT_FILTER = (frozenset(["--grep", "--author", "--committer", "--grep-reflog"]),
               "GS", "nLO")
_GIT_MESSAGE = (frozenset(["--message"]), "m", "FCctS")
_GH_MESSAGE = (frozenset(["--title", "--body", "--notes", "--subject", "--comment",
                          "--description"]), "tb", "FRBHaflmprq")

_GREPS = frozenset(["grep", "egrep", "fgrep"])
_MESSAGE_SUBCOMMANDS = frozenset(["commit", "tag", "merge", "notes", "stash"])

# ripgrep's `-g '!GLOB'` excludes; without the `!` it selects files to read.
_RG_GLOB = frozenset(["-g", "--glob", "--iglob"])


def _table(stmt, head):
    if head in _GREPS:
        return _GREP, PATTERN
    if head == "rg":
        return _RG, PATTERN
    if head == "gh":
        return _GH_MESSAGE, MESSAGE
    if head == "git":
        sub = _git_subcommand(stmt)
        if sub == "grep":
            return _GREP, PATTERN
        if sub in _MESSAGE_SUBCOMMANDS:
            return _GIT_MESSAGE, MESSAGE
        return _GIT_FILTER, PATTERN
    return None, None


# git's own options that take the next word, ahead of the subcommand.
_GIT_VALUED = frozenset(["-C", "-c", "--git-dir", "--work-tree", "--namespace"])


def _git_subcommand(stmt):
    skip = False
    for tok in tokens(rest_after_head(stmt)):
        if skip:
            skip = False
        elif tok.startswith("-"):
            skip = tok in _GIT_VALUED
        else:
            return tok
    return ""


def option_value_roles(stmt, head):
    """{word offset: PATTERN or MESSAGE} for each word of `stmt` that is, or
    carries, such a value. Offsets are `file_operands_spanned`'s."""
    if head not in _GREPS and head not in ("rg", "gh", "git"):
        return {}
    (longs, shorts, others), role = _table(stmt, head)
    body = strip_heredocs(stmt)
    out = {}
    pending = False
    glob_pending = False
    for a, b in words(body):
        tok = body[a:b]
        if pending or glob_pending:
            if not shell_globs(tok) and (pending or _excludes(tok)):
                out[a] = role
            pending = glob_pending = False
            continue
        if tok == "--":
            break
        name, eq, value = tok.partition("=")
        if head == "rg" and name in _RG_GLOB:
            if not eq:
                glob_pending = True
            elif _excludes(value):
                out[a] = role
            continue
        if tok.startswith("--"):
            if name in longs:
                if eq:
                    out[a] = role
                else:
                    pending = True
            continue
        if tok.startswith("-"):
            for k, letter in enumerate(tok[1:], 2):
                if letter in shorts:
                    if k == len(tok):
                        pending = True
                    else:
                        out[a] = role
                    break
                if letter in others or not letter.isalpha():
                    break
    return out


def _excludes(value):
    return value.lstrip("'\"").startswith("!")
