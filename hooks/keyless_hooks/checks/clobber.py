"""KL-CLOBBER — a shell command does not destroy a credential file.

KL-FILE refuses a command that would READ a credential file, and KL-DEST a write
tool that would copy one. Neither asks what a command does to the file itself,
and `ln`, `rm`, `unlink` and `shred` sit on KL-FILE's non-reader list because
none of them reads a byte. Each can still destroy one.

Measured: a lane ran `git worktree add …; …; ln -sf <main checkout>/<env file>
<env file>`. The worktree add failed, `;` carried on in the main checkout, and
`ln -sf` replaced the REAL file with a symlink to itself. Thirty-one worktrees
linked to it, no backup existed, and every value added since the last
editor-history copy was lost (nbstr/keyless#164).

So this refuses, in a Bash call:

* **a forced link onto a credential file** — `ln -f`/`ln -sf` whose destination
  is an existing protected REGULAR file. A link onto a symlink replaces the
  symlink and leaves the file it pointed at alone, so it passes;
* **a removal of one** — `rm`, `unlink` or `shred` naming an existing protected
  regular file (`shred` through a symlink too, since it overwrites what the link
  points at; `rm` of a symlink removes only the link);
* **a link that points at its own path**, whatever it is called and whatever
  the flags: it never makes sense, and with `-f` it is exactly the incident.

Creating a link where nothing exists passes: that is how a worktree is handed
the main checkout's file. `cp` and `mv` onto a credential file are refused
already by KL-FILE, because neither is a non-reader.

A `cd` is followed, and so is its failure. After `cd X && …` the rest runs in X
or not at all; after `cd X; …` it runs in X, or, when the `cd` fails, where the
call started — which is how the incident happened. Both are checked.

Out of reach, stated: a recursive `rm -r` of a directory that holds a credential
file, `find -delete`, `git clean -x`, and a destroying command inside a script
file the call runs.
"""

import glob
import os

from ..executed import command_texts
from ..ln_operands import ln_args, ln_pairs, points_at_itself
from ..secretpaths import is_protected, resolve
from ..shellview import head_of, rest_after_head, statement_spans, stripped, unquote, words

CHECK = "KL-CLOBBER"

_REMOVERS = frozenset(["rm", "unlink", "shred"])

def run(payload, cfg):
    if payload.event != "PreToolUse" or payload.tool != "Bash":
        return None
    cmd = payload.command
    if not cmd or not cmd.strip():
        return None
    start = payload.cwd if payload.cwd and os.path.isabs(payload.cwd) else os.getcwd()
    for text in command_texts(cmd, cfg.interpreters):
        found = _judge_text(text, start, cfg)
        if found:
            return found
    return None


def _judge_text(text, start, cfg):
    view = stripped(text)
    spans = statement_spans(text)
    cwds = [start]
    for idx, (a, b) in enumerate(spans):
        stmt = text[a:b]
        head = head_of(stmt)
        if head in ("cd", "pushd"):
            cwds = _after_cd(stmt, cwds, _joined_by_and(view, spans, idx))
            continue
        if head == "ln":
            found = _judge_ln(stmt, cwds, cfg)
        elif head in _REMOVERS:
            found = _judge_removal(stmt, head, cwds, cfg)
        else:
            continue
        if found:
            return found
    return None


def _joined_by_and(view, spans, idx):
    """True when the statement at `idx` is followed by `&&`, so the next one
    runs only if it succeeded."""
    if idx + 1 >= len(spans):
        return False
    return "&&" in view[spans[idx][1]:spans[idx + 1][0]]


def _after_cd(stmt, cwds, and_joined):
    args = _positionals(rest_after_head(stmt))
    if not args:
        targets = [os.path.expanduser("~")]
    elif args[0] == "-":
        return cwds
    else:
        targets = [t for t in (resolve(args[0], cwd) for cwd in cwds) if t]
    if not targets:
        return cwds
    if and_joined:
        return _unique(targets)
    # `cd X; next` runs `next` where the call already was when X is missing.
    return _unique(targets + cwds)


def _unique(items):
    out = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _words(rest):
    return [rest[a:b] for a, b in words(rest)]


def _positionals(rest):
    out = []
    after_dashdash = False
    for tok in _words(rest):
        if after_dashdash:
            out.append(unquote(tok))
        elif tok == "--":
            after_dashdash = True
        elif tok.startswith("-") and tok != "-":
            continue
        else:
            out.append(unquote(tok))
    return out


# ── ln ──────────────────────────────────────────────────────────────────────


def _judge_ln(stmt, cwds, cfg):
    pos, force, symbolic, no_deref, target_dir = ln_args(rest_after_head(stmt))
    for cwd in cwds:
        for src, dest in ln_pairs(pos, no_deref, target_dir, cwd):
            if points_at_itself(src, dest, symbolic, cwd):
                return ("deny", _self_message(dest), {"path": dest[:160], "self": True})
            if force and _real_file(dest):
                protection = is_protected(dest, cwd, cfg, expand_globs=False)
                if protection:
                    return ("deny", _replace_message("ln", dest, protection.pattern),
                            {"path": dest[:160], "pattern": protection.pattern,
                             "verb": "ln"})
    return None


def _real_file(path):
    """An existing regular file, not a symlink: what a link or a removal destroys."""
    try:
        return os.path.isfile(path) and not os.path.islink(path)
    except OSError:
        return True


# ── rm, unlink, shred ───────────────────────────────────────────────────────


def _judge_removal(stmt, head, cwds, cfg):
    for operand in _positionals(rest_after_head(stmt)):
        for cwd in cwds:
            for path in _named(operand, cwd):
                if head == "shred":
                    doomed = os.path.isfile(path)
                else:
                    doomed = _real_file(path)
                if not doomed:
                    continue
                protection = is_protected(path, cwd, cfg, expand_globs=False)
                if protection:
                    return ("deny", _remove_message(head, path, protection.pattern),
                            {"path": path[:160], "pattern": protection.pattern,
                             "verb": head})
    return None


def _named(operand, cwd):
    """The paths an operand names AS WRITTEN: the path itself, or what its glob
    matches. Never a symlink's target — `rm link` removes the link, and
    `secretpaths.expansions` adds resolved targets, which would read the file
    behind it as the one being removed."""
    path = resolve(operand, cwd)
    if not path:
        return []
    if any(c in operand for c in "*?["):
        return sorted(glob.glob(path))
    return [path]


# ── messages ────────────────────────────────────────────────────────────────
#
# Paths and patterns only. Nothing here reads the file, so no value can reach
# a refusal.

_SAFE_LINK = (
    "To hand a worktree the main checkout's file, link where nothing exists yet, "
    "and join the `cd` with `&&` so a failed `cd` stops the link instead of "
    "running it where the call started:\n"
    "    cd <worktree> && ln -s <main checkout>/<file> <file>\n"
    "A link created where nothing exists is never refused.")

_PERSON = (
    "Replacing or deleting a credential file loses values that may exist nowhere "
    "else, so it is the decision of the person running this session, made at a "
    "terminal. If this path holds no real secret — a fixture, a template — "
    "add it to `allowed` in ~/.config/keyless/hooks.json and this refusal stops "
    "for it.")


def _replace_message(verb, path, pattern):
    return (
        "[%s] `%s -f` would replace %s, which matched the protected pattern `%s` "
        "and is a real file, not a link. Its content would be gone, and nothing "
        "keeps a copy. Refused.\n\n%s\n\n%s" % (CHECK, verb, path, pattern, _SAFE_LINK, _PERSON))


def _remove_message(verb, path, pattern):
    return (
        "[%s] `%s` would destroy %s, which matched the protected pattern `%s` and "
        "is a real file, not a link. Its content would be gone, and nothing keeps "
        "a copy. Refused.\n\n%s" % (CHECK, verb, path, pattern, _PERSON))


def _self_message(path):
    return (
        "[%s] This link would point at its own path, %s. A link that resolves to "
        "itself reads as nothing, and with `-f` it first destroys the file that is "
        "there, and nothing keeps a copy: that is how a real credential file was "
        "lost. Refused.\n\n%s"
        % (CHECK, path, _SAFE_LINK))
