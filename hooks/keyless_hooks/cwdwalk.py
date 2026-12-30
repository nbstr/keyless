"""Which directory each statement of a command runs in.

`cd ~/.aws && cat credentials` reads `~/.aws/credentials`, and nothing in it
spells that path. Every check that resolves a path operand asks the same
question of the same text — KL-FILE, KL-HEREDOC, KL-CLOBBER, KL-SWITCH's two
write scans — so the walk is here once.

The answer is a LIST of directories, because a `cd` can fail:

    cd X && next      X — `next` runs there or not at all
    cd X; next        X, then where the call already was, when X is missing
    cd X && a; next   the same: `next` runs whether or not the `cd` worked
    ! cd X && next    both again: here `next` runs when the `cd` did NOT work
    cd "$X"; next     unchanged: a directory this cannot name moves nothing
    ( cd X ); next    unchanged: a subshell's directory ends with it
    cd X | next       unchanged: a pipeline stage runs in a subshell

`cd -` and `popd` return to a directory this walk saw, and move nothing when it
saw none. A checker judges a relative operand against every directory in the
list, so an operand is refused where it names a protected file in any of them.

Each `cd` that can fail doubles the places a relative one after it can lead, so
the list is cut to `_MAX_DIRS`. Three entries always stay: where every `cd`
succeeded, where the call started, and where the disk says the shell stands now,
which a chain of any length costs one lookup per `cd` to know. The rest are the
outcomes nearest the end of the chain.

debt: past `_MAX_DIRS`, a directory is not judged when only a mix of failures
      leads there AND the disk does not show it yet, because the call itself
      creates or removes one of the directories on the way.
      A `cd` inside a function body is followed where the body is WRITTEN, not
      where the function is called, `CDPATH` is not read, and a program's own
      directory option — `env -C DIR`, `git -C DIR` — moves nothing.
      Upgrade trigger: a replayed session reads a protected file through one.
"""

import os
from bisect import bisect_right

from .scriptpaths import home, resolve
from .shellview import (head_of, head_readings, rest_after_head, statement_spans, stripped,
                        unquote, words)

__all__ = ["MOVERS", "Walk", "start_of"]

MOVERS = frozenset(["cd", "pushd", "popd"])

_MAX_DIRS = 8

# This system opens no file by a path longer than this, so nothing in such a directory
# can be read by its path, here or by a guard. A chain of `cd`s makes a path as long
# as the call, and every operand after it would be joined onto that.
try:
    _PATH_MAX = os.pathconf("/", "PC_PATH_MAX")
except (AttributeError, OSError, ValueError):
    _PATH_MAX = 4096


def start_of(payload):
    """The directory a tool call starts in, as the one-entry list a walk takes."""
    cwd = payload.cwd
    return [cwd if cwd and os.path.isabs(cwd) else os.getcwd()]


class Walk(object):
    """The statements of `text`, each with the directories it may run in.

    `spans` is `statement_spans(text)` and `cwds` is parallel to it, so a caller
    that already walks statements zips the two.
    """

    __slots__ = ("start", "spans", "cwds", "_starts")

    def __init__(self, text, start):
        self.start = start
        self.spans = statement_spans(text)
        self._starts = [a for a, _b in self.spans]
        if not any(mover in text for mover in MOVERS):
            self.cwds = [start] * len(self.spans)
            return
        self.cwds = _follow(text, self.spans, start)

    def at(self, offset):
        """The directories at `offset`: those of the last statement starting at
        or before it, or the starting ones ahead of the first."""
        index = bisect_right(self._starts, offset) - 1
        return self.cwds[index] if index >= 0 else self.start


class _Shell(object):
    """One shell's directories, the ones before them, its `pushd` stack, where
    the disk says it stands, and where a failed `cd X &&` would have left it."""

    __slots__ = ("here", "before", "stack", "now", "missed")

    def __init__(self, here, now, before=None, stack=(), missed=()):
        self.here = here
        self.now = now
        self.before = before
        self.stack = stack
        self.missed = missed


def _follow(text, spans, start):
    view = stripped(text)
    shell = _Shell(start, start[-1])
    outer = []
    out = []
    pos = 0
    ended = 0
    for idx, (a, b) in enumerate(spans):
        negated = "!" in view[pos:a]
        for c in view[pos:a]:
            if c == "(":
                outer.append(shell)
            elif c == ")" and outer:
                shell = outer.pop()
        pos = max(pos, a)
        out.append(shell.here)
        # `statement_spans` also yields other readings of a statement, each a
        # suffix of it. They run in the same directory and move nothing.
        if a < ended:
            continue
        ended = b
        joined = _joined(view, spans, idx)
        stmt = text[a:b]
        head = head_of(stmt)
        if head in MOVERS and joined not in ("|", "&"):
            # `time ! cd X` holds its negation behind the first word.
            negated = negated or "!" in stmt[:head_readings(stmt)[0].start]
            shell = _moved(shell, stmt, head, joined == "&&" and not negated)
        if shell.missed and joined in (";", "||", "&"):
            # The `&&` list is over, and what follows runs whether or not the
            # `cd` that opened it worked.
            shell = _Shell(_bounded(shell.here, shell.now, shell.missed), shell.now,
                           shell.before, shell.stack)
    return out


def _joined(view, spans, idx):
    """The operator between the statement at `idx` and the next one, or "" when
    only a bracket or a keyword separates them."""
    end = spans[idx][1]
    k = idx + 1
    while k < len(spans) and spans[k][0] < end:
        k += 1
    sep = view[end:spans[k][0]] if k < len(spans) else ""
    for op in ("&&", "||", "|", "&"):
        if sep.strip().startswith(op):
            return op
    return ";" if ";" in sep or "\n" in sep else ""


def _moved(shell, stmt, head, only_if_it_worked):
    args = _operands(stmt)
    stack = shell.stack
    # Going home, or back to a directory already stood in, does not fail.
    certain = True
    if head == "popd":
        if args or not stack:
            return shell
        (targets, now), stack = stack[-1], stack[:-1]
    elif not args:
        if head == "pushd":
            return shell
        targets, now = [home()], home()
    elif args[0] == "-":
        if shell.before is None:
            return shell
        targets, now = shell.before
    else:
        certain = False
        targets = [t for t in (resolve(args[0], cwd) for cwd in shell.here)
                   if t and len(t) <= _PATH_MAX]
        if not targets:
            return shell
        now = resolve(args[0], shell.now)
        if now is None or len(now) > _PATH_MAX or not (
                only_if_it_worked or os.path.isdir(now)):
            now = shell.now
    if head == "pushd":
        stack = stack + ((shell.here, shell.now),)
    missed = shell.missed
    if certain:
        here = _bounded(targets, now, ())
    elif only_if_it_worked:
        here = _bounded(targets, now, ())
        missed = _bounded(shell.here, shell.now, missed)
    else:
        here = _bounded(targets, now, shell.here)
    return _Shell(here, now, (shell.here, shell.now), stack, missed)


def _bounded(dirs, now, others):
    """`dirs` then `others` without repeats, at most `_MAX_DIRS` of them: the
    first, the last and `now` are kept whatever the length."""
    out = list(dict.fromkeys(list(dirs) + list(others)))
    if len(out) <= _MAX_DIRS:
        return out if now in out else out[:1] + [now] + out[1:]
    kept = [out[0], now, out[-1]]
    kept[1:1] = out[1:_MAX_DIRS - 2]
    return list(dict.fromkeys(kept))


def _operands(stmt):
    out = []
    rest = rest_after_head(stmt)
    for a, b in words(rest):
        tok = rest[a:b]
        if tok == "-" or not tok.startswith(("-", "+", ">", "<", "2>", "&>")):
            out.append(unquote(tok))
        elif tok.startswith("+"):
            # `pushd +2` rotates a stack; which directory that is depends on it.
            out.append("$")
    return out
