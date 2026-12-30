"""Is a statement's program the tool its name says, and does that tool run nothing?

Two rules read LESS because of what a program is: a word after a substitution is an
argument, `git diff $(git merge-base a b) origin/main`, and the output of a compiler
is no script, `cc -o F main.c && ./F`. Each is right for the genuine tool and wrong
for whatever else answers to the name, so each asks here, and an answer that is not
certain is no: the word is then read as a program, or the file as a script.

    genuine     the name typed bare, or by a system directory, with no wrapper in
                front, in a call that does not define a function or an alias of that
                name, assign PATH, or run `eval`, `source`, `hash` or `enable`
    inert       a genuine tool on a CLOSED list of those that never run an operand.
                Every program missing from it may: a shell, `eval`, `find -exec`,
                `parallel`, `ssh`, and one nobody has read

debt: the name is trusted when an EARLIER call replaced it, in a shell that keeps its
      functions, or put another program in a system directory. So is one a sourced
      file replaced, when a nested string is what sources it.
      Upgrade trigger: a replayed session runs a script through a replaced tool.
"""

import re
from functools import lru_cache

from .shellview import head_readings, rest_after_head, tokens, unquote

__all__ = ["Heads"]

_SYSTEM = frozenset(["/bin", "/usr/bin", "/usr/local/bin", "/usr/local/go/bin",
                     "/opt/homebrew/bin", "/opt/homebrew/opt/llvm/bin"])

# A name the text defines: `cc() {`, `function cc`, `alias cc=`, `cc=`. Read off the
# raw text, quotes and all, because a nested string defines names too.
_DEFINED = re.compile(r"(?<![\w+.-])([\w+.-]+)(?:\s*\(\s*\)|\+?=)"
                      r"|\bfunction\s+([\w+.-]+)")
_LOOKUP_CHANGED = re.compile(r"(?<![\w$])(?<!\$\{)PATH\b|\bhash\b|\benable\b")
_REDEFINERS = frozenset(["eval", "source", "."])

_INERT = frozenset([
    "cat", "ls", "wc", "head", "tail", "diff", "cmp", "comm", "grep", "egrep",
    "fgrep", "echo", "printf", "stat", "file", "basename", "dirname", "realpath",
    "readlink", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "nl", "du",
    "test", "[", "touch", "mkdir", "rmdir", "rm", "chmod",
])
# Tools whose first word picks what they do, with the picks that run no operand.
_INERT_VERBS = {
    "git": frozenset(["add", "branch", "cat-file", "cherry", "diff", "diff-tree",
                      "log", "ls-files", "ls-tree", "merge-base", "range-diff",
                      "rev-list", "rev-parse", "show", "status"]),
    "gh": frozenset(["api", "issue", "pr", "release", "repo", "run"]),
}


@lru_cache(maxsize=8)
def _definitions(text):
    """(the names `text` defines, whether it changes how a name is looked up). Kept,
    because every string and script of a call asks about the call's own text."""
    return (frozenset(m.group(1) or m.group(2) for m in _DEFINED.finditer(text)),
            bool(_LOOKUP_CHANGED.search(text)))


class Heads(object):
    """The programs of one text, in a call whose whole text is `call`."""

    __slots__ = ("sources", "redefined")

    def __init__(self, call, text, heads):
        self.sources = (call, text)
        self.redefined = any(head in _REDEFINERS for head in heads)

    def _replaced(self, name):
        for source in self.sources:
            defined, changed = _definitions(source)
            if changed or name in defined:
                return True
        return self.redefined

    def genuine(self, stmt):
        """The name of the tool this statement runs, or "" when it may be another."""
        readings = head_readings(stmt)
        if len(readings) != 1 or readings[0].wrapped_at >= 0:
            return ""
        word = unquote(stmt[readings[0].start:readings[0].end])
        folder, slash, name = word.rpartition("/")
        if slash and folder not in _SYSTEM or self._replaced(name):
            return ""
        return name

    def inert(self, stmt):
        """True when this statement's program certainly runs none of its operands."""
        name = self.genuine(stmt)
        verbs = _INERT_VERBS.get(name)
        if verbs is None:
            return name in _INERT
        toks = tokens(rest_after_head(stmt))
        while name == "git" and toks[:1] == ["-C"]:
            toks = toks[2:]
        return bool(toks) and toks[0] in verbs
