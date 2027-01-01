"""A `for` or `select` loop that only reads the words it iterates.

`for n in $(jq -r '.secrets|keys[]' <config>); do echo $n; done` reads the
config: the substitution runs `jq`, and its output is the loop's word list.
Read with the substitution flattened, the loop statement holds the path as an
operand, and `for` is no reader, so it was judged as writing it (#176).

A loop's word list is a list of words, and the loop writes none of them on its
own. What writes is a statement that uses the loop variable: `for f in <path>;
do echo {} > $f; done` writes the path through `$f`. So the loop is a reader
exactly when every other statement of the call that uses its variable is a
reader that redirects nowhere through it. An interpreter is never a reader, so
a program handed the variable keeps the loop a writer. Any statement of the
call counts, inside the loop or not, which can only keep the loop a writer.
"""

import re

from .shellview import words

__all__ = ["loop_variable", "reads_its_list"]

_LOOPS = frozenset(["for", "select"])
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def loop_variable(head, stmt):
    """The variable of `for NAME in …` or `select NAME in …`, or None."""
    if head not in _LOOPS:
        return None
    toks = [stmt[a:b] for a, b in words(stmt)]
    if len(toks) >= 3 and _NAME.match(toks[1]) and toks[2] == "in":
        return toks[1]
    return None


def reads_its_list(loop, statements):
    """True when the loop statement `loop` only reads its word list: every other
    statement in `statements` that uses its variable reads and redirects
    nowhere through it."""
    name = loop_variable(loop.head, loop.text)
    if name is None:
        return False
    use = re.compile(r"\$(?:\{%s\}|%s)(?:[^A-Za-z0-9_]|$)" % (name, name))
    for stmt in statements:
        if stmt is loop or not use.search(stmt.text):
            continue
        if not stmt.reader:
            return False
        if any(use.search(target) for target in stmt.redirected):
            return False
    return True
