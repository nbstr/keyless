"""Arithmetic, which looks like a command and never is one.

`$(( … ))` and `(( … ))` hold variables and operators. Read as shell they become
statements headed `pass` or here-documents opened by a `<<` shift, so both the
statement walk in `shellview` and the opener walk in `heredoc_lex` step over
them with this one rule.
"""

import re

__all__ = ["arithmetic_end"]

_PAREN = re.compile(r"[()]")


def arithmetic_end(text, i):
    """The offset just past a `$(( … ))` expansion or a `(( … ))` arithmetic
    command starting at `i`, or 0. Neither contains a command.

    Bash reads `$((` as arithmetic when the parenthesis it opens at `((` closes as
    a `))` pair. When it does not — `$((cmd) arg)`, a subshell inside a command
    substitution — bash falls back to a command substitution, and so does this:
    only a genuine `))` close is skipped, so `$((op read x) )` stays a command.
    An unterminated `$((` is left to the substitution scan too, which is the
    direction that reads MORE as a command, never less.
    """
    if text.startswith("$((", i):
        j = i + 3
    elif text.startswith("((", i):
        j = i + 2
    else:
        return 0
    # The inner `(` of `$((` closes here. Arithmetic only if the outer one closes
    # immediately after it.
    close = _closers(text).get(j - 1, -1)
    return close + 2 if close >= 0 and text.startswith(")", close + 1) else 0


# The last text paired, and its pairs: a walk asks about ONE text at every offset.
# Kept by identity, because a cache keyed on the text would compare the whole of it
# at each question.
_PAIRED = [None, {}]


def _closers(text):
    """{offset of each `(`: offset of the `)` that closes it}, in one pass. A scan
    from each opener costs the square of the text on a run of openers that nothing
    closes, and a hook that runs out of time lets the call through."""
    if _PAIRED[0] is text:
        return _PAIRED[1]
    out = {}
    waiting = []
    for m in _PAREN.finditer(text):
        if m.group(0) == "(":
            waiting.append(m.start())
        elif waiting:
            out[waiting.pop()] = m.start()
    _PAIRED[:] = text, out
    return out
