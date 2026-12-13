"""Arithmetic, which looks like a command and never is one.

`$(( … ))` and `(( … ))` hold variables and operators. Read as shell they become
statements headed `pass` or here-documents opened by a `<<` shift, so both the
statement walk in `shellview` and the opener walk in `heredoc_lex` step over
them with this one rule.
"""

__all__ = ["arithmetic_end"]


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
    depth = 2
    n = len(text)
    while j < n:
        c = text[j]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 1:
                # The inner `(` of `$((` just closed. Arithmetic only if the
                # outer one closes immediately after it.
                return j + 2 if j + 1 < n and text[j + 1] == ")" else 0
        j += 1
    return 0
