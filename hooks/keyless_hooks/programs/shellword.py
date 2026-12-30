"""How a shell word reaches the program it is handed.

Two jobs, both about the text an interpreter will actually receive: removing the
shell's quoting from one word, and recovering what an `echo` or `printf` writes
into a pipe that feeds an interpreter its program.
"""

import re

from ..dollar_quotes import quoted_text
from ..shellview import _REDIRECT_TOKEN, rest_after_head, words

__all__ = ["shell_value", "produced_program"]

_ANSI_C = re.compile(r"\$'(?:[^'\\]|\\.)*'\Z", re.S)


def shell_value(tok):
    """The string the shell passes for one word, or None when it cannot be
    decoded here. Quoting is removed as the shell removes it; a parameter or a
    substitution is left as written, which a program analysis reads as a value
    it cannot know. A word that is one `$'…'` string is decoded, and `$"…"` is a
    double-quoted one; `$'…'` beside other text returns None."""
    if _ANSI_C.match(tok):
        return quoted_text(tok)
    if tok.startswith('$"'):
        tok = tok[1:]
    out = []
    i = 0
    n = len(tok)
    while i < n:
        c = tok[i]
        if c == "$" and i + 1 < n and tok[i + 1] in ("'", '"'):
            return None
        if c == "'":
            j = tok.find("'", i + 1)
            if j < 0:
                return None
            out.append(tok[i + 1:j])
            i = j + 1
        elif c == '"':
            i += 1
            while i < n and tok[i] != '"':
                if tok[i] == "\\" and i + 1 < n and tok[i + 1] in '\\"$`\n':
                    if tok[i + 1] != "\n":
                        out.append(tok[i + 1])
                    i += 2
                    continue
                out.append(tok[i])
                i += 1
            if i >= n:
                return None
            i += 1
        elif c == "\\":
            if i + 1 >= n:
                return None
            if tok[i + 1] != "\n":
                out.append(tok[i + 1])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


_ECHO_FLAGS = frozenset(["-n", "-e", "-E", "-ne", "-en", "-nE", "-En"])
_ESCAPES = {"\\n": "\n", "\\t": "\t", "\\\\": "\\"}


def produced_program(stmt, head):
    """The text an `echo` or `printf` statement writes to its stdout, decoded,
    for the interpreter a pipe feeds it to — or None when the statement is
    anything else, whose output cannot be known here."""
    if head not in ("echo", "printf"):
        return None
    rest = rest_after_head(stmt)
    parts = []
    for a, b in words(rest):
        tok = rest[a:b]
        if _REDIRECT_TOKEN.match(tok):
            return None
        if head == "echo" and not parts and tok in _ECHO_FLAGS:
            continue
        value = shell_value(tok)
        if value is None:
            return None
        parts.append(value)
    text = " ".join(parts)
    for escape, char in _ESCAPES.items():
        text = text.replace(escape, char)
    return text
