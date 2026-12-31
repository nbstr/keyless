"""How a shell word reaches the program it is handed.

Two jobs, both about the text an interpreter will actually receive: removing the
shell's quoting from one word, `shell_value`, which lives in `dollar_quotes`
beside the quoting it extends so the grammar can read a word joined from quoted
pieces; and recovering what an `echo` or `printf` writes into a pipe that feeds
an interpreter its program.
"""

from ..dollar_quotes import shell_value
from ..shellview import _REDIRECT_TOKEN, rest_after_head, words

__all__ = ["shell_value", "produced_program"]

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
