"""A word in `$'…'` or `$"…"`, as the program it is handed receives it.

`bash -c $'op read x'` runs what `bash -c 'op read x'` runs, and `$'a\\nb'` holds
the newline that makes two commands of it. A reader that knows only the plain
quotes takes the word for text that no shell opens.
"""

import re

__all__ = ["quoted_text"]

_NAMED = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b",
          "f": "\f", "v": "\v"}
_ESCAPE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|c(.)|(.))",
    re.S)


def _decoded(m):
    for digits in m.group(1, 2, 3):
        if digits:
            code = int(digits, 16)
            return chr(code) if code < 0x110000 else m.group(0)
    if m.group(4):
        return chr(int(m.group(4), 8) & 0xFF)
    if m.group(5):
        return chr(ord(m.group(5)) & 0x1F)
    return _NAMED.get(m.group(6), m.group(6) if m.group(6) in "\\'\"?" else m.group(0))


def quoted_text(word):
    """The text of a word that is ONE quoted string, or None when it is not one.
    A plain quote keeps its inside as written; `$'…'` has its escapes decoded."""
    if len(word) >= 2 and word[0] == word[-1] and word[0] in ("'", '"'):
        return word[1:-1]
    if len(word) >= 3 and word[0] == "$" and word[1] == word[-1]:
        if word[1] == "'":
            return _ESCAPE.sub(_decoded, word[2:-1])
        if word[1] == '"':
            return word[2:-1]
    return None
