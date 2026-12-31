"""A word in `$'…'` or `$"…"`, as the program it is handed receives it.

`bash -c $'op read x'` runs what `bash -c 'op read x'` runs, and `$'a\\nb'` holds
the newline that makes two commands of it. A reader that knows only the plain
quotes takes the word for text that no shell opens.

`shell_value` is the whole word as the shell passes it, quoted pieces joined:
`'op '"read x"` is the one argument `op read x`.
"""

import re

__all__ = ["quoted_text", "shell_value"]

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
