"""A property read in inline JavaScript or Python is not a file.

`node -e 'for (const s of job.steps) use(s.env)'` reads a property named `env`.
The operand walk carves `s.env` out of the code, and it matches `*.env`, the
glob that protects `prod.env`. In both languages a path is a STRING: outside
every string literal a dot is member access, a number or a module path, and no
file is spelled there. So the dots outside strings are blanked before operands
are carved, and `readFileSync("prod.env")` keeps its own.

Reading the code takes two passes over the word: what the shell hands the
program — quotes removed, escapes resolved — and which of those characters sit
in a string, a comment or a JavaScript regex. Losing count of one quote turns
every later string inside out, and then the dots blanked are the ones in file
names. So any doubt returns the word unchanged, which leaves every operand to be
judged:

    a string that never closes, or a flag this does not know before the code
    a substitution, a `$'…'` or a shell variable, whose text is not in the command
    a template's `${ … }` or an f-string's `{ … }` that holds a quote, a brace or
        a comment: both may nest strings that reuse the quote around them
    a `/` that may open a regex or divide, with a quote after it on the line
    a line ending or a comment form only one of the two readings knows

A second net stands under the first: a dot in a run of path characters that
TOUCHES a quote is never blanked. `s.env` touches none, and a spelled file name
nearly always does.

debt: only JavaScript and Python. Perl, Ruby and PHP spell paths in barewords
      and quoting operators (`%w[prod.env]`), so their code is judged whole.
      Upgrade trigger: a recorded refusal of a property read in one of them.
"""

import re

from .shellview import head_or_wrapper, words

__all__ = ["blank_member_reads"]

_JS = frozenset(["node", "bun", "deno"])
_PYTHON = frozenset(["python", "python2", "python3"])

# The option that hands over code, and the options before it that take a value.
_CODE_FLAG = {
    "js": re.compile(r"-(?:e|p|pe)$|--(?:eval|print)(?:=|$)"),
    "python": re.compile(r"-[bBdEiIOPqsSuvx]*c"),
}
_VALUED = {
    "js": frozenset(["-r", "--require", "--import", "-C", "--conditions"]),
    "python": frozenset(["-W", "-X"]),
}

# What stands before a `/` that can only open a regex, and before one that can
# only divide. After anything else — `)`, `}`, `++`, a keyword — it may be either.
_REGEX_AHEAD = re.compile(r"(?:^|[(,=:\[!&|?{;*%~^<>]|\breturn)\s*$")
_DIVIDES = re.compile(r"(?:[\w$]|\])[ \t]*$")
_KEYWORD_AHEAD = re.compile(
    r"(?<![\w$.])(?:typeof|case|do|else|in|of|void|delete|throw|new|await|yield|"
    r"instanceof|return|default|extends)\s*$")

# Line endings and comments that end a line for one reader and not for another:
# `\r` for Python, U+2028 for JavaScript, and the HTML comments a script may hold.
_AMBIGUOUS = ("\r", "\u2028", "\u2029", "\x0c", "<!--", "-->")

_QUOTE = re.compile(r"['\"`]")
_QUOTES = frozenset("'\"`")
_PATH_RUN = re.compile(r"[\w.~/@$*?\[\]-]+")


def blank_member_reads(stmt, head):
    """`stmt` with the dots outside every string of its inline code blanked,
    length preserved — or `stmt` itself when there is no such code."""
    lang = "js" if head in _JS else "python" if head in _PYTHON else None
    if lang is None or "." not in stmt:
        return stmt
    span = _code_word(stmt, head, lang)
    if span is None:
        return stmt
    chars = _received(stmt, *span)
    code = "".join(c for c, _at in chars) if chars else ""
    dots = _code_dots(code, lang)
    if not dots:
        return stmt
    quoted = _beside_a_quote(code)
    out = list(stmt)
    for k in dots:
        if k not in quoted:
            out[chars[k][1]] = " "
    return "".join(out)


def _beside_a_quote(code):
    """Offsets of every run of path characters with a quote at either end."""
    out = set()
    for m in _PATH_RUN.finditer(code):
        if code[m.start() - 1:m.start()] in _QUOTES or code[m.end():m.end() + 1] in _QUOTES:
            out.update(range(m.start(), m.end()))
    return out


def _code_word(stmt, head, lang):
    """The span of the word holding the code, or None."""
    name, end = head_or_wrapper(stmt)
    if name != head:
        return None
    skip = False
    ahead = [span for span in words(stmt) if span[0] >= end]
    for index, (a, b) in enumerate(ahead):
        tok = stmt[a:b]
        if skip:
            skip = False
            continue
        flag = _CODE_FLAG[lang].match(tok)
        if flag or (head == "deno" and tok == "eval"):
            glued = flag and (flag.end() < len(tok) or tok.endswith("="))
            if glued:
                return a, b
            return ahead[index + 1] if index + 1 < len(ahead) else None
        if not tok.startswith("-"):
            return None
        skip = tok in _VALUED[lang]
    return None


# `$(`, `$name`, `${name}` and the special parameters. A `$` before anything else
# is itself.
_EXPANDS = re.compile(r"\$[\w({@*#?!$-]")


def _received(stmt, start, end):
    """[(character, its offset in `stmt`)] the program receives for this word,
    or None when part of it is not spelled in the command."""
    out = []
    i = start
    quote = ""
    while i < end:
        c = stmt[i]
        if quote == "'":
            if c == "'":
                quote = ""
            else:
                out.append((c, i))
        elif c == "`" or (c == "$" and _EXPANDS.match(stmt, i)) or (
                not quote and stmt.startswith("$'", i)):
            return None
        elif c == "\\" and i + 1 < end:
            following = stmt[i + 1]
            if quote and following not in '$`"\\\n':
                out.append((c, i))
            i += 1
            if following != "\n":
                out.append((following, i))
        elif c == '"':
            quote = "" if quote else c
        elif c == "'" and not quote:
            quote = c
        else:
            out.append((c, i))
        i += 1
    return None if quote else out


def _code_dots(code, lang):
    """Offsets of every `.` outside a string — a comment's included, since it
    opens nothing — or None where a quote may have been counted wrong."""
    if any(mark in code for mark in _AMBIGUOUS):
        return None
    out = []
    n = len(code)
    i = 0
    checked = 0
    while i < n:
        c = code[i]
        if c in "'\"" or (c == "`" and lang == "js"):
            mark = c * 3 if lang == "python" and code.startswith(c * 3, i) else c
            opens = _FIELD.get(lang if _formats(code, i, c, lang) else None)
            i = _closes(code, i + len(mark), mark, opens)
            if i < 0:
                return None
            continue
        if (c == "#" and lang == "python") or (lang == "js" and code.startswith("//", i)):
            stop = code.find("\n", i)
            stop = n if stop < 0 else stop
            out.extend(k for k in range(i, stop) if code[k] == ".")
            i = stop
            continue
        if lang == "js" and code.startswith("/*", i):
            stop = code.find("*/", i + 2)
            if stop < 0:
                return None
            out.extend(k for k in range(i, stop) if code[k] == ".")
            i = stop + 2
            continue
        if lang == "js" and c == "/":
            before = code[max(0, i - 16):i]
            if _REGEX_AHEAD.search(before):
                i = _regex_closes(code, i + 1)
                if i < 0:
                    return None
                continue
            if _KEYWORD_AHEAD.search(before) or not _DIVIDES.search(before):
                # Looked for once per line and not once per `/`.
                if checked <= i:
                    stop = code.find("\n", i)
                    checked = n if stop < 0 else stop
                    if _QUOTE.search(code, i, checked):
                        return None
        if c == ".":
            out.append(i)
        i += 1
    return out


# What opens a field in a template literal and in an f-string.
_FIELD = {"js": "${", "python": "{"}
# A field simple enough to end at its first `}`: nothing in it opens a string, a
# comment, a regex or another brace.
_PLAIN_FIELD = re.compile(r"[^'\"`{}/#\\\n]*\}")


def _formats(code, i, c, lang):
    """True for a string that holds fields: a template, or an f- or t-string. The
    prefix letters are read loosely, `if"…"` included: a wrong yes blanks less."""
    if lang == "js":
        return c == "`"
    k = i
    while k > 0 and code[k - 1] in "rRbBuUfFtT":
        k -= 1
    return any(letter in "fFtT" for letter in code[k:i])


def _closes(code, i, mark, opens=None):
    """The offset past the string's end, or -1 when it has none this can find."""
    while i < len(code):
        # Python reads a field after a backslash all the same, and `{{` is a brace.
        if opens == "{" and code.startswith("{{", i):
            i += 2
            continue
        if opens and code.startswith(opens, i):
            field = _PLAIN_FIELD.match(code, i + len(opens))
            if field is None:
                return -1
            i = field.end()
            continue
        if code[i] == "\\":
            i += 1 if opens == "{" and code.startswith("{", i + 1) else 2
            continue
        if code.startswith(mark, i):
            return i + len(mark)
        if code[i] == "\n" and mark in ("'", '"'):
            return -1
        i += 1
    return -1


def _regex_closes(code, i):
    in_class = False
    while i < len(code) and code[i] != "\n":
        c = code[i]
        if c == "\\":
            i += 1
        elif c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            return i + 1
        i += 1
    return -1
