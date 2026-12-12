"""Which text a statement hands an interpreter as its PROGRAM.

`python3 -c '<code>' a b`, `perl -ne '<code>' f`, `node -e '<code>'`,
`python3 - <<'EOF'`, `python3 <<< '<code>'` and `echo '<code>' | python3` all
run code that is not in the statement as a shell command line, and the code is
what decides whether a path the statement names is read or written. This module
recovers that code, decoded as the interpreter will receive it, and says what
else the statement told the interpreter:

    known     False when the program cannot be recovered — a script file, a
              module (`python3 -m`), a program read from a file on stdin, a
              quoted form this module does not decode. A caller treats an
              unknown program as one that writes, which is what it was before
              this module existed.
    inplace   Perl's and Ruby's `-i`: every file operand is rewritten in place,
              whatever the code says.
    stdin     nothing in the statement supplies the program, so it is read from
              stdin. Only the caller knows what feeds that — a pipe from `echo`
              or `printf` — and `fed` completes the source with it.

Only the languages in `LANGUAGE` are read. A head missing from it gets `None`,
and the caller keeps judging that statement as it always has.
"""

from ..shellview import _REDIRECT_TOKEN, rest_after_head, words
from .shellword import shell_value

__all__ = ["LANGUAGE", "Source", "source_of", "doc_for", "redirect_kind"]

LANGUAGE = {
    "python": "python", "python2": "python", "python3": "python",
    "perl": "perl", "ruby": "ruby",
    "node": "js", "bun": "js", "deno": "js",
    "php": "php",
    # AppleScript is never parsed here: any program it runs counts as a write.
    "osascript": "opaque",
}

# Short-option letters, per language, that consume the REST of their word or,
# when nothing is attached, the next word. The code letters are handled apart.
_TAKES_VALUE = {
    "python": "WX",
    "perl": "MmIxdDCF",
    "ruby": "rICEFKWx",
    "js": "r",
    "php": "dcfz",
}

# The letters that carry inline code, per language.
_CODE_LETTERS = {"python": "c", "perl": "eE", "ruby": "e", "js": "ep",
                 "php": "rBRE", "opaque": "e"}

# Letters that take an attached run of digits and nothing else (`-l0`, `-0777`).
_DIGIT_LETTERS = {"perl": "l0", "ruby": "0"}

_JS_CODE_LONG = frozenset(["--eval", "--print"])
_JS_VALUE_LONG = frozenset(["--require", "--import", "--loader",
                            "--experimental-loader", "--input-type", "--conditions"])
_PY_VALUE_LONG = frozenset(["--check-hash-based-pycs"])


class Source(object):
    __slots__ = ("language", "texts", "known", "inplace", "stdin")

    def __init__(self, language):
        self.language = language
        self.texts = []
        self.known = True
        self.inplace = False
        self.stdin = False

    def fed(self, program):
        """This source completed with the program a pipe feeds it, or left
        unknown when nothing recoverable does."""
        if not self.stdin:
            return self
        done = Source(self.language)
        done.inplace = self.inplace
        if program is None:
            done.known = False
        else:
            done.texts = [program]
        return done


def doc_for(stmt, docs):
    """The here-document a statement opens, from `heredocs()` over the raw text
    the statement was cut from, or None."""
    if "<<" not in stmt:
        return None
    key = stmt.strip()
    for doc in docs:
        if key and key in doc.opener:
            return doc
    return None


def redirect_kind(tok):
    """(kind, attached operand) for a redirect word, or None. Kind is `<<<`,
    `<<`, `<` or `>`."""
    m = _REDIRECT_TOKEN.match(tok)
    if not m:
        return None
    op = m.group(0).lstrip("0123456789")
    rest = tok[m.end():]
    if op == "<<<":
        return "<<<", rest
    if op == "<<":
        return "<<", rest
    if op in ("<", "<&"):
        return "<", rest
    return ">", rest


def source_of(stmt, head, doc=None):
    """The program this statement runs, or None when `head` is not a language
    this module reads."""
    language = LANGUAGE.get(head)
    if language is None:
        return None
    rest = rest_after_head(stmt)
    toks = [rest[a:b] for a, b in words(rest)]
    src = Source(language)
    code = []
    script = False
    dash = False
    options_done = False
    herestring = None
    heredoc = False
    stdin_file = False
    deno_eval = language == "js" and head == "deno"
    deno_seen_eval = False
    i = 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        red = redirect_kind(tok)
        if red is not None:
            kind, attached = red
            operand = attached
            if not attached and kind != "<<" and i < len(toks):
                operand = toks[i]
                i += 1
            if kind == "<<<":
                herestring = operand
            elif kind == "<<":
                heredoc = True
            elif kind == "<":
                stdin_file = True
            continue
        if code or script or dash:
            # Every word after the program is the program's argv — except Perl
            # and Ruby, which keep reading their own switches after `-e`.
            if language in ("perl", "ruby", "php") and code and not options_done \
                    and tok.startswith("-") and tok != "-":
                i = _short_options(language, tok, toks, i, code, src)
                if i is None:
                    src.known = False
                    return src
                continue
            continue
        if deno_eval:
            if not deno_seen_eval:
                if tok == "eval":
                    deno_seen_eval = True
                    continue
                if tok.startswith("-"):
                    continue
                src.known = False
                return src
            if tok.startswith("-"):
                continue
            code.append(tok)
            continue
        if options_done or not tok.startswith("-") or tok == "-":
            if tok == "-":
                dash = True
                continue
            script = True
            continue
        if tok == "--":
            options_done = True
            continue
        if tok.startswith("--"):
            word, _eq, value = tok.partition("=")
            if language == "js" and word in _JS_CODE_LONG:
                if _eq:
                    code.append(value)
                elif i < len(toks):
                    code.append(toks[i])
                    i += 1
                continue
            if not _eq and ((language == "js" and word in _JS_VALUE_LONG)
                            or (language == "python" and word in _PY_VALUE_LONG)):
                i += 1
            continue
        i = _short_options(language, tok, toks, i, code, src)
        if i is None:
            src.known = False
            return src
    if script:
        src.known = False
        return src
    if code:
        for word in code:
            value = shell_value(word)
            if value is None:
                src.known = False
                return src
            src.texts.append(value)
        return src
    if herestring is not None:
        value = shell_value(herestring)
        if value is None:
            src.known = False
        else:
            src.texts.append(value)
        return src
    if heredoc:
        if doc is None:
            src.known = False
        else:
            src.texts.append(doc.body)
        return src
    if stdin_file:
        src.known = False
        return src
    src.stdin = True
    return src


def _short_options(language, tok, toks, i, code, src):
    """Walk one bundled short-option word. Returns the index of the next word
    to read, or None when the word cannot be read with confidence."""
    letters = tok[1:]
    code_letters = _CODE_LETTERS.get(language, "")
    takes = _TAKES_VALUE.get(language, "")
    digits = _DIGIT_LETTERS.get(language, "")
    k = 0
    while k < len(letters):
        letter = letters[k]
        tail = letters[k + 1:]
        if letter in code_letters:
            if tail:
                code.append(tail)
            elif i < len(toks):
                code.append(toks[i])
                i += 1
            else:
                return None
            return i
        if letter == "m" and language == "python":
            # `python3 -m <module>` runs a module this cannot read.
            return None
        if letter == "i" and language in ("perl", "ruby"):
            src.inplace = True
            return i
        if letter in takes:
            if not tail and i < len(toks):
                i += 1
            return i
        if letter in digits:
            k += 1
            while k < len(letters) and letters[k] in "0123456789abcdefxABCDEF":
                k += 1
            continue
        k += 1
    return i
