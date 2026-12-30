"""The arguments of one call, read off a program in a language of its own.

`process_calls` finds the calls that start a process and asks this module what
each is handed. Strings and comments are located once per program, so a call is
searched for on `view`, where both are blanked: a call spelled inside either is
text and is never found.

An argument is `(text, name)`. `text` is the literal, its parts joined and
everything that is not a literal in it written `_`: `"op read " + ref` is
`op read _`. It is "" for an argument holding no literal at all, and `name` is
then the identifier when the argument is exactly one. A list or a nested call
contributes its own elements in place, and an option — `env=…`, `{stdio: …}` —
contributes nothing.
"""

import re

__all__ = ["Program"]

# A string or a comment. Every closer is optional, so an unterminated one runs
# to its end once instead of being retried from each character after it.
_DOUBLE = r'"(?:[^"\\]|\\.)*"?'
_SINGLE = r"'(?:[^'\\]|\\.)*'?"
_BACKTICK = r"`(?:[^`\\]|\\.)*`?"
_SLASHES = r"//[^\n]*|/\*(?:[^*]|\*(?!/))*(?:\*/)?"
_HASH = r"(?<![$\w@{])#[^\n]*"
_BRACKETED = r"(?:\{[^{}]*\}?|\([^()]*\)?|\[[^\[\]]*\]?|/[^/]*/?|\|[^|]*\|?)"
_TOKENS = {
    "python": (r'"""(?:[^"\\]|\\.|"(?!""))*(?:""")?', r"'''(?:[^'\\]|\\.|'(?!''))*(?:''')?",
               r'"(?:[^"\\\n]|\\.)*"?', r"'(?:[^'\\\n]|\\.)*'?", r"#[^\n]*"),
    "js": (_DOUBLE, _SINGLE, _BACKTICK, _SLASHES),
    "perl": (_DOUBLE, _SINGLE, _BACKTICK, _HASH,
             r"(?<![\w$@%&>{-])q[qw]?\s*" + _BRACKETED),
    "ruby": (_DOUBLE, _SINGLE, _BACKTICK, _HASH, r"%[wWqQ]" + _BRACKETED),
    "php": (_DOUBLE, _SINGLE, _BACKTICK, _SLASHES, r"#(?!\[)[^\n]*"),
    "opaque": (_DOUBLE, r"--[^\n]*", r"\(\*(?:[^*]|\*(?!\)))*(?:\*\))?"),
}
_TOKENS = {lang: re.compile("|".join(parts), re.S) for lang, parts in _TOKENS.items()}
_COMMENT = ("#", "//", "/*", "--", "(*")
_QUOTE_WORD = re.compile(r"(?:q[qw]?\s*|%[wWqQ])(?=[^\w\s])")

# The words that end a call written without parentheses, besides `;`, a newline,
# `||` and `&&`.
_ENDS = {
    "perl": re.compile(r"\s(?:or|and|if|unless)\s"),
    "ruby": re.compile(r"\s(?:or|and|if|unless|do)\s"),
    "opaque": re.compile(r"\s(?:with|without|as|user|password|giving)\s"),
}

_ESCAPE = re.compile(r"\\(.)", re.S)
_ESCAPED = {"n": "\n", "t": "\t", "\n": ""}
_STRING_PREFIX = re.compile(r"(?<!\w)[rbfuRBFU]{1,2}\Z")
_OPTION = re.compile(r"\s*(\w+)\s*(?:=(?![=>~])|:(?!:))\s*")
_ASSIGNED = re.compile(r"(?<![\w$.])[$@]?([A-Za-z_]\w*)\s*=(?![=>~])")
_NAME = re.compile(r"\s*[*$@\\.]*([A-Za-z_]\w*)\s*\Z")
# The options that ARE the command: `args=[…]`, `Deno.Command(p, {args: […]})`.
_ARGV_OPTIONS = ("args", "cmd")
_ARGV_LIST = re.compile(r"\b(?:%s)\s*:\s*(?=\[)" % "|".join(_ARGV_OPTIONS))

# Calls written side by side cost their own length to read, and calls nested in
# each other cost the square of it. A program gets this much more than its length;
# once that is spent, each call left is read for its first _LEAST characters.
# debt: so a print verb is missed when it sits past _LEAST characters into the
#       arguments of a call that follows hundreds of nested ones.
#       Upgrade trigger: a replayed session holds a program that spends it.
_BUDGET = 1 << 17
_LEAST = 64
_PAIRS = {"(": ")", "[": "]", "{": "}"}


class Program(object):
    """One program's text, with its strings and comments located once."""

    __slots__ = ("language", "code", "strings", "comments", "view", "budget", "left", "names",
                 "assigned")

    def __init__(self, language, code):
        self.language = language
        self.code = code
        self.budget = _BUDGET + 2 * len(code)
        self.left = 0
        self.names = {}
        self.assigned = None
        self.strings = {}
        self.comments = {}
        out = []
        last = 0
        for m in _TOKENS[language].finditer(code):
            table = self.comments if m.group(0).startswith(_COMMENT) else self.strings
            table[m.start()] = m.end()
            out.append(code[last:m.start()] + " " * (m.end() - m.start()))
            last = m.end()
        self.view = "".join(out) + code[last:]

    @staticmethod
    def reads(language):
        return language in _TOKENS

    def is_text(self, at):
        """True when `at` sits inside a string or a comment, which `view` blanks."""
        return self.view[at] != self.code[at]

    def call(self, at):
        """The arguments of the call whose name ends at `at`."""
        at = self._skip_space(at)
        paren = self.view[at:at + 1] == "("
        return self._read(at + 1 if paren else at, paren)

    def _read(self, at, paren):
        self.left = given = max(self.budget, _LEAST)
        parts = self._arguments(at, paren)
        self.budget -= given - self.left
        return parts

    def bound(self, name):
        """What this program binds `name` to, when that is a literal; else []."""
        if name not in self.names:
            self.names[name] = self._bound(name)
        return self.names[name]

    def _bound(self, name):
        if self.assigned is None:
            # One pass for every name: a pass for each is quadratic in a program
            # that hands a new name to each of its calls.
            self.assigned = {}
            for m in _ASSIGNED.finditer(self.view):
                self.assigned.setdefault(m.group(1), []).append(m.end())
        for at in self.assigned.get(name, ()):
            parts = self._read(self._skip_space(at), False)
            if parts and parts[0][0]:
                return parts
        return []

    def _skip_space(self, at):
        while self.view[at:at + 1] in (" ", "\t") and at not in self.strings:
            at += 1
        return at

    def _arguments(self, i, paren):
        view = self.view
        ends = _ENDS.get(self.language)
        out = []
        piece = _Piece()
        stack = []
        while i < len(view) and self.left > 0:
            self.left -= 1
            end = self.strings.get(i) or self.comments.get(i)
            if end is not None:
                if i in self.strings:
                    piece.literal(self._value(i, end), self.language)
                i = end
                continue
            c = view[i]
            if c == "{" or (c in "([" and piece.is_option()):
                close = _matching(view, i, self.left)
                self.left -= close - i
                argv = _ARGV_LIST.search(view, i, close) if c == "{" else None
                if argv:
                    out.extend(self._arguments(argv.end() + 1, True))
                i = close
                continue
            if c in "([":
                piece.end(out, before_bracket=True)
                stack.append(c)
            elif c in ")]}":
                piece.end(out)
                if not stack:
                    return out
                stack.pop()
                if c == "]" and not stack and out and \
                        view[self._skip_space(i + 1):][:1] == ",":
                    # A list IS the argv; what follows it is options, a
                    # callback or an environment.
                    return out
            elif c == ",":
                piece.end(out)
            elif not paren and not stack and (
                    c in ";\n" or view.startswith(("||", "&&"), i)
                    or (ends is not None and c.isspace() and ends.match(view, i))):
                break
            else:
                piece.other.append(c)
            i += 1
        piece.end(out)
        return out

    def _value(self, start, end):
        raw = self.code[start:end]
        m = _QUOTE_WORD.match(raw)
        if m:
            return raw[m.end() + 1:-1]
        size = 3 if self.language == "python" and raw[:3] in ('"""', "'''") else 1
        closed = len(raw) >= 2 * size and raw.endswith(raw[:size])
        return _ESCAPE.sub(lambda e: _ESCAPED.get(e.group(1), e.group(1)),
                           raw[size:-size] if closed else raw[size:])


class _Piece(object):
    """One argument while it is read: `text` holds its literals and a `_` for
    each run of anything else, `other` the characters since the last literal."""

    __slots__ = ("text", "other", "literals", "option")

    def __init__(self):
        self._clear()

    def _clear(self):
        self.text = []
        self.other = []
        self.literals = False
        self.option = False

    def is_option(self):
        """True when this argument is a named option other than the argv."""
        if not self.option and not self.text:
            m = _OPTION.match("".join(self.other))
            self.option = bool(m) and m.group(1) not in _ARGV_OPTIONS
        return self.option

    def literal(self, value, language):
        self.is_option()
        before = "".join(self.other)
        if language == "python":
            before = _STRING_PREFIX.sub("", before)
        named = _OPTION.match(before)
        self._unknown(before[named.end():] if named and not self.text else before)
        self.other = []
        self.text.append(value)
        self.literals = True

    def _unknown(self, raw):
        if re.search(r"\w", raw):
            self.text.append("_")

    def end(self, out, before_bracket=False):
        """Close this argument. Before a bracket, a callee or a joiner — `x.f(`,
        `" ".join(` — is no word of the command and is dropped."""
        raw = "".join(self.other)
        option = self.is_option()
        if before_bracket and not "".join(self.text).strip():
            self._clear()
            return
        self._unknown(raw)
        text = "".join(self.text) if self.literals else ""
        if not option and text.strip():
            out.append((text, None))
        elif not option and raw.strip():
            m = _NAME.match(raw)
            out.append(("", m.group(1) if m and not self.literals else None))
        self._clear()


def _matching(view, i, most):
    """The offset past the bracket closing the one at `i`, at most `most` on."""
    opener, closer = view[i], _PAIRS[view[i]]
    depth = 0
    stop = min(len(view), i + most)
    for k in range(i, stop):
        if view[k] == opener:
            depth += 1
        elif view[k] == closer:
            depth -= 1
            if depth == 0:
                return k + 1
    return stop
