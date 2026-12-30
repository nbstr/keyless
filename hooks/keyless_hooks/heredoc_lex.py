"""Here-documents: where each one opens, and which lines are its body.

A body is text no check reads as a command — that is the whole reason
`shellview.strip_heredocs` blanks it — so this walk decides what every gate is
allowed to SEE. Recognising an opener the shell does not is therefore a hole, not
a false positive: the lines after it vanish from every check at once. That is
why this is a lexer over quotes, comments, escapes, arithmetic and substitution
contexts rather than a pattern over lines.
"""

import re

from .parseonce import parse_once

from .arithmetic import arithmetic_end as _arithmetic_end

__all__ = ["Heredoc", "HEREDOC_OPEN", "heredocs"]


class Heredoc(object):
    """One here-document: its delimiter, how it was opened, and its body.

    `opener` is the whole LINE that opened it, unblanked, so a caller can ask
    what the heredoc is being fed to and where its output goes. `quoted` records
    whether the delimiter was quoted, which decides whether the shell expands the
    body before it lands. `start` is the offset of its `<<`, and `nested` is True
    when that operator sits inside a quoted string, the script of `bash -c '…'`.
    """

    __slots__ = ("tag", "quoted", "opener", "body", "spans", "start", "nested")

    def __init__(self, tag, quoted, opener, body, spans, start=-1, nested=False):
        self.tag = tag
        self.quoted = quoted
        self.opener = opener
        self.body = body
        self.spans = spans
        self.start = start
        self.nested = nested

    def __repr__(self):
        return "Heredoc(%s, quoted=%r, %d body lines)" % (self.tag, self.quoted,
                                                          len(self.spans))


# The strict opener, for a here-document inside a quoted string — where a quote
# of the enclosing kind would END the string, so the delimiter cannot carry one.
# The lookbehind and lookahead keep `<<<` out: a here-STRING is never an opener.
HEREDOC_OPEN = re.compile(r"(?<!<)<<(?!<)-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")

# A backtick ends a word too: in `` `cat <<EOF` `` it closes the substitution.
_WORD_END = " \t\n;&|()<>`"
_QUOTES = ("'", '"', "$'")


def _line_at(cmd, i):
    """The whole physical line holding offset `i`."""
    start = cmd.rfind("\n", 0, i) + 1
    end = cmd.find("\n", i)
    return cmd[start:] if end < 0 else cmd[start:end]


def _opener_word(cmd, i, in_backticks):
    """(tag, quoted, end) for the here-document operator at `i`, or None.

    The delimiter is a whole shell word with its quotes removed, exactly as the
    shell reads it; any quote or backslash in it makes the body literal. Inside
    backticks an escaped one opens or closes a NESTED substitution, so there it
    ends the word as a bare one does.
    """
    n = len(cmd)
    j = i + 2
    if j < n and cmd[j] == "-":
        j += 1
    while j < n and cmd[j] in " \t":
        j += 1
    parts = []
    quoted = False
    while j < n and cmd[j] not in _WORD_END:
        ch = cmd[j]
        if ch == "'":
            k = cmd.find("'", j + 1)
            k = n if k < 0 else k
            parts.append(cmd[j + 1:k])
            quoted = True
            j = k + 1
            continue
        if ch == '"':
            k = j + 1
            while k < n and cmd[k] != '"':
                if cmd[k] == "\\" and k + 1 < n:
                    parts.append(cmd[k + 1])
                    k += 2
                    continue
                parts.append(cmd[k])
                k += 1
            quoted = True
            j = k + 1
            continue
        if ch == "\\":
            if in_backticks and cmd.startswith("\\`", j):
                break
            quoted = True
            if j + 1 < n:
                parts.append(cmd[j + 1])
            j += 2
            continue
        parts.append(ch)
        j += 1
    tag = "".join(parts)
    if not tag or "\n" in tag:
        return None
    return tag, quoted, min(j, n)


def _skip_bracketed(cmd, j):
    """Past the `]` or `}` closing the bracket at `j` — `$[ … ]` arithmetic and a
    `${ … }` expansion, neither of which opens a here-document. Quotes inside are
    honoured, so a `}` in a quoted default cannot end it early."""
    opener = cmd[j]
    closer = "]" if opener == "[" else "}"
    depth = 0
    n = len(cmd)
    k = j
    while k < n:
        ch = cmd[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "'":
            close = cmd.find("'", k + 1)
            k = n if close < 0 else close + 1
            continue
        if ch == '"':
            k += 1
            while k < n and cmd[k] != '"':
                k += 2 if cmd[k] == "\\" else 1
            k += 1
            continue
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return k + 1
        k += 1
    return j + 1


def _ends_body(line, tag):
    """True when `line` closes a body delimited by `tag`.

    Looser than the shell on purpose: stripping both ends and accepting a `)` or
    backtick after the tag can only end a body EARLIER than the shell would —
    bash itself ends one at `EOF)` inside `$( … )` — and an early end shows more
    text to the checks, never less.
    """
    s = line.strip()
    if s == tag:
        return True
    return s.startswith(tag) and s[len(tag):len(tag) + 1] in (")", "`")


class _Pending(object):
    """A here-document whose body has not started: the doc, the context stack it
    was opened in (as frame ids), and the quote enclosing it, if any."""

    __slots__ = ("doc", "frames", "quote")

    def __init__(self, doc, frames, quote):
        self.doc = doc
        self.frames = frames
        self.quote = quote


class _Lexer(object):
    """The context stack the opener walk needs: which quote or substitution
    each offset sits in. Each frame has an id, so a context that closed and a
    new one opened at the same depth are never mistaken for each other."""

    __slots__ = ("kinds", "ids", "next_id")

    def __init__(self):
        self.kinds = []
        self.ids = []
        self.next_id = 0

    def top(self):
        return self.kinds[-1] if self.kinds else None

    def push(self, kind):
        self.kinds.append(kind)
        self.next_id += 1
        self.ids.append(self.next_id)

    def pop(self):
        self.kinds.pop()
        self.ids.pop()

    def frames(self):
        return tuple(self.ids)

    def holds(self, frames):
        return tuple(self.ids[:len(frames)]) == frames


def _open_substitution(cmd, i, lex):
    """Step past arithmetic, or into a `$(`, a backtick or a subshell paren."""
    if cmd.startswith("$((", i) or cmd.startswith("((", i):
        end = _arithmetic_end(cmd, i)
        if end:
            return end
    if cmd[i] == "`":
        lex.push("`")
        return i + 1
    if cmd.startswith("$(", i):
        lex.push("$(")
        return i + 2
    lex.push("(")
    return i + 1


def _quoted_opener(cmd, i, lex, pending, found):
    """An opener inside a quoted string: the script of `bash -c '…'`."""
    m = HEREDOC_OPEN.match(cmd, i)
    quote = lex.top()
    if not m or (m.group(1) and m.group(1) == quote[-1]):
        return i + 2
    doc = Heredoc(m.group(2), bool(m.group(1)), _line_at(cmd, i), [], [],
                  start=i, nested=True)
    pending.append(_Pending(doc, lex.frames(), quote))
    found.append(doc)
    return m.end()


def _read_bodies(cmd, i, pending, lex, found):
    """At the start of a line after an opener: read the pending bodies, or keep
    waiting. Returns (offset to resume lexing at, docs still pending).

    A doc whose context CLOSED before the line ended has no body at all — bash
    and zsh both run the line after `$(cat <<EOF)` as a command — so it is
    dropped. A doc opened outside any quote waits while the line ended inside
    one, because the shell reads bodies after the newline that ENDS the command.
    A doc opened inside a quote needs that same quote still open and innermost.
    """
    alive = []
    for entry in pending:
        if lex.holds(entry.frames):
            alive.append(entry)
        else:
            found.remove(entry.doc)
    if not alive:
        return i, []
    for entry in alive:
        if entry.quote is not None:
            if lex.frames() != entry.frames:
                return i, alive
        elif lex.top() in _QUOTES:
            return i, alive
    n = len(cmd)
    for entry in alive:
        doc = entry.doc
        while i < n:
            nl = cmd.find("\n", i)
            line_end = n if nl < 0 else nl
            line = cmd[i:line_end]
            if entry.quote is not None and entry.quote[-1] in line:
                # A line that may close the enclosing string ends the body, and
                # lexing resumes ON it so the quote is seen closing.
                return i, []
            line_start = i
            i = n if nl < 0 else nl + 1
            if _ends_body(line, doc.tag):
                break
            doc.spans.append((line_start, line_end))
            doc.body.append(line)
    return i, []


@parse_once
def heredocs(cmd):
    """Every here-document in the command, in the order they open.

    ONE walk, shared with `strip_heredocs`. The bodies a check may READ and the
    bodies every other check must NOT read have to be the same set, or a body
    becomes visible to an act-detection trigger by accident — which is the exact
    failure blanking exists to prevent.

    An UNTERMINATED heredoc is reported with the body it accumulated. It is still
    a body: the tool call carries the text whether or not the delimiter arrived.

    A body is text no check reads as a command, so recognising an opener the
    shell does not is a hole, not a false positive: every line after it vanishes
    from every gate. The walk is a lexer for that reason, and each rule in it is
    a spelling that hid the line after it:

        cat <<<"EOF"      a here-STRING; its word is inline and opens nothing
        echo '<<EOF'      quoted text
        true # <<EOF      a comment
        echo $((1<<x))    an arithmetic shift, and `$[1<<x]` too
        cat \\<<EOF        an escaped `<` — a plain `<EOF` redirect
        $(cat <<EOF)      a substitution that closed before its line ended:
        `cat <<EOF`       bash and zsh both read the next line as a COMMAND

    Two more decide where a body starts and ends. A line continuation moves the
    body below the LOGICAL line, which may hold a command of its own; and the
    delimiter is the whole shell word with its quotes removed — `<<EOF-X` ends at
    `EOF-X`, never at `EOF`.

    An opener inside a quoted string — the script of `bash -c '…'` or `ssh host
    "…"` — is recognised while its quote is still open when the line ends, and
    its body stops at the first line that could close that quote.
    """
    if not cmd or "<<" not in cmd:
        return []
    found = []
    pending = []
    lex = _Lexer()
    n = len(cmd)
    i = 0
    while i < n:
        c = cmd[i]
        top = lex.top()
        if c == "\n":
            i += 1
            if pending:
                i, pending = _read_bodies(cmd, i, pending, lex, found)
            continue
        if top == "'":
            if c == "'":
                lex.pop()
            elif cmd.startswith("<<", i):
                i = _quoted_opener(cmd, i, lex, pending, found)
                continue
            i += 1
            continue
        if c == "\\":
            # An escape in every context but '…'. A backslash-newline joins the
            # line to the next, so no body can start at that newline. Inside
            # backticks an escaped backtick is a nested substitution's own.
            if cmd.startswith("\\`", i) and "`" in lex.kinds:
                if top == "\\`":
                    lex.pop()
                elif "\\`" not in lex.kinds:
                    lex.push("\\`")
            i += 2
            continue
        if top == "$'":
            # ANSI-C quoting, where a backslash DOES escape: `$'\''` is one quote
            # character and the string is already closed.
            if c == "'":
                lex.pop()
            elif cmd.startswith("<<", i):
                i = _quoted_opener(cmd, i, lex, pending, found)
                continue
            i += 1
            continue
        if top == '"':
            if c == '"':
                lex.pop()
                i += 1
                continue
            if c == "`" or cmd.startswith("$(", i):
                i = _open_substitution(cmd, i, lex)
                continue
            if cmd.startswith("<<", i):
                i = _quoted_opener(cmd, i, lex, pending, found)
                continue
            i += 1
            continue
        # A command context: the top level, `$( … )`, `( … )` or a backtick.
        if cmd.startswith("$'", i):
            lex.push("$'")
            i += 2
            continue
        if c in ("'", '"'):
            lex.push(c)
            i += 1
            continue
        if c == "`" and top == "`":
            lex.pop()
            i += 1
            continue
        if c == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|()"):
            nl = cmd.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if c == "`" or cmd.startswith("$(", i) or cmd.startswith("((", i):
            i = _open_substitution(cmd, i, lex)
            continue
        if cmd.startswith("$[", i) or cmd.startswith("${", i):
            i = _skip_bracketed(cmd, i + 1)
            continue
        if c == "(":
            lex.push("(")
            i += 1
            continue
        if c == ")":
            if top in ("$(", "("):
                lex.pop()
            i += 1
            continue
        if cmd.startswith("<<", i):
            # `<<<` opens nothing: `<` ends a delimiter word, so its tag is
            # empty and the walk steps on — a here-string's word is inline.
            opened = _opener_word(cmd, i, "`" in lex.kinds)
            if opened is None:
                i += 2
                continue
            tag, quoted, end = opened
            doc = Heredoc(tag, quoted, _line_at(cmd, i), [], [], start=i)
            pending.append(_Pending(doc, lex.frames(), None))
            found.append(doc)
            i = end
            continue
        i += 1
    for doc in found:
        doc.body = "\n".join(doc.body)
    return found
