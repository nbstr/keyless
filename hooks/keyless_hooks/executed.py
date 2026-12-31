"""What the shell will EXECUTE, as opposed to what a command merely mentions.

`shellview` answers "which statement is this, and what is its head". This module
answers the question every command-shaped check asks before that one: which texts
inside a tool call are command lines at all. A substitution the shell runs, a
string handed to an interpreter, and a here-document body fed to one are each a
command line; the same characters in single quotes, a quoted heredoc, or behind a
backslash are prose.

KL-SWITCH answered that privately first. KL-VAULT kept reading the raw command,
so it refused a heredoc whose JSON quoted a vault verb in markdown backticks, and
it missed `echo "$(sh -c '<verb>')"` and `bash <<EOF` outright. One answer, shared,
is what makes the gates agree. KL-FILE reads the narrower set a LOCAL shell runs,
in `localtexts.py`, built on the same `executed_view`.
"""

from .cwdwalk import Walk
from .languages import BACKTICK_RUNS_SHELL, is_foreign
from .programs.shellword import produced_program
from .programs.source import LANGUAGE, doc_for, source_of
from .shellview import (flatten_substitutions, heredocs, head_of,
                        interpreter_payloads_at, statements_before,
                        statement_spans, statements, stripped, substitution_spans)

__all__ = ["executed_view", "flatten_run_substitutions", "fed_bodies", "process_commands", "work_bound",
           "command_texts", "command_texts_in"]


def executed_view(cmd, docs=None):
    """The command with every span the shell will NOT execute blanked: single-
    quoted strings, backslash-escaped characters, and the bodies of here-documents
    opened with a quoted delimiter. Length is preserved.

    Only this view is searched for `$( … )` and backticks. Prose written into a
    file — a report, an issue body, a prompt, a commit message — spells a verb as
    markdown code, `` `op read` ``, and inside single quotes, a quoted heredoc, or
    as `` \\` `` inside double quotes those backticks are characters. Replayed over
    real sessions, that was the whole of KL-SWITCH's false positives on its verb,
    and it was the reason KL-VAULT refused a heredoc carrying a JSON mission
    description. Inside double quotes, and inside an unquoted heredoc body, the
    same backticks DO run, so those stay visible — and quote characters inside an
    unquoted body are literal text, so no quote tracking happens there.
    """
    if docs is None:
        docs = heredocs(cmd)
    out = list(cmd)
    literal_body = set()
    live_body = set()
    for doc in docs:
        for start, end in doc.spans:
            (literal_body if doc.quoted else live_body).update(range(start, end))
    for k in literal_body:
        out[k] = " "
    n = len(cmd)
    i = 0
    in_double = False
    while i < n:
        if i in literal_body or i in live_body:
            i += 1
            continue
        c = cmd[i]
        if c == "\\":
            # An escaped character is literal, and blanking it is what keeps
            # `git commit -m "the \`op read\` verb"` from reading as a
            # substitution. A backslash-newline is a continuation; blanking both
            # characters joins nothing the statement scan relies on here.
            for k in range(i, min(i + 2, n)):
                out[k] = " "
            i += 2
            continue
        if c == "$" and not in_double and cmd.startswith("$'", i):
            # ANSI-C quoting, where a backslash escapes: `$'\''` is one quote
            # character, so the string closes at the NEXT unescaped `'`.
            close = i + 2
            while close < n and cmd[close] != "'":
                close += 2 if cmd[close] == "\\" else 1
            stop = min(close + 1, n)
            out[i:stop] = [" "] * (stop - i)
            i = close + 1
            continue
        if c == '"':
            in_double = not in_double
        elif c == "'" and not in_double:
            close = cmd.find("'", i + 1)
            close = n if close < 0 else close
            for k in range(i, min(close + 1, n)):
                out[k] = " "
            i = close + 1
            continue
        i += 1
    return "".join(out)


_FLATTEN_DEPTH = 8


def flatten_run_substitutions(text, depth=0):
    """`text` with the delimiters of every substitution the shell RUNS blanked,
    length preserved, so `cat $(echo .env)` reads as one statement headed `cat`.

    `$( … )` in single quotes keeps its delimiters: no shell runs it, and
    inlining it would hand its words to the program that receives the text.
    """
    if "$(" not in text and "`" not in text:
        return text
    if depth >= _FLATTEN_DEPTH:
        # Deeper than anybody writes: blank every delimiter, quoted or not. That
        # can only add an operand.
        return flatten_substitutions(text)
    out = list(text)
    for a, b, backquoted in substitution_spans(executed_view(text)):
        for k in range(a - (1 if backquoted else 2), a):
            out[k] = " "
        out[a:b] = flatten_run_substitutions(text[a:b], depth + 1)
        if b < len(text):
            out[b] = " "
    return "".join(out)


def fed_bodies(docs, interpreters):
    """The command lines inside here-document bodies handed to a program that
    runs them as code.

    For a SHELL — `bash <<EOF`, `ssh host <<EOF` — that is the whole body: every
    line is a command, whether or not the delimiter was quoted, because quoting
    stops EXPANSION, never execution.

    For a language of its own — `python3 - <<'PY'` — no line is a shell command,
    and reading one as shell is what refused Python's `pass` statement and a line
    of prose inside a Python string as vault reads. What such a body returns is a
    back-quoted span in a language where backticks run a shell (Perl, Ruby, PHP);
    what it hands a process API is `process_commands`' to read. A body fed to an
    unquoted delimiter is still EXPANDED by the outer shell first; `command_texts`
    reads those `$(…)` off the enclosing text, where they stay visible.
    """
    return [body for _doc, body in _fed_bodies(docs, interpreters)]


def _fed_bodies(docs, interpreters):
    """[(Heredoc, command line)] — `fed_bodies`, each with the document it is in."""
    out = []
    for doc in docs:
        heads = [h for h in (head_of(stmt) for stmt in statements(doc.opener))
                 if h in interpreters]
        if not heads:
            continue
        if not all(is_foreign(h) for h in heads):
            out.append((doc, doc.body))
            continue
        if any(h in BACKTICK_RUNS_SHELL for h in heads):
            view = executed_view(doc.body)
            out.extend((doc, doc.body[a:b]) for a, b, backquoted in substitution_spans(view)
                       if backquoted)
    return out


def process_commands(text, docs, interpreters):
    """The commands the foreign programs in `text` hand to a process API — inline
    code, a here-string, a here-document, or text piped in by `echo`, `printf`
    or `cat <<EOF`. `process_calls.py` says which calls those are."""
    return [command for _at, command in _process_commands(text, docs, interpreters)]


def _process_commands(text, docs, interpreters):
    """[(offset, command)] — `process_commands`, each with the offset of the
    statement that hands it on."""
    if not any(head in text for head in LANGUAGE):
        return []
    # Imported at its use: compiling its patterns costs every call that runs no
    # other language a millisecond.
    from .process_calls import may_start_a_process, shell_commands
    if not may_start_a_process(text):
        return []
    out = []
    view = None
    spans = statement_spans(text)
    unused = list(docs)
    before = statements_before(spans)
    for idx, (start, end) in enumerate(spans):
        stmt = text[start:end]
        head = head_of(stmt)
        if head not in LANGUAGE or head not in interpreters:
            continue
        source = source_of(stmt, head, _take_doc(stmt, unused))
        k = before[idx] if source.stdin else -1
        if k >= 0:
            view = stripped(text) if view is None else view
            if view[spans[k][1]:spans[k + 1][0]].strip() in ("|", "|&"):
                source = source.fed(_fed_through(text[spans[k][0]:spans[k][1]], unused))
        for code in source.texts:
            out.extend((start, command) for command in shell_commands(source.language, code))
    return out


def _take_doc(stmt, unused):
    doc = doc_for(stmt, unused)
    if doc is not None:
        unused.remove(doc)
    return doc


def _fed_through(producer, unused):
    head = head_of(producer)
    if head == "cat":
        doc = _take_doc(producer, unused)
        return doc.body if doc is not None else None
    return produced_program(producer, head)


def _read_as_payload(doc, text, payloads):
    """True when a here-document inside a quoted string sits whole in a payload:
    the payload is a text of its own, and there the opener's real head decides
    what the body is. On the enclosing line the head is the shell the string was
    handed to, `bash -c 'cat <<EOF …'`, which reads data as commands."""
    if not doc.nested or not doc.spans:
        return False
    source = text[doc.start:doc.spans[-1][1]]
    return any(source in payload for payload in payloads)


# debt: `command_texts` follows at most _TEXT_DEPTH levels of nesting, so a command
#       nesting a verb four interpreters or substitutions deep is read as its
#       outer layers only. Measured against the checks' own adversarial corpus,
#       the deepest real spelling is three levels.
#       Upgrade trigger: an adversarial case or a replayed session reaches a verb
#       at depth four.
_TEXT_DEPTH = 3

_WORK_FLOOR = 1 << 18


def work_bound(text):
    """How many characters of command text one call may unfold into before the
    scan stops. Never a count of texts: seventy harmless `sh -c` strings used one
    up and hid the string after them. It grows with the input, so no ordinary
    call comes near it, and `vaultscan` REFUSES a call that passes it."""
    return _WORK_FLOOR + 8 * len(text or "")


def command_texts(cmd, interpreters):
    """Every text the shell will RUN as a command line, starting from `cmd`.

    Four extractors, applied to each other's output until nothing new appears: a
    substitution the shell executes, a string handed to an interpreter, a
    here-document body fed to one, and a command a program in another language
    hands to a process API. Applying them once each to the outer command
    was not enough in either direction:

    * `echo "$(sh -c 'op read x')"` — the substitution body is an interpreter
      call, and the verb is inside ITS quoted payload. Neither extractor alone
      reaches it.
    * `sh -c 'echo "$(op read x)"'` — the payload holds a double-quoted
      substitution, which the statement scan blanks with the rest of the quote.

    Substitutions are looked for on `executed_view`, so markdown backticks in
    single quotes, a quoted heredoc or an escaped backtick are not read as
    commands. The body is sliced from the RAW text at the offsets the view found.
    """
    return [text for text, _cwds in command_texts_in(cmd, interpreters)]


def command_texts_in(cmd, interpreters, start=None):
    """[(text, cwds)] — `command_texts`, each text with the directories it runs
    in when `start` is the list `cmd` starts in, and None when it is None.

    `cd sub && bash -c 'bash ../k.sh'` runs `../k.sh` from `sub`: a text nested
    in a statement runs where that statement does (`cwdwalk`). One text run from
    two directories is two texts, since a script it names may be two files.
    """
    out = []
    seen = set()
    left = work_bound(cmd)
    frontier = [(cmd or "", start)]
    for level in range(_TEXT_DEPTH + 1):
        nxt = []
        for text, cwds in frontier:
            key = (text, None if cwds is None else tuple(cwds))
            if left < 0 or key in seen or not text.strip():
                continue
            left -= len(text)
            seen.add(key)
            out.append((text, cwds))
            if level == _TEXT_DEPTH:
                continue
            at = Walk(text, cwds).at if cwds is not None else _nowhere
            docs = heredocs(text)
            nxt.extend((text[a:b], at(a))
                       for a, b, _ in substitution_spans(executed_view(text, docs)))
            payloads = interpreter_payloads_at(text, interpreters, depth=1)
            nxt.extend((payload, at(offset)) for offset, payload in payloads)
            # At the last level a payload is returned and not opened, so there a
            # body inside it is still read from here.
            opened = level + 1 < _TEXT_DEPTH
            inside = [payload for _offset, payload in payloads]
            fed = [doc for doc in docs if not (opened and _read_as_payload(doc, text, inside))]
            nxt.extend((body, at(doc.start)) for doc, body in _fed_bodies(fed, interpreters))
            nxt.extend((command, at(offset))
                       for offset, command in _process_commands(text, docs, interpreters))
        frontier = nxt
    return out


def _nowhere(_offset):
    return None
