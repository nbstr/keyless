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
is what makes the gates agree. KL-FILE and KL-ENV do not read through it yet —
KL-FILE also flattens substitutions into their enclosing statement, so the move
is not a swap — and that is tracked as nbstr/keyless#82.
"""

from .languages import BACKTICK_RUNS_SHELL, is_foreign
import re

from .shellview import heredocs, head_of, interpreter_payloads, statement_spans, statements, \
    substitution_spans, tokens, words

__all__ = ["executed_view", "fed_bodies", "printed_programs", "command_texts"]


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


def fed_bodies(docs, interpreters):
    """The command lines inside here-document bodies handed to a program that
    runs them as code.

    For a SHELL — `bash <<EOF`, `ssh host <<EOF` — that is the whole body: every
    line is a command, whether or not the delimiter was quoted, because quoting
    stops EXPANSION, never execution.

    For a language of its own — `python3 - <<'PY'` — no line is a shell command,
    and reading one as shell is what refused Python's `pass` statement and a line
    of prose inside a Python string as vault reads. The only shell such a body can
    hold is a back-quoted span in a language where backticks run one (Perl, Ruby,
    PHP), and only those spans are returned. A body fed to an unquoted delimiter
    is still EXPANDED by the outer shell first; `command_texts` reads those `$(…)`
    off the enclosing text, where they stay visible.
    """
    out = []
    for doc in docs:
        heads = [h for h in (head_of(stmt) for stmt in statements(doc.opener))
                 if h in interpreters]
        if not heads:
            continue
        if not all(is_foreign(h) for h in heads):
            out.append(doc.body)
            continue
        if any(h in BACKTICK_RUNS_SHELL for h in heads):
            view = executed_view(doc.body)
            out.extend(doc.body[a:b] for a, b, backquoted in substitution_spans(view)
                       if backquoted)
    return out


# Programs whose OUTPUT is their arguments, so the text a shell reads from them is
# known before anything runs: `echo '<verb>' | sh` runs `<verb>` exactly as
# `sh -c '<verb>'` does.
_PRINTERS = frozenset(["echo", "printf"])

# Programs that pass what they read through unchanged, so `echo … | cat | sh`
# feeds `sh` what `echo` printed.
_PASS_THROUGH = frozenset(["cat", "tee"])

# `printf` directives that consume one argument and print it as text.
_PRINTF_DIRECTIVE = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[sbdiqcuxXoeEfgG]")

_ESCAPES = {"n": "\n", "t": "\t", "r": "\n", "\\": "\\"}


def _decode_escapes(text):
    """`\\n` as the newline `printf` and `echo -e` print, so a printed program of
    two lines is read as two statements."""
    return re.sub(r"\\([ntr\\])", lambda m: _ESCAPES[m.group(1)], text)


def _printed(stmt):
    """What a printer statement writes to stdout, or None when `stmt` is not one.

    Quoting is removed and backslash escapes are decoded, which is what `printf`
    always does and `echo -e` (and zsh's `echo`) does. A `printf` format is
    applied to its arguments, re-used while arguments remain, as the builtin does.
    """
    head = head_of(stmt)
    if head not in _PRINTERS:
        return None
    toks = tokens(stmt)
    try:
        args = toks[toks.index(head) + 1:]
    except ValueError:
        return None
    if head == "echo":
        while args and re.fullmatch(r"-[neE]+", args[0]):
            args = args[1:]
        return _decode_escapes(" ".join(args))
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        return ""
    fmt, rest = args[0], args[1:]
    if not _PRINTF_DIRECTIVE.search(fmt):
        return _decode_escapes(fmt + "".join(" " + a for a in rest))
    out = []
    while True:
        out.append(_PRINTF_DIRECTIVE.sub(lambda _m: rest.pop(0) if rest else "", fmt))
        if not rest:
            break
    return _decode_escapes("".join(out))


def _shell_reader(stmt, interpreters):
    """True when `stmt` runs a SHELL that takes code on stdin: an interpreter that
    is not a language of its own, and not `eval`, which reads only its arguments."""
    head = head_of(stmt)
    return head in interpreters and head != "eval" and not is_foreign(head)


def _pipelines(text):
    """Each pipeline in `text` as its stages, left to right. Statements are joined
    when ONLY `|` or `|&` stands between them; `||` and every other separator ends
    the pipeline."""
    out, current, last_end = [], [], None
    for start, end in statement_spans(text):
        if last_end is not None and start < last_end:
            continue  # an alternate reading of the statement just taken
        between = text[last_end:start].strip() if last_end is not None else ""
        if current and between not in ("|", "|&"):
            out.append(current)
            current = []
        current.append(text[start:end])
        last_end = end
    if current:
        out.append(current)
    return out


def _process_substitutions(view):
    """(start, end) of each `<( … )` body, over an executed view."""
    out = []
    for m in re.finditer(r"<\(", view):
        depth, j = 1, m.end()
        while j < len(view) and depth:
            depth += {"(": 1, ")": -1}.get(view[j], 0)
            j += 1
        out.append((m.end(), j - 1 if depth == 0 else len(view)))
    return out


def printed_programs(text, interpreters, docs=None):
    """The command lines a shell will run that ARRIVE AS ANOTHER PROGRAM'S OUTPUT,
    when that program is a printer whose output is its own arguments.

    Four doors, every one a spelling of `sh -c '<verb>'` that no quoted payload
    and no heredoc body carries:

    * a pipe into a shell — `echo '<verb>' | sh`, `printf … | bash`, through any
      `cat` or `tee` between them;
    * a substitution in COMMAND position — `$(echo <verb>)` — or handed to a shell
      as its code, `eval "$(echo <verb>)"`, `bash -c "$(printf …)"`;
    * a process substitution a shell reads — `sh <(echo …)`, `bash < <(echo …)`,
      `source <(echo …)`.

    A shell fed by any other program — `curl … | sh`, `cat script | sh` — runs
    text nothing here can see before it runs, and is not answered here.
    """
    out = []
    for stages in _pipelines(text):
        for i in range(1, len(stages)):
            if not _shell_reader(stages[i], interpreters):
                continue
            j = i - 1
            while j > 0 and head_of(stages[j]) in _PASS_THROUGH:
                j -= 1
            printed = _printed(stages[j])
            if printed and printed.strip():
                out.append(printed)
    view = executed_view(text, docs)
    for a, b, backquoted in substitution_spans(view):
        opener = a - (1 if backquoted else 2)
        before = re.split(r"[;&|(\n]", view[:max(opener, 0)])[-1].strip()
        first = before.split()[0] if before else ""
        if before and not (first in interpreters and not is_foreign(first)):
            continue
        printed = _printed(text[a:b].strip())
        if printed and printed.strip():
            out.append(printed)
    for a, b in _process_substitutions(view):
        before = re.split(r"[;&|(\n]", view[:a - 2])[-1].strip()
        first = before.split()[0] if before else ""
        if not (first in ("source", ".") or (first in interpreters and not is_foreign(first))):
            continue
        printed = _printed(text[a:b].strip())
        if printed and printed.strip():
            out.append(printed)
    return out


# debt: `command_texts` follows at most _TEXT_DEPTH levels of nesting and returns
#       at most _TEXT_LIMIT texts, so a command nesting a verb four interpreters or
#       substitutions deep, or burying it past sixty-four other payloads, is read
#       as its outer layers only. Measured against the checks' own adversarial
#       corpus, the deepest real spelling is three levels.
#       Upgrade trigger: an adversarial case or a replayed session reaches a verb
#       at depth four, or KL-VAULT/KL-RUNNER decisions log a call whose text count
#       hit the limit.
_TEXT_DEPTH = 3
_TEXT_LIMIT = 64


def command_texts(cmd, interpreters):
    """Every text the shell will RUN as a command line, starting from `cmd`.

    Four extractors, applied to each other's output until nothing new appears:
    a substitution the shell executes, a string handed to an interpreter, a
    here-document body fed to one, and a printer's output a shell reads
    (`printed_programs`). Applying them once each to the outer command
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
    out = []
    seen = set()
    frontier = [cmd or ""]
    for level in range(_TEXT_DEPTH + 1):
        nxt = []
        for text in frontier:
            if not text.strip() or text in seen or len(out) >= _TEXT_LIMIT:
                continue
            seen.add(text)
            out.append(text)
            if level == _TEXT_DEPTH:
                continue
            docs = heredocs(text)
            nxt.extend(text[a:b] for a, b, _ in substitution_spans(executed_view(text, docs)))
            nxt.extend(interpreter_payloads(text, interpreters, depth=1))
            nxt.extend(fed_bodies(docs, interpreters))
            nxt.extend(printed_programs(text, interpreters, docs))
        frontier = nxt
    return out
