"""The program a shell reads from a pipe: `echo '<cmd>' | sh`.

A shell given no script operand and no `-c` — or given `-s` — reads its
program from stdin, so `echo 'railway variables' | sh` runs the print verb as
surely as `sh -c 'railway variables'` does. The vault gates read `-c` strings,
here-documents fed to a shell, and `cat F | sh` (`scripts.py`); a program piped
in by any other producer ran unseen.

Two answers, by what the producer is:

* **A literal.** `echo` or `printf` with no expansion in its arguments prints
  text fixed in the command, and that text is the shell's program. It is
  returned as a command line, read like any `-c` string.
* **Anything else.** `curl … | sh`, `echo "$CMD" | bash`, `printf '%s' "$(…)" |
  sh -s` hand the shell a program nothing here can read before it runs. It is
  returned as UNDECIDABLE, and the caller refuses it outside a seal: inside
  `keyless run --sealed` nothing it prints reaches the transcript, so the
  same pipe there is the remedy the refusal names.

`cat F | sh` is neither: `scripts.py` reads F as a script file.

The consumer may be the shell itself, or `keyless run … -- <shell>`; in the
second case the program runs under that run's seal, if it has one.
"""

import re

from .executed import executed_view
from .scripts import SHELLS, _shell_operand
from .seal import keyless_run_tail
from .shellview import (head_of, heredocs, rest_after_head,
                        statements_before, statement_spans, statements,
                        stripped, substitution_spans, unquote, words)

__all__ = ["piped_programs", "piped_programs_at"]

LITERAL = "literal"
UNDECIDABLE = "undecidable"

_PRINTERS = frozenset(["echo", "printf"])


def piped_programs(text):
    """[(kind, payload, sealed)] for every shell in `text` that reads its
    program from a pipe.

    `kind` is LITERAL, with `payload` the program text, or UNDECIDABLE, with
    `payload` the producer statement as written. `sealed` is True when the
    shell is the child of a sealed `keyless run`.
    """
    return [found[1:] for found in piped_programs_at(text)]


def piped_programs_at(text):
    """[(offset, kind, payload, sealed)] — `piped_programs`, each with the offset
    in `text` of the shell that runs it, which is where it runs."""
    if not text:
        return []
    out = [(at, LITERAL, program, False) for at, program in _substituted_programs(text)]
    if "|" not in text:
        return out
    view = stripped(text)
    spans = statement_spans(text)
    before = statements_before(spans)
    for idx in range(1, len(spans)):
        k = before[idx]
        if k < 0:
            continue
        prev_start, prev_end = spans[k]
        between = view[prev_end:spans[k + 1][0]]
        if between.count("|") != 1 or "||" in between or "|&" in between:
            continue
        consumer = text[spans[idx][0]:spans[idx][1]]
        sealed = _reads_stdin(consumer)
        if sealed is None:
            continue
        producer = text[prev_start:prev_end]
        head = head_of(producer)
        if head == "cat" and _has_operand(producer):
            continue
        programs = _literal_programs(producer, head)
        at = spans[idx][0]
        if programs is None:
            out.append((at, UNDECIDABLE, producer.strip(), sealed))
        else:
            out.extend((at, LITERAL, program, sealed) for program in programs)
    return out


# Where a substitution's OUTPUT is run as code: the command word itself, or the
# code a shell is handed — `eval "$(…)"`, `sh -c "$(…)"`, `source <(…)`.
_RUNS_ITS_ARGUMENT = frozenset(["eval", "source", "."]) | SHELLS


def _substituted_programs(text):
    """[(offset, program)] — the programs a literal printer hands a shell through
    a substitution, each with the offset of the substitution:
    `$(echo '<cmd>')` as a command, `eval "$(echo …)"`, `bash -c "$(printf …)"`,
    and `sh <(echo …)`, `bash < <(echo …)`, `source <(echo …)`.

    Only a LITERAL producer counts. A substitution that builds its output at
    run time is how `eval "$(brew shellenv)"` and `$(which python3) x.py` are
    written every day, and refusing those would block the working path; the
    pipe form's UNDECIDABLE answer stays the pipe's."""
    view = executed_view(text, heredocs(text))
    out = []
    for a, b, backquoted in substitution_spans(view):
        if _runs_output(view, a - (1 if backquoted else 2), command_word=True):
            out.extend((a, program) for program in
                       _literal_programs(text[a:b].strip(), head_of(text[a:b].strip())) or [])
    for m in re.finditer(r"<\(", view):
        depth, j = 1, m.end()
        while j < len(view) and depth:
            depth += {"(": 1, ")": -1}.get(view[j], 0)
            j += 1
        body = text[m.end():j - 1 if depth == 0 else len(view)].strip()
        if _runs_output(view, m.start(), command_word=False):
            out.extend((m.start(), program)
                       for program in _literal_programs(body, head_of(body)) or [])
    return out


def _runs_output(view, at, command_word):
    """True when what stands at `at` is run as code: the statement's first word
    (`command_word`), or an argument of `eval`, `source` or a shell."""
    before = re.split(r"[;&|(\n]", view[:max(at, 0)])[-1]
    stmts = statements(before)
    head = head_of(stmts[-1]) if stmts else ""
    if head:
        return head in _RUNS_ITS_ARGUMENT
    # Nothing but keywords, `!`, wrappers and assignments stands before it, so it is
    # the command itself, unless it is glued to one of them: `X=$(…)`.
    return command_word and (not before or before[-1].isspace())


def _reads_stdin(stmt):
    """None when `stmt` is not a shell reading its program from stdin; else
    whether it runs sealed — a `keyless run` child is followed one level."""
    head = head_of(stmt)
    sealed = False
    if head == "keyless":
        tail, sealed = keyless_run_tail(stmt)
        inner = statements(tail)
        if not inner:
            return None
        stmt = inner[0]
        head = head_of(stmt)
    if head not in SHELLS:
        return None
    kind, _word = _shell_operand(stmt)
    if kind != "stdin" or "<" in stripped(stmt):
        # A script operand, `-c`, `-n`, or stdin redirected from a file or a
        # here-document — each read by its own extractor.
        return None
    return sealed


def _has_operand(stmt):
    rest = rest_after_head(stmt)
    toks = [rest[a:b] for a, b in words(rest)]
    return any(t and t != "-" and not t.startswith("-") for t in toks)


def _literal_programs(stmt, head):
    """The texts `echo`/`printf` prints, or None when it is not one or its
    arguments expand. Two readings when escapes are present: with `\\n`
    taken as a newline and without, since `echo` differs across shells."""
    if head not in _PRINTERS:
        return None
    raw = [stmt[a:b] for a, b in words(stmt)]
    try:
        args = raw[raw.index(head) + 1:] if head in raw else raw[1:]
    except ValueError:
        return None
    if any(_expands(tok) for tok in args):
        return None
    toks = [_unquoted(tok) for tok in args]
    if head == "echo":
        while toks and toks[0] in ("-n", "-e", "-E", "-ne", "-en"):
            toks = toks[1:]
        text = " ".join(toks)
    else:
        if not toks:
            return None
        text = _printf(toks[0], toks[1:])
    readings = [text]
    escaped = text.replace("\\n", "\n").replace("\\t", "\t")
    if escaped != text:
        readings.append(escaped)
    return readings


def _expands(tok):
    """True when the shell substitutes something into this word."""
    if tok.startswith("'") and tok.endswith("'") and len(tok) >= 2:
        return False
    return "$" in tok or "`" in tok


def _unquoted(tok):
    if tok[:1] in ("'", '"') and tok[-1:] == tok[:1] and len(tok) >= 2:
        return tok[1:-1]
    return unquote(tok).replace("\\", "")


def _printf(fmt, args):
    """`printf FMT ARGS…` for the `%s` and `%%` directives, the format reused
    while arguments remain, as printf does."""
    slots = fmt.count("%s")
    if not slots or not args:
        return fmt.replace("%%", "%").replace("%s", "")
    out = []
    for i in range(0, len(args), slots):
        chunk = args[i:i + slots] + [""] * (slots - len(args[i:i + slots]))
        piece = fmt.replace("%%", "\0")
        for value in chunk:
            piece = piece.replace("%s", value, 1)
        out.append(piece.replace("\0", "%"))
    return "".join(out)
