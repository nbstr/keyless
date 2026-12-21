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

from .scripts import SHELLS, _shell_operand
from .seal import keyless_run_tail
from .shellview import head_of, statement_spans, statements, stripped, unquote, words

__all__ = ["piped_programs"]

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
    if not text or "|" not in text:
        return []
    view = stripped(text)
    spans = statement_spans(text)
    out = []
    for idx in range(1, len(spans)):
        prev_start, prev_end = spans[idx - 1]
        between = view[prev_end:spans[idx][0]]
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
        if programs is None:
            out.append((UNDECIDABLE, producer.strip(), sealed))
        else:
            out.extend((LITERAL, program, sealed) for program in programs)
    return out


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
    toks = [stmt[a:b] for a, b in words(stmt)][1:]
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
