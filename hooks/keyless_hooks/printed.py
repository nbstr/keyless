"""Which statements of a shell text put what they READ on the transcript.

A typed command and a script are judged by one standard — does a credential
reach the transcript — and a script needs the question asked of each statement,
because most of a script's reads go somewhere else:

    source .env                          loaded into the process
    TOKEN=$(grep '^TOKEN=' .env)         captured in a variable
    grep -q '^TOKEN=' .env               an exit code
    env > "$out"                         a file
    cat .env | docker login -u x …       another program's stdin
    cat .env                             the transcript

`printed_texts` returns the text with every statement of the other kinds
blanked, so a caller scans it as it scans a command and sees only what prints.
A statement prints when its output is not redirected, every later stage of its
pipeline passes its input through, no enclosing block is redirected or piped
away, and it runs at all: a function's body prints only where the function is
called by a statement that prints. `echo "$(cat .env)"` prints what the
substitution read, so the bodies inside a printing `echo` are texts of their
own, and so is the code a printing `bash -c` runs.

Silence is the answer wherever this cannot tell, because an ordinary script that
loads a dotenv file runs all day and a refusal of it costs every one of those.

debt: what stays open is output this does not follow — a loop reading the file
      (`while read … done < .env`), a variable captured and echoed later, a
      command traced by `set -x`, a here-document body holding a substitution,
      a reader in a language of its own (`python3 dump.py`), and a pipeline
      stage missing from `PASSES`.
      Upgrade trigger: a transcript shows a credential one of those printed.
"""

import re
from bisect import bisect_left

from .cwdwalk import MOVERS, Walk
from .executed import executed_view
from .localtexts import FED, SHELL_CODE, SUBSTITUTION, Text, feeds_a_shell
from .shellglob import LOCAL_SHELLS, local_shell_payloads
from .shellview import (HEREDOC_OPEN, delegated_heads, head_of, heredocs,
                        strip_heredocs, stripped, substitution_spans, tokens, words,
                        wrapper_command_strings)

__all__ = ["PASSES", "printed_texts", "prints_operands"]

# Programs that write their input's content to their output. A pipeline stage
# missing from here ends the trail: `docker login --password-stdin` reads the
# value and prints none of it.
PASSES = frozenset([
    "cat", "less", "more", "head", "tail", "bat", "grep", "egrep", "fgrep",
    "rg", "sed", "awk", "gawk", "sort", "uniq", "cut", "tr", "tee", "nl", "tac",
    "rev", "fold", "column", "paste", "strings", "xxd", "od", "hexdump",
    "base64", "jq", "yq",
])

_ECHOES = frozenset(["echo", "printf", "print"])

# A redirect of standard output, and the targets that are the transcript anyway.
_STDOUT = re.compile(r"^(?:1|&)?>(?:>|\|)?(?!&)(.*)$")
_SCREEN = frozenset(["/dev/stdout", "/dev/stderr", "/dev/tty"])

_QUIET_GREP = re.compile(r"^(?:-[A-Za-z]*[qclL][A-Za-z]*|--quiet|--silent|--count|"
                         r"--files-with(?:out)?-match(?:es)?)$")
_GREPS = frozenset(["grep", "egrep", "fgrep", "rg"])

_FUNCTION = re.compile(
    r"(?:^|(?<=[\s;]))(?:function[ \t]+([A-Za-z_][\w.:-]*)(?:[ \t]*\(\s*\))?"
    r"|([A-Za-z_][\w.:-]*)[ \t]*\(\s*\))\s*\{")

# What opens and closes a block, on the view with quotes blanked. A brace is a
# group only with a space inside it, as the shell reads it.
_BLOCK = re.compile(r"\{(?=\s)|(?<=[\s;])\}|\(|\)|(?<![\w$./-])(?:do|done|if|fi|case|esac)"
                    r"(?![\w./=-])")
_OPENS = {"}": "{", ")": "(", "done": "do", "fi": "if", "esac": "case"}
_AFTER_BLOCK = re.compile(r"\s*(?:\d?<\s*\S+\s*)?(?:\|(?!\|)|(?:1|&)?>(?!&))")

_DEPTH = 3


def printed_texts(text, cwds, depth=0):
    """[Text] — `text` with every statement that prints nothing blanked, then
    each text whose output a printing statement prints. Directory moves stay,
    so a walk over a view finds the directories the original had."""
    base, bodies = _opaque(_whole_redirects(_without_heredocs(text)))
    walk = Walk(base, cwds)
    spans = _outermost(walk.spans)
    prints = _printing(base, spans)
    view = list(base)
    out = []
    docs = None
    for (a, b), shown in zip(spans, prints):
        head = head_of(base[a:b])
        if not shown:
            if head not in MOVERS:
                view[a:b] = ["\n" if c == "\n" else " " for c in view[a:b]]
            continue
        if depth >= _DEPTH:
            continue
        # `find . -exec sh -c '…' \;` prints what the command it runs prints.
        heads = {head}.union(delegated_heads(base[a:b]))
        if heads & _ECHOES:
            for start, end in bodies[bisect_left(bodies, (a, 0)):bisect_left(bodies, (b, 0))]:
                out.extend(printed_texts(text[start:end], walk.at(a), depth + 1))
        if heads & LOCAL_SHELLS or wrapper_command_strings(base[a:b]):
            # `script -qc '…'`, `su -c '…'`: a wrapper's string prints as a
            # shell's payload does.
            for payload in local_shell_payloads(base[a:b], depth=1):
                out.extend(_as(SHELL_CODE, printed_texts(payload, walk.at(a), depth + 1)))
        if heads & LOCAL_SHELLS:
            docs = heredocs(text) if docs is None else docs
            for doc in docs:
                if doc.spans and text.rfind("\n", 0, doc.spans[0][0] - 1) < a \
                        < doc.spans[0][0] and feeds_a_shell(doc):
                    out.extend(_as(FED, printed_texts(doc.body, walk.at(a), depth + 1)))
    kind = SUBSTITUTION if depth else None
    return [Text(kind, "".join(view), cwds)] + out


# Readers that take their files as operands and are no pipeline filter.
_READERS = PASSES | frozenset(["diff", "comm", "zcat"])


def prints_operands(stmt, head):
    """Does this statement's program write the CONTENT of a file it names? An
    in-place edit, a quiet grep and a stage that keeps only names do not."""
    if head not in _READERS or head == "tee" or _quiet(stmt, head):
        return False
    if head == "sed" and any(tok.startswith(("-i", "--in-place")) for tok in tokens(stmt)):
        return False
    return not _drops_values(stmt, head)


def _as(kind, texts):
    return [texts[0]._replace(kind=kind)] + texts[1:]


def _without_heredocs(text):
    """`text` with here-document bodies AND their openers blanked, length kept.
    Every later view asks for the here-documents again, and finding them is most
    of the cost of reading a long script; with no opener left there are none."""
    if "<<" not in text:
        return text
    return HEREDOC_OPEN.sub(lambda m: " " * len(m.group(0)), strip_heredocs(text))


# `2>&1` and `>&2` move a descriptor and leave the output on the transcript.
_DUPLICATION = re.compile(r"\d*>&\s*(?:\d+|-)")


def _whole_redirects(text):
    """`text` with each `&` that belongs to a redirect taken off, length kept.
    The statement split cuts at every `&`, which would end the statement — and
    its pipeline — inside `2>&1 |`."""
    if "&" not in text:
        return text
    out = list(text)
    view = stripped(text)
    for m in _DUPLICATION.finditer(view):
        out[m.start():m.end()] = " " * (m.end() - m.start())
    for m in re.finditer(r"&(?=>)|(?<=(?<!\|)\|)&", view):
        out[m.start()] = " "
    return "".join(out)


def _opaque(text):
    """(`text` with each substitution read as one opaque word, their body spans).

    The length is kept, so every offset holds. A payload that hands an
    interpreter a substitution loses it here, which is the silent direction.
    """
    if "$(" not in text and "`" not in text:
        return text, []
    out = list(text)
    spans = []
    for a, b, backquoted in substitution_spans(executed_view(text)):
        start = a - (1 if backquoted else 2)
        end = min(b + 1, len(text))
        out[start:end] = "$" + "X" * (end - start - 1)
        spans.append((a, b))
    return "".join(out), spans


def _outermost(spans):
    """The statements themselves, without `statement_spans`' alternate readings
    of a wrapped head, which are suffixes of the statement before them."""
    out = []
    for a, b in spans:
        if not out or a >= out[-1][1]:
            out.append((a, b))
    return out


def _printing(base, spans):
    """For each statement, does its output reach the transcript?"""
    view = stripped(base)
    blocks, functions = _blocks(view)
    own = []
    muted = False
    for a, b in spans:
        stmt = base[a:b]
        away = _redirected(stmt)
        if away and stmt.split(None, 1)[0] == "exec" and not head_of(stmt):
            # `exec > log` sends everything after it to the file.
            muted = True
        own.append(not away and not muted)
    # Right to left, so each statement asks only the stage after it.
    out = list(own)
    onward = True
    for k in range(len(spans) - 1, -1, -1):
        onward = onward if _piped(view, spans, k) else True
        out[k] = own[k] and onward
        if k:
            stage = base[spans[k][0]:spans[k][1]]
            head = head_of(stage)
            onward = (out[k] and head in PASSES and not _quiet(stage, head)
                      and not _drops_values(stage, head))
    starts = [a for a, _b in spans]
    silenced = [0] * (len(spans) + 1)
    for a, b in blocks:
        silenced[bisect_left(starts, a)] += 1
        silenced[bisect_left(starts, b)] -= 1
    inside = 0
    for k in range(len(spans)):
        inside += silenced[k]
        out[k] = out[k] and not inside
    return _called(base, spans, out, functions)


def _piped(view, spans, k):
    if k + 1 >= len(spans):
        return False
    sep = view[spans[k][1]:spans[k + 1][0]].strip()
    return sep.startswith("|") and not sep.startswith("||")


def _redirected(stmt):
    toks = [stmt[a:b] for a, b in words(stmt)]
    for k, tok in enumerate(toks):
        m = _STDOUT.match(tok)
        if m:
            target = m.group(1) or (toks[k + 1] if k + 1 < len(toks) else "")
            return target.strip("'\"") not in _SCREEN
    return False


def _quiet(stmt, head):
    if head not in _GREPS:
        return False
    return any(_QUIET_GREP.match(tok) for tok in tokens(stmt))


def _drops_values(stmt, head):
    """A stage that keeps the NAME of each `NAME=value` line and nothing else."""
    if head == "cut":
        return bool(re.search(r"-d\s*['\"]?=", stmt)
                    and re.search(r"-f\s*1(?![\d,-])", stmt))
    if head == "sed":
        # `&` and `\\1` in the replacement put the value back.
        return "=.*" in stmt and not re.search(r"&|\\\d", stmt)
    if head in ("awk", "gawk"):
        return bool(re.search(r"-F\s*['\"]?=", stmt)
                    and re.search(r"print\s+\$1\s*[;}]", stmt)
                    and not re.search(r"\$(?!1\b)[\w(]", stmt))
    return False


def _blocks(view):
    """(spans of every block whose output is redirected or piped, and of every
    array literal, whose words `NAME=(env …)` run nothing;
    [(name, start, end)] for every function body)."""
    named = {m.end() - 1: m.group(1) or m.group(2) for m in _FUNCTION.finditer(view)}
    away = []
    arrays = set()
    functions = []
    stack = []
    for m in _BLOCK.finditer(view):
        mark = m.group(0)
        if mark in _OPENS:
            for depth in range(len(stack) - 1, -1, -1):
                if stack[depth][0] == _OPENS[mark]:
                    start = stack[depth][1]
                    del stack[depth:]
                    if start in named:
                        functions.append((named[start], start, m.start()))
                    if start in arrays or _AFTER_BLOCK.match(view, m.end()):
                        away.append((start, m.start()))
                    break
        else:
            stack.append((mark, m.start()))
            if mark == "(" and view.startswith("=", m.start() - 1):
                arrays.add(m.start())
    return away, functions


def _called(base, spans, prints, functions):
    """`prints`, with each function body silent until a printing statement
    outside every silent body calls the function."""
    if not functions:
        return prints
    functions = sorted(functions, key=lambda f: (f[1], -f[2]))
    parents, members = _nesting(spans, functions)
    named = {}
    for index, (name, _a, _b) in enumerate(functions):
        named.setdefault(name, []).append(index)
    out = [False] * len(spans)
    live = set()
    opened = set()
    pending = [None]
    while pending:
        body = pending.pop()
        if body in opened:
            continue
        opened.add(body)
        pending.extend(inner for inner, parent in enumerate(parents)
                       if parent == body and functions[inner][0] in live)
        for k in members.get(body, ()):
            out[k] = prints[k]
            called = tokens(base[spans[k][0]:spans[k][1]])[:1] if prints[k] else []
            if called and called[0] in named and called[0] not in live:
                live.add(called[0])
                pending.extend(index for index in named[called[0]]
                               if parents[index] in opened)
    return out


def _nesting(spans, functions):
    """(the function each function sits in, {function: statements directly in it}),
    None standing for the text outside them all."""
    parents = []
    members = {}
    stack = []
    coming = 0
    for k, (start, _end) in enumerate(spans):
        while coming < len(functions) and functions[coming][1] <= start:
            while stack and functions[stack[-1]][2] <= functions[coming][1]:
                stack.pop()
            parents.append(stack[-1] if stack else None)
            stack.append(coming)
            coming += 1
        while stack and functions[stack[-1]][2] <= start:
            stack.pop()
        members.setdefault(stack[-1] if stack else None, []).append(k)
    parents.extend([None] * (len(functions) - coming))
    return parents, members
