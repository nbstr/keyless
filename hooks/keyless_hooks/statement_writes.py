"""For one shell statement and one path it names: is the path WRITTEN?

Both arms of KL-SWITCH ask this of every operand of every statement — `switch`
for the pack's own `hooks.json`, `.keyless-hooks.json` and `config.json`,
`switch_settings` for a Claude Code settings file. The answer comes from the
operator that writes, never from the file merely being named:

    a redirect        `> f`, `>> f`, `&> f` — written, whatever the program;
                      onto a substitution, `> $(…)`, every file named is
    an interpreter    `python3 -c`, `perl -e`, `node -e`, `ruby -e`, `php -r`,
                      their here-document, here-string and piped forms: written
                      only when the PROGRAM writes it — see `programs`
    a pure reader     `cat`, `jq`, `grep`, … (`READ_HEADS`, `is_reader`): read
    a loop's words    `for n in …` whose variable only readers use (`loops`):
                      read
    an operator head  `cp`/`ln`/`install`/`rsync` sources, `dd if=`, `sed`
                      without `-i`, `awk` without in-place, `sort` without
                      `-o`, `python3 -m json.tool` without an output file,
                      `plutil -p`: read — see `written_operands`
    anything else     written. The set of programs that CAN write is
                      unbounded, so a program nobody has read is a writer

A pipe from `echo`/`printf` into an interpreter that reads its program from
stdin makes the echoed text that interpreter's program: its paths are the
interpreter statement's operands, judged by it.

Which file is protected is the caller's question, never this module's: every
entry point that has to recognise one takes `protected(path)`, a predicate on an
absolute path.
"""

import os
import re

from . import claude_settings, loops, programs, secretpaths, written_operands
from .executed import command_texts, flatten_run_substitutions
from .languages import is_foreign
from .shellview import (HEREDOC_OPEN, candidate_operands, delegated_head,
                        expand_local_assignments, file_operands_spanned,
                        head_of, heredocs,
                        positional_span, statement_spans, tokens, unquote,
                        words)

# debt: one module holds the reader table, the redirect parser, the views and
#       the per-operand judgment, because each answers part of one question —
#       is this path written — and none is read without the others.
#       Upgrade trigger: a third caller that needs only one of them, or the
#       code count passes 300 lines.
__all__ = ["READ_HEADS", "Statement", "statements_of", "views", "is_reader",
           "redirect_targets", "spells_settings", "writes_a_protected_file"]

# Programs that cannot rewrite a file's content, only report on it — the
# closed side of the allowlist, same discipline as `config.DEFAULT_NON_READERS`
# and for the same reason: the set of programs that CAN write is unbounded, so
# naming the readers is what fails toward blocking rather than toward allowing.
READ_HEADS = frozenset([
    "cat", "less", "more", "head", "tail", "jq", "grep", "egrep", "fgrep", "rg",
    "wc", "diff", "cmp", "ls", "stat", "file", "bat", "test", "[", "[[",
    "md5", "shasum", "sha256sum", "echo", "printf",
])

# `git`'s own read-only subcommands. `git show`, `git log -p` and friends
# print a file's content the same way `cat` does and belong on the list above
# in spirit; they are kept as a pair with the binary name because `git reset`
# and `git checkout` sit one word away and DO write.
_GIT_READ_SUBCOMMANDS = frozenset([
    "add", "diff", "log", "show", "status", "blame", "ls-files", "commit", "grep",
])

# Output redirects only. `<`, `<<<` and `<&` read a file rather than write one,
# and are deliberately absent — a protected file named after one of those is a
# read, judged by the rules above like any other.
_REDIRECT_OUT = re.compile(r"^\d*(?:>>|>\||&>>|&>|>)")


def redirect_targets(stmt):
    """Every raw token this statement's output is redirected onto."""
    toks = [stmt[a:b] for a, b in words(stmt)]
    out = []
    for i, tok in enumerate(toks):
        m = _REDIRECT_OUT.match(tok)
        if not m:
            continue
        remainder = tok[m.end():]
        if remainder:
            out.append(unquote(remainder))
        elif i + 1 < len(toks):
            out.append(unquote(toks[i + 1]))
    return out


def is_reader(head, stmt):
    if head in READ_HEADS:
        return True
    if head == "find":
        # A path lister, until it is told to delete or to run something on
        # what it matched.
        return "-delete" not in tokens(stmt) and not delegated_head(stmt)
    if head == "git":
        sub, _offset = positional_span(stmt, 0)
        return sub in _GIT_READ_SUBCOMMANDS
    return False


def views(cmd, base, interpreters):
    """(text, raw) for every view of one Bash command a write is looked for in.

    `base` is `cmd` with here-document bodies blanked, because a runbook that
    quotes a path in prose is not an act on it. The views over it: as written,
    an assignment resolved (`F=~/.config/keyless/hooks.json; echo x > $F`), and
    substitution delimiters flattened into the enclosing statement (quotes kept,
    so a quoted argument stays one word; only the delimiters of a substitution the
    shell runs, so `v=$(python3 -c '…open(p)…')` keeps the parentheses of its
    program and is judged as the read it is). Then every text the shell will RUN — a
    substitution body, `bash -c '…'`, and a here-document fed to a shell — from
    `executed.command_texts`. A program in a language of its own is not shell:
    `Statement` judges it as the program it is, so its text is never re-read as
    command lines.

    Substitution bodies come only from `command_texts`, which finds them on
    `executed.executed_view`: a backtick in single quotes, behind a backslash
    or in a quoted here-document is a character, not a substitution. Prose
    written to a file spells a path as markdown code,
    `` `~/.config/keyless/hooks.json` ``, and reading that span as a command
    makes the path a statement head nobody has read — a writer.

    `raw` is the unblanked text an interpreter's here-document is read from.
    """
    shells = frozenset(h for h in interpreters if not is_foreign(h))
    out = [(view, cmd) for view in
           [base, expand_local_assignments(base), flatten_run_substitutions(base)]]
    out.extend((text, text) for text in command_texts(cmd, shells))
    seen = set()
    unique = []
    for text, raw in out:
        if text in seen:
            continue
        seen.add(text)
        unique.append((text, raw))
    return unique


class Statement(object):
    __slots__ = ("text", "head", "redirected", "computed", "reader", "program")

    def __init__(self, text, head, program):
        self.text = text
        self.head = head
        self.redirected = redirect_targets(text)
        # `> $(…)` and `` > `…` `` write wherever the substitution prints, which
        # is decided at run time: every protected file the statement names may
        # be that target, so each one is judged written.
        self.computed = any(target.lstrip("\"").startswith(("$(", "`"))
                            for target in self.redirected)
        self.reader = is_reader(head, text)
        self.program = program

    def operands(self, interpreters):
        """(candidate, token offset or None) for every string that could name
        a file: the statement's own words, and the program's text."""
        out = list(file_operands_spanned(self.text, self.head, interpreters))
        out.extend(written_operands.script_operands(self.text, self.head))
        if self.computed:
            # A quoted substitution is one word the operand walk reads as prose;
            # the words inside it are what the redirect writes onto.
            for target in self.redirected:
                blanked = target
                for mark in ("$(", ")", "`", '"', "'"):
                    blanked = blanked.replace(mark, " ")
                out.extend((cand, None) for cand in candidate_operands(blanked))
        if self.program is not None:
            out.extend((cand, None) for cand in self.program.candidates())
        seen = set()
        unique = []
        for item in out:
            # The same string at two offsets is two operands: `sed -n 'w F' F`
            # names F as the script's write target and as its input.
            if item not in seen:
                seen.add(item)
                unique.append(item)
        return unique

    def writes(self, cand, start, path, cwd, protected):
        """Is `cand` written? `path` is what it resolves to, or None when it
        does not resolve; `protected(path)` names every file the caller guards,
        for a program string that resolves where `cand` could not."""
        if cand in self.redirected or self.computed:
            return True
        # An operator on the command line settles it first: `python3 -m
        # json.tool IN OUT` is read by its operands, not as a module nobody
        # has read.
        verdict = written_operands.writes(self.text, self.head, cand, start, path,
                                          cwd, secretpaths.resolve)
        if verdict is not None:
            return verdict
        if self.program is not None:
            return self.program.writes(_namer(cand, path, cwd, protected))
        return not self.reader


def statements_of(text, raw):
    """The `Statement`s of `text`, with each interpreter's program recovered.
    `raw` is the unblanked text the here-document bodies are read from."""
    spans = statement_spans(text)
    texts = [text[a:b] for a, b in spans]
    heads = [head_of(stmt) for stmt in texts]
    docs = heredocs(raw)
    used = set()
    progs = []
    for stmt, head in zip(texts, heads):
        progs.append(programs.program_of(stmt, head, _doc(stmt, docs, used)))
    piped = _piped(text, spans)
    out = [None] * len(texts)
    for index, (stmt, head) in enumerate(zip(texts, heads)):
        program = progs[index]
        if program is not None and program.stdin and index in piped:
            producer = texts[index - 1]
            program = program.fed(programs.produced_program(producer,
                                                            heads[index - 1]))
        out[index] = Statement(stmt, head, program)
        if index and out[index - 1].computed and \
                texts[index - 1].rstrip().endswith(("$(", "`")):
            # The body of the substitution a redirect writes onto is cut into a
            # statement of its own; what it names is that redirect's target.
            out[index].computed = True
    for stmt in out:
        # `for n in $(jq … <config>)`: see `loops`.
        if not stmt.reader and loops.reads_its_list(stmt, out):
            stmt.reader = True
    return out


def _piped(text, spans):
    """Indices of statements whose stdin is the previous statement's stdout."""
    out = set()
    for index in range(1, len(spans)):
        between = text[spans[index - 1][1]:spans[index][0]].strip()
        if between in ("|", "|&"):
            out.add(index)
    return out


_OPENER = HEREDOC_OPEN


def _doc(stmt, docs, used):
    """The here-document this statement opens. Matched on the opener line, and
    failing that on the delimiter — a view with an assignment expanded no
    longer spells the opener line it was cut from."""
    if "<<" not in stmt:
        return None
    found = programs.doc_for(stmt, [d for d in docs if id(d) not in used])
    if found is None:
        m = _OPENER.search(stmt)
        for doc in docs:
            if m and id(doc) not in used and doc.tag == m.group(2):
                found = doc
                break
    if found is not None:
        used.add(id(found))
    return found


def _literal_path(value, cwd):
    if value in (".", "./"):
        return os.path.normpath(cwd) if cwd else None
    if value in ("..", "../"):
        return os.path.dirname(os.path.normpath(cwd)) if cwd else None
    if value == "/":
        return "/"
    return secretpaths.resolve(value, cwd)


def _related(found, path):
    for a in {found, os.path.realpath(found)}:
        for b in {path, os.path.realpath(path)}:
            if a == b or b.startswith(a.rstrip("/") + "/") or a.startswith(b + "/"):
                return True
    return False


def _namer(cand, path, cwd, protected):
    """`names(value)` for one operand: does a string the program holds denote
    this path, a directory above it, or a file inside it?"""
    def names(value):
        value = value.strip()
        if not value:
            return False
        found = _literal_path(value, cwd)
        if found is None:
            # `$HOME/…`, `~user/…`: a path this process will not expand. A
            # path-shaped one may be this file.
            return value.startswith(("~", "$", "/")) or "/" in value
        if path is None:
            return value == cand or protected(found)
        return _related(found, path)
    return names


def spells_settings(text, explicit):
    """Does this text spell a settings file in pieces — a settings basename and
    the directory it lives in — whether or not any one word names it whole?"""
    flat = text.replace("'", "").replace('"', "").replace("\\", "")
    if not any(name in flat for name in claude_settings.SETTINGS_BASENAMES):
        return False
    if ".claude" in flat or "CLAUDE_CONFIG_DIR" in flat:
        return True
    return any(os.path.basename(os.path.dirname(p)) in flat for p in explicit)


def writes_a_protected_file(program, cwd, protected):
    """Does this program write ANY file `protected` accepts — a constant that
    resolves to one, or a target that is not a constant at all?"""
    def names(value):
        value = value.strip()
        found = _literal_path(value, cwd) if value else None
        if found is None:
            return bool(value) and (value.startswith(("~", "$", "/")) or "/" in value)
        return protected(found)
    return program.writes(names)
