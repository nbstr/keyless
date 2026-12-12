"""For one shell statement and one path it names: is the path WRITTEN?

`checks/switch_settings` asks this of every operand of every statement. The
answer comes from the operator that writes, never from the file merely being
named:

    a redirect        `> f`, `>> f`, `&> f` — written, whatever the program
    an interpreter    `python3 -c`, `perl -e`, `node -e`, `ruby -e`, `php -r`,
                      their here-document, here-string and piped forms: written
                      only when the PROGRAM writes it — see `programs`
    a pure reader     `cat`, `jq`, `grep`, … (`switch._is_reader`): read
    an operator head  `cp`/`ln`/`install`/`rsync` sources, `dd if=`, `sed`
                      without `-i`, `awk` without in-place, `sort` without
                      `-o`, `python3 -m json.tool` without an output file,
                      `plutil -p`: read — see `written_operands`
    anything else     written. The set of programs that CAN write is
                      unbounded, so a program nobody has read is a writer

A pipe from `echo`/`printf` into an interpreter that reads its program from
stdin makes the echoed text that interpreter's program: its paths are the
interpreter statement's operands, judged by it.
"""

import os
import re

from . import claude_settings, programs, secretpaths, written_operands
from .checks import switch
from .shellview import file_operands_spanned, head_of, heredocs, statement_spans

__all__ = ["Statement", "statements_of", "spells_settings", "writes_a_settings_file"]


class Statement(object):
    __slots__ = ("text", "head", "redirected", "reader", "program")

    def __init__(self, text, head, program):
        self.text = text
        self.head = head
        self.redirected = switch._redirect_targets(text)
        self.reader = switch._is_reader(head, text)
        self.program = program

    def operands(self, interpreters):
        """(candidate, token offset or None) for every string that could name
        a file: the statement's own words, and the program's text."""
        out = list(file_operands_spanned(self.text, self.head, interpreters))
        out.extend(written_operands.script_operands(self.text, self.head))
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

    def writes(self, cand, start, path, cwd, explicit):
        if cand in self.redirected:
            return True
        # An operator on the command line settles it first: `python3 -m
        # json.tool IN OUT` is read by its operands, not as a module nobody
        # has read.
        verdict = written_operands.writes(self.text, self.head, cand, start, path,
                                          cwd, secretpaths.resolve)
        if verdict is not None:
            return verdict
        if self.program is not None:
            return self.program.writes(_namer(cand, path, cwd, explicit))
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
    return out


def _piped(text, spans):
    """Indices of statements whose stdin is the previous statement's stdout."""
    out = set()
    for index in range(1, len(spans)):
        between = text[spans[index - 1][1]:spans[index][0]].strip()
        if between in ("|", "|&"):
            out.add(index)
    return out


_OPENER = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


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


def _namer(cand, path, cwd, explicit):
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
            return value == cand or claude_settings.is_settings_path(found, explicit)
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


def writes_a_settings_file(program, cwd, explicit):
    """Does this program write ANY settings file — a constant that resolves to
    one, or a target that is not a constant at all?"""
    def names(value):
        value = value.strip()
        found = _literal_path(value, cwd) if value else None
        if found is None:
            return bool(value) and (value.startswith(("~", "$", "/")) or "/" in value)
        return claude_settings.is_settings_path(found, explicit)
    return program.writes(names)
