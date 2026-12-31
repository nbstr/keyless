"""Regenerate `src/hook/programs/python/fixtures.json`, the differential
fixture that holds the Rust Python reader (`src/hook/programs/python/`) to this
pack's `programs/python.py` and CPython's own `ast.parse`.

    python3 -I hooks/tests/export_python_reader.py

run from the repository root, with the CPython the pack is tested on (3.14).

Two kinds of input:

    corpus        every Python program the parity corpora
                  (`tests/hook_parity/*.jsonl`) hand an interpreter, recovered
                  the way KL-SWITCH recovers one: `statement_writes.views`,
                  `statements_of`, and the statement's program source. Re-read
                  on every run, so a program a new corpus case adds is added.
    recorded      the hand-written adversarial programs (one per rule and table
                  entry), the syntax set (programs CPython accepts and
                  rejects), and seeded one-edit variants, which are INPUTS: they
                  are carried from the fixture itself, with the paths each is
                  checked against.

Every ANSWER is recomputed on every run: `parses` from `ast.parse`, and each
check from `programs.python.writes` with the pure namer below, which
`mod_tests.rs` implements identically. Nothing in an answer is copied from the
previous fixture.
"""

import ast
import json
import os
import posixpath
import sys
import tempfile
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "hooks"))

from keyless_hooks import config  # noqa: E402
from keyless_hooks.programs import python  # noqa: E402
from keyless_hooks.shellview import strip_heredocs  # noqa: E402
from keyless_hooks.statement_writes import statements_of, views  # noqa: E402

FIXTURE = os.path.join(ROOT, "src", "hook", "programs", "python", "fixtures.json")
CORPORA = [os.path.join(ROOT, "tests", "hook_parity", name)
           for name in ("battery.jsonl", "generated.jsonl")]
COMMAND = "python3 -I hooks/tests/export_python_reader.py"

HOME = "/Users/you"
CWD = "/work/proj"
STANDARD = [HOME + "/.config/keyless/hooks.json", HOME + "/.claude/settings.json",
            CWD + "/out.txt"]


def resolve(value):
    """The absolute path a string names, or None when it cannot resolve."""
    v = value.strip()
    if not v:
        return ""
    if v == "~" or v.startswith("~/"):
        v = HOME + v[1:]
    elif v.startswith("~") or "$" in v:
        return None
    if not v.startswith("/"):
        v = CWD + "/" + v
    return posixpath.normpath(v)


def namer(path):
    """Does a string denote `path`, a directory above it, or a file below it?"""
    def names(value):
        v = value.strip()
        if not v:
            return False
        found = resolve(v)
        if found is None:
            return v.startswith(("~", "$", "/")) or "/" in v
        return (found == path or path.startswith(found.rstrip("/") + "/")
                or found.startswith(path + "/"))
    return names


def parses(program):
    try:
        ast.parse(program)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return True


def corpus_programs():
    cfg = config.load(tempfile.mkdtemp())
    out = []
    for corpus in CORPORA:
        for line in open(corpus, encoding="utf-8"):
            try:
                payload = json.loads(json.loads(line)["stdin"])
            except (ValueError, KeyError, TypeError):
                continue
            tool_input = payload.get("tool_input") if isinstance(payload, dict) else None
            command = tool_input.get("command") if isinstance(tool_input, dict) else None
            if not isinstance(command, str) or "python" not in command:
                continue
            for text, raw in views(command, strip_heredocs(command), cfg.interpreters):
                for stmt in statements_of(text, raw):
                    source = stmt.program.source if stmt.program is not None else None
                    if source is None or source.language != "python" or not source.known:
                        continue
                    for program in source.texts:
                        if program not in out:
                            out.append(program)
    return out


def main():
    # A program the syntax set holds on purpose warns; the answer is what matters.
    warnings.filterwarnings("ignore", category=SyntaxWarning)
    recorded = json.load(open(FIXTURE, encoding="utf-8"))["rows"]
    paths = {row["program"]: [p for p, _ in row["checks"]] for row in recorded}
    inputs = [(program, "corpus") for program in corpus_programs()]
    seen = {program for program, _ in inputs}
    for row in recorded:
        if row["kind"] != "corpus" and row["program"] not in seen:
            inputs.append((row["program"], row["kind"]))
            seen.add(row["program"])
    rows = []
    for program, kind in inputs:
        checks = paths.get(program, STANDARD)
        rows.append({"program": program, "parses": parses(program),
                     "checks": [[p, bool(python.writes(program, namer(p)))] for p in checks],
                     "kind": kind})
    with open(FIXTURE, "w", encoding="utf-8") as out:
        out.write('{"regenerate": %s,\n"rows": [\n' % json.dumps(COMMAND))
        out.write(",\n".join(json.dumps(row) for row in rows))
        out.write("\n]}\n")
    print("%d rows: %d corpus, %d recorded" % (
        len(rows), sum(k == "corpus" for _, k in inputs),
        sum(k != "corpus" for _, k in inputs)))


if __name__ == "__main__":
    main()
