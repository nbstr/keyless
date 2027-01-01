"""Contract: `export_grammar.py --check` says drift exactly when a re-export
would change the tree.

`--check` and a re-export share one rendering of the corpus (`render`), and
`--check` compares the tree against it without writing anything. The cases:

* **Agree on a clean tree.** A rendering is the lines' UTF-8 and nothing else,
  and every committed file under `tests/hook_grammar/`, read back as the lines
  a re-export would hold, renders to its own bytes: a re-export that produced
  those lines changes nothing, and `drifted` says so. A copy of the pack alone,
  as the mutation driver makes, has no corpus to read, and says so.
* **Agree after a write.** What `write` puts in a directory, `drifted` finds no
  drift in, for text with non-ASCII characters, an empty file and a file with
  no final newline.
* **See every change a re-export would make**: one byte changed, a line gone, a
  file missing. A file the export does not write is not drift, since a
  re-export leaves it where it is.

Runnable alone:
    python3 tests/test_export_check.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import export_grammar  # noqa: E402
from harness import Suite  # noqa: E402


def run():
    s = Suite("export-check")
    _agree_on_the_clean_tree(s)
    _agree_after_a_write(s)
    _see_every_change(s)
    return s


def _lines(path):
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8")
    return text.splitlines(keepends=True)


def _agree_on_the_clean_tree(s):
    # The bytes are the lines, in UTF-8, and nothing besides.
    s.check("a rendering is the lines' UTF-8",
            export_grammar.render(["a\n", "\u00e9"]), b"a\n\xc3\xa9")
    out = export_grammar.OUT_DIR
    if not os.path.isdir(out):
        # The pack copied on its own, as the mutation driver copies it: the
        # corpus lives in the checkout around it. The rendering is judged above.
        s.check("the pack is copied without the checkout's corpus",
                os.path.isfile(os.path.join(os.path.dirname(export_grammar.HERE),
                                            "keyless_hook.py")), True)
        return
    names = sorted(n for n in os.listdir(out)
                   if n.endswith((".jsonl", ".json")) and n != "differences.json")
    s.check("the committed corpus is there", len(names) >= 5, True)
    files = {name: _lines(os.path.join(out, name)) for name in names}
    s.check("clean tree: no drift", export_grammar.drifted(out, files), [])


def _sample():
    return {
        "a.jsonl": ['{"text": "caf\u00e9 \u2192 x"}\n', '{"text": "\\\\n"}\n'],
        "b.json": ['{"k": 1}'],
        "c.jsonl": [],
    }


def _agree_after_a_write(s):
    root = tempfile.mkdtemp(prefix="keyless-export-check-")
    try:
        export_grammar.write(root, _sample())
        s.check("after a write: no drift", export_grammar.drifted(root, _sample()), [])
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _see_every_change(s):
    root = tempfile.mkdtemp(prefix="keyless-export-check-")
    try:
        export_grammar.write(root, _sample())
        changed = _sample()
        changed["a.jsonl"] = ['{"text": "cafe \u2192 x"}\n', changed["a.jsonl"][1]]
        s.check("one byte changed", export_grammar.drifted(root, changed), ["a.jsonl"])
        shorter = _sample()
        shorter["a.jsonl"] = shorter["a.jsonl"][:1]
        s.check("a line gone", export_grammar.drifted(root, shorter), ["a.jsonl"])
        os.remove(os.path.join(root, "c.jsonl"))
        s.check("a file missing", export_grammar.drifted(root, _sample()), ["c.jsonl"])
        export_grammar.write(root, _sample())
        with open(os.path.join(root, "extra.json"), "w") as fh:
            fh.write("{}")
        s.check("a file the export does not write is not drift",
                export_grammar.drifted(root, _sample()), [])
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    import harness
    suite = run()
    harness.cleanup()
    raise SystemExit(0 if suite.report() else 1)
