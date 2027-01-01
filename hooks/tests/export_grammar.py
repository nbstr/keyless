#!/usr/bin/env python3
"""Export every input the shell grammar receives, with Python's answer to each.

    python3 hooks/tests/export_grammar.py            write tests/hook_grammar/
    python3 hooks/tests/export_grammar.py --check    regenerate, write nothing,
                                                     and fail where a re-export
                                                     would change a file

`tests/hook_grammar.rs` holds the Rust port of the grammar (`src/hook/shell/`)
to `shellview`, `shellglob`, `languages`, `executed`, `bindings` and
`pattern_token` call by call. The parity harness cannot do that: it compares
whole verdicts, so a grammar function no ported check calls yet is never
reached, and two wrong answers can cancel inside one check. This file writes
three corpora, each line one input text and every call made on it, each with
the answer Python gave (`{"text": t, "calls": [[fn, other args, answer], ...]}`):

  battery.jsonl      every distinct call the battery makes into the grammar,
                     traced while it runs (`grammar_trace`): its in-process
                     layers, every hook it spawns, and every case of the
                     generated parity corpus driven through the hook. The
                     arguments are exactly what the checks passed, recursion
                     included.
  generated.jsonl    `grammar_generated`'s strings from a fixed seed, each put
                     through every grammar function with the default lists.
  lookarounds.jsonl  the lookaround regexes ADR 0006 has rewritten for the
                     `regex` crate, run by Python's `re` on every input they
                     see in the two corpora above and on strings drawn from
                     each pattern's own alphabet, one call per line.

plus `lists.json`, the default lists a call names as `{"default": <name>}`
rather than spelling; `chars.json`, every code point Python's `isspace` and
`isdigit` and `re`'s `\\d` accept; and `wrappers.json`, the wrapper option
grammar the head walk reads, row for row.

A call is self-contained and needs no file: the grammar reads nothing but its
arguments. The temporary directory the battery runs in is this run's own, its
names are drawn from a fixed seed, and it is written `@TMP@`; the home
directory is `@HOME@` and this checkout `@REPO@`. An export that still names
the machine refuses to write. A call whose strings are not valid UTF-8 (a lone
surrogate the battery feeds on purpose) has no Rust form, because the payload
parser refuses it before any check runs, so it is counted and left out. So is a
call whose arguments run past `grammar_trace.MAX_CALL`: the battery's size-cap
cases, megabyte runs of one character. Every offset a traced call carries is
remapped onto the normalised string it indexes, because a placeholder is not as
long as the path it replaces.
"""

import argparse
import contextlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS_ROOT = os.path.dirname(HERE)
REPO = os.path.dirname(HOOKS_ROOT)
OUT_DIR = os.path.join(REPO, "tests", "hook_grammar")

sys.path.insert(0, HERE)
sys.path.insert(0, HOOKS_ROOT)

import grammar_trace  # noqa: E402

SEED = 20261213


class ExportRefused(Exception):
    """The export would carry something it must not. Nothing is written."""


# ── a temporary directory whose names do not change between runs ──────────

class _SeededNames(object):
    """`tempfile`'s name sequence, drawn from a fixed seed."""

    characters = "abcdefghijklmnopqrstuvwxyz0123456789_"

    def __init__(self):
        self.rng = random.Random(SEED)

    def __iter__(self):
        return self

    def __next__(self):
        return "".join(self.rng.choice(self.characters) for _ in range(8))


def _private_tmp():
    base = tempfile.mkdtemp(prefix="keyless-grammar-export-")
    tempfile.tempdir = base
    os.environ["TMPDIR"] = base
    tempfile._name_sequence = _SeededNames()
    tempfile._get_candidate_names = lambda: tempfile._name_sequence
    return base


# ── running the battery under the tracer ───────────────────────────────────

def _shim(trace_dir):
    shim = tempfile.mkdtemp(prefix="shim-")
    with open(os.path.join(shim, "sitecustomize.py"), "w") as fh:
        fh.write(grammar_trace.SITECUSTOMIZE)
    os.environ["KEYLESS_GRAMMAR_TRACE"] = trace_dir
    targets = os.path.join(shim, "targets.json")
    with open(targets, "w", encoding="utf-8") as fh:
        json.dump(grammar_trace.targets(), fh)
    os.environ[grammar_trace.TARGETS_ENV] = targets
    os.environ["PYTHONPATH"] = os.pathsep.join(
        [shim] + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p])
    real_run = subprocess.run

    def run(argv, *a, **kw):
        # A spawn that builds its own environment drops the two variables the
        # trace rides on; put them back for a hook, and only for a hook.
        env = kw.get("env")
        if env is not None and isinstance(argv, (list, tuple)) and len(argv) >= 2 \
                and str(argv[1]).endswith(("keyless_engine.py", "keyless_hook.py")):
            env = dict(env)
            env["KEYLESS_GRAMMAR_TRACE"] = trace_dir
            env["PYTHONPATH"] = os.environ["PYTHONPATH"]
            env[grammar_trace.TARGETS_ENV] = os.environ[grammar_trace.TARGETS_ENV]
            kw["env"] = env
        return real_run(argv, *a, **kw)

    subprocess.run = run
    return shim


def trace_battery(trace_dir):
    handle = grammar_trace.install(os.path.join(trace_dir, "exporter.jsonl"))
    try:
        import harness
        import run as battery  # noqa: F401 - imports every layer
        import test_latency
        import parity_generated
        layers = [m for m in (sys.modules[n] for n in sorted(sys.modules))
                  if getattr(m, "__name__", "").startswith("test_")
                  and hasattr(m, "run") and m.__name__ != "test_latency"]
        failures = []
        for module in layers:
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                suite = module.run()
            if suite.failures:
                failures.append((module.__name__, suite.failures[:3]))
        test_latency.ROUNDS = 1
        with contextlib.redirect_stdout(io.StringIO()):
            test_latency.measure()
        generated = 0
        for _site, payload in parity_generated.cases(harness.fixtures()):
            harness.drive(payload)
            generated += 1
        if failures:
            raise ExportRefused("the battery is red under the tracer, so its calls "
                                "are not a corpus: %r" % failures)
        return generated
    finally:
        grammar_trace.uninstall(handle)


def _traced_calls(trace_dir):
    calls = set()
    for name in sorted(os.listdir(trace_dir)):
        with open(os.path.join(trace_dir, name), encoding="utf-8",
                  errors="surrogatepass") as fh:
            for line in fh:
                calls.add(line.rstrip("\n"))
    return calls


# ── what the corpus must not carry ─────────────────────────────────────────

def _normaliser(tmp):
    """`norm(text) -> (normalised, remap)`: every machine path in `text` written
    as its placeholder, and a function taking a code-point offset into `text` to
    the same position in the result. A placeholder is not as long as the path it
    replaces, so an offset recorded against the path has to move with it; one
    inside a replaced path lands on the placeholder's start."""
    home = os.path.expanduser("~")
    spellings = {}
    for path, token in ((tmp, "@TMP@"), (REPO, "@REPO@"), (home, "@HOME@")):
        for spelling in {path, os.path.realpath(path)}:
            spellings.setdefault(spelling, token)
    ordered = sorted(spellings, key=len, reverse=True)
    rx = re.compile("|".join(re.escape(p) for p in ordered)
                    + r"|(?P<pid>/tmp/[A-Za-z0-9._]+)-%d-" % os.getpid())

    def norm(text):
        edits = []          # (start, end, replacement length), in `text`
        out = []
        at = 0
        for m in rx.finditer(text):
            new = (m.group("pid") + "-@PID@-") if m.group("pid") else spellings[m.group(0)]
            out.append(text[at:m.start()])
            out.append(new)
            edits.append((m.start(), m.end(), len(new)))
            at = m.end()
        out.append(text[at:])

        def remap(i):
            shift = 0
            for start, end, size in edits:
                if end <= i:
                    shift += size - (end - start)
                elif start < i:
                    return start + shift
            return i + shift
        return "".join(out), remap
    return norm


def _normalise_call(fn, args, norm):
    """A traced call with its strings normalised and every offset it carries
    remapped onto the normalised string it indexes."""
    def strings(v):
        if isinstance(v, str):
            return norm(v)[0]
        if isinstance(v, list):
            return [strings(x) for x in v]
        if isinstance(v, dict):
            return {k: strings(x) for k, x in v.items()}
        return v
    if not args or not isinstance(args[0], str):
        return strings(args)
    text, remap = norm(args[0])
    rest = strings(args[1:])
    if fn == "executed_view" and rest and isinstance(rest[0], list):
        for doc in rest[0]:
            doc["heredoc"]["spans"] = [[remap(a), remap(b)] for a, b in doc["heredoc"]["spans"]]
    elif fn == "resolve":
        for pair in rest[0]["dict"]:
            pair[1][1] = remap(pair[1][1])
        rest[1] = remap(rest[1])
    elif fn == "only_reads_elsewhere":
        rest[1] = remap(rest[1])
    elif fn == "is_unmistakable_regex" and rest[0] >= 0:
        rest[0] = remap(rest[0])
    return [text] + rest


def _audit(name, lines):
    home = os.path.expanduser("~")
    user = os.path.basename(home)
    frags = [f for f in (home, os.path.realpath(home), REPO, os.path.realpath(REPO),
                         tempfile.gettempdir()) if f and len(f) > 4]
    word = re.compile(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(user))
    for i, line in enumerate(lines):
        for f in frags:
            if f in line:
                raise ExportRefused("%s line %d still names a machine path" % (name, i + 1))
        if len(user) >= 3 and word.search(line):
            raise ExportRefused("%s line %d names the account" % (name, i + 1))


def _encodable(obj):
    try:
        json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


# ── the generated matrix ────────────────────────────────────────────────────

def matrix(text):
    """Every grammar function on one string, with the default lists."""
    from keyless_hooks import config, shellview
    cfg = config.Config()
    interps = {"set": sorted(cfg.interpreters)}
    lists = grammar_trace.encode(grammar_trace.Lists(
        {k: getattr(cfg, k) for k in ("interpreters", "pattern_tools",
                                      "pattern_subcommands")}))
    head = shellview.head_of(text)
    toks = shellview.tokens(text)
    raw = [text[a:b] for a, b in shellview.words(text)]
    docs = grammar_trace.encode(shellview.heredocs(text))
    view = shellview.stripped(text)
    calls = [(fn, [text]) for fn in (
        "strip_quoted", "heredocs", "strip_heredocs", "stripped", "statement_spans",
        "statements", "words", "unquote", "tokens", "is_wrapper", "walk_head",
        "head_of", "head_or_wrapper", "candidate_operands",
        "flatten_substitutions", "substitution_spans", "first_positional",
        "delegated_head", "delegated_heads", "head_readings", "option_values",
        "wrapper_command_strings", "rest_after_head", "expand_local_assignments",
        "expansion", "shell_globs", "local_shell_payloads", "executed_view",
        "literal_bindings", "received")]
    calls += [
        ("separator_positions", [view]),
        ("assignment_split", [text, False]),
        ("assignment_split", [text, True]),
        ("positional_span", [text, 0]),
        ("positional_span", [text, 1]),
        ("positional_span", [text, 2]),
        ("substitution_payloads", [text, 2]),
        ("substitution_payloads", [text, 1]),
        ("interpreter_payloads", [text, interps, 2]),
        ("interpreter_payloads", [text, interps, 1]),
        ("file_operands", [text, head, interps]),
        ("file_operands_spanned", [text, head, interps]),
        ("file_operands_spanned", [text, "bash", interps]),
        ("keeps_glob", [text, [head]]),
        ("keeps_glob", [text, ["", "find"]]),
        ("runs_local_shell_code", [head, toks]),
        ("is_foreign", [head]),
        ("runs_inline_code", [head, raw]),
        ("fed_bodies", [docs, interps]),
        ("command_texts", [text, interps]),
        ("pattern_token_start", [text, head, lists]),
        ("pattern_token_start", [text, "grep", lists]),
        ("pattern_token_start", [text, "git", lists]),
        ("is_unmistakable_regex", [text, -1]),
    ]
    # Where arithmetic can open, and past either end.
    for at in sorted({0, len(text), len(text) + 1}
                     | {i for i, c in enumerate(text) if c in "$("}):
        calls.append(("arithmetic_end", [text, at]))
    for a, _b in shellview.words(shellview.strip_heredocs(text)):
        calls.append(("is_unmistakable_regex", [text, a]))
    bindings = grammar_trace.encode(grammar_trace.functions()["literal_bindings"](text))
    for before in sorted({0, len(text) // 2, len(text)}):
        calls.append(("resolve", [text, bindings, before]))
    for m in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", text):
        calls.append(("only_reads_elsewhere", [text, m.group(0), m.start()]))
        break
    return calls


# ── the rewritten lookarounds, as Python's `re` runs them ─────────────────

_KEYWORDS = sorted(["do", "then", "else", "elif", "while", "until", "if"])
_CUT = re.compile(r"(?:^|[\s;&|(){}\n])(%s)(?=[\s\n])" % "|".join(_KEYWORDS))
_BAIL = re.compile(
    r"(?:^|[\s;&|])(?:for|select|case|while|until|if|function|do|done|fi|esac)(?=[\s;&|]|$)")
_DQUOTE = re.compile(r'(?<!\\)"')
_HEREDOC_OPEN = None


def _heredoc_open():
    global _HEREDOC_OPEN
    if _HEREDOC_OPEN is None:
        from keyless_hooks.heredoc_lex import HEREDOC_OPEN
        _HEREDOC_OPEN = HEREDOC_OPEN
    return _HEREDOC_OPEN


_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])")


def _occurrences(text, name):
    rx = re.compile(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(name))
    return [m.start() for m in rx.finditer(text)]


def lookaround(probe, args):
    if probe == "keyword_cut":
        return [m.end(1) for m in _CUT.finditer(args[0])]
    if probe == "keyword_bail":
        return bool(_BAIL.search(args[0]))
    if probe == "name_occurrences":
        return _occurrences(args[0], args[1])
    if probe == "var_refs":
        return [[m.start(), m.end(), m.group(1) or m.group(2)]
                for m in _VAR.finditer(args[0])]
    if probe == "unescaped_dquote":
        return bool(_DQUOTE.search(args[0]))
    if probe == "heredoc_open":
        return [[m.start(), m.end(), m.group(1), m.group(2)]
                for m in _heredoc_open().finditer(args[0])]
    raise ValueError(probe)


_ALPHABETS = {
    "keyword_cut": ("do", "then", "else", "elif", "while", "until", "if", "done", "d",
                    "o", "x", " ", "\n", "\t", ";", "&", "|", "(", ")", "{", "}",
                    "\x1c", " ", " ", "é"),
    "keyword_bail": ("for", "select", "case", "while", "until", "if", "function", "do",
                     "done", "fi", "esac", "don", "f", "x", " ", "\n", "\t", ";", "&",
                     "|", "\x1c", " ", "é"),
    "name_occurrences": ("P", "PA", "x", "_", "1", "$", "{", "}", "=", " ", ".", "é"),
    "var_refs": ("$", "{", "}", "P", "Q", "_", "9", "x", " ", ".", "/", "-", ":", "é"),
    "unescaped_dquote": ("\"", "\\", "a", " ", "\n", "'", "é"),
    "heredoc_open": ("<", "<<", "<<<", "<<-", "-", " ", "\t", "'", "\"", "E", "OF", "_",
                     "1", "x", "é", "\n"),
}


def lookaround_inputs(calls):
    """Every input each rewritten pattern sees in `calls`, plus its alphabet."""
    from keyless_hooks import shellview
    inputs = {probe: set() for probe in _ALPHABETS}
    for fn, args in calls:
        if fn == "separator_positions":
            inputs["keyword_cut"].add((args[0],))
        elif fn == "literal_bindings" and args[0]:
            inputs["keyword_bail"].add((shellview.stripped(args[0]),))
        elif fn == "only_reads_elsewhere":
            inputs["name_occurrences"].add((args[0], args[1]))
        elif fn == "resolve":
            inputs["var_refs"].add((args[0],))
        elif fn == "received" and isinstance(args[0], str) and len(args[0]) >= 2:
            inputs["unescaped_dquote"].add((args[0][1:-1],))
        elif fn == "heredocs" and "<<" in args[0]:
            inputs["heredoc_open"].add((args[0],))
    rng = random.Random(SEED)
    for probe, alphabet in _ALPHABETS.items():
        for _ in range(4000):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(12)))
            if probe == "name_occurrences":
                inputs[probe].add((text, rng.choice(("P", "PA", "x", "_", "P_1"))))
            else:
                inputs[probe].add((text,))
    return inputs


# ── output ─────────────────────────────────────────────────────────────────

def _default_lists():
    """The lists a call can name instead of spelling: the defaults."""
    from keyless_hooks import config
    cfg = config.Config()
    return {
        "interpreters": {"set": sorted(cfg.interpreters)},
        "lists": grammar_trace.encode(grammar_trace.Lists(
            {k: getattr(cfg, k) for k in ("interpreters", "pattern_tools",
                                          "pattern_subcommands")})),
    }


def _compact(args, defaults):
    """`args` with every value equal to a default list replaced by its name."""
    names = {json.dumps(v, sort_keys=True): k for k, v in defaults.items()}
    out = []
    for a in args:
        key = names.get(json.dumps(a, sort_keys=True))
        out.append({"default": key} if key else a)
    return out


def _grouped(calls, defaults):
    """One line per input text: `{"text": t, "calls": [[fn, rest, out], ...]}`.

    A call is grouped under its first argument when that is a string, which is
    every function but `fed_bodies`; those are grouped under `null`. The text is
    written once per line however many functions read it."""
    groups, skipped = {}, 0
    for fn, args in calls:
        if not _encodable(args):
            skipped += 1
            continue
        out = grammar_trace.answer(fn, args)
        if not _encodable(out):
            skipped += 1
            continue
        if args and isinstance(args[0], str):
            key, rest = args[0], args[1:]
        else:
            key, rest = None, args
        entry = json.dumps([fn, _compact(rest, defaults), out], sort_keys=True,
                           ensure_ascii=False)
        groups.setdefault(key, set()).add(entry)
    lines = []
    for key in sorted(groups, key=lambda k: (k is not None, k or "")):
        lines.append('{"calls": [%s], "text": %s}\n' % (
            ", ".join(sorted(groups[key])), json.dumps(key, ensure_ascii=False)))
    return lines, skipped


def _line(fn, args, out):
    return json.dumps({"fn": fn, "args": args, "out": out}, sort_keys=True,
                      ensure_ascii=False) + "\n"


def build(trace):
    """{file name: lines}, and the counts to print."""
    import grammar_generated
    counts = {}
    traced = set()
    if trace is not None:
        norm, raw = trace
        oversize = set()
        for line in raw:
            call = json.loads(line)
            if call.get("oversize"):
                oversize.add(call["fn"])
                continue
            args = _normalise_call(call["fn"], call["args"], norm)
            traced.add((call["fn"], json.dumps(args, sort_keys=True, ensure_ascii=False)))
        counts["oversize functions"] = len(oversize)
    battery = [(fn, json.loads(args)) for fn, args in sorted(traced)]
    generated = []
    for text in grammar_generated.strings():
        generated.extend(matrix(text))
    defaults = _default_lists()
    counts["battery calls"] = len(battery)
    counts["generated calls"] = len(generated)
    files = {"lists.json": [json.dumps(defaults, sort_keys=True, indent=1) + "\n"]}
    files["battery.jsonl"], counts["battery skipped"] = _grouped(battery, defaults)
    files["generated.jsonl"], counts["generated skipped"] = _grouped(generated, defaults)
    probes = lookaround_inputs(battery + generated)
    files["lookarounds.jsonl"] = sorted(set(
        _line(probe, list(args), lookaround(probe, args))
        for probe, inputs in probes.items() for args in inputs
        if _encodable(list(args))))
    files["chars.json"] = [json.dumps(_char_classes(), sort_keys=True) + "\n"]
    files["wrappers.json"] = [json.dumps(_wrapper_table(), sort_keys=True, indent=1) + "\n"]
    return files, counts


def _wrapper_table():
    """`wrappers.GRAMMAR`, every field of every row, which the Rust table in
    `src/hook/shell/wrapper_table.rs` is held to."""
    from keyless_hooks.wrappers import GRAMMAR
    return {name: {"short": g.short, "long": g.long, "positionals": g.positionals,
                   "shape": g.shape, "strings_after": g.strings_after,
                   "drops_positional": g.drops_positional,
                   "numeric_option": g.numeric_option,
                   "args_are_string": g.args_are_string}
            for name, g in GRAMMAR.items()}


def _char_classes():
    """Every code point Python's `str.isspace()`, `str.isdigit()` and `re`'s
    `\\d` accept, which the Rust side spells differently and is held to here."""
    digit = re.compile(r"\d")
    return {
        "isspace": [cp for cp in range(0x110000) if chr(cp).isspace()],
        "isdigit": [cp for cp in range(0x110000) if chr(cp).isdigit()],
        "re_digit": [cp for cp in range(0x110000) if digit.match(chr(cp))],
    }


def render(lines):
    """The bytes `write` puts in a file for `lines`, and `--check` compares."""
    return "".join(lines).encode("utf-8")


def write(out_dir, files):
    for name, lines in files.items():
        _audit(name, lines)
    os.makedirs(out_dir, exist_ok=True)
    for name, lines in files.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(render(lines))


def drifted(out_dir, files):
    """The names whose file in `out_dir` is not, byte for byte, what `write`
    would put there: one comparison, against the one rendering, so `--check`
    says drift exactly when a re-export would change the tree."""
    out = []
    for name in sorted(files):
        path = os.path.join(out_dir, name)
        try:
            with open(path, "rb") as fh:
                held = fh.read()
        except OSError:
            out.append(name)
            continue
        if held != render(files[name]):
            out.append(name)
    return out


def _show_drift(name, committed, fresh):
    """The lines one side holds and the other does not, a few of each, so a
    drift says what moved rather than only that something did."""
    have = set()
    if os.path.exists(committed):
        with open(committed, encoding="utf-8", errors="surrogatepass") as fh:
            have = set(fh)
    want = set(fresh)
    for label, lines in (("only committed", have - want), ("only fresh", want - have)):
        print("  %s %s: %d line(s)" % (name, label, len(lines)))
        for line in sorted(lines)[:3]:
            print("    %s" % line.rstrip("\n")[:300])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="regenerate, write nothing, and fail where a re-export "
                         "would change the tree")
    args = ap.parse_args(argv)

    tmp = _private_tmp()
    trace_dir = tempfile.mkdtemp(prefix="trace-")
    work = tempfile.mkdtemp(prefix="cwd-")
    os.chdir(work)
    try:
        _shim(trace_dir)
        driven = trace_battery(trace_dir)
        raw = _traced_calls(trace_dir)
        files, counts = build((_normaliser(tmp), raw))
        if args.check:
            for name, lines in files.items():
                _audit(name, lines)
        else:
            write(OUT_DIR, files)
        print("traced     %6d distinct lines (%d generated parity cases driven)"
              % (len(raw), driven))
        for name in sorted(files):
            print("%-18s %6d lines" % (name, len(files[name])))
        for key in sorted(counts):
            print("%-18s %6d" % (key, counts[key]))
        if args.check:
            drift = drifted(OUT_DIR, files)
            if drift:
                print("DRIFT: %s differ from a fresh export; run export_grammar.py"
                      % ", ".join(drift))
                for name in drift:
                    _show_drift(name, os.path.join(OUT_DIR, name), files[name])
                return 1
            print("no drift")
        return 0
    except ExportRefused as exc:
        sys.stderr.write("REFUSED: %s\n" % exc)
        return 1
    finally:
        os.chdir("/")
        try:
            import harness
            harness.cleanup()
        except ImportError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
