#!/usr/bin/env python3
"""Export every hook call the battery makes, as cases the parity harness replays.

    python3 hooks/tests/export_corpus.py            write the committed corpora
    python3 hooks/tests/export_corpus.py --check    regenerate into a scratch
                                                    directory and fail on any drift

The parity harness (`tests/hook_parity.rs`) runs the Python engine and
`keyless hook` on the same case and compares what each did. A case is only worth
that if it is the call the battery really made, so this file does not restate the
battery's payloads: it RUNS the battery, with the one function every layer calls
(`harness.drive`) and every place that reaches the engine without it wrapped, and
writes down what reached the hook.

The sites outside `drive`, each wrapped where it reaches the engine:

  * `test_latency._time_once`, five spawns of the hook (the two interpreter
    baselines it also times are not hook calls and are not recorded);
  * `test_failopen._broken_tree`, a spawn against a copy of the pack;
  * `test_failopen._raising_check`, `engine.evaluate` in-process;
  * `test_false_positive_write`'s `_unsound_verdict`, `literal_write.run`
    in-process;
  * `test_no_value_reaches_a_transcript`'s two `verdict` helpers,
    `vault_cli.run` in-process with a `Config` built in the test.

An in-process site hands the engine a parsed payload and a `Config` object. Its
case is the payload's JSON and a `hooks.json` holding every list that differs
from the defaults, which `config.load` turns back into the same `Config`. What a
site does AROUND the call (a stubbed function, a truncated module, a check that
raises) is the test's condition, not the input, and is not part of the case: the
case is the call an intact engine would get.

A case is self-contained. Every temporary directory or file a payload, an
environment override or a fixture file names, absolutely or as `../<name>`
beside another, is snapshotted at the moment of the call into a
content-addressed tree, and its path is replaced by a placeholder the harness
expands to where it built that tree:

  @TREE:<id>@       the tree's directory, as spelled by `tempfile`
  @REALTREE:<id>@   the same directory, symlinks resolved
  @TREENAME:<id>@   the tree's directory name, for `../<name>` from a sibling
  @SELF@            inside a tree's own files, that tree's directory
  @STATE@           the case's hook state directory
  @HOME@            the case's isolated home
  @REPO@            this checkout
  @TMPBASE@         the temporary directory itself, for a path a test names
                    under it without creating it

The hook state directory `drive` shares across a run is NOT an input: it only
accumulates other cases' decision rows and views, so every replay gets a fresh
one. A test that hands `drive` its own state directory gets that directory's
snapshot as the case's starting state.

Nothing personal leaves this machine: an export that still names the real home
directory, the account name or a path outside the placeholders refuses to write.
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import contextlib

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS_ROOT = os.path.dirname(HERE)
REPO = os.path.dirname(HOOKS_ROOT)
OUT_DIR = os.path.join(REPO, "tests", "hook_parity")
HOOK = os.path.join(HOOKS_ROOT, "keyless_engine.py")

sys.path.insert(0, HERE)
sys.path.insert(0, HOOKS_ROOT)

import harness  # noqa: E402
from parity_snapshot import (_NOT_OURS, _ROOT_RE, ExportRefused, Normaliser, _observed,  # noqa: E402
                             _site, Recorder)

# ── wrapping the battery ────────────────────────────────────────────────────

def _cfg_to_hooks_json(cfg):
    """The `hooks.json` that `config.load` turns back into `cfg`."""
    from keyless_hooks import config as C
    defaults = C.Config()
    patch = {}
    for key in ("protected", "allowed", "non_readers", "interpreters", "pattern_tools",
                "pattern_subcommands", "vault_verbs", "vendor_runners",
                "secret_segments"):
        got, base = getattr(cfg, key), getattr(defaults, key)
        if isinstance(got, frozenset):
            if got != base:
                patch[key] = sorted(got)
        elif list(got) != list(base):
            patch[key] = [list(x) if isinstance(x, tuple) else x for x in got]
    if list(cfg.secret_pairs) != list(defaults.secret_pairs):
        raise ExportRefused("a Config with its own secret_pairs has no hooks.json form")
    if cfg.enabled is not True:
        patch["enabled"] = cfg.enabled
    if cfg.observe is not False:
        patch["observe"] = cfg.observe
    return json.dumps(patch, sort_keys=True)


def install(recorder):
    """Wrap `drive` and every direct site. Must run before any test module loads,
    because the layers import `drive` by name."""
    real_drive = harness.drive
    real_run = subprocess.run
    inside_drive = [0]

    def drive(payload, env=None, raw_stdin=None, state=None):
        inside_drive[0] += 1
        try:
            v = real_drive(payload, env=env, raw_stdin=raw_stdin, state=state)
        finally:
            inside_drive[0] -= 1
        data = raw_stdin if raw_stdin is not None else json.dumps(payload)
        if isinstance(data, str):
            data = data.encode("utf-8", "surrogatepass")
        recorder.record(data, env, _site(), state=state, observed=_observed(v))
        return v

    harness.drive = drive

    def run(argv, *a, **kw):
        # A direct spawn of the engine: anything running a file named
        # keyless_engine.py that did not come through `drive`. A spawn of the
        # registered forwarder, keyless_hook.py, is the same engine on the same
        # payload and is not a case of its own.
        is_hook = (isinstance(argv, (list, tuple)) and len(argv) >= 2
                   and str(argv[1]).endswith("keyless_engine.py"))
        proc = real_run(argv, *a, **kw)
        if is_hook and not inside_drive[0]:
            data = kw.get("input") or b""
            if isinstance(data, str):
                data = data.encode()
            env = kw.get("env")
            overrides = {}
            if env is not None:
                # Only what differs from what `drive` would have set.
                for k in ("HOME",):
                    if env.get(k) != os.environ.get(k):
                        overrides[k] = env.get(k)
            out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
            v = harness._classify(out, "", proc.returncode)
            # A spawn of a COPY of the pack (the fail-open layer truncates a
            # module in one) answered for that copy, not for this engine, so
            # its verdict is no reference for the replay.
            real = os.path.realpath(str(argv[1])) == os.path.realpath(HOOK)
            recorder.record(data, overrides, _site(),
                            observed=_observed(v) if real else None)
        return proc

    subprocess.run = run

    from keyless_hooks import engine
    from keyless_hooks.checks import literal_write, vault_cli

    def in_process(module, name):
        real = getattr(module, name)

        def wrapped(payload, cfg, *a, **kw):
            result = real(payload, cfg, *a, **kw)
            data = json.dumps(payload.raw).encode("utf-8", "surrogatepass")
            recorder.record(data, {}, _site(), hooks_json=_cfg_to_hooks_json(cfg))
            return result
        setattr(module, name, wrapped)

    in_process(engine, "evaluate")
    in_process(literal_write, "run")
    in_process(vault_cli, "run")
    # `engine.main` calls `evaluate` too. Inside a spawned hook that is another
    # process and never reaches this wrapper; in this process nothing calls
    # `main`, so every `evaluate` seen here is a test's direct call.


# ── sources ─────────────────────────────────────────────────────────────────

def export_battery(normaliser):
    rec = Recorder(normaliser, "battery")
    install(rec)
    import run as battery  # noqa: F401 - imports every layer, after the wrap
    import test_latency
    layers = [m for m in (sys.modules[n] for n in sorted(sys.modules))
              if getattr(m, "__name__", "").startswith("test_")
              and hasattr(m, "run") and m.__name__ != "test_latency"]
    failures = []
    for module in layers:
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            suite = module.run()
        if suite.failures:
            failures.append((module.__name__, len(suite.failures)))
    # The latency layer's hook spawns, once each. Its timing is not this file's
    # business, so its measurement runs one round and nothing is asserted.
    test_latency.ROUNDS = 1
    with contextlib.redirect_stdout(io.StringIO()):
        test_latency.measure()
    if failures:
        # A red battery exports the calls a broken engine made. Refuse.
        raise ExportRefused("the battery is red, so its calls are not a corpus: %r"
                            % failures)
    return rec


def export_generated(normaliser):
    import parity_generated
    rec = Recorder(normaliser, "generated")
    for site, payload in parity_generated.cases(harness.fixtures()):
        data = json.dumps(payload).encode("utf-8")
        rec.record(data, {}, site)
    return rec


# ── output ──────────────────────────────────────────────────────────────────

_FORBIDDEN_FRAGMENTS = None


def _forbidden():
    """Strings that would put this machine into the repository."""
    home = os.path.expanduser("~")
    user = os.path.basename(home)
    frags = [home, os.path.realpath(home), REPO, os.path.realpath(REPO),
             tempfile.gettempdir(), os.path.realpath(tempfile.gettempdir())]
    out = [f for f in frags if f and len(f) > 4]
    words = [user] if len(user) >= 3 else []
    return out, words


_SOURCES = None


def _already_published(line, word):
    """Every occurrence of `word` in this case's strings is a literal the
    battery's own tracked source already spells, with what follows it. A fake
    process listing in a test is the repository's text, not this machine's."""
    global _SOURCES
    if _SOURCES is None:
        _SOURCES = "".join(open(os.path.join(HERE, f), encoding="utf-8").read()
                           for f in sorted(os.listdir(HERE)) if f.startswith("test_"))
    rx = re.compile(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(word))

    def strings(v):
        if isinstance(v, str):
            yield v
            try:
                inner = json.loads(v)
            except ValueError:
                return
            if not isinstance(inner, str):
                yield from strings(inner)
        elif isinstance(v, dict):
            for x in v.values():
                yield from strings(x)
        elif isinstance(v, list):
            for x in v:
                yield from strings(x)
    for text in strings(json.loads(line)):
        for m in rx.finditer(text):
            if text[m.start():m.end() + 16] not in _SOURCES:
                return False
    return True


def _audit(name, lines):
    frags, words = _forbidden()
    for i, line in enumerate(lines):
        for f in frags:
            if f in line:
                at = line.index(f)
                raise ExportRefused("%s line %d still names a machine path: ...%s..."
                                    % (name, i + 1, line[max(0, at - 80):at + len(f) + 40]))
        for w in words:
            m = re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(w), line)
            if m and not _already_published(line, w):
                raise ExportRefused("%s line %d names the account: ...%s..."
                                    % (name, i + 1, line[max(0, m.start() - 60):m.end() + 20]))
        # A directory that escaped the snapshot would replay as a path that
        # does not exist, and the case would compare two engines on nothing.
        # A path that is not a directory here is a string the payload carries.
        for m in _ROOT_RE.finditer(line):
            if m.group(0) not in _NOT_OURS and os.path.isdir(m.group(0)):
                raise ExportRefused("%s line %d names an unsnapshotted directory: %s"
                                    % (name, i + 1, m.group(0)))


def _lines(rec):
    return [json.dumps(rec.cases[i], sort_keys=True, ensure_ascii=False) + "\n"
            for i in sorted(rec.order)]


def write(out_dir, recs, trees):
    os.makedirs(out_dir, exist_ok=True)
    files = {}
    for rec in recs:
        files["%s.jsonl" % rec.source] = _lines(rec)
    files["trees.jsonl"] = [json.dumps(trees[k], sort_keys=True, ensure_ascii=False) + "\n"
                            for k in sorted(trees)]
    for name, lines in files.items():
        _audit(name, lines)
    for name, lines in files.items():
        with open(os.path.join(out_dir, name), "w", encoding="utf-8",
                  errors="surrogatepass") as fh:
            fh.writelines(lines)
    return sorted(files)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="regenerate into a scratch directory and diff")
    ap.add_argument("--only", choices=("battery", "generated"),
                    help="export one source (the other file is left as it is)")
    args = ap.parse_args(argv)

    # In-process sites take `os.getcwd()` as their cwd. Run from a directory of
    # our own so that cwd is a snapshotted tree rather than wherever this was
    # started from.
    work = tempfile.mkdtemp(prefix="keyless-export-cwd-")
    os.chdir(work)
    normaliser = Normaliser(harness._state_dir())
    recs = []
    try:
        if args.only in (None, "battery"):
            recs.append(export_battery(normaliser))
        if args.only in (None, "generated"):
            recs.append(export_generated(normaliser))
        used = set()
        for rec in recs:
            for c in rec.cases.values():
                used.update(c["trees"])
                if "state_tree" in c:
                    used.add(c["state_tree"])
        if args.only:
            # Keep the other source's trees: read what it references.
            other = "generated" if args.only == "battery" else "battery"
            path = os.path.join(OUT_DIR, "%s.jsonl" % other)
            if os.path.exists(path):
                with open(path) as fh:
                    for line in fh:
                        c = json.loads(line)
                        used.update(c["trees"])
                        if "state_tree" in c:
                            used.add(c["state_tree"])
                old = os.path.join(OUT_DIR, "trees.jsonl")
                with open(old) as fh:
                    for line in fh:
                        t = json.loads(line)
                        normaliser.trees.setdefault(t["id"], t)
        trees = dict((k, v) for k, v in normaliser.trees.items() if k in used)
        missing = used - set(trees)
        if missing:
            raise ExportRefused("cases reference trees never snapshotted: %r" % sorted(missing))
        target = tempfile.mkdtemp(prefix="keyless-export-") if args.check else OUT_DIR
        names = write(target, recs, trees)
        for rec in recs:
            sites = len(rec.counts)
            print("%-10s %5d cases (%d calls, %d sites)"
                  % (rec.source, len(rec.cases), sum(rec.counts.values()), sites))
        print("%-10s %5d" % ("trees", len(trees)))
        if args.check:
            drift = []
            for name in names:
                a = os.path.join(OUT_DIR, name)
                b = os.path.join(target, name)
                if not os.path.exists(a) or open(a, "rb").read() != open(b, "rb").read():
                    drift.append(name)
            if drift:
                print("DRIFT: %s differ from a fresh export, kept in %s; "
                      "run export_corpus.py" % (", ".join(drift), target))
                return 1
            shutil.rmtree(target, ignore_errors=True)
            print("no drift")
        return 0
    except ExportRefused as exc:
        sys.stderr.write("REFUSED: %s\n" % exc)
        return 1
    finally:
        os.chdir("/")
        shutil.rmtree(work, ignore_errors=True)
        harness.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
