#!/usr/bin/env python3
"""Mutation proof: break each check on purpose and require the battery to notice.

A suite that has never been seen red proves nothing. This runs the whole battery
against one deliberately broken copy of the pack per mutation; each must fail,
and the one that does not names a gate nothing is testing.

**This gate reads the PYTHON hook pack and nothing else.** It copies `--tree`
into a temporary directory and runs `--suite` from inside that copy, so its
verdict is a statement about the hooks and can never be one about the Rust
crate. The crate has its own campaign — `cargo mutants`, driven by
`scripts/mutants.sh` against `.github/mutants-baseline.txt`.

Two gates, both called "the mutation gate", is how a green from this one gets
quoted as coverage of `src/`. It has happened. So every line this script prints
carries the scope it measured, and the scope is DERIVED from the spec rather
than written here: add a Rust file to `mutations.json` and the printed line
changes by itself, while a sentence claiming Python-only would go quietly wrong.

Usage — the tree and the suite are ARGUMENTS, so this driver can be pointed at
a checkout other than the one it happens to live in:

    python3 tests/mutate.py                                   # the defaults below
    python3 tests/mutate.py --tree <hooks dir> --suite tests/run.py
    python3 tests/mutate.py --only M111-runner-table-refuses-keyless

Defaults reproduce the behaviour this script had when it hardcoded everything:
`--tree` is the `hooks/` directory holding this file, `--suite` is
`tests/run.py`, `--spec` is `<tree>/tests/mutations.json`, and the suite is
handed `--fast`.

Three disciplines, all earned:

**Verify the mutation LANDED, and do it by DIGEST.** A previous effort's `perl`
substitution silently stopped matching after a formatter rewrapped a line, and
it reported exit 0 — a negative control that never ran, indistinguishable from
a passing test. So landing is proved here, and the proof is that the target
file's sha256 MOVED. That is the one test that is correct for all three shapes
of mutation at once: additive, subtractive and substituting.

    An earlier guard here also required the find text to be ABSENT from the
    written file. That is right for a substitution and false BY CONSTRUCTION for
    any mutation whose `replace` CONTAINS its `find` — an additive mutant leaves
    the find text exactly where it was, so the guard rejected a mutation it had
    just applied perfectly. It rendered as `NOT APPLIED`, which is the same page
    a DEAD ANCHOR gets, so the driver reported "this could not be applied" about
    a mutation that had landed and whose result it then threw away. This spec's
    own `M111-runner-table-refuses-keyless` is additive and was discarded that
    way on every run.

**Copy AFRESH per mutation, and never carry a `__pycache__` into the copy.**
Both halves are load-bearing. CPython validates a cached `.pyc` against two
fields of its source — the mtime as integer seconds, and the size — so a mutant
of identical byte length applied, imported and restored inside one wall-clock
second leaves a cache whose recorded pair still matches the restored pristine
file, and the interpreter then loads the MUTANT's bytecode over a source that
every digest reports clean. A fresh copy per mutant makes that state
unreachable instead of guarded against, and it is also why this driver never
needs to prove a restore: there is nothing to restore, because nothing was ever
mutated in place.

**Run a baseline control in the SAME copied tree.** If the unmutated copy is not
green, the tree is missing something the suite reads and every "failure" below is
about the copy rather than about the mutation. That is reported as a broken
invocation, with its own exit code, so it can never be read as a campaign of
successful mutations.

WHAT THE COPY CANNOT RUN, so no green here is read as covering it: a copy of
`hooks/` alone lands in a temporary directory with no `Cargo.toml` and no git
directory beside it, so `test_publication.is_this_repository()` is false and the
commit-message HISTORY half of that suite is replaced by a single visible row
saying which repository was judged. The copy therefore runs five checks fewer
than the same suite run in place. The skip is a row rather than a silence, and
`_check_commit_messages` carries the reasoning; the consequence for a reader of
this script is that a mutant aimed below that gate would survive as an
UNREACHABLE mutant rather than an uncovered one.

EXIT CODES. Only 0 and 1 are evidence about a mutation; every other code means
this script produced no measurement and must be counted apart from the targets
it claims to have mutated:

    0   every mutation in scope was caught
    1   at least one mutation was NOT APPLIED or ESCAPED — evidence, and it is bad
    4   THE INVOCATION is wrong about the tree: the unmutated copy is not green,
        so nothing below it is a statement about any mutation
   64   a usage error — a path that is not there, a selector that selects
        nothing. argparse's own 2 is reassigned so an operator's typo can never
        land on a code that means a result

WHAT A ROW'S `why` IS JUDGED BY, which is not the gate a reader reaches for.
`test_publication.py` holds TWO grammars for one sentence and they disagree:

    --message-file <path>   `claims_in(body.split("\n\n"), ratios=False)` — the
                            commit-message genre, with the bare-ratio rule OFF
    the FILE WALK           `prose_of(raw, '<path>')` then `claims_in(units,
                            ratios=True)`, per whole unit

A ledger's `why` is read by the FILE WALK and never by the message grammar: the
`.json` branch of `prose_of` collects `why`, `_keylessComment`, `note` and
`comment`, and hands each to the ratio rule as well as to the provenance rule.
So a `why` carrying a ratio in figures passes `--message-file` at exit 0 and is
REFUSED by the gate that actually judges it. The pass is a correct answer to a
question nobody asked, which is why it reads as clearance rather than as the
wrong genre — and the refusal then arrives at the end of a long battery, from a
suite the author was not editing.

Validate a `why` the way the walk does, with a live control that must be refused:

    python3 -c "import sys; sys.path.insert(0, 'tests'); \
      import test_publication as t; raw = open('tests/mutations.json').read(); \
      print(t.claims_in(t.prose_of(raw, 'tests/mutations.json'), ratios=True))"

And SPELL EVERY COUNT AS A WORD in a `why`. A numeral of two digits or more
standing near a provenance word inside one unit is a census claim to that gate,
and a `why` is exactly where somebody writes how many arms a mutant reds.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HOOKS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EX_OK = 0
EX_UNCOVERED = 1
EX_BROKEN_INVOCATION = 4
EX_USAGE = 64

SUITE_DEFAULT = os.path.join("tests", "run.py")
SPEC_DEFAULT = os.path.join("tests", "mutations.json")
SUITE_ARGS_DEFAULT = ("--fast",)
SUITE_TIMEOUT_DEFAULT = 900.0


def _copy_tree(tree):
    """One FRESH copy, with `__pycache__` excluded at every depth.

    The module docstring carries why both halves matter; the short version is
    that a same-length mutant can poison a bytecode cache in a way no digest of
    the source can see, and a tree that never carries a cache cannot reach that
    state.
    """
    tmp = tempfile.mkdtemp(prefix="keyless-mutate-")
    dst = os.path.join(tmp, os.path.basename(tree.rstrip(os.sep)) or "tree")
    shutil.copytree(tree, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp, dst


def _run_suite(copy, suite, suite_args, timeout):
    path = os.path.join(copy, suite)
    proc = subprocess.run(
        [sys.executable, path] + list(suite_args),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
        cwd=os.path.dirname(path))
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def _digest(path):
    """sha256 of the bytes on disk, which is what "the file changed" means."""
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _apply(copy, mutation):
    """Patch one file. Returns (applied, note) — never raises, always reports.

    Landing is proved by the target's digest MOVING, and by nothing else about
    the shape of the change. Asking what the written text looks like is what
    made an additive mutation unrepresentable here; asking whether the file
    changed is correct for every shape a mutation can take.
    """
    target = os.path.join(copy, mutation["file"])
    try:
        with open(target, "r") as fh:
            before = fh.read()
    except OSError as exc:
        return False, "cannot read target: %s" % exc

    find = mutation["find"]
    if find not in before:
        return False, "find text is not present (the source moved under the spec)"
    if before.count(find) != 1:
        return False, "find text appears %d times; a mutation must be unambiguous" % \
            before.count(find)

    digest_before = _digest(target)
    after = before.replace(find, mutation["replace"], 1)
    with open(target, "w") as fh:
        fh.write(after)
    digest_after = _digest(target)

    # THE LANDING PROOF. A moved digest is necessary and sufficient for "this
    # file is no longer the file the suite would have read".
    if digest_after == digest_before:
        return False, "the digest did not move (%s): nothing landed" % digest_before[:12]

    with open(target, "r") as fh:
        written = fh.read()
    # A non-empty replacement that is absent means the write landed something
    # other than the mutation, which is a broken spec row rather than a catch.
    if mutation["replace"] and mutation["replace"] not in written:
        return False, "replacement text is absent from the written file"
    return True, "%+d bytes, %s -> %s" % (len(written) - len(before),
                                          digest_before[:12], digest_after[:12])


def _scope(spec, tree):
    """What this campaign mutates, read off the spec rather than asserted here.

    A sentence naming the scope is wrong the day the spec moves, and wrong
    silently. This is derived, so a Rust entry in `mutations.json` would show up
    in the extension list on the very next run.
    """
    files = sorted({mutation["file"] for mutation in spec})
    kinds = sorted({os.path.splitext(name)[1] or "(no extension)" for name in files})
    return "%d files under %s/ (%s)" % (
        len(files), os.path.basename(tree.rstrip(os.sep)) or tree, ", ".join(kinds))


def anchor_census(spec, read_text):
    """Every row's `find`, counted in its own file. EXACTLY ONCE or it is a defect.

    `_apply` already refuses a row that resolves zero times or more than once,
    but it refuses it one row at a time, from inside this driver — and this
    driver is not one of `tests/run.py`'s layers. So the battery reports ALL
    GREEN over a spec whose rows have stopped pointing at anything, which is how
    five separate refactors each shipped green while orphaning rows behind them.
    This is the same arithmetic, hoisted where a suite can ask it.

    BOTH directions are defects and the second is the one that hides:

        zero occurrences — the row scores nothing. It is rendered NOT APPLIED
            and counted in `bad`, so it is loud HERE and silent in the suite.

        more than once — the row is AMBIGUOUS, and it also scores nothing. The
            cheap repair is to lengthen the anchor until it resolves, which
            points it at whichever occurrence the author had in mind and
            reports green; the other occurrence keeps whatever coverage it
            never had. One such row was a real escape: the two occurrences
            were not equivalent and only one of them was covered.

    `read_text` is passed in rather than opened here so the arms can drive this
    over a fixture. A reader that raises is the caller's problem; a file this
    census cannot read is not a row this census can judge, and saying so is
    better than scoring it either way.
    """
    dead = []
    ambiguous = []
    for mutation in spec:
        count = read_text(mutation["file"]).count(mutation["find"])
        if count != 1:
            (dead if count == 0 else ambiguous).append((mutation["id"], count))
    return {"dead": dead, "ambiguous": ambiguous}


def parse_census(spec, read_text):
    """Every row's MUTANT, parsed. A mutant that cannot be parsed is a defect.

    `anchor_census` answers whether a row still points at something. This
    answers whether what it would WRITE is still Python, and the two are
    independent: a `find` that resolves exactly once can carry a `replace`
    that does not compose with the text FOLLOWING the match, because that
    text is carried through verbatim and no field of the row mentions it.

    THE FAILURE DIRECTION IS WHY THIS EXISTS. An unparsable mutant LANDS.
    `_apply` proves landing by the target's digest moving, which it does, and
    by the replacement being present, which it is. The suite then fails on
    import — every row at once — and the driver scores the mutation `caught`,
    because the verdict is derived from the suite's exit code alone. So a row
    whose anchor has stopped composing reports as a successful kill, on a gate
    that goes green. Measured: a coined mutant whose only property was a
    dropped parenthesis scored `caught`, its only tell the detail column
    reading `failed with no FAIL line`.

    A row `anchor_census` already owns is left to it. Judging it here would
    report one defect twice and, worse, report THIS defect about a row whose
    actual defect is its anchor.

    Scoped to Python from the row's own extension, and a row this census
    cannot judge is reported BY NAME rather than scored either way, so adding
    a non-Python entry to the spec cannot quietly shrink what is checked.

    `read_text` is passed in rather than opened here, so the arms can drive
    this over a fixture exactly as `anchor_census` is driven.
    """
    unparsable = []
    skipped = []
    for mutation in spec:
        if not mutation["file"].endswith(".py"):
            skipped.append((mutation["id"], mutation["file"]))
            continue
        before = read_text(mutation["file"])
        if before.count(mutation["find"]) != 1:
            continue
        after = before.replace(mutation["find"], mutation["replace"], 1)
        try:
            compile(after, mutation["file"], "exec")
        except SyntaxError as exc:
            unparsable.append((mutation["id"], "%s at line %s" % (exc.msg, exc.lineno)))
    return {"unparsable": unparsable, "skipped": skipped}


def id_census(spec):
    """Every row's full id, counted. EXACTLY ONCE, or it is not an identifier.

    `anchor_census` asks whether a row still points at something, and
    `parse_census` asks whether what it would write is still python. Both of
    those resolve a row against the SOURCE TREE, which is why both take a
    reader. This one resolves nothing: a row's id is a property of the ledger
    alone, so no reader is taken, and asking for one would claim this census
    reads a file it never opens.

    THE FULL ID IS THE ONLY HANDLE EVERY VERDICT HERE IS REPORTED THROUGH.
    `--only` resolves a selector against the set of row ids and then keeps
    EVERY row whose id is in that set, so two rows wearing one name are both
    selected and both printed under it -- one `caught` and one `ESCAPED`, with
    nothing left to say which row escaped. The results table, the first-failure
    column and both censuses above report by id as well, so a repeated id is
    not a cosmetic clash; it is the loss of the thing every row is named by.

    A LEADING TOKEN IS NOT AN IDENTIFIER AND IS NOT THIS CENSUS'S SUBJECT.
    Several `M<n>` numbers in this ledger are worn by more than one row, and
    `KV`, `MR`, `MS` and `N` name FAMILIES of rows rather than rows -- so a
    census of leading tokens pools a deliberate series name with an accidental
    number reuse, and would refuse every new member of a family. The act a
    repeated leading token endangers is selecting by one, and that act is
    already refused: a bare prefix names no row, so `--only` leaves by the
    usage code having attempted nothing. What makes that refusal possible is
    the full id being unique, which is what this census asks.

    Reported BY NAME with the number of rows wearing it, matching the two
    censuses above. A tally gives a reader nothing to act on, and two ledgers
    with one count are not one defect.
    """
    counts = {}
    for mutation in spec:
        counts[mutation["id"]] = counts.get(mutation["id"], 0) + 1
    return {"duplicates": sorted((rid, n) for rid, n in counts.items() if n > 1)}


class _Parser(argparse.ArgumentParser):
    """argparse, with its usage exit moved off a code that means a result.

    argparse leaves by 2 on a bad argument. This script's 1 means "a mutation
    was not caught" and its 4 means "the tree is wrong" — a mistyped path must
    land on neither, or an operator's typo is tallied as a measured target.
    """

    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: usage error: %s\n" % (self.prog, message))
        raise SystemExit(EX_USAGE)


def build_parser():
    ap = _Parser(description="Break each check on purpose; require the battery "
                             "to notice.")
    ap.add_argument("--tree", default=HOOKS, metavar="DIR",
                    help="directory copied afresh per mutation; the suite runs "
                         "from inside the copy. Default: the hooks directory "
                         "holding this script")
    ap.add_argument("--suite", default=SUITE_DEFAULT, metavar="PATH",
                    help="suite to run, relative to --tree (default: %s)"
                         % SUITE_DEFAULT)
    ap.add_argument("--spec", default=None, metavar="PATH",
                    help="JSON list of {id, file, find, replace}. Default: "
                         "<tree>/%s" % SPEC_DEFAULT)
    ap.add_argument("--suite-arg", action="append", default=None, metavar="ARG",
                    help="an argument handed to the suite. Repeatable. Write "
                         "it with an equals sign when the value itself begins "
                         "with a dash (--suite-arg=--fast), because argparse "
                         "reads a bare -value as the next option and refuses. "
                         "Default: %s" % " ".join(SUITE_ARGS_DEFAULT))
    ap.add_argument("--only", action="append", default=[], metavar="ID",
                    help="run only this mutation `id`, exactly. Repeatable. An "
                         "id that names no row is a usage error, and so is a "
                         "selection that comes out empty: a filter matching "
                         "nothing is not a campaign that passed")
    ap.add_argument("--suite-timeout", type=float, default=SUITE_TIMEOUT_DEFAULT,
                    metavar="SECONDS",
                    help="kill the suite after this long. A suite that never "
                         "returned asserted nothing (default: %g)"
                         % SUITE_TIMEOUT_DEFAULT)
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    tree = os.path.abspath(args.tree)
    if not os.path.isdir(tree):
        ap.error("--tree %s is not a directory" % tree)
    if not os.path.isfile(os.path.join(tree, args.suite)):
        ap.error("--suite %s is not a file inside --tree %s" % (args.suite, tree))
    spec_path = os.path.abspath(args.spec) if args.spec \
        else os.path.join(tree, SPEC_DEFAULT)
    if not os.path.isfile(spec_path):
        ap.error("--spec %s is not a file" % spec_path)
    suite_args = list(SUITE_ARGS_DEFAULT) if args.suite_arg is None else args.suite_arg

    try:
        with open(spec_path) as fh:
            spec = json.load(fh)
    except (OSError, ValueError) as exc:
        ap.error("--spec %s is not readable JSON: %s" % (spec_path, exc))

    # THE LEDGER IS JUDGED BEFORE IT IS FILTERED, and both halves of that are
    # load-bearing. A repeated id ANYWHERE means this ledger's ids are not
    # identifiers, so filtering first would let a dirty ledger be measured
    # whenever the selected subset happened to be clean. And the selector check
    # below resolves `--only` against the set of row ids, which is the very set
    # that cannot attribute a verdict once a name is worn twice -- so this has
    # to be the refusal a caller meets first.
    #
    # `id_census` carries why a repeated full id is the loss of the handle every
    # verdict here is reported through. What a census cannot do is stop THIS
    # driver measuring: the suite's arm over a clean ledger is an arm about this
    # repository's own ledger, and `--spec` comes from the caller.
    #
    # It leaves by the usage code on purpose. The honest sentence is "this
    # ledger cannot be measured", never "a mutation escaped" -- so exit 1,
    # which is spent on UNCOVERED, and exit 4, which is spent on a tree whose
    # baseline would not green, would each render a ledger defect as a result
    # about a mutation.
    duplicates = id_census(spec)["duplicates"]
    if duplicates:
        ap.error("--spec %s cannot be measured: a full id is the only handle "
                 "every verdict here is reported through, so an id worn by "
                 "more than one row is a verdict with nothing to attribute it "
                 "to -- %s"
                 % (spec_path, ", ".join("%s is worn by %d rows" % (rid, n)
                                         for rid, n in duplicates)))

    if args.only:
        wanted = set(args.only)
        unknown = sorted(wanted - {mutation["id"] for mutation in spec})
        if unknown:
            ap.error("--only names no such mutation id: %s" % ", ".join(unknown))
        spec = [mutation for mutation in spec if mutation["id"] in wanted]
    if not spec:
        # The empty-sample defect. A run over no mutations has caught all of
        # them and proved nothing, and `0/0` prints as a pass.
        ap.error("the selected spec declares no mutations, so this run would "
                 "produce NO EVIDENCE")

    scope = _scope(spec, tree)
    print("tree:  %s" % tree)
    print("suite: %s %s" % (args.suite, " ".join(suite_args)))
    print("spec:  %s (%d mutations%s)"
          % (spec_path, len(spec), ", selected with --only" if args.only else ""))
    print("scope: %s" % scope)
    print("       the python hook pack. The rust crate is NOT in this campaign;")
    print("       its coverage is cargo mutants, see scripts/mutants.sh\n")

    print("baseline control: the unmutated copy must be green")
    tmp, copy = _copy_tree(tree)
    try:
        code, out = _run_suite(copy, args.suite, suite_args, args.suite_timeout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if code != 0:
        sys.stderr.write(out[-4000:])
        sys.stderr.write(
            "\nTHE INVOCATION IS WRONG: the unmutated copy is not green, so every\n"
            "result below would be about the copy rather than about a mutation.\n"
            "Widen what is copied, or fix the suite in place first.\n")
        return EX_BROKEN_INVOCATION
    print("  baseline green\n")

    results = []
    for mutation in spec:
        tmp, copy = _copy_tree(tree)
        try:
            applied, note = _apply(copy, mutation)
            if not applied:
                results.append((mutation["id"], "NOT APPLIED", note))
                continue
            code, out = _run_suite(copy, args.suite, suite_args, args.suite_timeout)
            caught = code != 0
            detail = _first_failure(out) if caught else "SUITE STAYED GREEN"
            results.append((mutation["id"], "caught" if caught else "ESCAPED",
                            "%s | %s" % (note, detail)))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    print("  %-32s %-12s %s" % ("mutation", "result", "landed | first failing check"))
    print("  " + "-" * 96)
    for mid, status, detail in results:
        print("  %-32s %-12s %s" % (mid, status, detail[:60]))
    bad = [r for r in results if r[1] != "caught"]
    print("\n%d/%d mutations caught in %s." % (len(results) - len(bad), len(results), scope))
    print("That is the hook pack's coverage and nothing else. The rust crate's")
    print("is a separate campaign: cargo mutants, scripts/mutants.sh.")
    if bad:
        print("Uncaught:")
        for mid, status, detail in bad:
            print("  %s (%s) %s" % (mid, status, detail))
    return EX_OK if not bad else EX_UNCOVERED


def _first_failure(out):
    """The FIRST failing row, which is a lower bound on the kill set.

    A caller that wants the kill SET reads the suite's own failing rows; two
    mutations with the same kill count can have different kill sets, and only
    the set is discriminating. This column exists to name one assertion so a
    nonzero exit is attributable, never to size the set.
    """
    for line in out.splitlines():
        if line.startswith("FAIL  "):
            return line[6:]
    return "(failed with no FAIL line)"


if __name__ == "__main__":
    raise SystemExit(main())
