#!/usr/bin/env python3
"""The mutation driver's own landing proof, proved against a fixture tree.

Every mutation verdict in `hooks/` rests on `tests/mutate.py` deciding whether a
mutation LANDED. That decision has exactly two interesting failure directions,
and they are not symmetric:

    it says NOT APPLIED about a mutation that landed
        — the result is discarded, and the discard renders identically to a
          DEAD ANCHOR, so the hole reads as a spec row somebody should repoint.
          Silent, and it loses coverage without lowering any tally.

    it says LANDED about a mutation that did not
        — the suite then runs against unmutated code, goes green, and the row
          is reported as an ESCAPED mutant. Loud, and it wastes a reader's time
          rather than lying to them.

The first direction is the one this file exists for. An earlier guard in `_apply`
required the find text to be ABSENT from the written file, which is right for a
substitution and false BY CONSTRUCTION for any mutation whose `replace` contains
its `find`: the find text is still there after a perfect write. `mutations.json`
carries such a row — `M111-runner-table-refuses-keyless` — and it was thrown
away on every run.

So the arms below are one per SHAPE a mutation can take, not one per line of
`_apply`. The additive arm is the one that bites; the dead-anchor and no-op arms
are what stop a cure from simply making everything pass.

The fixture is a throwaway tree, never the real pack: this file is testing the
driver's arithmetic about files, so a fixture is both faster and the honest
subject. `tests/mutations.json` keeps a row that reverts the landing proof, so
these arms are themselves under the campaign they serve.
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import mutate  # noqa: E402
from harness import Suite  # noqa: E402
from test_publication import is_this_repository  # noqa: E402


FIXTURE = (
    "ALPHA = 1\n"
    "BETA = 2\n"
    "GAMMA = 3\n"
    "TWICE = 0\n"
    "TWICE = 0\n"
)


def _tree(body=FIXTURE):
    """A copy-shaped tree with one target file in it, for one arm."""
    root = tempfile.mkdtemp(prefix="keyless-mutate-selftest-")
    path = os.path.join(root, "target.py")
    with open(path, "w") as fh:
        fh.write(body)
    return root, path


def _sha(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _refusal_of(argv):
    """Run `mutate.main(argv)` for its refusal, returning (stderr, exit code).

    The message is half the assertion. A usage exit code alone cannot say WHICH
    argument was refused, so an arm reading only the code is satisfied by any
    earlier check firing first — the empty-sample defect wearing a CLI costume.
    """
    import io
    saved_err, saved_out = sys.stderr, sys.stdout
    sys.stderr, sys.stdout = io.StringIO(), io.StringIO()
    code = None
    try:
        code = mutate.main(argv)
    except SystemExit as exc:
        code = exc.code
    finally:
        text = sys.stderr.getvalue()
        sys.stderr, sys.stdout = saved_err, saved_out
    return text, code


def _arm(s, label, find, replace, want_applied, want_digest_moved):
    """Run one mutation against a fresh fixture and score all three answers.

    The boolean alone is not the finding: a verdict of LANDED over an unmoved
    digest, or NOT APPLIED over a moved one, are both the defect this file is
    about, and only reading the digest beside the verdict can tell them apart.
    """
    root, path = _tree()
    try:
        before = _sha(path)
        applied, note = mutate._apply(root, {"id": label, "file": "target.py",
                                             "find": find, "replace": replace})
        after = _sha(path)
        moved = before != after
        s.check("%s: verdict" % label, applied, want_applied)
        s.check("%s: the digest moved" % label, moved, want_digest_moved)
        # The verdict and the digest must AGREE. This is the arm that catches a
        # cure which returns the right boolean for the wrong reason.
        s.check("%s: the verdict matches the digest" % label, applied, moved)
        s.check("%s: the note is not empty" % label, bool(note), True)
        return note
    finally:
        shutil.rmtree(root, ignore_errors=True)


def run():
    s = Suite("mutate-landing")

    # ── the arm that bites: additive, `replace` CONTAINS `find` ─────────────
    # The shape `M111-runner-table-refuses-keyless` has. A correct write leaves
    # the find text in the file, so any proof phrased as "the find text is gone"
    # must reject it.
    _arm(s, "additive-replace-contains-find",
         find="BETA = 2\n", replace="BETA = 2\nDELTA = 4\n",
         want_applied=True, want_digest_moved=True)

    # The same shape with the addition BEFORE the anchor, so the cure cannot be
    # "the replacement starts with the find text".
    _arm(s, "additive-prefixed",
         find="GAMMA = 3\n", replace="DELTA = 4\nGAMMA = 3\n",
         want_applied=True, want_digest_moved=True)

    # ── subtractive: `replace` is empty, the anchor is deleted ──────────────
    _arm(s, "subtractive-whole-line",
         find="BETA = 2\n", replace="",
         want_applied=True, want_digest_moved=True)

    # ── substituting: the shape the earlier guard got right, kept so the cure
    #    cannot regress it ────────────────────────────────────────────────────
    _arm(s, "substituting",
         find="ALPHA = 1", replace="ALPHA = 99",
         want_applied=True, want_digest_moved=True)

    # ── a genuinely DEAD anchor must still be NOT APPLIED ───────────────────
    # Without this, a cure that returns True unconditionally passes every arm
    # above. The file must also be left alone: a driver that writes before it
    # checks has corrupted the copy it is about to call pristine.
    root, path = _tree()
    try:
        before = _sha(path)
        applied, note = mutate._apply(root, {"id": "dead", "file": "target.py",
                                             "find": "NO_SUCH_ANCHOR_HERE",
                                             "replace": "x"})
        s.check("dead anchor: verdict is NOT APPLIED", applied, False)
        s.check("dead anchor: the file was not written", _sha(path), before)
        s.check_in("dead anchor: the note names the cause", "not present", note)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    # ── an AMBIGUOUS anchor is NOT APPLIED, and for its own reason ──────────
    # The `M16` shape. A mutation that could land in either of two places is
    # not a mutation, and it must not be silently applied to the first.
    root, path = _tree()
    try:
        before = _sha(path)
        applied, note = mutate._apply(root, {"id": "ambiguous", "file": "target.py",
                                             "find": "TWICE = 0\n",
                                             "replace": "TWICE = 1\n"})
        s.check("ambiguous anchor: verdict is NOT APPLIED", applied, False)
        s.check("ambiguous anchor: the file was not written", _sha(path), before)
        s.check_in("ambiguous anchor: the note names the count", "appears 2 times", note)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    # ── a NO-OP write is NOT APPLIED, and only the digest can say so ────────
    # `find == replace` writes the same bytes back. Every text-shape test passes
    # it: the replacement IS present, and the find text IS where the spec said.
    # The digest is the only instrument that reports it, which is why the proof
    # is phrased as a digest rather than as a search.
    note = _arm(s, "no-op-find-equals-replace",
                find="GAMMA = 3", replace="GAMMA = 3",
                want_applied=False, want_digest_moved=False)
    s.check_in("no-op: the note names the digest", "digest", note)

    # ── an unreadable target is reported, never raised ─────────────────────
    root, _ = _tree()
    try:
        applied, note = mutate._apply(root, {"id": "missing", "file": "nope.py",
                                             "find": "a", "replace": "b"})
        s.check("a missing target is NOT APPLIED", applied, False)
        s.check_in("a missing target names the read failure", "cannot read", note)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    # ── the CLI exists and refuses a selector that selects nothing ──────────
    # A filter matching no mutation has caught all of them. It must not be a
    # pass, and it must not leave by a code that means a result.
    ap = mutate.build_parser()
    parsed = ap.parse_args(["--tree", "/x", "--suite", "s/run.py",
                            "--spec", "/x/spec.json", "--only", "ID",
                            "--suite-arg=--fast"])
    s.check("--tree is parsed, not hardcoded", parsed.tree, "/x")
    s.check("--suite is parsed, not hardcoded", parsed.suite, "s/run.py")
    s.check("--spec is parsed, not hardcoded", parsed.spec, "/x/spec.json")
    s.check("--only is collected", parsed.only, ["ID"])
    # Written with an equals sign on purpose: argparse reads a bare `--fast`
    # after `--suite-arg` as the next option and refuses the whole invocation.
    s.check("--suite-arg is collected", parsed.suite_arg, ["--fast"])
    s.check("the usage exit code is off 1 and off 4", mutate.EX_USAGE, 64)
    # The defaults have to reproduce the behaviour this driver had before it
    # took arguments, or adding a CLI silently moved what every caller measures.
    bare = ap.parse_args([])
    s.check("--tree defaults to the hooks dir", bare.tree, mutate.HOOKS)
    s.check("--suite defaults to the battery", bare.suite,
            os.path.join("tests", "run.py"))

    # A selector that selects nothing must be refused BY NAME, and the refusal
    # must leave by the usage code. Reading only the code would be satisfied by
    # the --spec check firing first, so the message is what makes this
    # discriminating: the real tree and a real spec are handed in, so the only
    # thing left to refuse is the id.
    # `--suite` names a cheap file rather than the battery, and `--spec` is
    # given explicitly, on purpose. Both are refused long before they are used,
    # but a mutation that deleted the selector check would otherwise make this
    # arm launch the whole campaign from INSIDE the campaign — and a recursive
    # battery reads as a hung suite, not as a hole found.
    captured, code = _refusal_of(["--tree", HERE,
                                  "--suite", "harness.py",
                                  "--spec", os.path.join(HERE, "mutations.json"),
                                  "--only", "no-such-mutation-id"])
    s.check("an --only id naming nothing leaves by the usage code", code, 64)
    s.check_in("the refusal names the id it could not find",
               "no-such-mutation-id", captured)
    s.check_in("the refusal says it is about --only", "--only", captured)

    # -- a ledger whose ids are not identifiers is REFUSED, never measured ---
    #
    # The arm just above asserts a refusal that resolves a selector against the
    # set of row ids. These assert the refusal that must come BEFORE it, because
    # that set cannot attribute anything once a name is worn twice: `--only`
    # keeps EVERY row whose id is in it, so both twins are selected and both
    # printed under one name -- one `caught` and one `ESCAPED` -- with nothing
    # left to say which row escaped. The results table and the first-failure
    # column report by id too, so what is lost is the thing every row is named
    # by. (Not a rendering: `%-32s` pads and does not truncate, so a long id
    # prints in full. It is the NAME that collides, never the column.)
    #
    # `id_census` is driven over fixtures further down and over the live ledger
    # below the scope gate. NEITHER of those stops the DRIVER measuring a dirty
    # ledger, which is why these arms exist rather than resting on them:
    # `--spec` comes from the caller, so a clean ledger in this checkout is no
    # statement about the ledger this driver was handed. These arms plant their
    # own.
    #
    # THE PRE-EXISTING `--only no-such-mutation-id` ARM ABOVE IS A SECOND, FREE
    # CONTROL ON THE SAME PROPERTY. It hands in the REAL ledger and asserts a
    # DIFFERENT refusal's message, so if this check fired over the live ledger
    # that arm would red. Whoever deletes it should know that is what else it
    # was holding up.
    #
    # `--suite harness.py` and an explicit `--spec` are copied from that arm and
    # are deliberate: both are refused long before they are used, but a mutation
    # that deleted this check would otherwise make these arms launch the whole
    # campaign from INSIDE the campaign, and a recursive battery reads as a hung
    # suite rather than as a hole found. The `--only` id below names NO ROW for
    # that same reason, and it buys the ordering as well -- this refusal has to
    # beat the unknown-selector one, so a selector that is also bad is what
    # separates a check placed ahead of it from one placed after it.
    def _planted_spec(root, name, ids):
        """One throwaway `--spec` carrying exactly these ids, in this order."""
        path = os.path.join(root, name)
        with open(path, "w") as fh:
            json.dump([{"id": rid} for rid in ids], fh)
        return path

    root = tempfile.mkdtemp(prefix="keyless-mutate-ledger-")
    try:
        # ONE id worn twice, beside a row that is worn once. The clean row is
        # what makes this a census over a population rather than over a ledger
        # in which everything collides.
        captured, code = _refusal_of(
            ["--tree", HERE, "--suite", "harness.py",
             "--spec", _planted_spec(root, "twin.json",
                                     ["MX-planted-twin", "MX-worn-once",
                                      "MX-planted-twin"]),
             "--only", "no-such-row-beside-a-repeated-id"])
        s.check("a ledger whose ids are not identifiers leaves by the usage code",
                code, 64)
        # The id AND the number of rows wearing it, as ONE needle. A needle for
        # the id alone is satisfied by a refusal reporting a bare tally, and the
        # count is what tells a reader whether this is one twin or a family.
        s.check_in("the refusal names the repeated id and how many rows wear it",
                   "MX-planted-twin is worn by 2 rows", captured)
        # Needle neither `--spec` nor `--only`: argparse writes its own usage
        # line to this same stream ahead of the message, and that line spells
        # every option this parser takes. A needle for an option NAME is
        # therefore satisfied by any refusal at all, which is how a message arm
        # goes vacuous while still reading like one.
        s.check_in("the refusal says the ledger cannot be MEASURED",
                   "cannot be measured", captured)
        s.check("the refusal does not name the row that is worn once",
                "MX-worn-once" in captured, False)

        # TWO distinct collisions, one of them three rows deep. This is what
        # refuses a cure reporting only the first collision, and a bar that has
        # moved off a single pair of twins -- such a cure keeps the deeper
        # collision and drops the shallower one, so its received value here
        # differs from the arms above, and that difference is the discrimination
        # a kill set recorded as names alone cannot carry.
        captured, code = _refusal_of(
            ["--tree", HERE, "--suite", "harness.py",
             "--spec", _planted_spec(root, "two-collisions.json",
                                     ["MY-three-deep", "MZ-two-deep",
                                      "MY-three-deep", "MW-worn-once",
                                      "MY-three-deep", "MZ-two-deep"]),
             "--only", "no-such-row-beside-two-collisions"])
        s.check("two collisions at once leave by the usage code", code, 64)
        s.check_in("the DEEPER collision is named, with its own count",
                   "MY-three-deep is worn by 3 rows", captured)
        s.check_in("the SHALLOWER collision is named as well, with its own count",
                   "MZ-two-deep is worn by 2 rows", captured)

        # THE CONTROL THAT MUST NOT FIRE. A CLEAN ledger handed in the very same
        # way has to get PAST this refusal and be refused by the next one down,
        # BY NAME. Without it every arm above is satisfied by a check that
        # refuses every invocation it is shown.
        captured, code = _refusal_of(
            ["--tree", HERE, "--suite", "harness.py",
             "--spec", _planted_spec(root, "clean.json",
                                     ["MC-first", "MC-second", "MC-third"]),
             "--only", "no-such-row-beside-a-clean-ledger"])
        s.check("CONTROL: a clean ledger reaches the selector check", code, 64)
        s.check_in("CONTROL: and it is the SELECTOR that refuses it, by name",
                   "no such mutation id: no-such-row-beside-a-clean-ledger",
                   captured)
        s.check("CONTROL: the ledger refusal did not fire over a clean ledger",
                "is worn by" in captured, False)
    finally:
        shutil.rmtree(root, ignore_errors=True)



    # ---- Every spec row's anchor must resolve EXACTLY ONCE in its own file ----
    #
    # `_apply` already refuses a row that resolves zero times or more than once,
    # one row at a time, from inside this driver. But this driver is not one of
    # `tests/run.py`'s layers, so the battery reports ALL GREEN over a spec whose
    # rows have stopped pointing at anything. That is not a hypothetical: five
    # separate refactors each shipped green while orphaning rows behind them, and
    # every one was found by hand, afterwards, by somebody running this driver.
    #
    # The fixture arms come first and they are what make the live arm readable.
    # A census that cannot report a dead anchor would pass the live arm by
    # returning nothing, which is exactly the shape it exists to refuse — so the
    # two directions are driven over a tree whose answers are known, and only
    # then asked about the real spec.
    one = [{"id": "ONE", "file": "t.py", "find": "ALPHA = 1"}]
    gone = [{"id": "GONE", "file": "t.py", "find": "NOTHING_LIKE_THIS"}]
    twice = [{"id": "TWICE", "file": "t.py", "find": "TWICE = 0"}]
    read = lambda _name: FIXTURE
    s.check("a row resolving once is neither dead nor ambiguous",
            mutate.anchor_census(one, read), {"dead": [], "ambiguous": []})
    s.check("a row resolving zero times is reported DEAD, with its count",
            mutate.anchor_census(gone, read), {"dead": [("GONE", 0)], "ambiguous": []})
    # The ambiguous direction is the one that hides. A row matching twice scores
    # nothing, exactly as a dead row does, and the cheap repair is to lengthen
    # the anchor until it resolves — which points it at whichever occurrence the
    # author had in mind and reports green, leaving the other occurrence with
    # whatever coverage it never had. One such row was a real escape.
    s.check("a row resolving twice is reported AMBIGUOUS, with its count",
            mutate.anchor_census(twice, read), {"dead": [], "ambiguous": [("TWICE", 2)]})

    # ---- the mutant must still be Python, and these fixtures sit ABOVE the
    # ---- scope gate below for the same reason the census fixtures do ----
    #
    # A row can resolve exactly once and still write a file that does not
    # parse, because the text after the match is carried through verbatim and
    # no field of the row mentions it. Such a mutant LANDS, reds the whole
    # suite on import, and is scored `caught` — a kill the row never earned.
    #
    # These are FIXTURE arms on purpose. The live arm over the real spec is
    # below the scope gate, where it belongs; but a mutation of `parse_census`
    # itself runs in a mutated COPY, so an arm that only existed down there
    # could never refuse it, and the row guarding this census would be
    # uncatchable by construction — the exact shape the gate below was cured
    # for, met one layer in.
    pfix = "ALPHA = 1\nBETA = (1, 2)\nTWICE = 0\nTWICE = 0\n"
    pread = lambda _name: pfix
    good = [{"id": "GOOD", "file": "t.py", "find": "ALPHA = 1",
             "replace": "ALPHA = 2"}]
    broken = [{"id": "BROKEN", "file": "t.py", "find": "BETA = (1, 2)",
               "replace": "BETA = (1, 2"}]
    s.check("a row whose mutant parses is not reported",
            mutate.parse_census(good, pread), {"unparsable": [], "skipped": []})
    s.check("a row whose mutant does NOT parse is reported, by name",
            [rid for rid, _why in mutate.parse_census(broken, pread)["unparsable"]],
            ["BROKEN"])
    # A non-Python row is SKIPPED BY NAME rather than silently passed, so
    # adding a Rust entry to this spec cannot shrink the census in silence.
    rust = [{"id": "RUST", "file": "src/lib.rs", "find": "a", "replace": "b"}]
    s.check("a non-python row is skipped by name, never scored",
            mutate.parse_census(rust, pread),
            {"unparsable": [], "skipped": [("RUST", "src/lib.rs")]})
    # A row whose anchor is ambiguous belongs to `anchor_census`. Judging it
    # here would report THIS defect about a row whose real defect is its
    # anchor — and the mutant below is unparsable, so the arm is not vacuous.
    amb = [{"id": "TWICE", "file": "t.py", "find": "TWICE = 0",
            "replace": "TWICE = ("}]
    s.check("a row with an ambiguous anchor is left to anchor_census",
            mutate.parse_census(amb, pread), {"unparsable": [], "skipped": []})

    # ---- a full id is the only identifier this driver has, and these fixtures
    # ---- sit ABOVE the scope gate for the reason the census fixtures do ----
    #
    # `--only` resolves a selector against the set of row ids and then keeps
    # EVERY row whose id is in that set, so two rows wearing one name are both
    # selected and both printed under it -- one `caught` and one `ESCAPED`, with
    # nothing left to say which row escaped. The results table and both censuses
    # above report by id too, so a repeated id is the loss of the handle every
    # verdict is reported through, and not a cosmetic clash.
    #
    # It arrives by the ordinary route rather than by carelessness. Rows are
    # appended to the tail of this ledger one at a time, by whoever has been
    # told which `M<n>` is free, and two writers told the same thing both
    # append it.
    #
    # These are FIXTURE arms, above the gate, for TWO reasons and the second is
    # the one that cannot be fixed by moving the live arm. A mutation of
    # `id_census` runs in a mutated COPY, where the live arm below the gate does
    # not run at all. And the live arm could not refuse such a mutation even if
    # it did run: a census that has stopped reporting repeats passes a ledger
    # that has none. Only a fixture carrying a PLANTED repeat can refuse it.
    clean = [{"id": "A"}, {"id": "B"}, {"id": "C"}]
    s.check("a ledger whose full ids are distinct reports no duplicate",
            mutate.id_census(clean), {"duplicates": []})
    # The planted repeat sits LAST on purpose: a census that stops short of the
    # end -- a sliced loop, a `break` on the first row -- passes a fixture whose
    # collision is at the front. And the repeat is asserted BY NAME, so an arm
    # saying merely that something was reported cannot stand in for this one.
    repeated = [{"id": "A"}, {"id": "B"}, {"id": "C"}, {"id": "B"}]
    s.check("a repeated full id is reported BY NAME, with how many rows wear it",
            mutate.id_census(repeated), {"duplicates": [("B", 2)]})
    # Two collisions at once, one of them three rows deep. A census whose
    # threshold has moved off a count of two keeps this row's deeper collision
    # and drops the shallower one, so it reports a PARTIAL answer here and an
    # EMPTY one above: two different received values out of one boundary, which
    # is what a kill set recorded as names alone could not have told apart.
    both = [{"id": "A"}, {"id": "B"}, {"id": "A"},
            {"id": "C"}, {"id": "A"}, {"id": "B"}]
    s.check("every colliding id is reported, each with its own count",
            mutate.id_census(both), {"duplicates": [("A", 3), ("B", 2)]})


    # ---- the live arms are SCOPED, and the scope is the whole of this cure ----
    #
    # 🚨 `mutate.py` copies `hooks/` ALONE into a temporary directory and runs the
    # suite FROM that copy, having first applied the row's `find` -> `replace`.
    # So a census taken below resolves the ledger's anchors against the tree the
    # driver has just MUTATED, and for any row whose `replace` does not contain
    # its `find` the mutant has deleted the exact text that row anchors on. The
    # row is then correctly reported DEAD, this arm reds, the suite exits
    # non-zero, and because the verdict is derived from that exit code alone,
    # `caught` becomes TRUE BY CONSTRUCTION.
    #
    # Measured over the live ledger: all but two rows destroy their own anchor.
    # `M111-runner-table-refuses-keyless` and `MR5-a-remote-head-is-not-looked-at`
    # are the survivors, because each one's `replace` still contains its `find`.
    # So `ESCAPED` was unreachable for every other row, and a coined mutant whose
    # only property was being unparsable scored `caught` as well.
    #
    # The question is not well posed inside a mutated tree: the answer is "no",
    # it is correct, and it is meaningless, because the driver deleted that text
    # on purpose. So the live arms run only where the tree is the real checkout
    # and say so out loud otherwise. No coverage is lost — a refactor lands in
    # the real checkout, which is where the pre-commit gate and every ordinary
    # suite run read this.
    #
    # The fixture arms above are deliberately ABOVE this gate, so a mutation can
    # still reach `anchor_census` itself: `M148-an-ambiguous-anchor-is-not-a-defect`
    # is killed by the ambiguous fixture arm, and that stays true under this scope.
    #
    # A pristine REFERENCE was the obvious alternative and it fails three ways.
    # There is no git inside the copy, so a HEAD lookup cannot run there at all.
    # If it could, a HEAD reference cannot see uncommitted work, and orphaning
    # happens uncommitted — the newest row is both the likeliest to carry a bad
    # anchor and the one such a reference is blind to. And a pristine snapshot
    # taken by the driver is a reference minted by the very thing being checked.
    #
    # `test_publication` carries the MIRROR of this defect, in this directory,
    # behind the same predicate and the same visible-skip idiom: there a mutant
    # reads as SURVIVING when it was merely unreachable. Same cause, opposite
    # direction, and that one was reasoned about where it was written.
    if not is_this_repository():
        # Not a silent skip: a visible row naming why the census did not run.
        s.check("the live ledger census applies only in the keyless checkout",
                True, True)
        return s

    # ---- and now the real spec, against the real tree ----
    spec_path = os.path.join(HERE, "mutations.json")
    with open(spec_path) as fh:
        spec = json.load(fh)
    hooks = os.path.dirname(HERE)
    cache = {}

    def _read(name):
        if name not in cache:
            with open(os.path.join(hooks, name)) as fh:
                cache[name] = fh.read()
        return cache[name]

    census = mutate.anchor_census(spec, _read)
    # Reported BY NAME rather than as a count: two rows with the same count are
    # not the same defect, and a tally gives whoever reads this nothing to act on.
    s.check("every spec row's anchor resolves - none is DEAD",
            [rid for rid, _n in census["dead"]], [])
    s.check("every spec row's anchor is unambiguous - none resolves twice",
            [rid for rid, _n in census["ambiguous"]], [])
    # Two controls, because the arms above are satisfied by a census that read
    # nothing at all. The first says there was a population; the second says the
    # reader this census was handed actually reaches the files.
    s.check("CONTROL: the spec is not empty", len(spec) > 0, True)
    s.check("CONTROL: a coined anchor over the same reader IS reported dead",
            mutate.anchor_census([{"id": "COINED", "file": spec[0]["file"],
                                   "find": "a-string-no-source-file-contains"}],
                                 _read),
            {"dead": [("COINED", 0)], "ambiguous": []})

    # ---- the same spec, asked whether each mutant is still parsable ----
    parses = mutate.parse_census(spec, _read)
    s.check("every spec row's mutant is still parsable python",
            [rid for rid, _why in parses["unparsable"]], [])
    # The coined control is pinned to the FIRST ROW'S OWN `find`, which the
    # arms above have just asserted resolves exactly once. The obvious
    # spelling — the first LINE of that file — voids silently whenever that
    # line is not unique, because the census's own count clause then skips the
    # row and an empty result reads as a pass.
    s.check("CONTROL: a coined unparsable mutant over the same reader IS reported",
            [rid for rid, _why in mutate.parse_census(
                [{"id": "COINED", "file": spec[0]["file"],
                  "find": spec[0]["find"], "replace": "("}],
                _read)["unparsable"]],
            ["COINED"])


    # ---- the same spec, asked whether any full id is worn twice ----
    #
    # This is an arm ABOUT THE LEDGER, so it belongs here rather than above the
    # gate, and the reason is not symmetry with its neighbours. No row in this
    # ledger mutates the ledger, so the question would be well posed in a
    # mutated copy today. But the row somebody is most likely to add next is one
    # that mutates THIS file to plant a repeated id -- and the moment such a row
    # exists, an arm above the gate reads the ledger the driver has just
    # mutated, reds correctly and meaninglessly, and the driver scores `caught`
    # off the exit code alone. Up there this arm would manufacture the exact
    # hole the gate exists to close.
    id_report = mutate.id_census(spec)
    s.check("every spec row's full id is unique - none is worn twice",
            [rid for rid, _n in id_report["duplicates"]], [])
    # The arm above is satisfied by a census that enumerated NOTHING, and the
    # not-empty control above says there was a population without saying this
    # census reached it. Coining a repeat of the first, middle and last row ids
    # controls the enumeration at both ends and in between -- the end being
    # where a new row lands, and where a census that stops short stops looking.
    probes = sorted({spec[0]["id"], spec[len(spec) // 2]["id"], spec[-1]["id"]})
    s.check("CONTROL: coined repeats of the first, middle and last ids ARE reported",
            mutate.id_census(spec + [{"id": p} for p in probes]),
            {"duplicates": [(p, 2) for p in probes]})

    return s


if __name__ == "__main__":
    raise SystemExit(0 if run().report() else 1)
