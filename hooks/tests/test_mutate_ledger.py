#!/usr/bin/env python3
"""The three ledger censuses, driven over fixtures and then over the real spec.

`test_mutate.py` is the driver's own landing proof: it asks whether `_apply`
decides correctly that a mutation LANDED, and whether the driver refuses an
invocation it cannot measure. This file asks the other question — whether the
ledger those verdicts are reported through is still fit to be measured — and it
is a separate layer because `mutate_ledger`'s three censuses are a separate
module, with a separate caller.

Each census is driven over a FIXTURE first and only then over the live spec,
and the order is load-bearing rather than tidy. A census that has stopped
reporting anything passes every live arm by returning nothing, which is exactly
the shape it exists to refuse; a fixture whose answers are known is what makes
the live arm readable. The fixture arms also sit ABOVE the scope gate on
purpose — a mutation of a census itself runs inside a mutated COPY, where the
live arms do not run at all, so an arm that only existed below the gate could
never refuse it and the row guarding that census would be uncatchable by
construction.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import mutate_ledger  # noqa: E402
from harness import Suite  # noqa: E402
from test_publication import is_this_repository  # noqa: E402


# ONE corpus for every fixture arm below, because every one of them is a string
# handed to an injected reader rather than a file on disk. It has to carry three
# properties at once and each is used: an anchor resolving EXACTLY ONCE
# (`ALPHA = 1`), an anchor resolving TWICE (`TWICE = 0`), and a parenthesised
# value a mutant can leave unbalanced (`BETA = (1, 2)`). Anything deleted from it
# voids an arm rather than merely shortening the text.
FIXTURE = "ALPHA = 1\nBETA = (1, 2)\nTWICE = 0\nTWICE = 0\n"


def run():
    s = Suite("mutate-ledger")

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
            mutate_ledger.anchor_census(one, read), {"dead": [], "ambiguous": []})
    s.check("a row resolving zero times is reported DEAD, with its count",
            mutate_ledger.anchor_census(gone, read), {"dead": [("GONE", 0)], "ambiguous": []})
    # The ambiguous direction is the one that hides. A row matching twice scores
    # nothing, exactly as a dead row does, and the cheap repair is to lengthen
    # the anchor until it resolves — which points it at whichever occurrence the
    # author had in mind and reports green, leaving the other occurrence with
    # whatever coverage it never had. One such row was a real escape.
    s.check("a row resolving twice is reported AMBIGUOUS, with its count",
            mutate_ledger.anchor_census(twice, read), {"dead": [], "ambiguous": [("TWICE", 2)]})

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
    good = [{"id": "GOOD", "file": "t.py", "find": "ALPHA = 1",
             "replace": "ALPHA = 2"}]
    broken = [{"id": "BROKEN", "file": "t.py", "find": "BETA = (1, 2)",
               "replace": "BETA = (1, 2"}]
    s.check("a row whose mutant parses is not reported",
            mutate_ledger.parse_census(good, read), {"unparsable": [], "skipped": []})
    s.check("a row whose mutant does NOT parse is reported, by name",
            [rid for rid, _why in mutate_ledger.parse_census(broken, read)["unparsable"]],
            ["BROKEN"])
    # A non-Python row is SKIPPED BY NAME rather than silently passed, so
    # adding a Rust entry to this spec cannot shrink the census in silence.
    rust = [{"id": "RUST", "file": "src/lib.rs", "find": "a", "replace": "b"}]
    s.check("a non-python row is skipped by name, never scored",
            mutate_ledger.parse_census(rust, read),
            {"unparsable": [], "skipped": [("RUST", "src/lib.rs")]})
    # A row whose anchor is ambiguous belongs to `anchor_census`. Judging it
    # here would report THIS defect about a row whose real defect is its
    # anchor — and the mutant below is unparsable, so the arm is not vacuous.
    amb = [{"id": "TWICE", "file": "t.py", "find": "TWICE = 0",
            "replace": "TWICE = ("}]
    s.check("a row with an ambiguous anchor is left to anchor_census",
            mutate_ledger.parse_census(amb, read), {"unparsable": [], "skipped": []})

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
            mutate_ledger.id_census(clean), {"duplicates": []})
    # The planted repeat sits LAST on purpose: a census that stops short of the
    # end -- a sliced loop, a `break` on the first row -- passes a fixture whose
    # collision is at the front. And the repeat is asserted BY NAME, so an arm
    # saying merely that something was reported cannot stand in for this one.
    repeated = [{"id": "A"}, {"id": "B"}, {"id": "C"}, {"id": "B"}]
    s.check("a repeated full id is reported BY NAME, with how many rows wear it",
            mutate_ledger.id_census(repeated), {"duplicates": [("B", 2)]})
    # Two collisions at once, one of them three rows deep. A census whose
    # threshold has moved off a count of two keeps this row's deeper collision
    # and drops the shallower one, so it reports a PARTIAL answer here and an
    # EMPTY one above: two different received values out of one boundary, which
    # is what a kill set recorded as names alone could not have told apart.
    both = [{"id": "A"}, {"id": "B"}, {"id": "A"},
            {"id": "C"}, {"id": "A"}, {"id": "B"}]
    s.check("every colliding id is reported, each with its own count",
            mutate_ledger.id_census(both), {"duplicates": [("A", 3), ("B", 2)]})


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

    census = mutate_ledger.anchor_census(spec, _read)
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
            mutate_ledger.anchor_census([{"id": "COINED", "file": spec[0]["file"],
                                   "find": "a-string-no-source-file-contains"}],
                                 _read),
            {"dead": [("COINED", 0)], "ambiguous": []})

    # ---- the same spec, asked whether each mutant is still parsable ----
    parses = mutate_ledger.parse_census(spec, _read)
    s.check("every spec row's mutant is still parsable python",
            [rid for rid, _why in parses["unparsable"]], [])
    # The coined control is pinned to the FIRST ROW'S OWN `find`, which the
    # arms above have just asserted resolves exactly once. The obvious
    # spelling — the first LINE of that file — voids silently whenever that
    # line is not unique, because the census's own count clause then skips the
    # row and an empty result reads as a pass.
    s.check("CONTROL: a coined unparsable mutant over the same reader IS reported",
            [rid for rid, _why in mutate_ledger.parse_census(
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
    id_report = mutate_ledger.id_census(spec)
    s.check("every spec row's full id is unique - none is worn twice",
            [rid for rid, _n in id_report["duplicates"]], [])
    # The arm above is satisfied by a census that enumerated NOTHING, and the
    # not-empty control above says there was a population without saying this
    # census reached it. Coining a repeat of the first, middle and last row ids
    # controls the enumeration at both ends and in between -- the end being
    # where a new row lands, and where a census that stops short stops looking.
    probes = sorted({spec[0]["id"], spec[len(spec) // 2]["id"], spec[-1]["id"]})
    s.check("CONTROL: coined repeats of the first, middle and last ids ARE reported",
            mutate_ledger.id_census(spec + [{"id": p} for p in probes]),
            {"duplicates": [(p, 2) for p in probes]})

    return s


if __name__ == "__main__":
    raise SystemExit(0 if run().report() else 1)
