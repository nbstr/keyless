#!/usr/bin/env python3
"""Three censuses OVER THE LEDGER, each a pure question about its rows.

`mutate.py` runs the campaign: it copies a tree, applies one row, runs the
suite from inside the copy and scores an exit code. These three ask something
else entirely — whether the LEDGER is still fit to be measured at all — and
they ask it with no tree, no copy, no subprocess and no exit code anywhere in
reach. Each takes the rows and, where it needs the source, a reader, so every
one of them is a pure function of its arguments and can be driven over a
fixture.

They live apart from the driver because the driver is not their caller. Only
`id_census` is read there, as the gate that refuses a ledger whose ids are not
identifiers; `anchor_census` and `parse_census` have no caller in `mutate.py`
at all. Their caller is `tests/run.py`'s layer, which is the whole reason they
exist: `_apply` already refuses a row that resolves zero times or more than
once, but it does so one row at a time from inside a driver that is not one of
that battery's layers, so the battery reported ALL GREEN over a spec whose
rows had stopped pointing at anything. This is that arithmetic, hoisted where
a suite can ask it.

The three are ONE family and are read together. `anchor_census` asks whether a
row still points at something; `parse_census` asks whether what it would write
is still python; `id_census` asks whether a row can be named at all. Each
docstring below says what it LEAVES to the other two, so one defect is
reported once rather than three times, and never against the wrong row — which
is why they move together and not one at a time.

A row a census cannot judge is reported BY NAME rather than scored either way,
so a non-python entry in the spec cannot quietly shrink what is checked.
"""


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
