"""The commands a statement hands its own matches to, as ranges of its words.

`find . -exec op read x \\;` runs `op read x` on every file it matched, and a
check that reads the statement's head sees `find`. By `find`'s grammar the words
after `-exec`, `-execdir`, `-ok` or `-okdir` are a command, up to the `;` or the
`{} +` that ends it. `shellview` makes each such range a statement of its own,
so every check judges the command `find` runs as it judges one typed bare.

`{}` stays inside the range: it is the operand `find` replaces with a path, and
a path the program is given is still an operand of the program. With no
terminator the command runs to the end of the statement, which `find` refuses
to run and which costs nothing to read. Every operand counts, so `-exec ls {}
\\; -exec env \\;` yields both commands, and an operand inside a command already
found yields the command it runs as well.
"""

__all__ = ["DELEGATING_OPERANDS", "delegated_ranges"]

# `find`'s four are the whole set: the word after each is a command the statement
# runs on every file it matched.
DELEGATING_OPERANDS = frozenset(["-exec", "-execdir", "-ok", "-okdir"])

# A `;` by every quoting the shell hands `find` as the one character.
_SEMICOLONS = frozenset(["\\;", "';'", '";"', ";"])


def delegated_ranges(toks):
    """[(start, stop)] word indexes of each delegated command: `toks[start:stop]`.

    `toks` are the statement's words as written. The first word is never an
    operand, so a statement that starts with an operand-shaped word hands nothing
    on; a word in front of the head that is one (a wrapper's option value) can
    only add a statement, which is the direction a reading may err in.
    """
    out = []
    for k in range(1, len(toks) - 1):
        if toks[k] not in DELEGATING_OPERANDS:
            continue
        stop = len(toks)
        for j in range(k + 1, len(toks)):
            if _ends(toks, j):
                stop = j
                break
        if stop > k + 1:
            out.append((k + 1, stop))
    return out


def _ends(toks, j):
    """Is word `j` the end of a delegated command? `find` reads `+` as one only
    straight after `{}`."""
    return toks[j] in _SEMICOLONS or toks[j] == "+" and toks[j - 1] == "{}"
