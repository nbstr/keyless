"""Readers that write only the file an OUTPUT operand names.

    sort                 reads every file operand; `-o F`/`--output=F` (also
                         bundled, `-ro F`, `-oF`) writes F
    python -m json.tool  reads its first positional; a second positional is
                         the output file and is written. A third positional is
                         not its grammar, so everything is a write
    plutil               `-p` and `-lint` print and write nothing; any other
                         flag beside them — an output `-o`, or a verb that
                         rewrites the file in place (`-convert`, `-insert`,
                         `-replace`, `-remove`, …) — keeps it a write

`writes` answers True or False for those, None for anything else.
"""

from .shellview import _REDIRECT_TOKEN, unquote, words

__all__ = ["writes"]

_PYTHONS = frozenset(["python", "python2", "python3"])
_JSON_TOOL_VALUE_FLAGS = frozenset(["--indent"])
_PLUTIL_READS = frozenset(["-p", "-lint"])


def writes(stmt, head, same):
    """`same(operand)` says whether a word of the statement IS the operand
    being judged."""
    if head == "sort":
        return _sort_writes(stmt, same)
    if head in _PYTHONS:
        return _json_tool_writes(stmt, same)
    if head == "plutil":
        return _plutil_writes(stmt)
    return None


def _words(stmt):
    """The statement's words after its first, redirects and their operands
    dropped — a redirect is judged by the caller, never as an operand here."""
    out = []
    skip = False
    for a, b in words(stmt)[1:]:
        tok = stmt[a:b]
        if skip:
            skip = False
            continue
        if _REDIRECT_TOKEN.match(tok):
            skip = not tok.strip("<>&|0123456789")
            continue
        out.append(tok)
    return out


def _sort_writes(stmt, same):
    toks = _words(stmt)
    i = 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if tok == "--":
            break
        if tok.startswith("--output"):
            word, eq, value = tok.partition("=")
            if word != "--output":
                continue
            if not eq:
                if i >= len(toks):
                    return True
                value = toks[i]
                i += 1
            if same(value):
                return True
            continue
        if tok.startswith("-") and not tok.startswith("--") and "o" in tok[1:]:
            tail = tok[tok.index("o", 1) + 1:]
            if not tail:
                if i >= len(toks):
                    return True
                tail = toks[i]
                i += 1
            if same(tail):
                return True
    return False


def _json_tool_writes(stmt, same):
    toks = _words(stmt)
    module_at = None
    for index, tok in enumerate(toks):
        if tok == "-m" and index + 1 < len(toks) and unquote(toks[index + 1]) == "json.tool":
            module_at = index + 2
            break
        if unquote(tok) == "-mjson.tool":
            module_at = index + 1
            break
    if module_at is None:
        return None
    positionals = []
    i = module_at
    while i < len(toks):
        tok = toks[i]
        i += 1
        if tok.startswith("-") and tok != "-":
            if tok in _JSON_TOOL_VALUE_FLAGS:
                i += 1
            continue
        positionals.append(tok)
    if len(positionals) > 2:
        return True
    if len(positionals) == 2 and same(positionals[1]):
        return True
    return not any(same(tok) for tok in positionals[:1])


def _plutil_writes(stmt):
    toks = [unquote(t) for t in _words(stmt)]
    flags = [t for t in toks if t.startswith("-")]
    # Read only when every flag is a printing verb (or `-s`, silent): a
    # rewriting verb anywhere beside `-p` still rewrites.
    if not any(flag in _PLUTIL_READS for flag in flags):
        return True
    return not all(flag in _PLUTIL_READS or flag == "-s" for flag in flags)
