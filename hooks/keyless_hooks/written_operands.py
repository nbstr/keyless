"""Which file operands a statement WRITES, for the programs whose write is an
operator on the command line rather than the program's name.

A program that is not a pure reader is judged a writer of every file it names,
and for most programs that is right: `rm`, `truncate`, `tee`, an editor. For the
ones below it is not, because the write is spelled by an operator the statement
either carries or does not:

    cp, ln, install, rsync    the LAST positional is the destination; every
                              other positional is a source the program reads.
                              `-t`/`--target-directory` moves the destination
                              and `rsync --remove-source-files` deletes the
                              sources, so both are writes of everything
    dd                        `of=` is written, `if=` is read
    sed                       `-i`/`--in-place` rewrites every file operand. A
                              path inside the script is a `w` file or an `e`
                              command and is written; `-f` reads a script this
                              cannot see, so everything is written
    awk                       `-i inplace`/`--include=inplace` rewrites every
                              file operand; `-f` reads a script this cannot see;
                              a program holding `>`, `|` or `system` can write
                              anywhere. Anything else only reads

`sort`, `python -m json.tool` and `plutil`, which write only what an output
operand names, are judged in `output_operands`. `writes` answers True or False
for all of those, and None for every other program — which the caller keeps
judging as a writer.
"""

import os

from . import output_operands
from .shellview import _REDIRECT_TOKEN, candidate_operands, unquote, words

__all__ = ["writes", "script_operands"]

_COPIERS = frozenset(["cp", "ln", "install", "rsync"])
_TARGET_FLAGS = ("-t", "--target-directory")
_AWKS = frozenset(["awk", "gawk", "mawk", "nawk"])
_SED_ROLES = {"i": "self", "e": "script", "f": "file", "l": "flag"}
_AWK_ROLES = {"f": "file", "E": "file", "i": "inplace", "v": "flag", "F": "flag"}


def writes(stmt, head, cand, start, path, cwd, resolve):
    """True when this statement writes the operand, False when it only reads
    it, None when this module has no opinion on `head`."""
    if head in _COPIERS:
        return _copier_writes(stmt, cand, path, cwd, resolve)
    if head == "dd":
        return _dd_writes(stmt, cand, path, cwd, resolve)
    if head == "sed":
        return _sed_writes(stmt, start)
    if head in _AWKS:
        return _awk_writes(stmt)
    return output_operands.writes(
        stmt, head, lambda operand: _same(operand, cand, path, cwd, resolve))


def _toks(stmt):
    spans = words(stmt)
    return [(stmt[a:b], a) for a, b in spans[1:]] if spans else []


def _same(operand, cand, path, cwd, resolve):
    if unquote(operand) == unquote(cand):
        return True
    target = resolve(unquote(operand), cwd)
    if target is None or path is None:
        return target is None
    return os.path.normpath(target) == os.path.normpath(path)


def _copier_writes(stmt, cand, path, cwd, resolve):
    """A source is read only when a later positional is the destination AND no
    flag follows it: GNU tools take options after operands, so a trailing
    `--exclude foo` would otherwise pass `foo` off as the destination."""
    positionals = []
    flag_after = []
    skip = False
    for tok, _start in _toks(stmt):
        if skip:
            skip = False
            continue
        if _REDIRECT_TOKEN.match(tok):
            skip = not tok.strip("<>&|0123456789")
            continue
        if tok.startswith(_TARGET_FLAGS) or tok == "--remove-source-files":
            return True
        if tok.startswith("-"):
            flag_after = [True] * len(positionals)
            continue
        positionals.append(tok)
        flag_after.append(False)
    if len(positionals) < 2:
        return True
    if _same(positionals[-1], cand, path, cwd, resolve):
        return True
    for index, tok in enumerate(positionals[:-1]):
        if _same(tok, cand, path, cwd, resolve):
            return flag_after[index]
    return True


def _dd_writes(stmt, cand, path, cwd, resolve):
    for tok, _start in _toks(stmt):
        word = unquote(tok)
        if word.startswith("of=") and _same(word[3:], cand, path, cwd, resolve):
            return True
    return False


def _script_spans(stmt, roles):
    """(inplace, script read from a file, (word, offset) of each script word)
    for the option grammar sed and awk share. `roles` maps each short option
    that takes a value to what the value is: `script`, `file`, `inplace` (the
    value `inplace` loads the in-place extension), `flag` (a value that writes
    nothing), or `self` for a letter that takes no value and IS in-place."""
    toks = _toks(stmt)
    inplace = False
    from_file = False
    scripts = []
    explicit = False
    i = 0
    while i < len(toks):
        tok, start = toks[i]
        i += 1
        if tok == "--":
            break
        if tok.startswith("--"):
            word, eq, value = tok.partition("=")
            if word == "--in-place":
                inplace = True
                continue
            if word in ("--file", "--exec"):
                # The script comes from a file; every positional is an input.
                from_file = explicit = True
                continue
            if word in ("--expression", "--source", "--include"):
                if not eq and i < len(toks):
                    value, start = unquote(toks[i][0]), toks[i][1]
                    i += 1
                if word == "--include":
                    inplace = inplace or unquote(value) == "inplace"
                else:
                    explicit = True
                    scripts.append((value, start))
            continue
        if not tok.startswith("-") or tok == "-":
            if not explicit and not scripts:
                scripts.append((tok, start))
            continue
        letters = tok[1:]
        for k, letter in enumerate(letters):
            role = roles.get(letter)
            if role is None:
                continue
            if role == "self":
                inplace = True
                break
            tail = letters[k + 1:]
            if tail:
                value = (tail, start)
            elif i < len(toks):
                value = toks[i]
                i += 1
            else:
                value = ("", -1)
            if role == "script":
                explicit = True
                scripts.append(value)
            elif role == "file":
                from_file = explicit = True
            elif role == "inplace":
                inplace = inplace or unquote(value[0]) == "inplace"
            break
    return inplace, from_file, scripts


def _sed_writes(stmt, start):
    inplace, from_file, scripts = _script_spans(stmt, _SED_ROLES)
    if inplace or from_file:
        return True
    return any(start is not None and s_start <= start < s_start + len(tok)
               for tok, s_start in scripts)


def _awk_writes(stmt):
    inplace, from_file, scripts = _script_spans(stmt, _AWK_ROLES)
    if inplace or from_file:
        return True
    for tok, _start in scripts[:1]:
        program = unquote(tok)
        if ">" in program or "|" in program or "system" in program:
            return True
    return False


def script_operands(stmt, head):
    """(candidate, offset) for every string inside a sed or awk SCRIPT word.
    A script with spaces in it is one quoted word the statement's own operand
    walk reads as prose, and `w <file>` or `print > "<file>"` sits inside it."""
    if head == "sed":
        roles = _SED_ROLES
    elif head in _AWKS:
        roles = _AWK_ROLES
    else:
        return []
    _inplace, _from_file, scripts = _script_spans(stmt, roles)
    out = []
    for tok, start in scripts:
        blanked = unquote(tok).replace('"', " ").replace("'", " ")
        out.extend((cand, start) for cand in candidate_operands(blanked))
    return out
