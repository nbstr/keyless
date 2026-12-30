"""KL-SWITCH, from the shell: a statement that WRITES one of the pack's own
files — `hooks.json`, the project-layer `.keyless-hooks.json`, or keyless's
`config.json` — is refused; one that only names it is not.

`switch` owns which files those are, which role each plays, and the refusals.
This module owns the scan: every view of the command, every statement in it,
every operand that names one of the files or the directory they live in. Whether
a statement writes an operand is `statement_writes`'s judgment — the one
`switch_settings` makes for a Claude Code settings file — decided by the
operator that writes and never by the file merely being named:

    read      a reader head (`cat`, `jq`, `grep`, `git diff`), a copier's
              source, `dd if=`, `sed`/`awk` without in-place, `sort` without
              `-o`, `python3 -m json.tool` without an output file, and an
              interpreter program that only opens the file for reading
    written   a redirect onto it, a copier's destination, an in-place edit, a
              `sed` `w` target, a program that opens it for writing, renames or
              deletes it or decides at run time what it runs, and every program
              nobody has read

The directory the files live in is judged the same way: `cp -r` FROM it is a
read, and a recursive delete, a move, or a copy INTO it is a write of every file
inside it.

A program that spells a file only in pieces — `Path.home() / '.config' /
'keyless' / 'hooks.json'`, `os.environ['KEYLESS_HOOKS_CONFIG']` — names no
operand whole. When it writes one, or writes somewhere it does not spell at all,
it is refused: ambiguity fails closed.
"""

import os

from .. import secretpaths
from ..cwdwalk import MOVERS, Walk, start_of
from ..statement_writes import statements_of, views, writes_a_protected_file
from . import switch

# The overrides that name a guard file outright, so a program reaches one
# through them without spelling any part of its path. `XDG_CONFIG_HOME` is not
# here: it names the directory ABOVE, and a program reaching a guard file
# through it still spells `keyless/hooks.json`.
_GUARD_ENV = ("KEYLESS_HOOKS_CONFIG", "KEYLESS_CONFIG")


def shell_write_hit(cmd, flat, base, payload, cfg):
    # Every Bash call reaches this, and nearly none of them can name a guard
    # file. `flat` is the command with quotes and backslashes collapsed, so a
    # needle test on it only ever skips; whenever a needle is present the scan
    # runs in full.
    targets = switch._guard_targets()
    dirs = {os.path.dirname(target) for target in targets}
    needles = {os.path.basename(path) for path in targets | dirs}
    needles.add(switch._PROJECT_GUARD_BASENAME)
    needles.update(_GUARD_ENV)
    if not any(needle in flat for needle in needles):
        return None
    protected = _protects(targets, dirs)
    for text, raw in views(cmd, base, cfg.interpreters):
        hit = _scan(text, raw, payload, cfg, targets, dirs, protected)
        if hit:
            return hit
    return None


def _protects(targets, dirs):
    """`protected(path)` for a string a program holds: one of the pack's own
    files, the project-layer file at any depth, or a directory they live in."""
    def protected(path):
        path = os.path.normpath(path)
        return (path in targets or path in dirs
                or os.path.realpath(path) in targets
                or os.path.basename(path) == switch._PROJECT_GUARD_BASENAME)
    return protected


def _guard_path(candidate, cwd, targets):
    """What a candidate naming a guard file resolves to — `""` when it names one
    this process cannot resolve (`$XDG_CONFIG_HOME/…` with the variable unset
    here), None when it names none."""
    if not switch._is_guard_path(candidate, cwd, targets):
        return None
    return secretpaths.resolve(candidate, cwd) or ""


def _spells_guard(text, targets):
    """Does this program text spell a guard file in pieces — a basename and the
    directory it lives in, or a variable that holds the path?"""
    flat = switch._collapse(text)
    if switch._PROJECT_GUARD_BASENAME in flat:
        return True
    if any(name in flat for name in _GUARD_ENV):
        return True
    for target in targets:
        parent = os.path.dirname(target)
        if os.path.basename(parent) not in flat:
            continue
        if (os.path.basename(target) in flat
                or os.path.basename(os.path.dirname(parent)) in flat):
            return True
    return False


def _scan(text, raw, payload, cfg, targets, dirs, protected):
    # The working directory is followed through the command, because
    # `cd ~/.config/keyless && echo '{}' > hooks.json` names the file only
    # relative to a directory the payload's own `cwd` never mentions.
    for stmt, cwds in zip(statements_of(text, raw),
                          Walk(text, start_of(payload)).cwds):
        if stmt.head in MOVERS and not stmt.redirected:
            continue
        for cwd in cwds:
            hit = _judge(stmt, cwd, cfg, targets, dirs, protected)
            if hit:
                return hit
    return None


def _judge(stmt, cwd, cfg, targets, dirs, protected):
    head = stmt.head
    judged = False
    for cand, start in stmt.operands(cfg.interpreters):
        path = _guard_path(cand, cwd, targets)
        if path is not None:
            judged = True
            if stmt.writes(cand, start, path or None, cwd, protected):
                return switch._shell_write_refusal(cand, cwd, head)
            continue
        # Entering or creating the directory writes nothing in it; whatever
        # writes a guard file there afterwards is judged on its own statement.
        if head in switch._DIR_SAFE_HEADS:
            continue
        directory = secretpaths.resolve(cand, cwd)
        if directory in dirs:
            judged = True
            if stmt.writes(cand, start, directory, cwd, protected):
                return ("deny", switch._message("shell-write"),
                        {"head": head, "dir": True})
    if stmt.program is not None and not judged and \
            _spells_guard(stmt.text + "\n" + stmt.program.spelled(),
                          targets) and \
            writes_a_protected_file(stmt.program, cwd, protected):
        # No operand names a guard file or its directory whole — one that
        # did was judged above, against the program itself — but the
        # program spells one in pieces — `(Path.home() / '.config' /
        # 'keyless' / 'hooks.json').write_text(…)`,
        # `os.environ['KEYLESS_HOOKS_CONFIG']` — and writes one, or writes
        # somewhere it does not spell at all.
        return ("deny", switch._message("shell-write"),
                {"head": head, "spelled": True})
    return None
