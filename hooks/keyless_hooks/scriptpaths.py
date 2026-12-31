"""Naming and opening a file a command will run, without ever blocking the hook.

Shared by `scripts` (a shell script handed to an interpreter or run by path) and
`manifests` (package.json and Makefile, which hold shell lines a runner reads).

── what "cannot open" means here, and why it is silence ───────────────────────
A path that does not exist, is not a regular file, or cannot be opened yields
nothing. The hook runs as the same user as the shell, so a file this cannot read
is a file the shell cannot read either — nothing runs, and there is nothing to
guard. A FIFO or a device (`/dev/stdin`, `<(…)`) is never opened: `open()` on
one blocks, and a hook that blocks is a hook that is not there.

A path that cannot be RESOLVED — a variable, a substitution, a glob — is a
different thing: the shell will run a file this cannot name. That is a debt, and
it is stated where the pattern is.
"""

import os
import re
import stat

from .shellview import unquote

__all__ = ["MAX_SCRIPT_BYTES", "resolve", "regular", "size", "read", "home",
           "executable"]

# debt: a file over MAX_SCRIPT_BYTES, or past MAX_TOTAL_BYTES read in one call,
#       is NOT read — so a runner inside it is not seen. The bound is cost: the
#       scan takes ~1 s on a 250 KiB script, an entry registered before
#       `--registered-timeout` existed refuses at 8 s (`deadline.py`), and a
#       call past the deadline is refused whatever it holds. Refusing an unread file
#       instead was measured against real work on 2026-12-04 and is wrong here:
#       a dispatcher run many times a day sat 2% under the bound, and a test
#       harness sat well over it — both would have been refused outright.
#       Upgrade trigger: the scan made linear enough to raise the bound, or a
#       replayed session reaches a vendor runner through a script over it.
MAX_SCRIPT_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 512 * 1024

# debt: a path holding a variable, a substitution, a glob or an escape is not
#       resolved, and neither is a relative path once a `cd` went somewhere this
#       cannot name — so `bash "$S"` runs a file nothing here reads. Refusing
#       those would refuse the ordinary shape of most build tooling.
#       Upgrade trigger: a replayed session or an adversarial row reaches a
#       vendor runner or a print verb through a dynamic script path.
_UNRESOLVABLE = re.compile(r"[$`*?\[\\]")


# `$PWD/x.sh` is `x.sh`: the shell keeps PWD at the directory it stands in.
_WORKING = re.compile(r"\$(?:PWD|\{PWD\})(?=/|\Z)")


def home():
    return os.environ.get("HOME") or os.path.expanduser("~")


def resolve(word, cwd):
    """An absolute path for this shell word, or None when it cannot be named."""
    path = unquote(word or "")
    if not path:
        return None
    for spelling in ("${HOME}", "$HOME"):
        if path.startswith(spelling):
            path = home() + path[len(spelling):]
    if cwd and _WORKING.match(path):
        path = cwd + path[path.index("}") + 1 if path[1] == "{" else 4:]
    if path == "~" or path.startswith("~/"):
        path = home() + path[1:]
    if _UNRESOLVABLE.search(path):
        return None
    if not os.path.isabs(path):
        if not cwd:
            return None
        path = os.path.join(cwd, path)
    return os.path.normpath(path)


def regular(path):
    """True when `path` is a regular file — the only kind it is safe to open."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError, TypeError):
        return False


def executable(path):
    """True when the shell may run `path` directly — it needs the execute bit."""
    try:
        return os.access(path, os.X_OK)
    except (OSError, ValueError, TypeError):
        return False


def size(path):
    try:
        return os.stat(path).st_size
    except (OSError, ValueError, TypeError):
        return -1


def read(path, limit):
    """Up to `limit` bytes of a REGULAR file, or None."""
    if not regular(path):
        return None
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except (OSError, ValueError):
        return None
