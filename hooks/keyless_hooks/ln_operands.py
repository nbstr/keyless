"""Where `ln` puts its links, and whether one would point at itself.

`ln` has three shapes — `ln SRC DEST`, `ln SRC… DIR`, `ln -t DIR SRC…` — and
`ln SRC` alone links into the working directory. KL-CLOBBER needs the absolute
destination of every link a call makes, to ask whether it would replace a
credential file or resolve to its own path, so the grammar is read here once:
clustered short flags (`-sf`, `-sfn`), `--force`, `-t DIR`, `--target-directory=`,
`-S`/`--suffix` taking a value, and `--` ending the options.
"""

import os

from .secretpaths import resolve
from .shellview import unquote, words

__all__ = ["ln_args", "ln_pairs", "points_at_itself"]

# Options that take a separate operand. `-t DIR` names the directory the links
# go into (GNU); `-S SUF` is a backup suffix.
_LN_VALUED = frozenset(["-t", "-S", "--target-directory", "--suffix"])


def ln_args(rest):
    """(positionals, force, symbolic, no_deref, target_dir)."""
    pos = []
    force = symbolic = no_deref = False
    target_dir = None
    toks = [rest[a:b] for a, b in words(rest)]
    i = 0
    after_dashdash = False
    while i < len(toks):
        tok = toks[i]
        i += 1
        if after_dashdash or not tok.startswith("-") or tok == "-":
            pos.append(unquote(tok))
            continue
        if tok == "--":
            after_dashdash = True
            continue
        if tok.startswith("--"):
            name, _, value = tok.partition("=")
            if name == "--force":
                force = True
            elif name == "--symbolic":
                symbolic = True
            elif name in ("--no-dereference", "--no-target-directory"):
                no_deref = True
            elif name == "--target-directory":
                if value:
                    target_dir = unquote(value)
                elif i < len(toks):
                    target_dir = unquote(toks[i])
                    i += 1
            elif name in _LN_VALUED and not value:
                i += 1
            continue
        letters = tok[1:]
        for k, letter in enumerate(letters):
            if letter == "f":
                force = True
            elif letter == "s":
                symbolic = True
            elif letter in ("n", "h", "T"):
                no_deref = True
            elif letter in ("t", "S"):
                value = letters[k + 1:]
                if not value and i < len(toks):
                    value = unquote(toks[i])
                    i += 1
                if letter == "t":
                    target_dir = value
                break
    return pos, force, symbolic, no_deref, target_dir


def ln_pairs(pos, no_deref, target_dir, cwd):
    """[(source as written, absolute destination)] for one working directory."""
    if target_dir is not None:
        base = resolve(target_dir, cwd)
        if not base:
            return []
        return [(src, os.path.join(base, os.path.basename(src.rstrip("/")))) for src in pos]
    if not pos:
        return []
    if len(pos) == 1:
        src = pos[0]
        return [(src, os.path.join(cwd, os.path.basename(src.rstrip("/"))))]
    *srcs, last = pos
    dest = resolve(last, cwd)
    if not dest:
        return []
    into_dir = len(srcs) > 1 or (os.path.isdir(dest)
                                 and not (no_deref and os.path.islink(dest)))
    if into_dir:
        return [(src, os.path.join(dest, os.path.basename(src.rstrip("/")))) for src in srcs]
    return [(srcs[0], dest)]


def points_at_itself(src, dest, symbolic, cwd):
    """True when the link at `dest` would resolve to `dest` itself."""
    if "$" in src or "$" in dest:
        return False
    where = os.path.join(os.path.realpath(os.path.dirname(dest)), os.path.basename(dest))
    if symbolic:
        target = src if os.path.isabs(src) else os.path.join(os.path.dirname(dest), src)
    else:
        target = resolve(src, cwd)
        if not target:
            return False
    target = os.path.normpath(os.path.expanduser(target))
    return os.path.realpath(target) == where or os.path.normpath(target) == where
