"""The files a statement writes without spelling their path as a word of its own.

`scripts._Writers` compares each word of a statement with the path of a script the
same call runs, and `statement_writes` says whether that word is written. Three
spellings name the file another way:

    dd of=F, curl -oF, curl -sSoF, --output=F     inside a longer word
    cp x.sh d/, install -t d x.sh, ln -s /a/x.sh  by the source's own name, in a
                                                  directory
    cc -o F main.c                                a word, and the file is a NATIVE
                                                  program: run by its path it is no
                                                  script, in this call or the next

debt: an output option is read by the names tools share, not tool by tool. A file
      named by a URL, an archive or a glob (`curl -O`, `tar x`, `cp *.sh d/`), one
      inside a copied directory, and one below a destination known only at run time
      (`cp x.sh "$d/"`) are not named here, so a script written that way and run in
      the same call is read as it was before it.
      Upgrade trigger: a replayed session or an adversarial row reaches a runner
      through one of those.
"""

import os
import re

from .scriptpaths import read, resolve
from .shellview import rest_after_head, unquote, words

__all__ = ["COPIERS", "attached_outputs", "compiled_outputs", "copies", "is_binary"]

_LONG = re.compile(r"(?:of|--out(?:put)?(?:-[a-z]+)?)=(.+)\Z", re.S)
# A cluster of short flags ending in the output one: `-oF`, `-sSoF`. Where the
# cluster ends and the name starts is not marked, so each `o` is tried, and a
# cluster is short.
_CLUSTER = re.compile(r"-([A-Za-z]{1,8})")

_MAX_FOLDERS = 2

COPIERS = frozenset(["cp", "mv", "install", "rsync", "ln"])

# CLOSED: a tool that can write a script to its output, `tsc`, `esbuild`, `make`,
# is not one of these.
_COMPILERS = frozenset(["cc", "gcc", "g++", "clang", "clang++", "rustc", "swiftc", "go"])
# What makes a compiler write TEXT to its output, or takes its options from a file
# that may say so.
_WRITES_TEXT = re.compile(r"-(?:E|S|M\w*|-?emit\b.*|-?print\b.*|dump-.*|-preprocess|"
                          r"-assemble)\Z|@", re.S)

_REDIRECT = re.compile(r"^\d*[<>]")
_BINARY_SNIFF = 4096


def _arguments(stmt):
    rest = rest_after_head(stmt)
    return [rest[a:b] for a, b in words(rest)]


def attached_outputs(tok):
    """The names a word may give an output file, `-oF` and `--output=F`."""
    m = _LONG.match(tok)
    if m:
        return [m.group(1)]
    m = _CLUSTER.match(tok)
    if not m:
        return []
    return [tok[k + 2:].lstrip("=") for k, c in enumerate(m.group(1))
            if c in "oO" and len(tok) > k + 2]


def compiled_outputs(stmt, head):
    """The words of a compiler's statement that name the native program it writes.
    `head` is "" for a compiler that may be something else (`genuine_heads`)."""
    if head not in _COMPILERS:
        return ()
    toks = _arguments(stmt)
    if head == "go" and toks[:1] != ["build"] or any(map(_WRITES_TEXT.match, toks)):
        return ()
    return {tok for before, tok in zip([""] + toks, toks) if before == "-o"
            or tok.startswith("-o") and len(tok) > 2}


def copies(stmt, head, at):
    """[(source, a file a copy of it may make)] for a copy run in directory `at`.

    `cp x.sh y.sh` writes `y.sh`, and `cp x.sh d/` writes `d/x.sh`. Whether the
    destination is a directory is not asked, because the call may be about to make
    it, so both readings are given. A word after an option may be that option's
    value, `--suffix .bak`, so then the word before it is a destination too.

    None when it names more destinations than that. No copy takes two `-t`, and
    pairing every source with every destination costs their product, on text the
    call chose. The caller takes None as a write of any file.
    """
    into, names, last = [], [], None
    toks = _arguments(stmt)
    skip = False
    for k, tok in enumerate(toks):
        if skip:
            skip = False
        elif _REDIRECT.match(tok):
            skip = not tok.strip("<>&|0123456789")
        elif tok.startswith("--target-directory="):
            into.append(tok.partition("=")[2])
        elif head != "rsync" and (tok == "--target-directory" or
                                  re.match(r"-[A-Za-z]*t\Z", tok)):
            into.extend(toks[k + 1:k + 2])
            skip = True
        elif tok.startswith("-") and len(tok) > 1:
            last = len(names)
        else:
            names.append(tok)
    if not into:
        if head == "ln" and len(names) == 1:
            into = ["."]
        elif len(names) > 1:
            into = names[-1:]
            if last == len(names) - 1 and len(names) > 2:
                into.append(names[-2])
    folders = [at if folder == "." else resolve(folder, at)
               for folder in dict.fromkeys(into)]
    if len(folders) > _MAX_FOLDERS:
        return None
    out = []
    for folder in filter(None, folders):
        for name in names:
            if name not in into:
                out.append((name, folder))
                out.append((name, os.path.join(
                    folder, os.path.basename(unquote(name).rstrip("/")))))
    return out


def is_binary(path):
    """True when `path` is a file that is there now and is not text. A copy of it is
    no script, and running one has nothing for a gate to read."""
    return b"\0" in ((read(path, _BINARY_SNIFF) if path else None) or b"")
