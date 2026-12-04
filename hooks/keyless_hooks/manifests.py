"""Shell lines a task runner reads out of a manifest: package.json and Makefile.

`npm run deploy` carries no command; `scripts.deploy` in package.json does, and
npm hands it to `sh -c`. `make deploy` is the same with a Makefile recipe, every
line of which make hands to the shell. So each returns the lines the runner will
execute, for the same scan the tool call gets — the spelling a vendor runner was
moved into when the call itself was refused would otherwise be one manifest away.

Both are read precisely rather than generously: only the named script (with
npm's `pre`/`post` hooks) and only the named target (with its prerequisites).
Every other line of the file is somebody else's target, and refusing `make test`
because `make release` uses a runner would be a false positive with no remedy.

debt: make variables are not expanded, so a head spelled `$(RUNNER) run` is not
      a runner here; `include`d makefiles, pattern rules and npm workspaces
      (`--filter`, `-w`) are not followed.
      Upgrade trigger: a replayed session or an adversarial row reaches a vendor
      runner through one of those.
"""

import json
import os
import re

from .scriptpaths import MAX_SCRIPT_BYTES, read, regular, resolve, size
from .shellview import rest_after_head, unquote, words

__all__ = ["NPM_HEADS", "npm_lines", "make_lines"]

NPM_HEADS = frozenset(["npm", "pnpm", "yarn", "bun"])
_NPM_RUN = frozenset(["run", "run-script", "rum", "urn"])
# npm's own verbs that run the script of the same name.
_NPM_DIRECT = {"test": "test", "t": "test", "tst": "test", "start": "start",
               "stop": "stop", "restart": "restart"}
_NPM_DIR_FLAGS = frozenset(["--prefix", "-C", "--dir", "--cwd"])

_MAKEFILES = ("GNUmakefile", "makefile", "Makefile")
_MAKE_RULE = re.compile(r"^([^\t#:=][^:=]*?)\s*::?(?!=)\s*([^;=]*?)\s*(?:;(.*))?$")
_MAKE_TARGET_LIMIT = 64


def _args(stmt):
    rest = rest_after_head(stmt)
    return [unquote(rest[a:b]) for a, b in words(rest)]


def _small_text(path):
    if not path or not regular(path) or size(path) > MAX_SCRIPT_BYTES:
        return None
    raw = read(path, MAX_SCRIPT_BYTES)
    return None if raw is None else raw.decode("utf-8", "replace")


def npm_lines(stmt, head, cwd):
    """[(line, origin, cwd)] for the package.json script this statement runs."""
    toks = _args(stmt)
    where = cwd
    name = None
    k = 0
    while k < len(toks):
        tok = toks[k]
        k += 1
        if tok in _NPM_DIR_FLAGS and k < len(toks):
            where = resolve(toks[k], cwd)
            k += 1
            continue
        if tok.startswith("-"):
            continue
        if tok in _NPM_RUN:
            name = toks[k] if k < len(toks) else None
        elif head == "npm":
            name = _NPM_DIRECT.get(tok)
        else:
            # pnpm, yarn and bun run a script named as the verb itself.
            name = tok
        break
    if not name or not where:
        return []
    path = os.path.join(where, "package.json")
    text = _small_text(path)
    if text is None:
        return []
    try:
        scripts = json.loads(text).get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    out = []
    for key in ("pre" + name, name, "post" + name):
        line = scripts.get(key)
        if isinstance(line, str) and line.strip():
            out.append((line, "%s#scripts.%s" % (path, key), where))
    return out


def make_lines(stmt, cwd):
    """[(recipe, origin, cwd)] for the targets this `make` statement builds."""
    toks = _args(stmt)
    where = cwd
    makefile = None
    targets = []
    k = 0
    while k < len(toks):
        tok = toks[k]
        k += 1
        if tok in ("-C", "--directory") and k < len(toks):
            where = resolve(toks[k], where)
            k += 1
        elif tok in ("-f", "--file", "--makefile") and k < len(toks):
            makefile = toks[k]
            k += 1
        elif tok.startswith("-") or "=" in tok:
            continue
        else:
            targets.append(tok)
    if not where:
        return []
    if makefile:
        path = resolve(makefile, where)
    else:
        path = next((os.path.join(where, m) for m in _MAKEFILES
                     if regular(os.path.join(where, m))), None)
    text = _small_text(path)
    if text is None:
        return []
    rules, first = parse_make(text)
    pending = list(targets) or ([first] if first else [])
    seen = []
    lines = []
    while pending and len(seen) < _MAKE_TARGET_LIMIT:
        t = pending.pop(0)
        if t in seen or t not in rules:
            continue
        seen.append(t)
        prereqs, recipe = rules[t]
        pending.extend(prereqs)
        lines.extend(recipe)
    if not lines:
        return []
    return [("\n".join(lines), "%s#%s" % (path, ",".join(seen)), where)]


def parse_make(text):
    """({target: ([prereqs], [recipe lines as shell])}, default target)."""
    text = re.sub(r"\\\n", " ", text)
    rules = {}
    first = None
    current = []
    for line in text.split("\n"):
        if line.startswith("\t"):
            # `@` silences, `-` ignores errors, `+` runs under -n: all prefixes,
            # none part of the command. `$$` is make's spelling of a shell `$`.
            body = line[1:].lstrip("@-+ \t").replace("$$", "$")
            for t in current:
                rules[t][1].append(body)
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _MAKE_RULE.match(line)
        if not m:
            current = []
            continue
        names = m.group(1).split()
        prereqs = [p for p in m.group(2).split() if p != "|"]
        current = names
        for t in names:
            rules.setdefault(t, ([], []))
            rules[t][0].extend(prereqs)
            if m.group(3) and m.group(3).strip():
                rules[t][1].append(m.group(3).strip())
            if first is None and not t.startswith("."):
                first = t
    return rules, first
