"""The script files a Bash call runs, read for the checks that judge a call's
own statements: KL-FILE, KL-ENV and KL-SWITCH.

`vaultscan` already follows a call into its scripts, for KL-VAULT and KL-RUNNER,
and `script_paths` says which files it read. That list decides whether there is
anything here to do: when no file spells what the caller is looking for, nothing
is parsed a second time, so an ordinary script costs one bounded read.

When one does, the call is followed again with `scripts.scripts_in`, under one of
two readings:

    printed_scripts   only the statements whose output reaches the transcript,
                      and only the scripts those statements run (`printed`)
    run_scripts       every statement, for an act that needs no output

A credential file is itself read as a script by `source .env`. Its text is never
returned: a refusal quotes the statement it refuses.

debt: `_DEPTH` files deep, `vaultscan`'s bound, and what `scriptpaths` leaves unread is unread here. A `make` target or an
      npm script is followed without the cheap test, since its text is not one
      of the files read. Quote splicing and globs are not undone for the test:
      `cat .e*` in a script is not seen.
      Upgrade trigger: a replayed session prints a credential file through one.
"""

import re

from . import vaultscan
from .cwdwalk import Walk, start_of
from .executed import command_texts_in
from .piped import LITERAL, piped_programs_at
from .printed import printed_texts
from .scriptpaths import MAX_SCRIPT_BYTES, read
from .scripts import Reading, scripts_in
from .seal import innermost_child, keyless_run_tail
from .secretpaths import is_protected
from .shellview import expansion

__all__ = ["Script", "printed_scripts", "run_scripts", "bind_names"]

_DEPTH = 3

# Heads whose script text sits in a manifest, which `script_paths` cannot list.
_MANIFEST = re.compile(r"\b(?:make|npm|pnpm|yarn|bun)\b")


class Script(object):
    """One script file: where it is, the directory it runs in, and its text."""

    __slots__ = ("path", "cwd", "text")

    def __init__(self, path, cwd, text):
        self.path = path
        self.cwd = cwd
        self.text = text


def printed_scripts(payload, cfg, needle):
    """[(Script, [Text])] — each script whose output reaches the transcript, with
    the texts of it that print. A run inside a seal prints nothing."""
    return _follow(payload, cfg, needle, True)


def run_scripts(payload, cfg, needle):
    """[(Script, [])] — each script the call runs, whatever becomes of its output."""
    return _follow(payload, cfg, needle, False)


def _follow(payload, cfg, needle, printed):
    cmd = payload.command
    wanted = _holding(payload, cfg, needle)
    manifest = bool(_MANIFEST.search(cmd))
    if not wanted and not manifest:
        return []
    reading = Reading(cmd)
    start = start_of(payload)[0]
    out = []
    level = [(text, cwds, None) for text, cwds in _call_texts(cmd, cfg, printed, start)]
    for _depth in range(_DEPTH):
        nested = []
        for text, cwds, origin in level:
            for body, path, at in scripts_in(text, cwds, reading,
                                             outer=origin is None, origin=origin):
                if path and is_protected(path, at, cfg):
                    continue
                wanted.discard(path)
                script = Script(path, at or start, body)
                texts = []
                if printed and (wanted or manifest or needle.search(body)):
                    texts = _printed(payload, body, script.cwd)
                out.append((script, texts))
                for inner, ran in ([(t.text, t.cwds) for t in texts] if printed
                                   else command_texts_in(body, cfg.interpreters,
                                                         [script.cwd])):
                    nested.append((inner, ran, path))
        level = nested
        if not wanted and not manifest:
            # Every file that spells it has been reached.
            break
    return out


# KL-FILE and KL-ENV ask for the same scripts of the same call, and reading one
# is the expensive half. Keyed on the payload OBJECT, held, as `vaultscan` does.
_PRINTED = {}


def _printed(payload, body, cwd):
    if _PRINTED.get("payload") is not payload:
        _PRINTED.clear()
        _PRINTED["payload"] = payload
    key = (body, cwd)
    if key not in _PRINTED:
        _PRINTED[key] = printed_texts(body, [cwd])
    return _PRINTED[key]


def _holding(payload, cfg, needle):
    """The files this call runs whose text spells what the caller looks for."""
    out = set()
    for path in vaultscan.script_paths(payload, cfg):
        blob = read(path, MAX_SCRIPT_BYTES)
        if blob and needle.search(blob.decode("utf-8", "replace")):
            out.add(path)
    return out


def _call_texts(cmd, cfg, printed, start):
    """[(text, cwds)] — the call's own command lines, those that print when that
    is the reading, the child of each `keyless run` and the program each literal
    printer pipes into a shell, each with the directories it runs in."""
    out = {}
    pending = [(cmd, [start])]
    while pending:
        top, where = pending.pop()
        if printed:
            shown = printed_texts(top, where)
            texts = [(t.text, t.cwds) for t in shown]
            # A producer piped into a shell is no printing statement, so the
            # printing view has blanked it: read the pipes off the call itself,
            # where the shell that runs the program prints.
            walk = Walk(top, where)
            for offset, kind, program, sealed in piped_programs_at(top):
                if kind == LITERAL and not sealed and shown[0].text[offset:offset + 1].strip():
                    pending.append((program, walk.at(offset)))
        else:
            texts = command_texts_in(top, cfg.interpreters, where)
        for text, cwds in texts:
            for view in (text, expansion(text)):
                if view is None or (view, tuple(cwds)) in out:
                    continue
                out[(view, tuple(cwds))] = cwds
                walk = Walk(view, cwds)
                for (a, b), ran in zip(walk.spans, walk.cwds):
                    child, sealed = innermost_child(*keyless_run_tail(view[a:b]))
                    if child and not (sealed and printed):
                        pending.append((child, ran))
                # `echo 'bash x.sh' | sh` and `eval "$(echo 'bash x.sh')"` run
                # the program a literal printer hands a shell (`piped`).
                for offset, kind, program, sealed in piped_programs_at(view):
                    if kind == LITERAL and not (sealed and printed):
                        pending.append((program, walk.at(offset)))
    return [(view, cwds) for (view, _key), cwds in out.items()]


_BINDING = re.compile(
    r"(?m)(?:^|[;&|({])[ \t]*(?:export[ \t]+|local[ \t]+|readonly[ \t]+)?"
    r"([A-Za-z_]\w*)=(\"[^\"\s`()]*\"|'[^'\s]*'|[^\s\"'`();&|]+)(?=[ \t]*(?:$|[;&|#]))")
_ANY_BINDING = re.compile(r"(?<![\w$])([A-Za-z_]\w*)\+?=")
_NAME = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")


def bind_names(text):
    """A function putting a value in place of each variable `text` assigns ONCE,
    to one word: `ENV_FILE="$ROOT/<file>"` far above `cat "$ENV_FILE"`. The value
    may hold another variable, since a protected basename is read off its end."""
    counts = {}
    for m in _ANY_BINDING.finditer(text):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    values = {m.group(1): m.group(2).strip("\"'") for m in _BINDING.finditer(text)
              if counts.get(m.group(1)) == 1}
    if not values:
        return lambda stmt: stmt
    return lambda stmt: _NAME.sub(
        lambda m: values.get(m.group(1) or m.group(2), m.group(0)), stmt)
