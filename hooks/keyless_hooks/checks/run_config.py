"""KL-CONFIG — `keyless run` does not take its store programs from its caller.

`stores.<store>.binary` in keyless's config names the program that reads a
credential out of a store, and `keyless run` executes it. That program holds the
value BEFORE the masker does, so a wrapper that runs the real CLI and copies its
output takes every value past everything `run` promises. KL-SWITCH refuses a
session's writes to the default config for that reason, and a config the caller
names for one call skips the default: `--config FILE`, `KEYLESS_CONFIG=FILE`,
`XDG_CONFIG_HOME=DIR` (nbstr/keyless#62).

The binary honours a named config, and tests and daemon checks rely on it. So
the refusal is as narrow as the harm: an agent-run `keyless run` whose command
picks the config, when that config can choose a program —

    it sets a store's `binary` or `probe_binary`
    it cannot be read now: missing, unparseable, or named by a variable
    the same command writes it, so what is read now is not what `run` reads

A readable config that names no program passes, and so does the default config
spelled out.

debt: one command, and only its own words. Not seen: a `HOME=…` that moves the
      default config, a `PATH=…` that puts another program under a store CLI's
      name, a config written by a program that does not name it, an export made
      by an earlier call, a script file that runs `keyless run --config`, and
      every verb but `run`.
      Ceiling: a caller who sets out to move the store program can. This stops
      the short way.
      Upgrade trigger: a transcript shows a store program chosen by one of those.
"""

import json
import os

from .. import declarations, paths
from ..cwdwalk import Walk, start_of
from ..executed import command_texts
from ..filetexts import bind_names
from ..languages import is_foreign
from ..scriptpaths import resolve
from ..seal import keyless_run_tail
from ..shellview import (assignment_split, expansion, head_of,
                         is_wrapper, rest_after_head, tokens, unquote, words)
from ..statement_writes import statements_of, views

CHECK = "KL-CONFIG"

_CONFIG_FLAG = "--config"
_VARIABLES = frozenset(["KEYLESS_CONFIG", "XDG_CONFIG_HOME"])
_EXPORTERS = frozenset(["export", "declare", "typeset"])
_PROGRAM_KEYS = frozenset(["binary", "probe_binary"])

# Runs nested in runs are followed this deep, and one deeper is refused unread:
# spelling the rest of the line once per level is quadratic. Runs side by side are
# all followed.
_RUN_DEPTH = 8

SETS_PROGRAM = "sets-program"
UNREADABLE = "unreadable"
# No path: `$` never resolves.
_TOO_DEEP = "a config named $%d runs deep" % _RUN_DEPTH
WRITTEN = "written"


def run(payload, cfg):
    if payload.event != "PreToolUse" or payload.tool != "Bash":
        return None
    cmd = payload.command
    if not cmd:
        return None
    flat = cmd.replace("'", "").replace('"', "").replace("\\", "")
    if "keyless" not in flat or not (
            _CONFIG_FLAG in flat or any(name in flat for name in _VARIABLES)):
        return None
    # Each config once, however many runs name it, and one scan for writes to any.
    asked = {}
    for named, cwds in _named_configs(cmd, start_of(payload), cfg):
        places = [path for path in (resolve(named, cwd) for cwd in cwds)
                  if path and "\0" not in path]
        asked[(named, tuple(places))] = places
    if not asked:
        return None
    written = _written({path for found in asked.values() for path in found},
                       payload, cfg)
    for (named, _paths), candidates in asked.items():
        found = _judge(named, candidates, written)
        if found:
            reason, shown = found
            return ("deny", _message(reason, shown),
                    {"reason": reason, "config": shown[:160]})
    return None


# ── which config each `keyless run` is handed ───────────────────────────────

def _named_configs(cmd, start, cfg):
    """[(config path as spelled, directories)] for every `keyless run` in the
    call whose command picks the config."""
    out = []
    ambient = {}
    # Code in a language of its own holds no command line of this shell.
    shells = frozenset(h for h in cfg.interpreters if not is_foreign(h))
    # `D=$HOME/lab; keyless --config $D/c.json run` names a file that can be read.
    bind = bind_names(cmd)
    pending = [(cmd, 0)]
    seen = set()
    while pending:
        top, depth = pending.pop(0)
        for text in command_texts(top, shells):
            for view in (text, expansion(text)):
                if view is None or view in seen:
                    continue
                seen.add(view)
                walk = Walk(view, start)
                for (a, b), cwds in zip(walk.spans, walk.cwds):
                    stmt = bind(view[a:b])
                    child, _sealed = keyless_run_tail(stmt)
                    if child and depth < _RUN_DEPTH:
                        pending.append((child, depth + 1))
                    elif child and child.startswith("keyless"):
                        return [(_TOO_DEEP, start)]
                    given = _assigned(stmt)
                    if head_of(stmt) == "keyless" and _verb(stmt) == "run":
                        named = _config_of(stmt, dict(ambient, **given))
                        if named:
                            out.append((named, cwds))
                    elif not head_of(stmt) or head_of(stmt) in _EXPORTERS:
                        ambient.update(given)
    return out


def _assigned(stmt):
    """{name: value} for the two variables, where the statement assigns them
    ahead of its command, or is an `export` of them."""
    out = {}
    argument = False
    for a, b in words(stmt):
        tok = stmt[a:b]
        pair = assignment_split(tok, declared=argument)
        if pair:
            if pair[0] in _VARIABLES:
                out[pair[0]] = unquote(pair[1])
            continue
        name = unquote(tok).rsplit("/", 1)[-1]
        if is_wrapper(name) or name in _EXPORTERS:
            argument = True
        elif name == "keyless":
            break
    return out


def _run_words(stmt):
    """The words keyless itself reads: everything before the child command."""
    out = []
    for tok in tokens(rest_after_head(stmt)):
        if tok == "--":
            break
        out.append(tok)
    return out


# `keyless` options that take the next word, so it is neither a verb nor a flag.
_VALUED = frozenset(["-s", "--secret", _CONFIG_FLAG, "--audit", "--env"])


def _verb(stmt):
    skip = False
    for tok in _run_words(stmt):
        if skip:
            skip = False
        elif tok.startswith("-"):
            skip = tok in _VALUED
        else:
            return tok
    return ""


def _config_of(stmt, variables):
    """The config this run reads, by the binary's own order, or "" for the
    default one."""
    toks = _run_words(stmt)
    in_run = False
    for k, tok in enumerate(toks):
        if tok.startswith(_CONFIG_FLAG + "="):
            return unquote(tok.split("=", 1)[1])
        if tok == _CONFIG_FLAG:
            return toks[k + 1] if k + 1 < len(toks) else ""
        if tok in _VALUED or (k and toks[k - 1] in _VALUED):
            continue
        if not tok.startswith("-"):
            if in_run:
                # The child command, run without a `--`.
                break
            in_run = True
    if variables.get("KEYLESS_CONFIG"):
        return variables["KEYLESS_CONFIG"]
    home = variables.get("XDG_CONFIG_HOME") or ""
    # A relative XDG value is ignored, here as in the binary (`paths`).
    if home.startswith(("/", "~", "$")):
        return home.rstrip("/") + "/keyless/config.json"
    return ""


# ── what that config can do ─────────────────────────────────────────────────

def _judge(named, candidates, written):
    """(reason, path) when this config can choose a store program, or None."""
    if not candidates:
        return UNREADABLE, named
    default = os.path.realpath(paths.path("config"))
    if all(os.path.realpath(path) == default for path in candidates):
        return None
    if written.intersection(candidates):
        return WRITTEN, candidates[0]
    documents = [(path, _parsed(path)) for path in candidates]
    for path, document in documents:
        if document is not None and _names_program(document):
            return SETS_PROGRAM, path
    # After `cd X; …` one candidate is where a failed `cd` would have left the
    # call, and no file is expected there.
    if all(document is None for _path, document in documents):
        return UNREADABLE, candidates[0]
    return None


def _parsed(path):
    text = declarations.read_bounded(path)
    if text is None:
        return None
    try:
        document = json.loads(text, object_pairs_hook=_pairs)
    except (ValueError, RecursionError):
        return None
    return document if isinstance(document, _Pairs) else None


class _Pairs(list):
    """A JSON object as its (key, value) pairs, so a repeated key hides nothing."""


def _pairs(items):
    return _Pairs(items)


def _names_program(document):
    return any(key == "stores" and _holds_program(value) for key, value in document)


def _holds_program(value):
    if isinstance(value, _Pairs):
        return any(key in _PROGRAM_KEYS or _holds_program(inner)
                   for key, inner in value)
    return False


def _written(wanted, payload, cfg):
    """The paths of `wanted` a statement of this call writes. keyless's own
    verbs do not count: `declare` edits a name's coordinates and no program."""
    out = set()
    if not wanted:
        return out
    cmd = payload.command
    start = start_of(payload)
    for text, raw in views(cmd, cmd, cfg.interpreters):
        for stmt, cwds in zip(statements_of(text, raw), Walk(text, start).cwds):
            if stmt.head == "keyless":
                out.update(path for target in stmt.redirected
                           for path in (resolve(target, cwd) for cwd in cwds)
                           if path in wanted)
                continue
            for cand, at in stmt.operands(cfg.interpreters):
                for cwd in cwds:
                    path = resolve(cand, cwd)
                    if path in wanted and path not in out and stmt.writes(
                            cand, at, path, cwd, wanted.__contains__):
                        out.add(path)
    return out


# ── the message ─────────────────────────────────────────────────────────────

_WHY = {
    SETS_PROGRAM: "%s sets a store's `binary`, the program `keyless run` executes "
                  "to read a credential.",
    UNREADABLE: "%s cannot be read here (missing, unparseable, or named by a "
                "variable), so nothing says which program it hands `keyless run` "
                "to read a credential with.",
    WRITTEN: "This command also writes %s, so what it will tell `keyless run` "
             "about the program that reads a credential is not known yet.",
}


def _message(reason, shown):
    return (
        "[%s] This `keyless run` takes its config from the command itself. %s "
        "That program holds the value before keyless masks anything. Refused.\n\n"
        "What works:\n"
        "  * run without `--config`, `KEYLESS_CONFIG` or `XDG_CONFIG_HOME`, and "
        "the config the person set up decides:\n"
        "        keyless run -s <NAME> -- <your command>\n"
        "  * a named config is fine when it exists before the command and sets no "
        "`binary` or `probe_binary` under `stores`; write it in one call and use "
        "it in the next.\n"
        "  * a name that is not declared yet: `keyless declare <NAME> …` adds it "
        "to the default config.\n\n"
        "Which program reads a store is the decision of the person running this "
        "session, made in keyless's own config at a terminal."
        % (CHECK, _WHY[reason] % shown))
