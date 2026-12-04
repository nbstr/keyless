"""Which statements a Bash call runs, as (head, arguments, verb path).

KL-VAULT and KL-RUNNER ask the same question of a command — which vault binary
does it invoke, with which subcommand — and differ only in the table they look
the answer up in. So the answer is computed here, once, from every text
`executed.command_texts` says the shell will run, plus the child command each
`keyless run … --` hands its process, the body of each `alias` the call defines,
the call with its own literal variables substituted (`X=<vault>; $X …`), and the
text of every script FILE it runs (`scripts.py`), followed to a bound. The help exemption and the verb-path rule
live here for the same reason: a gate that disagreed with its sibling about what
`--help` means would refuse a manual page one of them had already cleared.
"""

import re

from .bindings import literal_bindings, resolve
from .executed import command_texts
from .kubectl import (HEADS as KUBECTL_HEADS, kubectl_args, kubectl_path,
                      opaque_substitutions)
from .scripts import Reading, scripts_in
from .shellview import (expand_local_assignments, head_of, rest_after_head,
                        statement_spans, statements, tokens, unquote, words)

__all__ = ["is_help", "verb_path", "per_config", "acts", "located_acts",
           "unread_scripts"]


_HELP_FLAGS = frozenset(["--help", "-h", "-?", "help"])


def _unquote(tok):
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        return tok[1:-1]
    return tok


def _tokens(rest):
    return [_unquote(rest[a:b]) for a, b in words(rest)]


def is_help(rest):
    """True when these arguments ask for documentation.

    `-h` is treated as help for every binary in this table. That is a tuned
    choice, not an oversight: across the fourteen stores here `-h` is either help
    or an unrecognised flag, and the cost of being wrong is one manual page
    printed instead of refused — against a measured cost of refusing `infisical
    secrets --help` twice in one session, which is how a pack gets uninstalled.
    A store where `-h` means something else must be spelled with its own row.
    """
    toks = _tokens(rest)
    for tok in toks:
        if tok in _HELP_FLAGS:
            return True
    for tok in toks:
        if not tok.startswith("-"):
            return tok == "help"
    return False


def verb_path(rest):
    """The leading flag-free subcommand path, space-joined.

    A `--flag=value` is self-contained, so collection continues past it and
    `infisical secrets --env=prod folders get` still reads as `secrets folders
    get`. A bare `-f` may or may not consume the next word, and nothing here can
    know which, so it ENDS the path — the words after it are unknowable as verbs.

    Ending the path is the safe direction. `infisical secrets --recursive get X`
    collapses to `secrets`, which the bare-`secrets` row refuses, because bare
    `infisical secrets` does print every value. Truncation therefore fails toward
    blocking on exactly the stores where the bare command is itself the leak.
    """
    out = []
    for tok in _tokens(rest):
        if tok.startswith("-"):
            if "=" in tok:
                continue
            break
        out.append(tok)
    return " ".join(out)


def per_config(cache, cfg, build):
    """`build(cfg)`, computed once for as long as `cfg` is the config in use.

    Keyed on the Config OBJECT, which the cache holds, and never on `id(cfg)`.
    An id is recycled the moment its object is freed, so an id-keyed cache
    handed a second, different config the first one's table whenever the first
    had been collected — measured: a test building two configs in turn read the
    first config's row alternative out of the second's refusal, which made an
    arm about user rows unable to fail. Holding the object keeps its id unique.
    """
    if cache.get("cfg") is cfg:
        return cache["table"]
    table = build(cfg)
    cache.clear()
    cache["cfg"] = cfg
    cache["table"] = table
    return table


# The texts one tool call can run, as a bound on how far `_texts` follows
# `keyless run … -- <cmd>` delegations. Each delegation is a fresh command line.
_DELEGATION_LIMIT = 64


# `keyless` options that take a separate operand, globally or on `run`. A word
# after one of these is its value, never the child command.
_KEYLESS_VALUED = frozenset(["-s", "--secret", "--config", "--audit", "--env"])


def _keyless_run_tail(stmt):
    """The command `keyless run … [--] <cmd>` hands its child, or "".

    `keyless run -s X -- infisical run -- sh -c '…'` masks X and nothing the
    inner runner injects, and `keyless run -s X -- <print verb>` prints a value
    keyless never saw. Both are the act this module refuses, reached through the
    one spawn the refusal recommends — so the child command is read as a command
    line of its own rather than as arguments to `keyless`.
    """
    if head_of(stmt) != "keyless":
        return ""
    rest = rest_after_head(stmt)
    seen_run = False
    takes_value = False
    for start, end in words(rest):
        tok = rest[start:end]
        if takes_value:
            takes_value = False
            continue
        if tok == "--":
            return rest[end:].strip() if seen_run else ""
        if tok.startswith("-"):
            takes_value = tok in _KEYLESS_VALUED
            continue
        if not seen_run:
            if tok != "run":
                # A different keyless verb; nothing it runs is a child command.
                return ""
            seen_run = True
            continue
        return rest[start:].strip()
    return ""


# How many script FILES deep `_texts` follows: a script run by the call is depth
# one, a script that script runs is depth two. `scripts.py` carries the debt.
_SCRIPT_DEPTH = 3


def _alias_bodies(stmt):
    """The command text each `alias name='…'` in this statement defines.

    An alias body is a command line the shell runs wherever the name is used —
    in zsh, on the next line of the same call — so it is scanned as one.
    """
    if head_of(stmt) != "alias":
        return []
    out = []
    rest = rest_after_head(stmt)
    for a, b in words(rest):
        tok = rest[a:b]
        eq = tok.find("=")
        if eq > 0 and not tok.startswith("-"):
            body = unquote(tok[eq + 1:])
            if body.strip():
                out.append(body)
    return out


def _texts(cmd, cfg, cwd=None, reading=None):
    """[(text, origin)] — every command line this tool call runs.

    `origin` is None for a text inside the call itself and the PATH of the
    script file for a text read out of one, so a refusal can say where the act
    it refuses actually sits. Script files are read only when `reading` is
    given; its `unread` collects the ones the shell would run and this could not
    read as they will run.
    """
    out = []
    seen = set()
    pending = [(cmd, None, cwd, 0)]
    while pending and len(out) < _DELEGATION_LIMIT:
        top, origin, where, depth = pending.pop(0)
        for text in command_texts(top, cfg.interpreters):
            if text in seen:
                continue
            seen.add(text)
            out.append((text, origin))
            for stmt in statements(text):
                tail = _keyless_run_tail(stmt)
                if tail:
                    pending.append((tail, origin, where, depth))
                for body in _alias_bodies(stmt):
                    pending.append((body, origin, where, depth))
            # The call's OWN literal variables only. Substituted into a script —
            # hundreds of lines reusing one name for unrelated values — a value
            # carrying a quote unbalances the text, and prose inside a later
            # string lands in command position: measured, `pass the served URL`
            # read as the `pass` vault verb.
            expanded = expand_local_assignments(text) if origin is None else text
            if expanded != text:
                pending.append((expanded, origin, where, depth))
            if reading is not None and depth < _SCRIPT_DEPTH:
                for body, path, at in scripts_in(text, where, reading,
                                                 outer=origin is None,
                                                 origin=origin):
                    pending.append((body, path, at, depth + 1))
    return out


# A shell function definition: `name()` or `function name`. Inside a script a
# statement headed by a name the script defines runs the FUNCTION — keyless's own
# `verify.sh` defines `pass()` and calls `pass "suite size …"`, which read as the
# `pass` vault verb the moment scripts were scanned.
_FUNCTION_DEF = re.compile(
    r"(?m)^[ \t]*(?:function[ \t]+([A-Za-z_][\w.:-]*)|([A-Za-z_][\w.:-]*)[ \t]*\(\))")


def _defined_functions(texts):
    out = set()
    for text, origin in texts:
        if origin is None:
            continue
        for m in _FUNCTION_DEF.finditer(text):
            out.add(m.group(1) or m.group(2))
    return out


def _calls_function(stmt, functions):
    """True when this statement's FIRST word is a function the scripts define.

    The first word, never the absorbed head: `command pass …`, `builtin`, `exec`,
    `env`, a path or a leading backslash all bypass a function and reach the
    binary, so each of those keeps its act.
    """
    toks = tokens(stmt)
    return bool(toks) and toks[0] in functions


# One scan per tool call, shared by KL-VAULT and KL-RUNNER: reading the scripts
# is file I/O, and both gates must see the SAME files — a script edited between
# two reads must not clear one gate and not the other. Keyed on the payload and
# config OBJECTS, held, for the reason `per_config` gives.
_SCAN = {}


def _scan(payload, cfg):
    if _SCAN.get("payload") is payload and _SCAN.get("cfg") is cfg:
        return _SCAN["acts"], _SCAN["reading"]
    found = []
    reading = Reading()
    if payload.event == "PreToolUse" and payload.tool == "Bash":
        cmd = payload.command
        if cmd and cmd.strip():
            texts = _texts(cmd, cfg, payload.cwd or None, reading)
            functions = _defined_functions(texts)
            for text, origin in texts:
                skip = functions if origin is not None else frozenset()
                for act in _text_acts(text, skip):
                    found.append(act + (origin,))
    _SCAN.clear()
    _SCAN.update(payload=payload, cfg=cfg, acts=found, reading=reading)
    return found, reading


def located_acts(payload, cfg):
    """(head, rest, verb path, origin) — `acts`, with the script file each act
    was read from, or None when it sits in the tool call itself."""
    return list(_scan(payload, cfg)[0])


def unread_scripts(payload, cfg):
    """[(path, reason)] — script files this Bash call would run and that could
    not be read as they will run: "oversize", or "written" by the same call."""
    return list(_scan(payload, cfg)[1].unread)


def acts(payload, cfg):
    """(head, rest, verb path) for every statement this Bash call runs whose
    head could be a vault binary. Help invocations are dropped here, for every
    binary in both tables — a manual page is documentation, never a value."""
    for head, rest, path, _origin in _scan(payload, cfg)[0]:
        yield head, rest, path


def _text_acts(text, functions=frozenset()):
    out = []
    for stmt in statements(text):
        if functions and _calls_function(stmt, functions):
            continue
        head = head_of(stmt)
        if not head or head in KUBECTL_HEADS:
            continue
        rest = rest_after_head(stmt)
        if is_help(rest):
            continue
        out.append((head, rest, verb_path(rest)))
    out.extend(_kubectl_acts(text))
    return out


def _kubectl_acts(text):
    """The kubectl calls in `text`, each with the path `kubectl.py` rebuilds.

    Read from a view where every top-level substitution is ONE opaque word. The
    statement splitter ends a statement at `$(`, so `kubectl get $(echo secret)
    db -o yaml` would otherwise reach this as `get $(` with its output flag cut
    off — the substitution itself is still run, and scanned, as its own text.
    """
    view = opaque_substitutions(text)
    bindings = None
    for start, end in statement_spans(view):
        stmt = view[start:end]
        head = head_of(stmt)
        if head not in KUBECTL_HEADS:
            continue
        rest = rest_after_head(stmt)
        if is_help(rest):
            continue
        # A variable this same text bound to a literal before this statement IS
        # that literal: `P=<proxy prefix>; kubectl get --raw "$P/labels"` reads
        # what the prefix names. Anything `bindings.py` cannot prove stays a
        # variable, and so stays unprovable.
        if "$" in rest:
            if bindings is None:
                bindings = literal_bindings(view)
            rest = resolve(rest, bindings, start)
        # kubectl's resource TYPE decides whether a call renders a Secret, and
        # the generic path cannot find it: flags precede it, and a variable can
        # stand in for it. `kubectl.py` says why.
        toks = tokens(rest)
        kpath = kubectl_path(head, toks)
        if kpath is not None:
            yield "kubectl", " ".join(kubectl_args(head, toks)), kpath
        if head != "kubectl":
            # `porter` keeps its own act, for any row a user writes for it.
            yield head, rest, verb_path(rest)
