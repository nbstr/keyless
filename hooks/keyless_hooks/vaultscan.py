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

Every text is also marked SEALED or not: inside `keyless run --sealed … --`, or
reached from a text that is. An act in a sealed text cannot print into this
transcript, so `acts` and `located_acts` leave it out — unless the call's seals
do not count (`seal.py` says when), in which case it is kept, and `seal_note`
says why the seal did not lift it.
"""

import re

from .bindings import literal_bindings, resolve
from .dollar_quotes import quoted_text
from .executed import command_texts_in, work_bound
from .kubectl import (HEADS as KUBECTL_HEADS, kubectl_args, kubectl_path,
                      opaque_substitutions)
from .cwdwalk import Walk
from .piped import LITERAL, piped_programs_at
from .scripts import Reading, scripts_in
from .seal import breach, innermost_child, keyless_run_tail
from .shellview import (_REDIRECT_TOKEN, expansion, head_of, rest_after_head,
                        statement_spans, statements, tokens, unquote, words)

__all__ = ["is_help", "verb_path", "per_config", "acts", "located_acts",
           "unread_scripts", "overrun", "seal_note", "undecidable_pipes",
           "script_paths"]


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
        if _REDIRECT_TOKEN.match(tok):
            # `2>/dev/null`, `>out.txt`, `2>&1`: a redirect the shell removes
            # from the argv, never a subcommand. Read as one it made the path
            # `variables 2>/dev/null`, which no end-anchored row matches, so a
            # bare `railway variables 2>/dev/null` printed the table unrefused.
            break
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
            body = quoted_text(tok[eq + 1:]) or unquote(tok[eq + 1:])
            if body.strip():
                out.append(body)
    return out


def _texts(cmd, cfg, cwd=None, reading=None, blind=None):
    """[(text, origin, sealed)] — every command line this tool call runs.

    `origin` is None for a text inside the call itself and the PATH of the
    script file for a text read out of one, so a refusal can say where the act
    it refuses actually sits. Script files are read only when `reading` is
    given; its `unread` collects the ones the shell would run and this could not
    read as they will run.

    `sealed` is True for a text inside a sealed run's command, and for every
    text reached from one — its interpreter strings, its scripts, a nested
    `keyless run` without the seal, whose output lands in the outer seal.

    Every unsealed text is read before any sealed one. A text and a script are
    each read once per call, so the first reading decides how it is marked, and
    the same text run both inside a seal and outside one has to be marked
    unsealed: `keyless run --sealed -- ./x.sh; bash ./x.sh` runs `x.sh` where
    its output reaches this transcript.

    A program piped into a shell's stdin is a text too (`piped.py`): read when
    the producer is a literal, and collected in `blind` as (producer, origin)
    when it is not and the shell runs unsealed.

    The scan stops at a bound on the characters it has read (`work_bound`, for the
    call and for each script), and then sets `reading.overrun`: what was not read
    is unknown, and the caller refuses.
    """
    out = []
    listed = set()
    seen = set()
    opened = set()
    left = work_bound(cmd)
    pending = {False: [(cmd, None, [cwd], 0)], True: []}
    while pending[False] or pending[True]:
        sealed = not pending[False]
        top, origin, where, depth = pending[sealed].pop(0)
        if (top, tuple(where)) in opened:
            continue
        opened.add((top, tuple(where)))
        # Each text with the directories it runs in: `cd sub && bash -c 'bash
        # ../k.sh'` runs `../k.sh` from `sub`, not from where the call starts.
        texts = command_texts_in(top, cfg.interpreters, where)
        if left < 0 or sum(len(text) for text, _at in texts) > work_bound(top):
            if reading is not None:
                reading.overrun = True
            break
        for text, at in texts:
            if (text, tuple(at)) in seen:
                continue
            seen.add((text, tuple(at)))
            left -= len(text)
            if text not in listed:
                listed.add(text)
                out.append((text, origin, sealed))
            walk = Walk(text, at)
            for (a, b), ran in zip(walk.spans, walk.cwds):
                stmt = text[a:b]
                tail, seals = keyless_run_tail(stmt)
                if tail:
                    tail, seals = innermost_child(tail, seals)
                    pending[sealed or seals].append((tail, origin, ran, depth))
                for body in _alias_bodies(stmt):
                    pending[sealed].append((body, origin, ran, depth))
            for offset, kind, program, seals in piped_programs_at(text):
                if kind == LITERAL:
                    pending[sealed or seals].append((program, origin, walk.at(offset), depth))
                elif not (sealed or seals) and blind is not None:
                    blind.append((program, origin))
            # The call's OWN literal variables only. Substituted into a script —
            # hundreds of lines reusing one name for unrelated values — a value
            # carrying a quote unbalances the text, and prose inside a later
            # string lands in command position: measured, `pass the served URL`
            # read as the `pass` vault verb.
            expanded = expansion(text) if origin is None else text
            if expanded is None:
                if reading is not None:
                    reading.overrun = True
            elif expanded != text:
                pending[sealed].append((expanded, origin, at, depth))
            if reading is not None and depth < _SCRIPT_DEPTH:
                for body, path, ran in scripts_in(text, at, reading,
                                                  outer=origin is None,
                                                  origin=origin):
                    left += work_bound(body)
                    pending[sealed].append((body, path, [ran], depth + 1))
    return out


# A shell function definition: `name()` or `function name`. Inside a script a
# statement headed by a name the script defines runs the FUNCTION — keyless's own
# `verify.sh` defines `pass()` and calls `pass "suite size …"`, which read as the
# `pass` vault verb the moment scripts were scanned.
_FUNCTION_DEF = re.compile(
    r"(?m)^[ \t]*(?:function[ \t]+([A-Za-z_][\w.:-]*)|([A-Za-z_][\w.:-]*)[ \t]*\(\))")


def _defined_functions(texts):
    out = set()
    for text, origin, _sealed in texts:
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
    reading = Reading(payload.command or "")
    blind = []
    note = ""
    if payload.event == "PreToolUse" and payload.tool == "Bash":
        cmd = payload.command
        if cmd and cmd.strip():
            texts = _texts(cmd, cfg, payload.cwd or None, reading, blind)
            functions = _defined_functions(texts)
            sealed_acts = []
            for text, origin, sealed in texts:
                skip = functions if origin is not None else frozenset()
                for act in _text_acts(text, skip):
                    (sealed_acts if sealed else found).append(act + (origin,))
            if sealed_acts:
                note = breach(texts)
                if note:
                    found.extend(sealed_acts)
    _SCAN.clear()
    _SCAN.update(payload=payload, cfg=cfg, acts=found, reading=reading, note=note,
                 blind=blind)
    return found, reading


def undecidable_pipes(payload, cfg):
    """[(producer, origin)] — every shell this call runs unsealed whose program
    arrives on a pipe from something other than a literal (`piped.py`)."""
    _scan(payload, cfg)
    return list(_SCAN.get("blind", ()))


def seal_note(payload, cfg):
    """Why a sealed act in this call was not lifted, or "" — read by both gates
    after they refuse, so a refusal of an act the caller believed sealed says
    what broke the seal."""
    _scan(payload, cfg)
    return _SCAN.get("note", "")


def located_acts(payload, cfg):
    """(head, rest, verb path, origin) — `acts`, with the script file each act
    was read from, or None when it sits in the tool call itself."""
    return list(_scan(payload, cfg)[0])


def unread_scripts(payload, cfg):
    """[(path, reason)] — script files this Bash call would run and that could
    not be read as they will run: "oversize", or "written" by the same call."""
    return list(_scan(payload, cfg)[1].unread)


def overrun(payload, cfg):
    """True when this call unfolds into more command text than one scan reads."""
    return _scan(payload, cfg)[1].overrun


def script_paths(payload, cfg):
    """The path of every script file read for this call, nested ones included."""
    return sorted(_scan(payload, cfg)[1].seen)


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
