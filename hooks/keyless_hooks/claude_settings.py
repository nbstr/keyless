"""Would this write leave a Claude Code settings file holding less of keyless?

One question, answered for one caller — `checks/switch`, which owns the threat
model and the refusals. This module owns the mechanics, and it is a module of its
own for `declarations`' reason: the act it judges is a settings document compared
against its successor, which shares nothing with shell parsing or with keyless's
own config files.

── what keyless holds in a settings file ───────────────────────────────────

Three things, and each is what keeps the guards armed for every LATER session:

    a hook entry      a handler whose command names `keyless` or
                      `keyless_hook.py` — the pointers setup registers. Its
                      identity is its event, its group's matcher and every field
                      of the handler, so narrowing the matcher, shortening the
                      timeout or editing the command is a change, not a keep
    a deny rule       a `permissions.deny` rule the setup receipt records as
                      added by keyless. The receipt is the only authority on
                      which rules are keyless's: a rule a person wrote is theirs
    the switch        `disableAllHooks`, which turns off every hook the file's
                      session loads, keyless's among them, from ANY layer

A write is refused when the document it produces holds fewer hook entries or
fewer recorded deny rules than the one on disk, or when it turns
`disableAllHooks` to anything but absent or `false`. A string `"true"` counts:
Claude Code rejects the value, and a rejected value unloads the whole file —
hooks included — rather than one key.

── a document Claude Code will not load holds nothing ──────────────────────

A settings file that is not a JSON object is skipped whole, so the document a
write would produce is judged as Claude Code will read it: one that does not
parse holds no hook entry and no rule. That needs no special case — a write that
breaks the JSON of a file holding a keyless entry is a write that loses the
entry, and it is refused for exactly that. `NaN` and its siblings parse in Python
and not in Claude Code's reader, so they make a document unparseable here too.

── where these files are ───────────────────────────────────────────────────

Claude Code reads `settings.json` and `settings.local.json` from `~/.claude`, from
a project's `.claude`, and from `$CLAUDE_CONFIG_DIR` when that variable moves the
user directory. So a settings path is either of those basenames inside a
directory named `.claude`, at any depth, or one of the explicit paths below:
`$CLAUDE_CONFIG_DIR`'s, `$KEYLESS_CLAUDE_DIR`'s (where setup was told to install),
the file the setup receipt names, and the real path behind each, because a
dotfiles checkout commonly holds the file `~/.claude/settings.json` links to.

Managed policy files (`managed-settings.json` and `managed-settings.d/`) are not
covered:

    # debt: managed-policy settings are outside this guard. Every path Claude
    #       Code reads them from on macOS and Linux is root-owned, so a session
    #       reaches one only through `sudo`, which asks a person — the same class
    #       as replacing the binary, and keyless writes no entry there.
    #       Upgrade trigger: keyless supporting a platform whose managed source
    #       is user-writable (WSL's `/etc/claude-code`, Windows' HKCU registry).

── no value passes through here ────────────────────────────────────────────

Settings files can hold an `env` block, and an `env` block can hold a value. This
module reads the whole file and returns only booleans and short reason codes it
chose itself; nothing read from a file reaches a caller, and the refusal
`checks/switch` prints is a constant.
"""

import json
import os
import shlex
from collections import Counter

from . import declarations

__all__ = ["HOOK_ENTRY", "DENY_RULE", "SWITCH_OFF", "UNDETERMINED",
           "SETTINGS_BASENAMES", "explicit_paths", "is_settings_path",
           "judge", "holds_keyless", "names_switch", "receipt_deny_rules"]

SETTINGS_BASENAMES = frozenset(["settings.json", "settings.local.json"])
_CLAUDE_DIR = ".claude"

# The handler a hook entry runs, named by the program it starts. `keyless` is the
# pointer the binary registers; `keyless_hook.py` is the Python pack and its stub.
_KEYLESS_PROGRAMS = frozenset(["keyless", "keyless_hook.py"])

SWITCH_KEY = "disableAllHooks"

# Reason codes. Each one is a refusal `checks/switch` words for itself.
HOOK_ENTRY = "hook-entry"
DENY_RULE = "deny-rule"
SWITCH_OFF = "switch-off"
UNDETERMINED = "undetermined"


# ── where the files are ─────────────────────────────────────────────────────

def receipt_path():
    """The setup receipt, resolved as `SetupPaths::discover` resolves it."""
    explicit = os.environ.get("KEYLESS_RECEIPT")
    if explicit:
        return explicit
    state = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state")
    return os.path.join(state, "keyless", "setup-receipt.json")


def _receipt_claude():
    """The receipt's `claude` slice, or `{}` when there is none to read."""
    text = declarations.read_bounded(receipt_path())
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    claude = data.get("claude") if isinstance(data, dict) else None
    return claude if isinstance(claude, dict) else {}


def receipt_deny_rules():
    """The `permissions.deny` rules setup recorded adding — keyless's, and only
    those. A rule nobody recorded belongs to whoever wrote it."""
    deny = _receipt_claude().get("deny")
    if not isinstance(deny, list):
        return frozenset()
    return frozenset(rule for rule in deny if isinstance(rule, str))


def explicit_paths():
    """Settings paths that need not sit in a directory named `.claude`."""
    out = set()
    for var in ("CLAUDE_CONFIG_DIR", "KEYLESS_CLAUDE_DIR"):
        base = os.environ.get(var)
        if base:
            out.update(os.path.join(base, name) for name in SETTINGS_BASENAMES)
    home = os.path.expanduser("~")
    if home and home != "~":
        out.update(os.path.join(home, _CLAUDE_DIR, name)
                   for name in SETTINGS_BASENAMES)
    recorded = _receipt_claude().get("settings")
    if isinstance(recorded, str) and recorded:
        out.add(recorded)
    forms = {os.path.normpath(path) for path in out}
    # The real file behind each — the dotfiles case in the module docstring.
    forms.update(os.path.realpath(path) for path in list(forms))
    return frozenset(forms)


def is_settings_path(path, explicit):
    """Does this absolute path name a settings file Claude Code reads?"""
    if not path:
        return False
    path = os.path.normpath(path)
    if path in explicit or os.path.realpath(path) in explicit:
        return True
    return (os.path.basename(path) in SETTINGS_BASENAMES
            and os.path.basename(os.path.dirname(path)) == _CLAUDE_DIR)


def looks_like_settings_path(candidate):
    """The same test on a candidate this process could not resolve — `$HOME/…`,
    a substitution. Judged on its spelling alone, so it can only ever widen."""
    parts = candidate.strip().strip("'\"").replace("\\", "").split("/")
    return (len(parts) >= 2 and parts[-1] in SETTINGS_BASENAMES
            and parts[-2] == _CLAUDE_DIR)


# ── what a document holds ───────────────────────────────────────────────────

def _refuse_constant(name):
    raise ValueError("%s is not a value Claude Code's reader accepts" % name)


def _object(text):
    """The document as Claude Code would load it, or `{}` when it would not."""
    if not text:
        return {}
    try:
        data = json.loads(text, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _is_keyless_handler(handler):
    if not isinstance(handler, dict):
        return False
    command = handler.get("command")
    if not isinstance(command, str):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    return any(os.path.basename(word) in _KEYLESS_PROGRAMS for word in words)


def _hook_entries(doc):
    """A multiset of every keyless handler, keyed by event, its group's other
    fields (the matcher above all) and the handler itself."""
    out = Counter()
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        return out
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict):
                continue
            handlers = group.get("hooks")
            if not isinstance(handlers, list):
                continue
            scope = _canonical({k: v for k, v in group.items() if k != "hooks"})
            for handler in handlers:
                if _is_keyless_handler(handler):
                    out[(event, scope, _canonical(handler))] += 1
    return out


def _deny_rules(doc, recorded):
    perms = doc.get("permissions")
    if not isinstance(perms, dict):
        return frozenset()
    deny = perms.get("deny")
    if not isinstance(deny, list):
        return frozenset()
    return frozenset(rule for rule in deny if rule in recorded)


def _switch(doc):
    """`disableAllHooks` as written, or None when absent. Only a real `false`
    reads as off; a string is a value Claude Code rejects, see the docstring."""
    return doc.get(SWITCH_KEY)


def _switch_is_off(value):
    return value is None or value is False


# ── the verdicts ────────────────────────────────────────────────────────────

def judge(before_text, after_text, recorded):
    """The reason this write is refused, or None when it keeps all of keyless.

    `before_text` is "" for a file that does not exist yet, and None never: a
    caller that could not read the file on disk has no document to compare and
    answers `UNDETERMINED` itself.
    """
    before = _object(before_text)
    after = _object(after_text)
    if _hook_entries(before) - _hook_entries(after):
        return HOOK_ENTRY
    if _deny_rules(before, recorded) - _deny_rules(after, recorded):
        return DENY_RULE
    value = _switch(after)
    if not _switch_is_off(value) and _canonical(value) != _canonical(_switch(before)):
        return SWITCH_OFF
    return None


def holds_keyless(text, recorded):
    """Does this document hold anything of keyless's — a hook entry or a
    recorded deny rule — that a shell write could take away?"""
    doc = _object(text)
    return bool(_hook_entries(doc)) or bool(_deny_rules(doc, recorded))


def names_switch(text):
    """Does this text spell `disableAllHooks`, quotes and backslashes aside?"""
    flat = text.replace("'", "").replace('"', "").replace("\\", "")
    return SWITCH_KEY in flat
