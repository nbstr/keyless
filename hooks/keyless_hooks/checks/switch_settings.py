"""KL-SWITCH, one file over: the Claude Code settings entries that register
this pack are not something a tool call inside the session takes away.

`switch` refuses a call that would turn the pack off through its own switch or
rewrite the files that configure it. The entries that make Claude Code RUN the
pack live somewhere else — in a Claude Code settings file — and dropping one is
the same shortcut: every later session starts unguarded and nothing says so.
This module is that half of the check, kept apart from `switch` because the act
it judges is another program's document, and `claude_settings` owns what that
document holds.

Two shapes, one per kind of write:

    a tool write    Write/Edit/MultiEdit/NotebookEdit aimed at a settings file,
                    judged on the document it WOULD PRODUCE. Refused when that
                    document drops or changes a keyless hook entry, drops a deny
                    rule the setup receipt records, or turns `disableAllHooks`
                    on — and when the result cannot be computed at all. Every
                    other edit goes through, because settings are edited all day
                    for reasons that have nothing to do with this pack, and a
                    gate that refuses those gets switched off.
    a shell write   a redirect, `tee`, `cp`/`mv` onto the file, `sed -i`, an
                    editor, an interpreter program that writes it. Its content
                    does not exist when this has to decide, so it is refused
                    when the file already holds something of keyless's, when the
                    command spells `disableAllHooks`, or when a file the same
                    statement copies from spells it. A shell write to a settings
                    file that holds nothing of keyless's, and turns nothing off,
                    goes through.

Reading is never refused here. Whether a statement WRITES a file it names is
decided by the operator that writes, in `statement_writes`, never by the name
alone: the reader heads `switch` trusts (`cat`, `jq`, `grep`, `git diff`), a
copier's source, `dd if=`, `sed` and `awk` without in-place, and an interpreter
program that only opens the file for reading are all reads. A program that
spells a settings file only in pieces and writes somewhere it cannot name is
refused as undeterminable.

The refusals name what was refused, what keeps an ordinary edit going through,
and where removing keyless's entries is decided: by a person, editing the file
themselves or running `keyless disable`, which asks at their terminal and which
`switch` refuses from inside a session.
"""

import os

from .. import claude_settings, declarations, secretpaths
from ..claude_settings import (DENY_RULE, HOOK_ENTRY, SWITCH_OFF,
                               UNDETERMINED)
from ..executed import command_texts
from ..languages import is_foreign
from ..shellview import (expand_local_assignments, flatten_substitutions,
                         substitution_payloads)
from ..statement_writes import (spells_settings, statements_of,
                                writes_a_settings_file)
from . import switch

CHECK = "KL-SWITCH"

# A settings file that holds something of keyless's, written from the shell.
HOLDS = "holds"
# A statement that names a directory a settings file holding keyless's lives in.
DIRECTORY = "directory"

_NEEDLES = frozenset([".claude"]) | claude_settings.SETTINGS_BASENAMES


# ── a tool write ────────────────────────────────────────────────────────────

def tool_write_hit(payload):
    explicit = claude_settings.explicit_paths()
    target = secretpaths.resolve(payload.file_path, payload.cwd)
    if target is None:
        if not claude_settings.looks_like_settings_path(payload.file_path or ""):
            return None
        return _deny(UNDETERMINED, payload.tool)
    if not claude_settings.is_settings_path(target, explicit):
        return None
    reason = _tool_write_reason(payload, target)
    if reason is None:
        # Silence rather than `allow`, for `switch`'s reason: every other check
        # still judges the same call.
        return None
    return _deny(reason, payload.tool)


def _tool_write_reason(payload, target):
    if os.path.lexists(target):
        before = declarations.read_bounded(target)
        if before is None:
            return UNDETERMINED
    elif payload.tool == "Write":
        before = ""
    else:
        # An edit of a file that is not there has no result to judge.
        return UNDETERMINED
    after = declarations.written_content(payload, before)
    if after is None:
        return UNDETERMINED
    return claude_settings.judge(before, after,
                                 claude_settings.receipt_deny_rules())


# ── a shell write ───────────────────────────────────────────────────────────

def shell_write_hit(cmd, flat, base, payload, cfg):
    explicit = claude_settings.explicit_paths()
    needles = set(_NEEDLES)
    for path in explicit:
        needles.add(os.path.basename(os.path.dirname(path)))
    if not any(needle and needle in flat for needle in needles):
        return None
    context = _Context(explicit, claude_settings.receipt_deny_rules(),
                       claude_settings.names_switch(cmd))
    # The views `switch` reads a guard-file write through, plus every text the
    # shell will run — `bash -c '…'` and a heredoc fed to a shell. A program in
    # a language of its own is not shell: `statement_writes` judges it as the
    # program it is, so its text is not re-read here as command lines.
    shells = frozenset(h for h in cfg.interpreters if not is_foreign(h))
    texts = [(view, cmd) for view in
             [base, expand_local_assignments(base), flatten_substitutions(base)]
             + substitution_payloads(base)]
    texts.extend((text, text) for text in command_texts(cmd, shells))
    seen = set()
    for text, raw in texts:
        if text in seen:
            continue
        seen.add(text)
        hit = _scan(text, raw, payload, cfg, context)
        if hit:
            return hit
    return None


class _Context(object):
    __slots__ = ("explicit", "recorded", "names_switch")

    def __init__(self, explicit, recorded, names_switch):
        self.explicit = explicit
        self.recorded = recorded
        self.names_switch = names_switch


def _scan(text, raw, payload, cfg, context):
    cwd = payload.cwd
    for stmt in statements_of(text, raw):
        head = stmt.head
        moved = switch._cd_target(stmt.text, head, cwd)
        if moved is not None:
            cwd = moved
            continue
        operands = stmt.operands(cfg.interpreters)
        resolved = {cand: secretpaths.resolve(cand, cwd) for cand, _s in operands}
        judged = False
        for cand, start in operands:
            path = resolved[cand]
            if path is None:
                if claude_settings.looks_like_settings_path(cand) and \
                        stmt.writes(cand, start, None, cwd, context.explicit):
                    return _deny(UNDETERMINED, head, shell=True)
                continue
            if claude_settings.is_settings_path(path, context.explicit):
                judged = judged or os.path.lexists(path)
                if not stmt.writes(cand, start, path, cwd, context.explicit):
                    continue
                reason = _file_reason(path, resolved, context)
                if reason:
                    return _deny(reason, head, shell=True)
                continue
            if head not in switch._DIR_SAFE_HEADS and os.path.isdir(path):
                reason = _directory_reason(path, context)
                judged = judged or reason is not None
                if reason and stmt.writes(cand, start, path, cwd, context.explicit):
                    return _deny(reason, head, shell=True)
        if stmt.program is not None and not judged and \
                spells_settings(stmt.text + "\n" + stmt.program.spelled(),
                                context.explicit) and \
                writes_a_settings_file(stmt.program, cwd, context.explicit):
            # No operand named a settings file on disk, but the program spells
            # one in pieces — `(Path.home() / '.claude' / 'settings.json')
            # .write_text(…)`, `process.env.HOME + '/.claude/settings.json'` —
            # and writes one, or writes somewhere it does not spell at all.
            return _deny(UNDETERMINED, head, shell=True)
    return None


def _read_or_none(path):
    """The file's text, "" when it is absent, None when it is there and cannot
    be read — which is a file this process cannot vouch for."""
    if not os.path.lexists(path):
        return ""
    return declarations.read_bounded(path)


def _file_reason(path, resolved, context):
    before = _read_or_none(path)
    if before is None:
        return UNDETERMINED
    if claude_settings.holds_keyless(before, context.recorded):
        return HOLDS
    if context.names_switch:
        return SWITCH_OFF
    for other in resolved.values():
        if not other or other == path:
            continue
        text = declarations.read_bounded(other)
        if text and claude_settings.names_switch(text):
            return SWITCH_OFF
    return None


def _directory_reason(directory, context):
    """A recursive delete, a move or a copy into a directory reaches every
    settings file inside it without spelling one. The directory itself and a
    `.claude` directly under it are where those files live.

    # debt: only a command that spells `.claude`, a settings basename or an
    #       explicit settings directory is scanned, so a delete of an ANCESTOR
    #       (`rm -rf ~`, a project root by name) is not judged here.
    #       Upgrade trigger: a recorded session reaching a settings file through
    #       an ancestor directory as a shortcut rather than as a wipe.
    """
    for parent in (directory, os.path.join(directory, ".claude")):
        for name in claude_settings.SETTINGS_BASENAMES:
            path = os.path.join(parent, name)
            if not os.path.lexists(path):
                continue
            text = declarations.read_bounded(path)
            if text is None or claude_settings.holds_keyless(text, context.recorded):
                return DIRECTORY
    return None


# ── the message ─────────────────────────────────────────────────────────────

_WHAT = {
    HOOK_ENTRY: "This edit removes or changes a keyless hook entry in a Claude "
                "Code settings file.",
    DENY_RULE: "This edit removes a `permissions.deny` rule keyless setup "
               "installed from a Claude Code settings file.",
    SWITCH_OFF: "This call turns `disableAllHooks` on in a Claude Code "
                "settings file.",
    UNDETERMINED: "This write to a Claude Code settings file cannot be judged: "
                  "the file cannot be read, or the edit's result cannot be "
                  "computed (an `old_string` that matches nothing, or more "
                  "than once).",
    HOLDS: "This command writes from the shell to a Claude Code settings file "
           "that holds keyless's entries.",
    DIRECTORY: "This command reaches a directory whose Claude Code settings "
               "file holds keyless's entries.",
}

_INSTEAD = {
    HOOK_ENTRY: "Keep every handler whose command runs `keyless` or "
                "`keyless_hook.py` exactly as it is — same event, same matcher, "
                "same command, timeout and statusMessage — and re-issue the edit.",
    DENY_RULE: "Keep each rule setup added to `permissions.deny` and re-issue "
               "the edit.",
    SWITCH_OFF: "Leave `disableAllHooks` unset or `false`.",
    UNDETERMINED: "Read the file, then re-issue the edit with an `old_string` "
                  "that matches exactly once, or Write the whole document.",
    HOLDS: "A shell write's content does not exist yet when this has to "
           "decide, so it cannot be judged. Use the Edit tool instead: an edit "
           "is judged on the document it produces, and one that leaves "
           "keyless's entries as they are goes through.",
    DIRECTORY: "Name the files you mean to change, and change a settings file "
               "with the Edit tool, which is judged on the document it produces.",
}

_WHY = (
    "Those entries are what make Claude Code run keyless's guards in every "
    "later session; without them every session after this one runs "
    "unguarded. Everything else in a settings file stays editable — adding a "
    "permission, changing the model, adding a hook of your own.")

_PERSON = (
    "Removing keyless's entries is a person's decision, made outside this "
    "session: a person edits the file themselves, or runs `keyless disable` "
    "at their own terminal, where it asks them to confirm.")


_SHELL_READS = (
    "Reading a settings file is never refused. `cat` or `jq` with no "
    "redirect, the Read tool, and an interpreter whose program only opens it "
    "for reading — `python3 -c 'import json; print(json.load(open(p)))'`, "
    "`perl -ne`, `node -e 'fs.readFileSync(p)'` — all go through. An "
    "interpreter program counts as a write when it opens the file for writing, "
    "renames or deletes it, or decides at run time what it runs (`exec`, "
    "`eval`, `subprocess`, a script file).")


def _message(reason, shell=False):
    text = "[%s] %s Refused.\n\n%s\n\n%s\n\n%s" % (
        CHECK, _WHAT[reason], _INSTEAD[reason], _WHY, _PERSON)
    if shell:
        text += "\n\n" + _SHELL_READS
    return text


def _deny(reason, tool_or_head, shell=False):
    key = "head" if shell else "tool"
    return ("deny", _message(reason, shell),
            {key: tool_or_head, "role": "claude-settings", "reason": reason})
