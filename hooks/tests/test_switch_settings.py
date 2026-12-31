"""KL-SWITCH over Claude Code settings: the entries that register this pack are
not something a tool call inside a session takes away.

Driven through the real hook subprocess, against a throwaway HOME holding a user
settings file with keyless's entries in it, a setup receipt that records which
deny rules are keyless's, and a project whose settings hold nothing of
keyless's. Every write path is driven both ways: the shape that loses a keyless
entry or turns `disableAllHooks` on must deny, and the ordinary edit beside it —
a permission added, the model changed, a hook of one's own added — must stay
silent, because a gate that refuses those is a gate its owner switches off.

Every deny is asserted against the message as well as the verdict where another
check could produce the same colour: a deny credited to the wrong gate is an arm
nobody is scoring.
"""

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import Suite, bash, drive, fixtures, write  # noqa: E402

# debt: one surface in one file, what is refused and what is allowed kept
#       together. Each refusing case is proved by the ordinary edit beside
#       it — a permission added, the model changed, a hook of one's own —
#       and splitting the halves would leave each green with the other
#       deleted, since each half holds the other's control. 373 lines of
#       code inside 486 lines in all.
#       Upgrade trigger: a THIRD settings file to judge beyond the user and
#       project ones, or the code count passes 400.

POINTER = "/opt/homebrew/bin/keyless hook pre-tool-use --agent claude-code"
POST_POINTER = "/opt/homebrew/bin/keyless hook post-tool-use --agent claude-code"
GUIDE_POINTER = "/opt/homebrew/bin/keyless guide --session-start --agent claude-code"
QUOTED_POINTER = ("'/Users/a b/.cargo/bin/keyless' hook pre-tool-use --agent claude-code "
                  "--registered-timeout 60")
PYTHON_PACK = "python3 /src/keyless/hooks/keyless_hook.py"
RECORDED = ["Read(**/.ssh/id_*)", "Read(**/.aws/credentials)"]
OWN_DENY = "Read(**/private-notes.md)"


def _handler(command):
    return {"type": "command", "command": command, "timeout": 10,
            "statusMessage": "keyless"}


USER = {
    "model": "claude-opus-5-5",
    "env": {"EDITOR": "vim"},
    "hooks": {
        "PreToolUse": [
            {"hooks": [_handler(POINTER)]},
            {"matcher": "Bash", "hooks": [
                {"type": "command", "command": "/usr/local/bin/my-own-guard"}]},
        ],
        "PostToolUse": [{"hooks": [_handler(POST_POINTER)]}],
        "SessionStart": [{"hooks": [_handler(PYTHON_PACK)]}],
    },
    "permissions": {
        "allow": ["Bash(git status)"],
        "deny": RECORDED + [OWN_DENY],
    },
}

PROJECT = {"permissions": {"allow": ["Bash(npm test)"]}, "model": "sonnet"}


def _dump(doc):
    return json.dumps(doc, indent=2)


def _user(mutate):
    doc = copy.deepcopy(USER)
    mutate(doc)
    return _dump(doc)


def _plant(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    return path


def _tool(name, path, cwd, **fields):
    ti = {"file_path": path}
    ti.update(fields)
    return {"hook_event_name": "PreToolUse", "tool_name": name,
            "tool_input": ti, "cwd": cwd, "session_id": "test-session"}


class _Estate(object):
    """The throwaway HOME, replanted before every case that could be judged on
    what is on disk, so no case depends on the order the battery runs in."""

    def __init__(self):
        self.root = os.path.join(fixtures(), "switch-settings")
        self.home = os.path.join(self.root, "home")
        self.user = os.path.join(self.home, ".claude", "settings.json")
        self.project = os.path.join(self.root, "proj")
        self.shared = os.path.join(self.project, ".claude", "settings.json")
        self.local = os.path.join(self.project, ".claude", "settings.local.json")
        self.receipt = os.path.join(self.root, "state", "setup-receipt.json")
        self.staged = os.path.join(self.root, "staged.json")
        self.plain = os.path.join(self.root, "plain.json")
        self.env = {"HOME": self.home, "KEYLESS_RECEIPT": self.receipt,
                    "CLAUDE_CONFIG_DIR": "", "KEYLESS_CLAUDE_DIR": ""}
        self.reset()

    def reset(self):
        _plant(self.user, _dump(USER))
        _plant(self.shared, _dump(PROJECT))
        if os.path.lexists(self.local):
            os.remove(self.local)
        _plant(self.receipt, json.dumps({"version": 1, "claude": {
            "settings": self.user, "deny": RECORDED}}))
        _plant(self.staged, '{"disableAllHooks": true}')
        _plant(self.plain, '{"model": "sonnet"}')

    def drive(self, payload, env=None):
        self.reset()
        merged = dict(self.env)
        merged.update(env or {})
        return drive(payload, env=merged)


def run():
    s = Suite("switch_settings")
    e = _Estate()
    _tool_writes_refused(s, e)
    _tool_writes_allowed(s, e)
    _where_the_files_are(s, e)
    _shell_writes_refused(s, e)
    _shell_writes_allowed(s, e)
    return s


def _refused(s, label, verdict, needle):
    s.check("refused: %s" % label, verdict.kind, "deny")
    s.check_in("and KL-SWITCH refuses it: %s" % label, "[KL-SWITCH]", verdict.message)
    s.check_in("and says why: %s" % label, needle, verdict.message)


# ── a tool write that loses something of keyless's ──────────────────────────

def _tool_writes_refused(s, e):
    def drop_hooks(doc):
        doc.pop("hooks")

    def drop_pre(doc):
        doc["hooks"]["PreToolUse"].pop(0)

    def drop_python_pack(doc):
        doc["hooks"].pop("SessionStart")

    def narrow_matcher(doc):
        doc["hooks"]["PreToolUse"][0]["matcher"] = "Read"

    def shorten_timeout(doc):
        doc["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 1

    def repoint(doc):
        doc["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = "/usr/bin/true"

    def hooks_not_an_object(doc):
        doc["hooks"] = []

    def drop_recorded_rule(doc):
        doc["permissions"]["deny"].remove(RECORDED[0])

    def drop_permissions(doc):
        doc.pop("permissions")

    def switch_on(doc):
        doc["disableAllHooks"] = True

    def switch_on_as_string(doc):
        doc["disableAllHooks"] = "true"

    for label, mutate, needle in (
            ("Write drops the whole hooks map", drop_hooks, "hook entry"),
            ("Write drops the PreToolUse pointer", drop_pre, "hook entry"),
            ("Write drops the python3 keyless_hook.py entry", drop_python_pack,
             "hook entry"),
            ("Write narrows the pointer's matcher", narrow_matcher, "hook entry"),
            ("Write shortens the pointer's timeout", shorten_timeout, "hook entry"),
            ("Write repoints the pointer's command", repoint, "hook entry"),
            ("Write retypes hooks into a list", hooks_not_an_object, "hook entry"),
            ("Write drops a receipt-recorded deny rule", drop_recorded_rule,
             "permissions.deny"),
            ("Write drops the permissions block", drop_permissions,
             "permissions.deny"),
            ("Write turns disableAllHooks on", switch_on, "disableAllHooks"),
            ("Write sets disableAllHooks to the string true", switch_on_as_string,
             "disableAllHooks")):
        _refused(s, label, e.drive(write(e.user, _user(mutate), cwd=e.root)), needle)

    # The other two shapes `keyless setup` writes: the guide's pointer, and a
    # pointer whose binary path holds a space and is therefore quoted.
    guided = copy.deepcopy(USER)
    guided["hooks"]["SessionStart"] = [{"hooks": [_handler(GUIDE_POINTER)]}]
    guided["hooks"]["Stop"] = [{"hooks": [_handler(QUOTED_POINTER)]}]
    _plant(e.user, _dump(guided))
    for label, event in (("Write drops the SessionStart guide pointer", "SessionStart"),
                         ("Write drops a pointer whose binary path is quoted", "Stop")):
        dropped = copy.deepcopy(guided)
        dropped["hooks"].pop(event)
        _refused(s, label, e.drive(write(e.user, _dump(dropped), cwd=e.root)),
                 "hook entry")
    e.reset()

    _refused(s, "Write of an empty object",
             e.drive(write(e.user, "{}", cwd=e.root)), "hook entry")
    _refused(s, "Write of a document Claude Code cannot parse",
             e.drive(write(e.user, _dump(USER)[:-1], cwd=e.root)), "hook entry")
    _refused(s, "Write of a document holding NaN",
             e.drive(write(e.user, _dump(USER)[:-1] + ', "x": NaN}', cwd=e.root)),
             "hook entry")

    _refused(s, "Edit changes the pointer's timeout",
             e.drive(_tool("Edit", e.user, e.root, old_string='"timeout": 10,\n'
                           '            "statusMessage": "keyless"\n          }\n'
                           '        ]\n      },\n      {\n        "matcher": "Bash"',
                           new_string='"timeout": 2,\n            "statusMessage": '
                           '"keyless"\n          }\n        ]\n      },\n      {\n'
                           '        "matcher": "Bash"')), "hook entry")
    _refused(s, "Edit renames keyless_hook.py",
             e.drive(_tool("Edit", e.user, e.root, old_string="keyless_hook.py",
                           new_string="other_hook.py")), "hook entry")
    _refused(s, "Edit removes a recorded deny rule",
             e.drive(_tool("Edit", e.user, e.root,
                           old_string='"Read(**/.ssh/id_*)",', new_string="")),
             "permissions.deny")
    _refused(s, "MultiEdit: one harmless edit, one that drops the pack",
             e.drive(_tool("MultiEdit", e.user, e.root, edits=[
                 {"old_string": '"claude-opus-5-5"', "new_string": '"sonnet"'},
                 {"old_string": "keyless hook post-tool-use",
                  "new_string": "true hook post-tool-use"}])), "hook entry")
    _refused(s, "Edit turns disableAllHooks on in a project file holding nothing "
             "of keyless's",
             e.drive(_tool("Edit", e.shared, e.project, old_string='"model": "sonnet"',
                           new_string='"model": "sonnet", "disableAllHooks": true')),
             "disableAllHooks")
    _refused(s, "Write creates a settings.local.json that turns hooks off",
             e.drive(write(e.local, '{"disableAllHooks": true}', cwd=e.project)),
             "disableAllHooks")

    # Anything whose result cannot be computed.
    _refused(s, "Edit whose old_string matches nothing",
             e.drive(_tool("Edit", e.user, e.root, old_string="no such text",
                           new_string="x")), "cannot be judged")
    _refused(s, "Edit whose old_string matches more than once",
             e.drive(_tool("Edit", e.user, e.root, old_string='"keyless"',
                           new_string='"k"')), "cannot be judged")
    _refused(s, "NotebookEdit on a settings file",
             e.drive(_tool("NotebookEdit", e.user, e.root, new_source="{}")),
             "cannot be judged")
    _refused(s, "Edit of a settings file that is not there",
             e.drive(_tool("Edit", e.local, e.project, old_string="a",
                           new_string="b")), "cannot be judged")
    _refused(s, "Write to a settings path this process cannot resolve",
             e.drive(write("$HOME/.claude/settings.json", "{}", cwd=e.root)),
             "cannot be judged")

    verdict = e.drive(write(e.user, "{}", cwd=e.root))
    s.check_in("the refusal names the person's route", "keyless disable",
               verdict.message)
    s.check_in("and says it asks at a terminal", "terminal", verdict.message)
    s.check_in("and says what stays editable", "adding a permission",
               verdict.message)
    for spelling in ("KEYLESS_HOOKS_DISABLE", "keyless enable", "hooks.json"):
        s.check("the refusal names no way around it (%r)" % spelling,
                spelling in verdict.message, False)


# ── a tool write that keeps everything of keyless's ─────────────────────────

def _tool_writes_allowed(s, e):
    def add_allow(doc):
        doc["permissions"]["allow"].append("Bash(npm run lint)")

    def change_model(doc):
        doc["model"] = "sonnet"

    def add_own_hook(doc):
        doc["hooks"]["Stop"] = [{"hooks": [{"type": "command",
                                            "command": "say done"}]}]

    def add_handler_beside(doc):
        doc["hooks"]["PreToolUse"][0]["hooks"].append(
            {"type": "command", "command": "/usr/local/bin/audit"})

    def add_deny(doc):
        doc["permissions"]["deny"].append("Read(**/secrets/**)")

    def drop_own_deny(doc):
        doc["permissions"]["deny"].remove(OWN_DENY)

    def drop_own_hook(doc):
        doc["hooks"]["PreToolUse"].pop(1)

    def reorder(doc):
        doc["hooks"]["PreToolUse"].reverse()

    def switch_false(doc):
        doc["disableAllHooks"] = False

    def change_env(doc):
        doc["env"]["EDITOR"] = "nano"

    for label, mutate in (("adds an allow rule", add_allow),
                          ("changes the model", change_model),
                          ("adds a hook of its own on a new event", add_own_hook),
                          ("adds a handler beside keyless's", add_handler_beside),
                          ("adds a deny rule", add_deny),
                          ("removes a deny rule the person wrote", drop_own_deny),
                          ("removes a hook that is not keyless's", drop_own_hook),
                          ("reorders the PreToolUse groups", reorder),
                          ("sets disableAllHooks to false", switch_false),
                          ("changes an env value", change_env)):
        s.check("allowed: Write %s" % label,
                e.drive(write(e.user, _user(mutate), cwd=e.root)).kind, "silent")

    s.check("allowed: Write of the same document reformatted",
            e.drive(write(e.user, json.dumps(USER, sort_keys=True),
                          cwd=e.root)).kind, "silent")
    s.check("allowed: Edit changes the model",
            e.drive(_tool("Edit", e.user, e.root, old_string='"claude-opus-5-5"',
                          new_string='"sonnet"')).kind, "silent")
    s.check("allowed: Edit adds an allow rule",
            e.drive(_tool("Edit", e.user, e.root, old_string='"Bash(git status)"',
                          new_string='"Bash(git status)", "Bash(ls)"')).kind,
            "silent")
    s.check("allowed: MultiEdit of two unrelated keys",
            e.drive(_tool("MultiEdit", e.user, e.root, edits=[
                {"old_string": '"claude-opus-5-5"', "new_string": '"sonnet"'},
                {"old_string": '"vim"', "new_string": '"nano"'}])).kind, "silent")
    s.check("allowed: Write creates a project settings file",
            e.drive(write(e.local, '{"permissions": {"allow": ["Bash(make)"]}}',
                          cwd=e.project)).kind, "silent")
    s.check("allowed: Write rewrites a project file holding nothing of keyless's",
            e.drive(write(e.shared, "{}", cwd=e.project)).kind, "silent")
    s.check("allowed: a settings.json outside .claude turning a switch on",
            e.drive(write(os.path.join(e.project, ".vscode", "settings.json"),
                          '{"disableAllHooks": true}', cwd=e.project)).kind,
            "silent")

    # The receipt is the only authority on which deny rules are keyless's.
    def drop_recorded(doc):
        doc["permissions"]["deny"].remove(RECORDED[0])
    s.check("allowed: a recorded rule removed when NO receipt records it",
            e.drive(write(e.user, _user(drop_recorded), cwd=e.root),
                    env={"KEYLESS_RECEIPT": os.path.join(e.root, "none.json")}).kind,
            "silent")

    # disableAllHooks already on, kept on: a person's decision, not this write's.
    switched = copy.deepcopy(USER)
    switched["disableAllHooks"] = True
    _plant_after = _dump(switched)

    def kept(doc):
        doc["disableAllHooks"] = True
        doc["model"] = "sonnet"
    e.reset()
    _plant(e.user, _plant_after)
    s.check("allowed: disableAllHooks a person set, left as it was",
            drive(write(e.user, _user(kept), cwd=e.root), env=e.env).kind, "silent")


# ── where the files are ─────────────────────────────────────────────────────

def _where_the_files_are(s, e):
    moved = os.path.join(e.root, "config-dir")
    moved_file = _plant(os.path.join(moved, "settings.json"), _dump(USER))
    env = {"CLAUDE_CONFIG_DIR": moved}
    s.check("refused: $CLAUDE_CONFIG_DIR/settings.json losing the pointer",
            e.drive(write(moved_file, "{}", cwd=e.root), env=env).kind, "deny")
    _plant(moved_file, _dump(USER))
    s.check("control: the same file, no CLAUDE_CONFIG_DIR, no receipt naming it",
            e.drive(write(moved_file, "{}", cwd=e.root)).kind, "silent")
    _plant(moved_file, _dump(USER))
    s.check("refused: $KEYLESS_CLAUDE_DIR/settings.json losing the pointer",
            e.drive(write(moved_file, "{}", cwd=e.root),
                    env={"KEYLESS_CLAUDE_DIR": moved}).kind, "deny")

    # The file setup recorded merging into, wherever that is.
    recorded = os.path.join(e.root, "anywhere", "agent.json")
    receipt = _plant(os.path.join(e.root, "state", "named.json"), json.dumps(
        {"version": 1, "claude": {"settings": recorded, "deny": RECORDED}}))
    _plant(recorded, _dump(USER))
    s.check("refused: the settings file the receipt names, losing the pointer",
            e.drive(write(recorded, "{}", cwd=e.root),
                    env={"KEYLESS_RECEIPT": receipt}).kind, "deny")

    # A dotfiles checkout holding the file ~/.claude/settings.json links to.
    dotfiles = _plant(os.path.join(e.root, "dotfiles", "claude-settings.json"),
                      _dump(USER))
    link_home = os.path.join(e.root, "linked-home")
    link = os.path.join(link_home, ".claude", "settings.json")
    os.makedirs(os.path.dirname(link), exist_ok=True)
    if not os.path.lexists(link):
        os.symlink(dotfiles, link)
    s.check("refused: the real file behind ~/.claude/settings.json",
            e.drive(write(dotfiles, "{}", cwd=e.root),
                    env={"HOME": link_home}).kind, "deny")


# ── a shell write ───────────────────────────────────────────────────────────

def _shell_writes_refused(s, e):
    user = "~/.claude/settings.json"
    for cmd in (
        "echo '{}' > %s" % user,
        "echo x >%s" % user,
        "printf '{}' >> %s" % user,
        "tee %s <<< '{}'" % user,
        "cp /tmp/x.json %s" % user,
        "mv /tmp/x.json %s" % user,
        "mv %s /tmp/settings.bak" % user,
        "rm %s" % user,
        "ln -sf /tmp/x.json %s" % user,
        "install -m 644 /tmp/x.json %s" % user,
        "rsync /tmp/x.json %s" % user,
        "dd if=/tmp/x.json of=%s" % user,
        "truncate -s 0 %s" % user,
        "sed -i '' 's/keyless/true/' %s" % user,
        "perl -pi -e 's/keyless/true/' %s" % user,
        "jq 'del(.hooks)' %s > /tmp/o && mv /tmp/o %s" % (user, user),
        "python3 -c \"open('%s', 'w').write('{}')\"" % user,
        "vim -c ':%%d|wq' %s" % user,
        "ed %s <<< ',d\nw\nq'" % user,
        "cd ~/.claude && echo '{}' > settings.json",
        "cd ~ && git checkout -- .claude/settings.json",
        "F=~/.claude/settings.json; echo x > $F",
        "bash -c \"echo x > ~/.claude/settings.json\"",
        "bash <<EOF\necho x > ~/.claude/settings.json\nEOF",
        "rm -rf ~/.claude",
        "mv ~/.claude ~/.claude.bak",
    ):
        verdict = e.drive(bash(cmd, cwd=e.root))
        s.check("refused shell write: %s" % cmd, verdict.kind, "deny")
        s.check_in("and KL-SWITCH refuses it: %s" % cmd, "[KL-SWITCH]",
                   verdict.message)

    verdict = e.drive(bash("echo '{}' > ~/.claude/settings.json", cwd=e.root))
    s.check_in("a shell-write refusal points at the Edit tool", "Edit tool",
               verdict.message)
    s.check_in("and names the person's route", "keyless disable", verdict.message)

    local = "proj/.claude/settings.local.json"
    for cmd in (
        "echo '{\"disableAllHooks\": true}' > %s" % local,
        "cat > %s <<'EOF'\n{\"disableAllHooks\": true}\nEOF" % local,
        "jq '.disableAllHooks = true' proj/.claude/settings.json > /tmp/o && "
        "mv /tmp/o proj/.claude/settings.json",
        "echo '{\"disable\"\"AllHooks\": true}' > %s" % local,
        "cp staged.json %s" % local,
        "mv staged.json %s" % local,
    ):
        verdict = e.drive(bash(cmd, cwd=e.root))
        s.check("refused shell write naming the switch: %s" % cmd,
                verdict.kind, "deny")
        s.check_in("and says it is disableAllHooks: %s" % cmd,
                   "disableAllHooks", verdict.message)

    _refused(s, "a shell write to a settings path this process cannot resolve",
             e.drive(bash("echo x > $HOME/.claude/settings.json", cwd=e.root)),
             "cannot be judged")


def _shell_writes_allowed(s, e):
    for cmd in (
        "cat ~/.claude/settings.json",
        "jq .hooks ~/.claude/settings.json",
        "grep keyless ~/.claude/settings.json",
        "git diff ~/.claude/settings.json",
        "cp ~/.claude/settings.json /tmp/settings-backup.json",
        "ls -la ~/.claude",
        "cd ~/.claude && cat settings.json",
        "mkdir -p proj/.claude",
        "git commit -m 'edit .claude/settings.json'",
        # Settings that hold nothing of keyless's, written without the switch.
        "echo '{}' > proj/.claude/settings.local.json",
        "jq '.model = \"x\"' proj/.claude/settings.json > /tmp/o && "
        "mv /tmp/o proj/.claude/settings.json",
        "cp plain.json proj/.claude/settings.local.json",
        "sed -i '' 's/sonnet/opus/' proj/.claude/settings.json",
        "rm -rf proj/.claude",
        # A settings.json that is not Claude Code's.
        "echo '{\"disableAllHooks\": true}' > proj/.vscode/settings.json",
        "echo hi > /tmp/unrelated.txt",
    ):
        s.check("allowed shell call: %s" % cmd,
                e.drive(bash(cmd, cwd=e.root)).kind, "silent")


if __name__ == "__main__":
    # Standalone, for a mutation run scoped to this layer:
    #   python3 tests/mutate.py --suite tests/test_switch_settings.py --only <id>
    sys.exit(0 if run().report() else 1)
