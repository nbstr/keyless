"""Installing twice must not undo an estate that folded this pack into a forwarder.

Some estates keep ONE registered handler per hook event and have that handler
invoke every other program that wants the event. This pack installed that way is
fully live — it runs, on every event it asked for — but the registered command is
the forwarder's path and contains no `keyless_hook.py`. The registration test
that decides whether to install therefore said "not installed", and `merge` added
a SECOND registration on the same event. Every re-run of the installer undid the
arrangement and left a rival behind.

The two directions are deliberately NOT symmetric, and this suite pins that:

    merge   skips an event that is registered directly OR reached through a
            forwarder — so a re-run is a no-op on a folded estate.
    unmerge removes ONLY a direct registration — so `--uninstall` never deletes
            a script this pack does not own. Widening it would take the
            forwarder's other passengers down too.

The tempting one-line alternative — write `keyless_hook.py` into the forwarder's
registered command so the existing narrow test matches — stops the re-add and
makes `--uninstall` delete the forwarder. This suite's `uninstall leaves the
forwarder alone` case is the one that fails if anyone tries it.
"""

import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import install  # noqa: E402
from harness import Suite  # noqa: E402

INSTALLER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "install.py")


def _forwarder(body):
    """A registered handler script on disk, carrying `body` as its text."""
    root = tempfile.mkdtemp(prefix="keyless-install-")
    path = os.path.join(root, "forwarder.sh")
    with open(path, "w") as fh:
        fh.write(body)
    os.chmod(path, 0o755)
    return path


def _settings_with(path, event="PostToolUse"):
    return {"hooks": {event: [{"matcher": "",
                               "hooks": [{"type": "command", "command": path}]}]}}


def _handlers(settings, event):
    out = []
    for group in settings.get("hooks", {}).get(event, []):
        for handler in group.get("hooks", []):
            out.append(handler.get("command", ""))
    return out


FOLDED = _forwarder(
    '#!/bin/bash\n'
    'PAYLOAD="$(cat)"\n'
    '# this estate runs the pack from here rather than registering it beside us\n'
    'printf \'%s\' "$PAYLOAD" | python3 "$HOME/projects/keyless/hooks/keyless_hook.py"\n')

UNRELATED = _forwarder(
    '#!/bin/bash\n'
    'PAYLOAD="$(cat)"\n'
    'printf \'%s\' "$PAYLOAD" | node "$HOME/.some-other/hook.js"\n')


def _everything(fragment):
    """The record an install of the whole fragment would leave behind.

    `unmerge` is driven by a RECORD now rather than by the shipped list, so a
    case that means "this was all installed by us" says so explicitly. The old
    behaviour — remove anything that matches the fragment — is exactly this
    record, which is why every pre-existing case below still reads the same.
    """
    return {"events": list(fragment.get("hooks", {})),
            "allow": list(fragment.get("permissions", {}).get("allow", [])),
            "deny": list(fragment.get("permissions", {}).get("deny", []))}


def run():
    s = Suite("install")
    fragment = install.load_fragment()

    # ── the defect: a re-run must not add a rival beside the fold ───────────
    folded = _settings_with(FOLDED)
    merged, changes, _ = install.merge(folded, fragment)
    s.check("folded estate: no second PostToolUse handler is added",
            len(_handlers(merged, "PostToolUse")), 1)
    s.check("folded estate: the surviving handler is still the forwarder",
            _handlers(merged, "PostToolUse")[0], FOLDED)
    s.check("folded estate: nothing claims a PostToolUse handler was added",
            [c for c in changes if "PostToolUse" in c], [])

    # ── THE CONTROL. A detector that always says "folded" would pass every
    #    case above and install nothing, anywhere, forever. An unrelated
    #    forwarder that never mentions this pack MUST still get a registration.
    unrelated = _settings_with(UNRELATED)
    merged_u, changes_u, _ = install.merge(unrelated, fragment)
    s.check("unrelated forwarder: a PostToolUse handler IS added",
            len(_handlers(merged_u, "PostToolUse")), 2)
    s.check("unrelated forwarder: and the change is reported",
            bool([c for c in changes_u if "PostToolUse" in c]), True)

    # ── per EVENT, not per file. PreToolUse is not folded here, so it still
    #    installs — otherwise one folded event would silently skip the others.
    s.check("folded on one event: the other events still install",
            bool(_handlers(merged, "PreToolUse")), True)

    # ── the trap this asymmetry exists to avoid ─────────────────────────────
    # `--uninstall` must never delete a script this pack does not own. The
    # forwarder has other passengers; removing its registration takes the whole
    # estate's chain for that event down with it.
    unmerged, _ = install.unmerge(folded, _everything(fragment))
    s.check("uninstall leaves the forwarder alone",
            _handlers(unmerged, "PostToolUse"), [FOLDED])

    # ...while a DIRECT registration is still removed, so uninstall still works.
    direct = _settings_with("python3 /somewhere/keyless_hook.py")
    unmerged_d, changes_d = install.unmerge(direct, _everything(fragment))
    s.check("uninstall still removes a direct registration",
            _handlers(unmerged_d, "PostToolUse"), [])
    s.check("uninstall reports that removal",
            bool([c for c in changes_d if "PostToolUse" in c]), True)

    # ── idempotence, end to end: merging the merged file changes nothing ────
    twice, changes_twice, _ = install.merge(merged, fragment)
    s.check("a third run is a no-op", changes_twice, [])
    s.check("and leaves the file byte-identical",
            json.dumps(twice, sort_keys=True), json.dumps(merged, sort_keys=True))

    # ── both permission lists, both directions ─────────────────────────────
    # `allow` was added after `deny` had been handled by a hand-written block
    # per direction. A list merged and never unmerged is a rule an uninstall
    # leaves behind, so the round trip is asserted rather than the addition.
    mine = {"permissions": {"allow": ["Bash(git status:*)"],
                            "deny": ["Read(**/secret.txt)"]},
            "model": "opus"}
    merged_p, changes_p, record_p = install.merge(mine, fragment)
    for verdict in ("allow", "deny"):
        shipped = fragment["permissions"][verdict]
        s.check("every %s rule is installed" % verdict,
                [r for r in shipped if r in merged_p["permissions"][verdict]],
                shipped)
        s.check("the user's own %s rule is kept, and first" % verdict,
                merged_p["permissions"][verdict][0],
                mine["permissions"][verdict][0])
        s.check("the %s addition is reported" % verdict,
                bool([c for c in changes_p if verdict in c]), True)

    restored, _ = install.unmerge(merged_p, record_p)
    s.check("uninstall gives the permissions back exactly as they were",
            json.dumps(restored["permissions"], sort_keys=True),
            json.dumps(mine["permissions"], sort_keys=True))
    s.check("and leaves everything else in the file alone",
            restored.get("model"), "opus")

    # THE CONTROL for the round trip: a settings file that had no `permissions`
    # key at all must get one back to nothing, rather than an empty husk.
    bare, _, record_b = install.merge({}, fragment)
    stripped, _ = install.unmerge(bare, record_b)
    s.check("a file that had no permissions block is not left with an empty one",
            "permissions" in stripped, False)

    # `keyless run` must never ship in the allow list: it matches every command
    # anyone can put after the `--`, so allowing it allows arbitrary execution
    # rather than allowing this tool. Asserted, because it is the entry a
    # well-meaning change would add.
    s.check("no shipped allow rule approves running an arbitrary command",
            [r for r in fragment["permissions"]["allow"]
             if "keyless run" in r or "keyless put" in r or "keyless new" in r],
            [])

    # ── never raises on a handler it cannot read ───────────────────────────
    missing = _settings_with("/nonexistent/path/to/forwarder.sh")
    merged_m, _, _ = install.merge(missing, fragment)
    s.check("an unreadable handler is not treated as a fold",
            len(_handlers(merged_m, "PostToolUse")), 2)

    # ── THE RULE THE USER WROTE FIRST SURVIVES AN UNINSTALL ────────────────
    # The defect the record exists for. A rule the user had already written is
    # correctly NOT added by the install — and used to be removed by the
    # uninstall anyway, because the removal matched the shipped list rather than
    # a record of what was actually added. The install was a no-op and the
    # uninstall was destructive.
    theirs = fragment["permissions"]["allow"][0]
    already = {"permissions": {"allow": [theirs]}}
    merged_a, _, record_a = install.merge(already, fragment)
    s.check("a rule the user already had is not recorded as ours",
            theirs in record_a["allow"], False)
    back, _ = install.unmerge(merged_a, record_a)
    s.check("and it is still there after an uninstall",
            back.get("permissions", {}).get("allow"), [theirs])

    # THE CONTROL: the rules we DID add on that same run are still removed, so
    # the case above cannot pass on an uninstall that removes nothing at all.
    s.check("while the rules we added are gone",
            [r for r in fragment["permissions"]["allow"][1:]
             if r in back.get("permissions", {}).get("allow", [])],
            [])

    # ── A DELETION STAYS DELETED, AND `--restore` IS THE WAY BACK ──────────
    # Without a record, "never installed" and "installed and then thrown out"
    # are the same observation, so every re-run silently overwrites a decision.
    installed, _, record_i = install.merge({}, fragment)
    tilted = json.loads(json.dumps(installed))
    del tilted["permissions"]["allow"]
    again, changes_again, _ = install.merge(tilted, fragment, record_i)
    s.check("a re-run does not put back the allow list you deleted",
            "allow" in again.get("permissions", {}), False)
    s.check("and it says it left it alone rather than saying nothing",
            bool([c for c in changes_again if "left alone" in c]), True)

    restored_r, _, _ = install.merge(tilted, fragment, record_i, restore=True)
    s.check("--restore is what puts it back",
            restored_r["permissions"]["allow"], fragment["permissions"]["allow"])

    # ── THE HANDLER TWIN OF THE RULE CASE ABOVE ───────────────────────────
    # The rule half was fixed and the handler half was not, and the handler
    # half is the expensive one: a rule is a line somebody retypes, a
    # registration is the guard itself.
    #
    # Measured on a machine whose settings file carried a keyless PreToolUse
    # handler registered by hand months ago. `merge` correctly added nothing
    # there — and recorded the event anyway, so the receipt claimed a handler
    # it had not installed, and `unmerge` walked that record and deleted it.
    #
    # These four cases fail on the code before this comment existed: the first
    # two on the record, the third on the settings file it produces.
    theirs_hook = {"hooks": {"PreToolUse": [
        {"hooks": [{"type": "command",
                    "command": "python3 /theirs/keyless_hook.py"}]}]}}
    merged_h, changes_h, record_h = install.merge(theirs_hook, fragment)
    s.check("a handler the user already had is not recorded as ours",
            "PreToolUse" in record_h["events"], False)
    s.check("nothing claims to have added it",
            [c for c in changes_h if "PreToolUse" in c and "added" in c], [])
    back_h, _ = install.unmerge(merged_h, record_h)
    s.check("and it is still registered after an uninstall, moved to the limit",
            _handlers(back_h, "PreToolUse"),
            ["python3 /theirs/keyless_hook.py --registered-timeout 60"])

    # THE CONTROL, exactly as for the rules: the event we DID install on that
    # same run is still removed, so the three checks above cannot pass on an
    # uninstall that has quietly stopped removing handlers at all.
    s.check("while the handler we added on the other event is gone",
            _handlers(back_h, "PostToolUse"), [])

    # A pack reached through somebody's forwarder is the same claim, one step
    # removed. `unmerge` already declines to touch a forwarder, so the lie is
    # inert today — and it is one widened test away from deleting an estate's
    # whole chain for the event. The record must not carry it either.
    folded_r = _settings_with(FOLDED, event="PreToolUse")
    _, _, record_f = install.merge(folded_r, fragment)
    s.check("a folded-in pack is not recorded as a handler we installed",
            "PreToolUse" in record_f["events"], False)

    _created_survives_the_second_run(s)
    _a_preexisting_handler_survives_the_whole_verb(s)

    # The same rule for a whole event: a handler somebody deleted stays deleted.
    no_hooks = json.loads(json.dumps(installed))
    del no_hooks["hooks"]
    again_h, _, _ = install.merge(no_hooks, fragment, record_i)
    s.check("a handler you removed is not re-registered",
            "hooks" in again_h, False)

    _no_litter(s)
    _write_survives_a_failure(s)
    _the_limit(s, fragment)

    return s


# ── THE LIMIT: 60 SECONDS, AND THE ENGINE TOLD SO IN THE SAME ENTRY ───────────
# Claude Code lets a call through when the guard outlives its entry's `timeout`,
# so the engine refuses first, at four fifths of the limit its command names
# (`keyless_hooks/deadline.py`). An entry with no `--registered-timeout` is the
# old 10-second registration and refuses at 8 s. A re-run moves it.


def _entry(command, timeout=10):
    handler = {"type": "command", "command": command, "statusMessage": "keyless"}
    if timeout is not None:
        handler["timeout"] = timeout
    return {"hooks": {"PreToolUse": [{"hooks": [handler]}]}}


def _pre(settings):
    return [(h.get("command"), h.get("timeout"))
            for g in settings["hooks"]["PreToolUse"] for h in g["hooks"]]


def _the_limit(s, fragment):
    for event in ("PreToolUse", "PostToolUse"):
        handler = fragment["hooks"][event][0]["hooks"][0]
        s.check("the fragment registers %s with 60 seconds" % event, handler["timeout"], 60)
        s.check("and its command names the same limit",
                handler["command"].endswith(" --registered-timeout 60"), True)

    fresh, changes, _ = install.merge({}, fragment)
    s.check("a fresh install writes the 60-second entry",
            _pre(fresh), [("python3 %s/keyless_hook.py --registered-timeout 60"
                           % install.HERE, 60)])

    old = _entry("python3 ${HOME}/k/hooks/keyless_hook.py")
    moved, changes, record = install.merge(old, fragment)
    s.check("an old 10-second entry is moved to 60, its script path kept",
            _pre(moved), [("python3 ${HOME}/k/hooks/keyless_hook.py --registered-timeout 60", 60)])
    s.check("and the move is reported", "moved the PreToolUse handler to a 60-second limit"
            in changes, True)
    s.check("and moving it does not claim it as installed by this run",
            "PreToolUse" in record["events"], False)
    s.check("and the input is not mutated", _pre(old),
            [("python3 ${HOME}/k/hooks/keyless_hook.py", 10)])
    again, changes_again, _ = install.merge(moved, fragment, record)
    s.check("a second run moves nothing",
            [c for c in changes_again if "PreToolUse" in c], [])
    s.check("and leaves the entry as it was", _pre(again), _pre(moved))

    longer, _, _ = install.merge(_entry("python3 /k/keyless_hook.py", 120), fragment)
    s.check("a longer timeout set on purpose is kept, and the flag follows it",
            _pre(longer), [("python3 /k/keyless_hook.py --registered-timeout 120", 120)])
    stale, _, _ = install.merge(
        _entry("python3 /k/keyless_hook.py --registered-timeout=90", 60), fragment)
    s.check("a flag above the timeout is brought back to it",
            _pre(stale), [("python3 /k/keyless_hook.py --registered-timeout 60", 60)])
    none, _, _ = install.merge(_entry("python3 /k/keyless_hook.py", None), fragment)
    s.check("an entry with no timeout gets the 60-second one",
            _pre(none), [("python3 /k/keyless_hook.py --registered-timeout 60", 60)])

    program = 'w=/x; [ -x "$w" ] || w=python3; exec "$w" /k/keyless_hook.py'
    shell, changes_shell, _ = install.merge(_entry(program), fragment)
    s.check("a shell-program entry has its timeout raised and its command kept",
            _pre(shell), [(program, 60)])
    s.check("and the report says it was not given the flag",
            any("was not given --registered-timeout" in c for c in changes_shell), True)

    expanded = 'python3 "$KEYLESS_DIR/keyless_hook.py"'
    kept, _, _ = install.merge(_entry(expanded), fragment)
    s.check("a script named through an expansion other than $HOME keeps its words",
            _pre(kept), [(expanded, 60)])

    folded = _settings_with(FOLDED, event="PreToolUse")
    folded["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 10
    folded_out, _, _ = install.merge(folded, fragment)
    s.check("a forwarder's own entry is not touched",
            _pre(folded_out), [(FOLDED, 10)])


# ── THE SETTINGS DIRECTORY BELONGS TO ANOTHER PROGRAM ──────────────────────────
# This pack writes one file there and leaves nothing else behind — no timestamped
# copy of the original, no temporary file from a run that failed. The assertion
# is on the DIRECTORY LISTING rather than on a filename, because the failure is
# "a file this pack does not own appeared" and naming the file under suspicion
# only catches the spelling somebody already thought of.
#
# The install's own guarantees are what make a copy of the original unnecessary,
# and each is pinned above or below: an unparseable input is refused, the merge
# carries everything else through, the replace is atomic, and the receipt makes
# the removal exact.


def _install_run(claude_dir, receipt, *extra):
    """One real `install.py` run, as a subprocess. Returns (rc, stdout)."""
    done = subprocess.run(
        [sys.executable, INSTALLER, "--claude-dir", claude_dir,
         "--receipt", receipt, "--report"] + list(extra),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return done.returncode, done.stdout.decode()


def _no_litter(s):
    root = tempfile.mkdtemp(prefix="keyless-litter-")
    claude_dir = os.path.join(root, "claude")
    os.makedirs(claude_dir)
    settings = os.path.join(claude_dir, "settings.json")
    receipt = os.path.join(root, "receipt.json")
    with open(settings, "w") as fh:
        json.dump({"model": "opus"}, fh)

    rc_in, said_in = _install_run(claude_dir, receipt)
    rc_out, _ = _install_run(claude_dir, receipt, "--uninstall")
    rc_again, _ = _install_run(claude_dir, receipt)

    # THE CONTROL. Every listing check below passes just as well on three runs
    # that did nothing at all, so prove the first run actually wrote something.
    s.check("the install run succeeded", (rc_in, rc_out, rc_again), (0, 0, 0))
    s.check("and it reported a change rather than no-opping",
            "added" in said_in, True)

    s.check("setup, uninstall and setup again leave one file in that directory",
            sorted(os.listdir(claude_dir)), ["settings.json"])
    s.check("and the user's own key is still in it",
            json.load(open(settings)).get("model"), "opus")

    # A pin on the mechanism, not only on its effect: the effect above is also
    # produced by a copy written somewhere else, which is not the fix.
    s.check("no function writes a copy of the settings file",
            [n for n in dir(install) if "backup" in n.lower()], [])


def _run(*arguments):
    """Drive the installer the way `keyless setup` drives it."""
    return subprocess.run([sys.executable, INSTALLER, "--report", *arguments],
                          capture_output=True, text=True)


def _created_survives_the_second_run(s):
    """`created` is a fact about the install, so a re-run may not contradict it.

    Recomputed from `os.path.exists` on every run, it said "setup did not create
    this file" from the second install onwards — about a file the first install
    had created. Driven through `main`, because that is where the field is set
    and a unit test of `merge` cannot see it.
    """
    root = tempfile.mkdtemp(prefix="keyless-created-")
    claude = os.path.join(root, "claude")
    os.makedirs(claude)
    receipt = os.path.join(root, "receipt.json")
    arguments = ("--claude-dir", claude, "--receipt", receipt)

    first = _run(*arguments)
    s.check("the first install succeeds", first.returncode, 0)
    with open(receipt) as fh:
        s.check("it records that it created the settings file",
                json.load(fh)["claude"]["created"], True)

    second = _run(*arguments)
    s.check("the second install succeeds", second.returncode, 0)
    with open(receipt) as fh:
        s.check("and the second run does not take that back",
                json.load(fh)["claude"]["created"], True)

    # THE CONTROL. Without it the two checks above pass on a field hardcoded to
    # `true`, which would tell an uninstall it owns a file the user wrote.
    other = os.path.join(root, "other")
    os.makedirs(other)
    with open(os.path.join(other, "settings.json"), "w") as fh:
        fh.write('{"model": "opus"}\n')
    receipt_o = os.path.join(root, "receipt-other.json")
    _run("--claude-dir", other, "--receipt", receipt_o)
    with open(receipt_o) as fh:
        s.check("a settings file that was already there is not claimed",
                json.load(fh)["claude"]["created"], False)


def _a_preexisting_handler_survives_the_whole_verb(s):
    """The end-to-end shape of the defect, through the command line.

    `merge` and `unmerge` are asserted directly above. This drives the two real
    processes `keyless setup` and `keyless uninstall` shell out to, because the
    receipt is written between them and the receipt is where the claim lived.
    """
    root = tempfile.mkdtemp(prefix="keyless-preexisting-")
    claude = os.path.join(root, "claude")
    os.makedirs(claude)
    receipt = os.path.join(root, "receipt.json")
    settings = os.path.join(claude, "settings.json")
    theirs = "python3 /theirs/keyless_hook.py"
    with open(settings, "w") as fh:
        json.dump({"hooks": {"PreToolUse": [
            {"hooks": [{"type": "command", "command": theirs}]}]}}, fh)

    arguments = ("--claude-dir", claude, "--receipt", receipt)
    s.check("the install succeeds", _run(*arguments).returncode, 0)
    with open(receipt) as fh:
        s.check("the receipt does not claim the handler it found",
                json.load(fh)["claude"]["events"], ["PostToolUse"])

    s.check("the uninstall succeeds", _run("--uninstall", *arguments).returncode, 0)
    with open(settings) as fh:
        after = json.load(fh)
    # Still registered, and moved to the 60-second limit like any other entry
    # that runs the pack (`_the_limit`).
    s.check("the hand-registered handler is still registered",
            _handlers(after, "PreToolUse"), [theirs + " --registered-timeout 60"])
    s.check("and the handler the install DID add is gone",
            _handlers(after, "PostToolUse"), [])


def _write_survives_a_failure(s):
    """An interrupted replace leaves the original whole and leaves no scrap.

    `os.replace` is the last act of the write, so failing it is the closest
    reachable stand-in for losing the process mid-write. The original must be
    exactly what it was, and the temporary file must not survive — a scrap left
    in another program's directory is the same defect as a backup left there.
    """
    root = tempfile.mkdtemp(prefix="keyless-atomic-")
    path = os.path.join(root, "settings.json")
    original = '{\n  "model": "opus"\n}\n'
    with open(path, "w") as fh:
        fh.write(original)

    def refuse(*_args, **_kwargs):
        raise OSError("simulated interruption")

    real_replace = os.replace
    os.replace = refuse
    try:
        install.write_atomically(path, {"model": "sonnet"})
        failed = False
    except OSError:
        failed = True
    finally:
        os.replace = real_replace

    s.check("the interrupted write is not reported as success", failed, True)
    s.check("the original file is byte-identical", open(path).read(), original)
    s.check("and no temporary file is left behind",
            sorted(os.listdir(root)), ["settings.json"])


if __name__ == "__main__":
    raise SystemExit(0 if run().report() else 1)
