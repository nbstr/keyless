"""Contract: payload in, decision out, for every check.

Four case classes per check, which is the minimum that proves anything:
it fires · it is silent when the act is not there · it is silent on a
LOOK-ALIKE (the act named rather than performed) · the message says something
the reader can act on.

The look-alike rows are the expensive ones to omit. A guard that fires on a
commit message about `.env`, or on a runbook explaining `op read`, is a guard
its owner disables — and then it protects nothing at all.

The per-check case classes live in seven siblings, which this file no longer
duplicates and no longer holds:

    test_contract_file_read.py   KL-FILE
    test_contract_vault.py       KL-VAULT
    test_contract_env.py         KL-ENV, KL-ENVVAR
    test_contract_write.py       KL-ASSIGN, KL-WRITE
    test_contract_heredoc.py     KL-HEREDOC
    test_contract_dest.py        KL-DEST
    test_fingerprint.py          `fingerprint` as a unit, driving no hook

What stays here is what belongs to NO single check: the invariants that have to
hold across all nine at once, and KL-SEEN, whose whole surface is one pair of
arms.
"""

import os

import harness
from harness import (DECOY, Suite, bash, drive, fixtures,
                     read, write)


def run():
    s = Suite("contract")
    root = fixtures()
    _the_never_allow_invariant(s, root)
    _operator_levers(s)
    _post_tool_use_is_a_detector(s, root)
    _no_message_ever_carries_a_value(s, root)
    return s


def _the_never_allow_invariant(s, root):
    # ── the never-allow invariant ───────────────────────────────────────────
    for payload in (bash("cat .env"), bash("env"), read(os.path.join(root, ".env")),
                    write(os.path.join(root, "o.env"), "T=%s" % DECOY["github_pat"]),
                    bash("ls")):
        s.check("never emits allow", drive(payload).kind == "allow", False)


def _operator_levers(s):
    # ── operator levers ─────────────────────────────────────────────────────
    s.check("KEYLESS_HOOKS_DISABLE silences everything",
            drive(bash("cat .env"), env={"KEYLESS_HOOKS_DISABLE": "1"}).kind, "silent")
    v = drive(bash("cat .env"), env={"KEYLESS_HOOKS_OBSERVE": "1"})
    s.check("observe mode does not deny", v.kind, "warn")
    s.check_in("observe mode says so", "[observe]", v.message)


def _post_tool_use_is_a_detector(s, root):
    # ── PostToolUse is a detector, never a censor ───────────────────────────
    v = drive({"hook_event_name": "PostToolUse", "tool_name": "Bash",
               "tool_input": {"command": "./print.sh"},
               "tool_response": {"stdout": "TOKEN=%s\n" % DECOY["github_pat"]},
               "cwd": root})
    s.check("KL-SEEN warns on output", v.kind, "warn")
    s.check("KL-SEEN does not echo the value", DECOY["github_pat"] in v.message, False)


def _no_message_ever_carries_a_value(s, root):
    # ── no message ever carries a value ─────────────────────────────────────
    leaky = []
    for payload in (bash("cat .env"), read(os.path.join(root, ".env")),
                    bash("cat %s/.env" % root),
                    bash("export GITHUB_TOKEN=%s" % DECOY["github_pat"]),
                    bash("DB=postgres://a:%s@h/d ./run.sh" % DECOY["generic"]),
                    write(os.path.join(root, "o.env"), "T=%s" % DECOY["stripe"])):
        v = drive(payload)
        for value in DECOY.values():
            if value in v.stdout:
                leaky.append(value[:12])
    s.check("no verdict prints a decoy value", leaky, [])


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
