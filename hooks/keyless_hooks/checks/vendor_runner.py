"""KL-RUNNER — a vendor runner spawned from an agent shell is refused.

`infisical run`, `op run`, `pass-cli run`, `doppler run`, `railway run`: each
fetches a store's values and spawns a command with them in its environment, and
each hands the command's output straight back to whoever ran it. The runner
prints nothing itself, which is why it was once recommended as the safe sibling
of every print verb — and on 2026-09-26 that recommendation walked an agent to
`${VAR:-ABSENT}`, which printed four live keys into its transcript.

`keyless run` is the one spawn a session is pointed at instead. It masks both
streams, the value's encodings, and a value split across writes. The recipes
below, which both vault gates end their refusals on, answer what the agent was
actually asking — is it set, how long, is it the same in two places — with a
verdict and never a value.

A runner written into a FILE the call runs — `bash x.sh`, `./x.sh`, `source`,
`make`, `npm run` — is the same act one indirection away, and is refused the same
way; the refusal names the file. A script the call both WRITES and runs is
refused too: the hook reads before the call, so it cannot see what will run.
"""

import re

from ..vaultscan import (located_acts, overrun, per_config, seal_note, undecidable_pipes,
                         unread_scripts)


CHECK = "KL-RUNNER"


_RUNNER_CACHE = {}


def _runners(cfg):
    return per_config(_RUNNER_CACHE, cfg, _build_runner_table)


def _build_runner_table(cfg):
    table = {}
    for row in cfg.vendor_runners:
        if not isinstance(row, (list, tuple)) or len(row) < 2:
            continue
        try:
            rx = re.compile(row[1])
        except re.error:
            continue
        table.setdefault(row[0], []).append((rx, row[1]))
    return table


def runner_hit(head, path, cfg):
    for rx, pattern in _runners(cfg).get(head, ()):
        if rx.search(path):
            return pattern
    return None


def run(payload, cfg):
    """KL-RUNNER — a vendor runner spawned from an agent shell is refused.

    A runner prints nothing itself. It hands the store's values to a child whose
    output reaches the transcript unfiltered, so the leak is whatever the child
    prints — and a presence check spelled `${VAR:-ABSENT}` prints the value.
    """
    for head, _rest, path, origin in located_acts(payload, cfg):
        pattern = runner_hit(head, path, cfg)
        if pattern:
            extra = {"binary": head, "pattern": pattern}
            if origin:
                extra["script"] = origin
            return ("deny", _runner_message(head, origin, seal_note(payload, cfg)),
                    extra)
    unread = unread_scripts(payload, cfg)
    if unread:
        path, _reason = unread[0]
        return ("deny", _written_message(path), {"written": path})
    blind = undecidable_pipes(payload, cfg)
    if blind:
        producer, origin = blind[0]
        extra = {"piped": True}
        if origin:
            extra["script"] = origin
        return ("deny", _piped_message(producer, origin), extra)
    if overrun(payload, cfg):
        return ("deny", _overrun_message(), {"overrun": True})
    return None


# The recipes both refusals end on. They answer the questions an agent refused a
# print verb is actually asking — is it set, how long, is it the same value in two
# places — with nothing but a verdict reaching the output, and under `keyless
# run`, whose masking is the backstop if the child prints the value anyway.
RECIPES = (
    "To use a secret, run the command that needs it under keyless. The value "
    "reaches that process and nothing else, and keyless redacts it — and its "
    "base64, hex, URL and JSON forms — from both stdout and stderr:\n"
    "    keyless run -s <NAME> -- <the command you were going to run>\n\n"
    "To check whether it is set, and how long it is, without printing it:\n"
    "    keyless run -s A=<NAME> -- sh -c '[ -n \"$A\" ] && echo \"set, ${#A} chars\" "
    "|| echo unset'\n"
    "To check whether two environments hold the same value, without printing "
    "either — an unresolved name is reported as unset, never as a match:\n"
    "    keyless run --env <one> -s A=<NAME> -- keyless run --env <two> -s B=<NAME> "
    "-- sh -c 'if [ -z \"$A\" ] || [ -z \"$B\" ]; then echo \"unset: A=${A:+set} "
    "B=${B:+set}\"; elif [ \"$A\" = \"$B\" ]; then echo identical; else echo "
    "different; fi'\n\n"
    "To run a command whose output may carry a value keyless never saw — a print "
    "verb that is also the only way to write one, or a store's own runner — run it "
    "sealed. Its stdout and stderr are withheld from you, not redacted: you get "
    "its exit code and a byte count, and nothing it printed:\n"
    "    keyless run --sealed -s V=<NAME> -- sh -c '<the command, reading \"$V\">'\n"
    "Check what it did by its exit code, inside the seal:\n"
    "    keyless run --sealed -- sh -c '<the command that lists> | grep -q <pattern>'\n\n"
    "`keyless items` lists the names keyless can resolve. A name it cannot resolve "
    "is not reachable from this session by another route: declaring it is for "
    "the person running the session.")


def _runner_message(binary, origin=None, note=""):
    where = ""
    if origin:
        where = ("It is in %s, which this command runs — a runner inside a "
                 "script is the same act as one typed here.\n\n" % origin)
    return (
        "[%s] `%s run` spawns a command with this store's values in its "
        "environment and passes the command's output straight into this "
        "transcript. Whatever the command prints lands here in plaintext — a "
        "debug line, an error that quotes its config, or a presence check spelled "
        "`${VAR:-unset}`, which prints the value whenever it is set. Refused.\n\n"
        "%s%s%s\n\n"
        "The person running this session can change the row this matched, which "
        "is in `vendor_runners` in ~/.config/keyless/hooks.json, not writable "
        "from inside a session. The `allowed` list in that file is FILE globs "
        "for the protected-file gates and no row here reads it, so putting this "
        "command there changes nothing."
        % (CHECK, binary, where, noted(note), RECIPES))


def noted(note):
    """The reason a seal in this call did not lift the gate, as its own paragraph."""
    return (note + "\n\n") if note else ""


def _written_message(path):
    return (
        "[%s] This command writes %s and runs it in the same call. This gate reads "
        "every script a command runs, to refuse a vendor runner inside one — "
        "`infisical run`, `op run` and their siblings, which pass a store's values "
        "to a child whose output reaches this transcript unfiltered — and it reads "
        "before the call, so it would see the file as it was, not as it will run. "
        "Refused.\n\n"
        "Write the file in one call and run it in the next; it is read then, like "
        "any other script. A script that needs a secret runs under keyless:\n"
        "    keyless run -s <NAME> -- <the command that needs it>"
        % (CHECK, path))


def _overrun_message():
    return (
        "[%s] This command unfolds into more command text than this gate reads in "
        "one call: strings handed to a shell inside each other, or a variable that "
        "expands into itself. What was not read could hold a store's print verb or "
        "runner, so the call is refused rather than run unread.\n\n"
        "Split it into several calls, or put the commands in a script file and run "
        "that: a script is read with a bound of its own." % CHECK)


def _piped_message(producer, origin=None):
    # The producer's first word only. Its arguments are what the shell will
    # run, and a literal among them may be a value: echoing them back would put
    # it in the transcript this check guards.
    words = producer.split()
    shown = words[0] if words else "the command"
    where = (" It is in %s, which this command runs." % origin) if origin else ""
    return (
        "[%s] A shell here reads its program from a pipe, and the program comes "
        "from `%s …`, which builds it when it runs. This gate reads every command "
        "a call runs, to refuse a store's print verb or runner — `railway "
        "variables`, `op read`, `infisical run` — that would print a value into "
        "this transcript, and it cannot read a program that does not exist yet.%s "
        "Refused.\n\n"
        "Write the commands into the call itself, or into a script file and run "
        "that, and they are read like any other. If the piped program must run as "
        "it is, run the shell sealed — none of its output reaches you, and its exit "
        "code does:\n"
        "    %s | keyless run --sealed -- sh\n\n"
        "%s"
        % (CHECK, shown, where, shown + " …", RECIPES))
