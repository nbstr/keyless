#!/usr/bin/env python3
"""The file a registration made before the pointers names. It runs the binary.

`keyless setup` replaces every entry that names this file with one that names
the `keyless` binary (`docs/adr/0006-the-binary-is-the-only-artifact.md`).
Until setup runs again on a machine, this keeps that machine's guards: it reads
the payload's event, hands the payload to `keyless hook <event> --agent
claude-code` with whatever words the registration passed after this file, and
repeats the binary's answer.

It fails open as the engine does. No `keyless` to be found, a binary that
cannot be started, one that exits non-zero, and anything this file gets wrong
all end in exit 0 with nothing on stdout, which Claude Code reads as no
opinion. It never exits 2, which Claude Code reads from a PreToolUse hook as a
block.

Under a warm launcher, which preloads this file into a module that is not
`__main__` and forks a `__main__` run per call, the preload imports only the
standard library and runs nothing.
"""

# debt: a Python stub kept for registrations that predate the pointer.
#       Upgrade trigger: 1.0, whose release notes list its removal.

import json
import os
import shutil
import subprocess
import sys

# Where an install puts the binary, for a harness whose PATH reaches none of
# them: one started outside a login shell often has a short PATH.
PLACES = ("~/.cargo/bin/keyless", "/opt/homebrew/bin/keyless",
          "/usr/local/bin/keyless")


def binary():
    """The `keyless` to run, or None."""
    found = shutil.which("keyless")
    if found:
        return found
    for place in PLACES:
        path = os.path.expanduser(place)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def event(data):
    """`post-tool-use` for a PostToolUse payload, `pre-tool-use` for anything
    else, a payload that does not parse included, as the binary's own rule."""
    try:
        payload = json.loads(data)
    except (ValueError, RecursionError):
        return "pre-tool-use"
    name = payload.get("hook_event_name") if isinstance(payload, dict) else None
    return "post-tool-use" if name == "PostToolUse" else "pre-tool-use"


def main():
    data = sys.stdin.buffer.read()
    found = binary()
    if found is None:
        return
    argv = [found, "hook", event(data), "--agent", "claude-code"] + sys.argv[1:]
    try:
        done = subprocess.run(argv, input=data, stdout=subprocess.PIPE)
    except OSError:
        return
    if done.returncode == 0:
        sys.stdout.buffer.write(done.stdout)
        sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except BaseException:  # noqa: B036 - nothing here may block a call
        pass
    os._exit(0)
