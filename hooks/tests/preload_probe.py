"""Run `keyless_hook.py` the way a warm launcher does, and print what happened.

    python3 preload_probe.py <keyless_hook.py> <payload> [<payload> ...]

A warm launcher compiles the entry once, executes it into a module that is not
`__main__` to preload it, then forks and executes the same code as `__main__`
for each call. This does exactly that, in a process of its own so nothing it
imports leaks into the battery's, and prints one JSON object:

    preload_stdout  what the preload wrote to stdout
    calls           each payload's call, in order: its stdout and exit status

Every call runs with `--registered-timeout 60` after the file, as a
registration written by an older setup passes it.
"""

import io
import json
import os
import sys
import types


def _call(code, path, payload_file):
    """Fork, run `code` as `__main__` on `payload_file`, return (stdout, status)."""
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read_end)
        status = 0
        try:
            stdin = os.open(payload_file, os.O_RDONLY)
            os.dup2(stdin, 0)
            os.dup2(write_end, 1)
            sys.stdin = io.TextIOWrapper(io.FileIO(0, "r", closefd=False))
            sys.stdout = io.TextIOWrapper(io.FileIO(1, "w", closefd=False))
            sys.argv = [path, "--registered-timeout", "60"]
            exec(code, {"__name__": "__main__", "__file__": path,
                        "__builtins__": __builtins__})
        except SystemExit as stop:
            status = stop.code if isinstance(stop.code, int) else 0
        except BaseException:  # noqa: B036 - reported as a status, never raised
            status = 99
        try:
            sys.stdout.flush()
        finally:
            os._exit(status)
    os.close(write_end)
    chunks = []
    while True:
        chunk = os.read(read_end, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_end)
    _, raw = os.waitpid(pid, 0)
    return b"".join(chunks).decode("utf-8", "replace"), os.waitstatus_to_exitcode(raw)


def main():
    path = sys.argv[1]
    with open(path) as fh:
        code = compile(fh.read(), path, "exec")

    preload = types.ModuleType("__preload__")
    preload.__file__ = path
    captured = io.StringIO()
    real = sys.stdout
    sys.stdout = captured
    try:
        exec(code, preload.__dict__)
    finally:
        sys.stdout = real

    calls = [_call(code, path, payload) for payload in sys.argv[2:]]
    print(json.dumps({"preload_stdout": captured.getvalue(), "calls": calls}))


if __name__ == "__main__":
    main()
