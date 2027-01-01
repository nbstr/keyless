"""Run `keyless_hook.py` the way a warm launcher does, and print what happened.

    python3 preload_probe.py <keyless_hook.py> <deny payload> <silent payload>

A warm launcher compiles the entry once, executes it into a module that is NOT
`__main__` to preload it, then forks and executes the same code as `__main__`
for each call. This does exactly that, in a process of its own so nothing it
imports leaks into the battery's, and prints one JSON object:

    preload_loaded    whether the preload imported `keyless_engine`
    preload_stdout    what the preload wrote to stdout
    deny, silent      each call's stdout and exit status
    clock_after_fork  whether the clock a call hands the engine was read after
                      the fork, and not at the preload
"""

import io
import json
import os
import sys
import time
import types


def _call(code, path, payload_file, before=None):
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
            sys.argv = [path]
            if before is not None:
                before()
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
    path, deny, silent = sys.argv[1:4]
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
    preloaded_at = time.monotonic()

    deny_out, deny_status = _call(code, path, deny)
    silent_out, silent_status = _call(code, path, silent)

    # Which clock the engine is handed: record it instead of running, in a
    # call forked well after the preload.
    clock_file = os.path.join(os.path.dirname(deny), "clock.txt")

    def record_clock():
        engine = sys.modules.get("keyless_engine") or __import__("keyless_engine")

        def cli(started=None):
            with open(clock_file, "w") as fh:
                fh.write(repr(started))
        engine.cli = cli

    time.sleep(0.2)
    forked_at = time.monotonic()
    _call(code, path, silent, before=record_clock)
    with open(clock_file) as fh:
        handed = float(fh.read())

    print(json.dumps({
        "preload_loaded": "keyless_engine" in sys.modules,
        "preload_stdout": captured.getvalue(),
        "deny": [deny_out, deny_status],
        "silent": [silent_out, silent_status],
        "clock_after_fork": handed >= forked_at > preloaded_at,
    }))


if __name__ == "__main__":
    main()
