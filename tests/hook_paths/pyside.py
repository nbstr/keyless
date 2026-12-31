"""The Python side of the differential harness for the ported path modules.

    python3 pyside.py [record] run the hook engine on stdin, exactly as
                               keyless_engine.py does, with every function of
                               secretpaths, targets, scriptpaths and served
                               wrapped; each call it makes is appended to
                               $KEYLESS_PATHS_RECORD as one JSON line
    python3 pyside.py call     read requests, one JSON line each, and answer
                               each with what the Python function returns

`tests/hook_paths.rs` replays every recorded call through the Rust port in the
same directory tree and compares, and feeds `call` the inputs it generates.

A record holds the function, its arguments, the `HOME` and working directory it
ran under, and its answer or the name of what it raised. Never anything else.
"""

import base64
import json
import os
import sys

HOOKS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "hooks")
sys.path.insert(0, HOOKS)

from keyless_hooks import paths, scriptpaths, secretpaths, served, targets  # noqa: E402


def _protection(p):
    return None if p is None else [p.pattern, p.path, p.origin, p.via]


def _served(s):
    return {"names": sorted(s.names), "complete": bool(s.complete)}


def _read(b):
    return None if b is None else base64.b64encode(b).decode("ascii")


# Every function, with how its arguments and its answer become JSON. An
# argument that is a Python object is written as the fields the Rust port
# takes instead: a Config as its two lists, a Protection and a Served as
# theirs.
FUNCTIONS = {
    "secretpaths.expansions_spanned": (
        secretpaths, "expansions_spanned",
        lambda a, k: [a[0], a[1], k.get("expand_globs", a[2] if len(a) > 2 else True)],
        lambda r: [[f.path, f.origin, f.via] for f in r]),
    "secretpaths.expansions": (
        secretpaths, "expansions",
        lambda a, k: [a[0], a[1], k.get("expand_globs", a[2] if len(a) > 2 else True)],
        list),
    "secretpaths.resolve": (secretpaths, "resolve", lambda a, k: [a[0], a[1]], None),
    "secretpaths.is_allowed": (
        secretpaths, "is_allowed",
        lambda a, k: [a[0], a[1], list(a[2].allowed),
                      k.get("expand_globs", a[3] if len(a) > 3 else True)],
        None),
    "secretpaths.is_protected": (
        secretpaths, "is_protected",
        lambda a, k: [a[0], a[1], list(a[2].protected), list(a[2].allowed),
                      k.get("expand_globs", a[3] if len(a) > 3 else True)],
        _protection),
    "secretpaths.match_sentence": (
        secretpaths, "match_sentence",
        lambda a, k: [_protection(a[0]), a[1]], None),
    "secretpaths.names_in": (secretpaths, "names_in", lambda a, k: [a[0]], list),
    "targets.reader_class": (targets, "reader_class", lambda a, k: [a[0]], None),
    "targets.expands": (targets, "expands", lambda a, k: [a[0]], None),
    "targets.rewritable": (targets, "rewritable", lambda a, k: [a[0]], None),
    "scriptpaths.resolve": (scriptpaths, "resolve", lambda a, k: [a[0], a[1]], None),
    "scriptpaths.regular": (scriptpaths, "regular", lambda a, k: [a[0]], None),
    "scriptpaths.executable": (scriptpaths, "executable", lambda a, k: [a[0]], None),
    "scriptpaths.size": (scriptpaths, "size", lambda a, k: [a[0]], None),
    "scriptpaths.read": (scriptpaths, "read", lambda a, k: [a[0], a[1]], _read),
    "scriptpaths.home": (scriptpaths, "home", lambda a, k: [], None),
    "served.served": (
        served, "served",
        lambda a, k: [paths.path("config"), os.environ.get("KEYLESS_SOCKET")],
        _served),
    "served.classify": (
        served, "classify", lambda a, k: [a[0], _served(a[1])], None),
    "served.advice_lines": (
        served, "advice_lines", lambda a, k: [list(a[0]), _served(a[1])], None),
}


def _context():
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    return {"home": os.environ.get("HOME"), "cwd": cwd}


def _answer(convert, call):
    try:
        result = call()
    except Exception as exc:  # noqa: BLE001 - the answer IS what it raised
        return {"raised": type(exc).__name__}, None, exc
    return {"result": convert(result) if convert else result}, result, None


def record():
    out = os.environ["KEYLESS_PATHS_RECORD"]

    def wrap(name, module, attr, args_of, convert):
        real = getattr(module, attr)

        def wrapped(*a, **k):
            answer, result, exc = _answer(convert, lambda: real(*a, **k))
            row = dict(_context(), fn=name, args=args_of(a, k), **answer)
            try:
                line = json.dumps(row, ensure_ascii=False)
            except (TypeError, ValueError):
                line = json.dumps({"fn": name, "unrepresentable": True})
            with open(out, "a", encoding="utf-8", errors="surrogatepass") as fh:
                fh.write(line + "\n")
            if exc is not None:
                raise exc
            return result
        setattr(module, attr, wrapped)

    for name, (module, attr, args_of, convert) in FUNCTIONS.items():
        wrap(name, module, attr, args_of, convert)
    # One row for the path rule itself, under the environment this call ran in.
    env = {k: os.environ[k] for k in paths.VARIABLES if k in os.environ}
    with open(out, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(dict(_context(), fn="paths.resolve", args=[env],
                                 result={k: list(v) for k, v in paths.resolve().items()}))
                 + "\n")
    # Imported only now, so every `from ..secretpaths import x` binds the wrapper.
    from keyless_hooks.engine import cli
    cli()


class _Protection(object):
    def __init__(self, fields):
        self.pattern, self.path, self.origin, self.via = fields


class _Config(object):
    def __init__(self, protected, allowed):
        self.protected, self.allowed = protected, allowed


class _Served(object):
    def __init__(self, d):
        self.names, self.complete = frozenset(d["names"]), d["complete"]


def _call(name, args):
    module, attr, _args_of, convert = FUNCTIONS[name]
    fn = getattr(module, attr)
    if name in ("secretpaths.is_allowed",):
        cand, cwd, allowed, globs = args
        return convert, lambda: fn(cand, cwd, _Config([], allowed), globs)
    if name == "secretpaths.is_protected":
        cand, cwd, protected, allowed, globs = args
        return convert, lambda: fn(cand, cwd, _Config(protected, allowed), globs)
    if name == "secretpaths.match_sentence":
        return convert, lambda: fn(_Protection(args[0]), args[1])
    if name == "served.served":
        config, socket = args

        def run():
            os.environ["KEYLESS_CONFIG"] = config
            if socket is None:
                os.environ.pop("KEYLESS_SOCKET", None)
            else:
                os.environ["KEYLESS_SOCKET"] = socket
            return fn()
        return convert, run
    if name in ("served.classify", "served.advice_lines"):
        return convert, lambda: fn(args[0], _Served(args[1]))
    if name == "served.ask_daemon":
        return None, lambda: (lambda r: None if r is None else sorted(r))(fn(args[0]))
    if name == "paths.resolve":
        return (lambda r: {k: list(v) for k, v in r.items()},
                lambda: paths.resolve(environ=args[0]))
    return convert, lambda: fn(*args)


def call():
    FUNCTIONS["served.ask_daemon"] = (served, "_ask_daemon", None, None)
    for line in sys.stdin:
        request = json.loads(line)
        if request.get("home") is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = request["home"]
        if request.get("cwd"):
            os.chdir(request["cwd"])
        convert, run = _call(request["fn"], request["args"])
        answer, _result, _exc = _answer(convert, run)
        sys.stdout.write(json.dumps(answer, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    # The parity harness runs a script with the hook's own arguments
    # (`--registered-timeout`), as it runs the hook, and those mean `record`;
    # the engine reads them from `sys.argv` itself.
    {"record": record, "call": call}.get(sys.argv[1] if len(sys.argv) > 1 else "", record)()
