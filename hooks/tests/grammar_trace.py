"""Record every call into the shell grammar, and replay one against Python.

The grammar's differential harness (`tests/hook_grammar.rs`) compares the Rust
port of `shellview`, `shellglob`, `languages`, `executed`, `bindings` and
`pattern_token` with these modules on the inputs they really receive. This
module is the two halves of that on the Python side:

  * `install(path)` traces every call into a grammar function, in this process
    and in every process `sitecustomize.py` beside the trace starts, and appends
    each call's ARGUMENTS as one JSON line. It watches code objects rather than
    wrapping names: the checks import the grammar's names into their own
    modules, so rebinding a module attribute would miss every call made through
    a copy of the name.
  * `answer(fn, args)` decodes a recorded call, runs the real function on it and
    returns its result in the corpus's JSON shape.

The JSON shape of an argument or a result is the Python value with a few tags:
a set is `{"set": [...]}` sorted, a `Config` is `{"cfg": {...}}` holding only
the lists the grammar reads, a `Heredoc` is `{"heredoc": {...}}`, a head walk's
`Reading` is `{"reading": {...}}`, a tuple is a list. Offsets are Python's, counted in code points; the Rust side converts.
"""

import inspect
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS_ROOT = os.path.dirname(HERE)

# Every function the Rust module ports, by module file and code name, under the
# name the corpus calls it. The private ones are here because other modules call
# them (`_walk_head`) or because a rewritten lookaround lives in them and its
# inputs are worth having on their own.
TABLE = (
    ("shellview", "strip_quoted", "strip_quoted"),
    ("shellview", "heredocs", "heredocs"),
    ("shellview", "strip_heredocs", "strip_heredocs"),
    ("shellview", "stripped", "stripped"),
    ("shellview", "_separator_positions", "separator_positions"),
    ("shellview", "statement_spans", "statement_spans"),
    ("shellview", "statements", "statements"),
    ("shellview", "words", "words"),
    ("shellview", "unquote", "unquote"),
    ("shellview", "tokens", "tokens"),
    ("shellview", "assignment_split", "assignment_split"),
    ("shellview", "is_wrapper", "is_wrapper"),
    ("shellview", "_walk_head", "walk_head"),
    ("shellview", "head_of", "head_of"),
    ("shellview", "head_or_wrapper", "head_or_wrapper"),
    ("shellview", "candidate_operands", "candidate_operands"),
    ("shellview", "file_operands", "file_operands"),
    ("shellview", "file_operands_spanned", "file_operands_spanned"),
    ("shellview", "flatten_substitutions", "flatten_substitutions"),
    ("shellview", "substitution_payloads", "substitution_payloads"),
    ("arithmetic", "arithmetic_end", "arithmetic_end"),
    ("shellview", "substitution_spans", "substitution_spans"),
    ("shellview", "interpreter_payloads", "interpreter_payloads"),
    ("shellview", "first_positional", "first_positional"),
    ("shellview", "positional_span", "positional_span"),
    ("shellview", "delegated_head", "delegated_head"),
    ("shellview", "delegated_heads", "delegated_heads"),
    ("shellview", "head_readings", "head_readings"),
    ("shellview", "option_values", "option_values"),
    ("shellview", "wrapper_command_strings", "wrapper_command_strings"),
    ("shellview", "rest_after_head", "rest_after_head"),
    ("shellview", "expand_local_assignments", "expand_local_assignments"),
    ("shellview", "expansion", "expansion"),
    ("shellglob", "runs_local_shell_code", "runs_local_shell_code"),
    ("shellglob", "shell_globs", "shell_globs"),
    ("shellglob", "keeps_glob", "keeps_glob"),
    ("shellglob", "local_shell_payloads", "local_shell_payloads"),
    ("languages", "is_foreign", "is_foreign"),
    ("languages", "runs_inline_code", "runs_inline_code"),
    ("executed", "executed_view", "executed_view"),
    ("executed", "fed_bodies", "fed_bodies"),
    ("executed", "command_texts", "command_texts"),
    ("bindings", "literal_bindings", "literal_bindings"),
    ("bindings", "_only_reads_elsewhere", "only_reads_elsewhere"),
    ("bindings", "resolve", "resolve"),
    ("pattern_token", "pattern_token_start", "pattern_token_start"),
    ("pattern_token", "_received", "received"),
    ("pattern_token", "is_unmistakable_regex", "is_unmistakable_regex"),
)

# `_arithmetic_end` is called once per character of every view, each call
# carrying the whole view, so tracing it costs a megabyte of JSON per kilobyte
# of command. Its inputs are every view and every offset, which the generated
# corpus already puts through it position by position.
_UNTRACED = frozenset(["arithmetic_end"])

# The environment variable naming the targets file `targets()` writes.
TARGETS_ENV = "KEYLESS_GRAMMAR_TARGETS"


def targets():
    """{[real file, code name]: corpus name} for every traced function.

    Keyed on the file each function is DEFINED in, read off its code object, not
    the module it is imported from: `heredocs` is reached through `shellview`
    and defined in `heredoc_lex`, and a table keyed on the module would trace
    nothing for it, silently. Keyed on the REAL pack, so a copy of the pack a
    battery layer mutates or truncates is never traced."""
    out = {}
    for name, fn in functions().items():
        if name in _UNTRACED:
            continue
        # A shared parse (`parseonce`) wraps its function; the wrapper's code is one
        # name for all of them, and says nothing about which was asked.
        code = inspect.unwrap(fn).__code__
        out[os.path.realpath(code.co_filename) + "\0" + code.co_name] = name
    return out


# The lists of `Config` the grammar reads, and nothing else of it.
_CFG_LISTS = ("interpreters", "pattern_tools", "pattern_subcommands")


class Lists(object):
    """A stand-in `Config` carrying only what `pattern_token_start` reads."""

    def __init__(self, d):
        for key in _CFG_LISTS:
            setattr(self, key, frozenset(d[key]))


def encode(v):
    if isinstance(v, bool) or v is None or isinstance(v, (int, str)):
        return v
    if isinstance(v, (frozenset, set)):
        return {"set": sorted(encode(x) for x in v)}
    if isinstance(v, (list, tuple)):
        return [encode(x) for x in v]
    if isinstance(v, dict):
        return {"dict": [[encode(k), encode(x)] for k, x in sorted(v.items())]}
    if type(v).__name__ == "Heredoc":
        body = v.body if isinstance(v.body, str) else "\n".join(v.body)
        return {"heredoc": {"tag": v.tag, "quoted": v.quoted, "opener": v.opener,
                            "body": body, "spans": [list(s) for s in v.spans]}}
    if type(v).__name__ == "Reading":
        return {"reading": {"name": v.name, "start": v.start, "end": v.end,
                            "last_wrapper": list(v.last_wrapper),
                            "wrapped_at": v.wrapped_at}}
    if all(hasattr(v, k) for k in _CFG_LISTS):
        return {"cfg": {k: sorted(getattr(v, k)) for k in _CFG_LISTS}}
    raise TypeError("no corpus shape for %r" % type(v).__name__)


def decode(v):
    if isinstance(v, list):
        return [decode(x) for x in v]
    if isinstance(v, dict):
        if "set" in v:
            return frozenset(decode(x) for x in v["set"])
        if "dict" in v:
            return {decode(k): decode(x) for k, x in v["dict"]}
        if "heredoc" in v:
            from keyless_hooks.shellview import Heredoc
            h = v["heredoc"]
            return Heredoc(h["tag"], h["quoted"], h["opener"], h["body"],
                           [tuple(s) for s in h["spans"]])
        if "cfg" in v:
            return Lists(v["cfg"])
    return v


# Arguments a function receives as tuples; JSON hands them back as lists.
_TUPLE_ARGS = {"keeps_glob": (1,)}

_FUNCTIONS = None


def functions():
    """{corpus name: the real function}, importing the pack on first use."""
    global _FUNCTIONS
    if _FUNCTIONS is None:
        import importlib
        if HOOKS_ROOT not in sys.path:
            sys.path.insert(0, HOOKS_ROOT)
        _FUNCTIONS = {}
        for mod, code, name in TABLE:
            module = importlib.import_module("keyless_hooks." + mod)
            _FUNCTIONS[name] = getattr(module, code)
    return _FUNCTIONS


def answer(fn, args):
    """The real function's result on a recorded call, in the corpus's shape."""
    real = decode(args)
    for i in _TUPLE_ARGS.get(fn, ()):
        real[i] = tuple(real[i])
    return encode(functions()[fn](*real))


# ── tracing ────────────────────────────────────────────────────────────────

# A call whose string arguments run longer than this is recorded as oversize,
# without its arguments: the battery's size-cap cases feed megabyte runs of one
# character, which say nothing about the grammar that a short string does not,
# and would put megabytes into the repository.
MAX_CALL = 64 << 10

# A `sys.monitoring` tool id. 0-3 and 5 are claimed by debuggers, coverage,
# profilers and optimizers.
_TOOL = 4


def install(path):
    """Append every grammar call this process makes to `path`, one JSON line each.

    `sys.monitoring` rather than `sys.setprofile`: a profiler is called for every
    C call too, which made a megabyte payload outlive the battery's own timeout,
    while a `PY_START` callback that answers `DISABLE` for a code object is never
    called for that code object again."""
    out = open(path, "a", encoding="utf-8", errors="surrogatepass")
    seen = set()
    mon = sys.monitoring
    real = {}
    path_of = os.environ.get(TARGETS_ENV)
    if path_of:
        with open(path_of, encoding="utf-8") as fh:
            table = json.load(fh)
    else:
        table = targets()

    def start(code, _offset):
        where = real.get(code.co_filename)
        if where is None:
            where = real[code.co_filename] = os.path.realpath(code.co_filename)
        name = table.get(where + "\0" + code.co_name)
        if name is None:
            return mon.DISABLE
        frame = sys._getframe(1)
        values = [frame.f_locals[k] for k in code.co_varnames[:code.co_argcount]]
        if sum(len(v) for v in values if isinstance(v, str)) > MAX_CALL:
            line = json.dumps({"fn": name, "oversize": True})
        else:
            try:
                line = json.dumps({"fn": name, "args": [encode(v) for v in values]},
                                  sort_keys=True, ensure_ascii=False)
            except (TypeError, ValueError):
                return None
        if line not in seen:
            seen.add(line)
            out.write(line + "\n")
            out.flush()
        return None

    mon.use_tool_id(_TOOL, "keyless-grammar-trace")
    mon.register_callback(_TOOL, mon.events.PY_START, start)
    mon.set_events(_TOOL, mon.events.PY_START)
    return out


def uninstall(handle):
    mon = sys.monitoring
    mon.set_events(_TOOL, 0)
    mon.register_callback(_TOOL, mon.events.PY_START, None)
    mon.free_tool_id(_TOOL)
    handle.close()


SITECUSTOMIZE = """\
import os
_trace = os.environ.get("KEYLESS_GRAMMAR_TRACE")
if _trace:
    import sys
    sys.path.insert(0, %r)
    import grammar_trace
    sys.path.remove(%r)
    grammar_trace.install(os.path.join(_trace, "%%d.jsonl" %% os.getpid()))
""" % (HERE, HERE)
