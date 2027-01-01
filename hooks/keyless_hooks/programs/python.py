"""Does a Python program write a given path?

Read from Python's own parser, so a call is a call and a string is a string: the
program `json.load(open(p))` names `p` and writes nothing, and `open(p, 'w')`
writes it. `names(value)` is the caller's question about one path — does this
string denote it, or a directory above it — and everything here is about how a
value reaches a call. `python_tables` names the calls.

A program WRITES the path when any of these holds:

    a write call aimed at it      an opener with a write mode (`w`, `a`, `x`,
                                  `+`), `os.open` with a write flag,
                                  `os.replace`/`rename`/`remove`/`truncate`/…,
                                  `shutil.move`/`copy*` onto it,
                                  `Path(…).write_text`/`write_bytes`/`unlink`/
                                  `touch`/`rename`/`replace`
    a write call this cannot aim  the same calls with a target that is not a
                                  constant — a variable bound more than once,
                                  `sys.argv[1]`, a parameter — or a mode or
                                  flag that is not a constant
    an unlisted call into `os`    `os` and `shutil` are judged function by
    or `shutil`                   function, so one this module has not read is
                                  taken as a write
    a value of the path handed    to a call not known to be a reader, so a
    to an unknown consumer        writer nobody listed still fails closed when
                                  it is handed the path
    an ambiguity                  `exec`/`eval`/`compile`/`getattr`, dunder
                                  access, a module that runs or writes on its
                                  own terms (`subprocess`, `ctypes`, `sqlite3`,
                                  `shelve`, `logging`, …) that the program
                                  touches past importing it, a star import, a
                                  judged module handed around as a value,
                                  `os.chdir` beside any write, and a program
                                  that does not parse

Each ambiguity is a place where the target of a write, or the existence of one,
is decided at run time by text this cannot see — so it is judged as the write it
may be, which is how every interpreter payload was judged before this existed.

# debt: a path that reaches a stdlib writer not listed in `python_tables`
#       through a name NOT bound to it in the program (a function's return
#       value, a value read from a file) is not seen. Every name bound to the
#       path, to `sys.argv` or to the environment IS followed.
#       Upgrade trigger: a recorded session or an adversarial row writes a
#       settings file through such a writer from an interpreter payload.
"""

import ast
import os
from functools import lru_cache

from . import python_tables as T

__all__ = ["writes"]

# debt: one walk in one file. Constant evaluation, name tainting and call
#       dispatch read each other's state on every node, so they stay together;
#       the call tables already live in `python_tables`.
#       Upgrade trigger: a second consumer of the evaluator (another check
#       asking what a Python string evaluates to), or the code count passes 400.


class _Ambiguous(Exception):
    pass


@lru_cache(maxsize=64)
def _parse(text):
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def writes(text, names):
    """True when the program may write a path `names` accepts."""
    tree = _parse(text)
    if tree is None:
        return True
    try:
        return _Program(tree, names).writes()
    except (_Ambiguous, RecursionError):
        return True


class _Program(object):

    def __init__(self, tree, names):
        self.tree = tree
        self.names = names
        self.aliases = {}
        self.local_functions = set()
        self.bindings = {}
        self.tainted = set()
        self.chained = set()
        self.called = set()
        self.write_calls = 0
        self.moved = False
        self.hit = False
        self.names_types = False

    def writes(self):
        self._collect()
        self._taint()
        for node in ast.walk(self.tree):
            self._check_node(node)
            if self.hit:
                return True
        return self.moved and self.write_calls > 0

    # ── what the program binds ─────────────────────────────────────────────

    def _collect(self):
        # Names an ambiguous module is bound to, and every name the program
        # reads or binds: the module counts once the program touches it.
        held = set()
        used = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    if _ambiguous_module(alias.name):
                        held.add(local)
                    self.aliases[local] = alias.name if alias.asname else local
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    if alias.name == "*":
                        raise _Ambiguous()
                    full = "%s.%s" % (module, alias.name)
                    if _ambiguous_module(module) or _ambiguous_module(full):
                        held.add(alias.asname or alias.name)
                    self.aliases[alias.asname or alias.name] = full
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)):
                self.local_functions.add(node.name)
            elif isinstance(node, ast.Attribute):
                self.chained.add(id(node.value))
            elif isinstance(node, ast.Call):
                self.called.add(id(node.func))
            elif isinstance(node, ast.Name):
                used.add(node.id)
                if node.id == "type":
                    self.names_types = True
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                # A parameter may be handed the path by any caller.
                args = node.args
                for arg in (args.posonlyargs + args.args + args.kwonlyargs
                            + [a for a in (args.vararg, args.kwarg) if a]):
                    self.tainted.add(arg.arg)
            for target, value in _bindings_of(node):
                self.bindings.setdefault(target, []).append(value)
        if held & used:
            raise _Ambiguous()

    def _taint(self):
        for _round in range(8):
            changed = False
            for target, values in self.bindings.items():
                if target not in self.tainted and any(self._naming(v) for v in values):
                    self.tainted.add(target)
                    changed = True
            if not changed:
                return

    # ── what an expression is ──────────────────────────────────────────────

    def _dotted(self, node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(self.aliases.get(node.id, node.id))
        return ".".join(reversed(parts))

    def _module_rooted(self, node):
        while isinstance(node, ast.Attribute):
            node = node.value
        return isinstance(node, ast.Name) and node.id in self.aliases

    def _value(self, node, depth=0):
        """The constant string this expression evaluates to, or None."""
        if depth > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            out = []
            for part in node.values:
                if isinstance(part, ast.FormattedValue):
                    if part.format_spec is not None or part.conversion not in (-1, 115):
                        return None
                    part = part.value
                value = self._value(part, depth + 1)
                if value is None:
                    return None
                out.append(value)
            return "".join(out)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            left = self._value(node.left, depth + 1)
            right = self._value(node.right, depth + 1)
            if left is None or right is None:
                return None
            if isinstance(node.op, ast.Add):
                return left + right
            return _join(left, right)
        if isinstance(node, ast.Name):
            values = self.bindings.get(node.id)
            if not values or len(values) != 1:
                return None
            return self._value(values[0], depth + 1)
        if isinstance(node, ast.Call):
            return self._call_value(node, depth)
        return None

    def _call_value(self, node, depth):
        func = node.func
        name = self._dotted(func)
        if name in T.HOME_CALLS:
            return "~"
        if name in T.CWD_CALLS:
            return "."
        if node.keywords:
            return None
        if name in T.JOINING_CALLS:
            values = [self._value(arg, depth + 1) for arg in node.args]
            if not values or any(v is None for v in values):
                return None
            out = values[0]
            for value in values[1:]:
                out = _join(out, value)
            return out
        if name == "os.path.dirname" and len(node.args) == 1:
            value = self._value(node.args[0], depth + 1)
            return None if value is None else os.path.dirname(value)
        if isinstance(func, ast.Attribute) and not self._module_rooted(func):
            if func.attr in T.SAME_VALUE_METHODS and not node.args:
                return self._value(func.value, depth + 1)
            if func.attr == "joinpath" and node.args:
                out = self._value(func.value, depth + 1)
                for arg in node.args:
                    value = self._value(arg, depth + 1)
                    if out is None or value is None:
                        return None
                    out = _join(out, value)
                return out
        return None

    def _naming(self, node, depth=0):
        """Could this expression's value be the path, or a directory above it?"""
        if node is None or depth > 12:
            return False
        value = self._value(node)
        if value is not None:
            return self.names(value)
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Attribute):
            if self._dotted(node) in T.EXTERNAL_NAMES:
                return True
            return node.attr in ("parent", "parents") and self._naming(node.value, depth + 1)
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.BoolOp, ast.IfExp,
                             ast.List, ast.Tuple, ast.Set, ast.Starred,
                             ast.Subscript, ast.FormattedValue)):
            return any(self._naming(child, depth + 1)
                       for child in ast.iter_child_nodes(node)
                       if isinstance(child, ast.expr))
        if isinstance(node, ast.Call):
            name = self._dotted(node.func)
            if name in T.EXTERNAL_CALLS:
                return True
            if name in T.TRANSPARENT_CALLS:
                return any(self._naming(arg, depth + 1) for arg in _args(node))
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in T.TRANSPARENT_METHODS \
                    and not self._module_rooted(func):
                return self._naming(func.value, depth + 1) or any(
                    self._naming(arg, depth + 1) for arg in _args(node))
        return False

    # ── the walk ───────────────────────────────────────────────────────────

    def _check_node(self, node):
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr not in T.DUNDERS_ALLOWED:
                raise _Ambiguous()
            self._bare_reference(node, self._dotted(node))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            self._bare_reference(node, self.aliases.get(node.id))
        elif isinstance(node, ast.Call):
            self._check_call(node)

    def _bare_reference(self, node, full):
        """A judged module, or one of its functions, handed around as a value
        hides which function finally runs."""
        if full is None or id(node) in self.chained or id(node) in self.called:
            return
        if full in T.OS_VALUES or full.startswith("os.path.") or \
                full.startswith("os.O_") or full.startswith("os.environ"):
            return
        root = full.split(".")[0]
        if root in T.JUDGED_MODULES and full not in T.PATH_TYPES:
            raise _Ambiguous()

    def _check_call(self, node):
        func = node.func
        name = self._dotted(func)
        if name in T.AMBIGUOUS_CALLS or (name and name.startswith(T.AMBIGUOUS_PREFIXES)):
            raise _Ambiguous()
        if isinstance(func, ast.Attribute) and not self._module_rooted(func):
            if self._check_method(node, func):
                return
        elif self._check_function(node, name):
            return
        if isinstance(func, ast.Name) and func.id in self.local_functions:
            return
        if any(self._naming(arg) for arg in _args(node)):
            self.hit = True

    def _check_function(self, node, name):
        """A call of a module function or a builtin. True when settled here."""
        if name in T.CHDIR:
            self.moved = True
            return True
        if name in T.OPENERS:
            self._check_open(_arg(node, 0, "file"), _arg(node, 1, "mode"))
            return True
        if name == "os.open":
            self._check_os_open(node)
            return True
        if name in T.ONE_TARGET:
            self._write(_arg(node, 0, "path"))
            return True
        if name in T.BOTH_TARGETS:
            self._write(_arg(node, 0, "src"))
            self._write(_arg(node, 1, "dst"))
            return True
        if name in T.SECOND_TARGET:
            self._write(_arg(node, 1, "dst"))
            return True
        if name in T.PATH_TYPES or name in T.SAFE_CALLS or (
                name and name.startswith(T.SAFE_PREFIXES)):
            return True
        if name and name.startswith(("os.", "shutil.")) and _args(node):
            self._write(None)
            return True
        return False

    def _check_method(self, node, func):
        """A call on a value rather than on a module. True when settled here."""
        attr = func.attr
        receiver = func.value
        if attr in T.RECEIVER_WRITES:
            self._write(receiver)
            return True
        if attr == "rename":
            self._write(receiver)
            self._write(_arg(node, 0, "target"))
            return True
        if attr == "replace" and len(_args(node)) == 1:
            # `Path.replace(target)`; `str.replace` takes two.
            self._write(receiver)
            self._write(_args(node)[0])
            return True
        if attr == "replace" and not self.names_types:
            # `str.replace(old, new)` hands back a string and opens nothing,
            # whatever path its text spells. A program that asks for a `type` may
            # hold a class instead, and call `Path.replace` with two arguments.
            return True
        if attr == "link_to":
            self._write(_arg(node, 0, "target"))
            return True
        if attr == "open":
            self._check_open(receiver, _arg(node, 0, "mode"))
            return True
        if self._naming(receiver) and attr not in T.SAFE_METHODS:
            self.hit = True
            return True
        return attr in T.SAFE_METHODS

    def _check_open(self, target, mode):
        if mode is None:
            return
        value = self._value(mode)
        if value is not None and not any(c in value for c in "wax+"):
            return
        self._write(target)

    def _check_os_open(self, node):
        flags = _arg(node, 1, "flags")
        if isinstance(flags, ast.Constant) and flags.value == 0:
            return
        seen = set()
        for sub in ast.walk(flags) if flags is not None else ():
            if isinstance(sub, ast.Attribute):
                seen.add(sub.attr)
            elif isinstance(sub, ast.Constant):
                seen.add("?")
        if seen and seen <= T.OS_READ_FLAGS:
            return
        self._write(_arg(node, 0, "path"))

    def _write(self, target):
        self.write_calls += 1
        if target is None:
            self.hit = True
            return
        value = self._value(target)
        # A target that is not a constant may be anything, so it is the path.
        if value is None or self.names(value):
            self.hit = True


def _ambiguous_module(name):
    return any(name == ambiguous or name.startswith(ambiguous + ".")
               for ambiguous in T.AMBIGUOUS_MODULES)


def _join(left, right):
    return right if right.startswith("/") else left.rstrip("/") + "/" + right


def _args(node):
    out = list(node.args)
    out.extend(kw.value for kw in node.keywords)
    return out


_UNKNOWN = ast.Name(id="\0unknown", ctx=ast.Load())


def _arg(node, index, keyword):
    for kw in node.keywords:
        if kw.arg == keyword:
            return kw.value
    starred = [isinstance(a, ast.Starred) for a in node.args]
    if len(node.args) > index and not any(starred[:index + 1]):
        return node.args[index]
    if any(starred) or any(kw.arg is None for kw in node.keywords):
        # `open(*args)` / `open(**kw)`: the argument is there, its value unknown.
        return _UNKNOWN
    return None


def _bindings_of(node):
    """(name, value expression) for each simple binding this node makes."""
    if isinstance(node, ast.Assign):
        for target in node.targets:
            for name in _target_names(target):
                yield name, node.value
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
        for name in _target_names(node.target):
            yield name, node.value
    elif isinstance(node, ast.NamedExpr):
        for name in _target_names(node.target):
            yield name, node.value
    elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
        for name in _target_names(node.target):
            yield name, node.iter
    elif isinstance(node, ast.withitem) and node.optional_vars is not None:
        for name in _target_names(node.optional_vars):
            yield name, node.context_expr


def _target_names(target):
    if isinstance(target, ast.Name):
        yield target.id
    elif isinstance(target, (ast.Tuple, ast.List)):
        for element in target.elts:
            for name in _target_names(element):
                yield name
    elif isinstance(target, ast.Starred):
        for name in _target_names(target.value):
            yield name
