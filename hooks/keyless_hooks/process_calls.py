"""The commands a program in a language of its own hands to a process API.

`python3 -c "import os; os.system('<cmd>')"` runs `<cmd>` as surely as `sh -c
'<cmd>'` does. Python and JavaScript are not shell, and reading their code as
shell refuses Python's `pass` statement (`languages.py`), so the code is never
read as command lines. What is read is one position: the argument of a call that
starts a process — `os.system`, `subprocess.*`, `child_process.*`, Perl's and
Ruby's `system`, `exec` and `qx`, PHP's `shell_exec`, AppleScript's `do shell
script`. A string anywhere else is text: `print("pass rate")` names nothing that
runs, and neither does a call spelled inside a string or a comment.

Two shapes of argument are one command each:

    a string       `os.system("op read x")`: the command line itself
    a list         `run(["op", "read", x])`, `execFileSync("op", ["read", x])`,
                   `system("op", "read", x)`: the words, joined as a shell
                   would spell them

A word that is not a literal is written `_`: `["op", "read", ref]` is `op read
_`, which says which verb runs. A name the same program binds to a literal is
followed one step, `cmd = "…"; os.system(cmd)`.

# debt: a token scan and not a parser. Not seen: a command held in an attribute,
#       a dict or a function's return value, or reached through an index
#       (`cmd[0]`); one run through a third-party wrapper (`sh`, `execa`, `zx`)
#       or `util.promisify(exec)`; a program that runs from a FILE (`python3
#       x.py`), which no gate reads; and a call after a quote this scan pairs
#       wrongly, such as one inside a JavaScript or Perl regex literal.
#       Upgrade trigger: a replayed session or an adversarial row reaches a
#       print verb through one of those.
"""

import re

from .call_arguments import Program

__all__ = ["may_start_a_process", "shell_commands"]

# A cheap test in front of the scan: a program with none of these starts no
# process this module names, and most programs have none.
_HINT = re.compile(r"system|exec|[pP]open|subprocess|check_|get(?:status)?output|spawn|"
                   r"capture|passthru|qx|%x|readpipe|\bopen|Deno\.|Bun\.|\$`|do\s+shell")

# The calls that start a process, per language, searched on a view with strings
# and comments blanked. A name other code uses for something else — `run`,
# `call`, a regex's or a database's `exec` — counts only on its own module.
_CALLS = {
    "python": re.compile(
        r"(?<!\w)(?:system|popen|Popen|check_output|check_call|getoutput|getstatusoutput|"
        r"exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|create_subprocess_(?:shell|exec)|"
        r"(?:subprocess|pty)\s*\.\s*(?:run|call|spawn))\s*(?=\()"),
    "js": re.compile(
        r"(?<![\w$])(?:execSync|execFileSync|execFile|spawnSync|spawn|(?<!\.)exec)\s*(?=\()"),
    "perl": re.compile(
        r"(?<![\w$@%&>{:-])(?:system|exec|readpipe|open[23]?)\b(?!\s*(?:=>|\}))"),
    "ruby": re.compile(
        r"(?<![\w$@:.])(?:(?:Kernel|Process|IO|PTY|Open3)\s*\.\s*)?"
        r"(?:system|exec|spawn|popen[23]?e?|capture[23]e?)\b(?![?!:]|\s*=)"),
    "php": re.compile(
        r"(?<![\w$>:])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*(?=\()"),
    "opaque": re.compile(r"\bdo\s+shell\s+script\b"),
}

# `child_process` names above are ordinary words in a program that never loads
# the module. Deno's and Bun's own need no import.
_JS_RUNTIME = re.compile(r"\b(?:Deno\s*\.\s*(?:Command|run)|Bun\s*\.\s*spawn(?:Sync)?)\s*(?=\()")

# The other names a module or its functions go by: `import subprocess as sp`,
# `from subprocess import run as r`, `cp = require('child_process')`.
_PY_MODULE = re.compile(r"\bsubprocess\s+as\s+(\w+)")
_PY_NAMES = re.compile(r"\bfrom\s+subprocess\s+import\s+\(?([\w\s,]+)")
_JS_MODULE = re.compile(
    r"(?<!\w)(\w+)\s*=\s*(?:await\s+)?(?:require|import)\s*\(\s*['\"](?:node:)?child_process['\"]"
    r"|\bimport\s+(?:\*\s*as\s+)?(\w+)\s+from\s+['\"](?:node:)?child_process['\"]")
_JS_INLINE = re.compile(r"child_process(?:['\"]\s*\)+)?\s*\.\s*exec\s*(?=\()")

# A command in quoting of its own: `qx{…}`, `%x(…)`, Bun's `` $`…` ``. Perl's,
# Ruby's and PHP's bare backticks are read by `executed.py`.
_QUOTED_COMMAND = {
    "perl": re.compile(r"(?<![\w$@%&>{-])qx\s*([^\w\s,;=)}])"),
    "ruby": re.compile(r"%x([^\w\s])"),
    "js": re.compile(r"(?<![\w$])\$(`)"),
}
_CLOSER = {"{": "}", "(": ")", "[": "]", "<": ">"}

# Python's `exec*` and `spawn*` take the program AND its argv, whose first word
# repeats the program's name.
_REPEATS_ARGV0 = re.compile(r"(?:(?:exec|spawn)[lv]p?e?|posix_spawnp?)\Z")

_PLAIN = re.compile(r"[A-Za-z0-9_@%+=:,./-]+\Z")


def may_start_a_process(text):
    """False when no program inside `text` can hold a call this module reads."""
    return bool(_HINT.search(text))


def shell_commands(language, code):
    """Every command line `code` hands a process API."""
    if not code or not Program.reads(language) or not may_start_a_process(code):
        return []
    program = Program(language, code)
    out = []
    for at, name in _calls(program):
        out.extend(_commands(program, at, name))
    quoted = _QUOTED_COMMAND.get(language)
    for m in quoted.finditer(code) if quoted else ():
        if not program.is_text(m.start()):
            close = code.find(_CLOSER.get(m.group(1), m.group(1)), m.end())
            out.append(code[m.end():close if close >= 0 else len(code)])
    return [command for command in out if command.strip()]


def _calls(program):
    """(offset after the name, bare name) of every process call, in order."""
    view, code = program.view, program.code
    patterns = [_CALLS[program.language]]
    found = {}
    if program.language == "python":
        found = _named(view, *_python_names(view))
    elif program.language == "js":
        if "child_process" in code:
            modules = {m.group(1) or m.group(2) for m in _JS_MODULE.finditer(code)}
            found = _named(view, (), modules)
            found.update((m.end(), "exec") for m in _JS_INLINE.finditer(code)
                         if view[m.end()] == "(")
        else:
            patterns = []
        patterns.append(_JS_RUNTIME)
    found.update((m.end(), m.group(0)) for rx in patterns for m in rx.finditer(view))
    return [(at, name.rsplit(".", 1)[-1].strip()) for at, name in sorted(found.items())]


def _python_names(view):
    """(names of `run` and its siblings, names of the module)."""
    names = set()
    for m in _PY_NAMES.finditer(view):
        for item in m.group(1).split(","):
            words = item.split()
            if len(words) >= 3 and words[1] == "as":
                names.add(words[2])
            elif words and words[0] in ("run", "call"):
                names.add(words[0])
    return names, {m.group(1) for m in _PY_MODULE.finditer(view)}


_CALLED = re.compile(r"(?<![\w$.])(\w+)(?:\s*\.\s*(run|call|exec))?\s*(?=\()")


def _named(view, names, modules):
    """{offset after the name: name} for each call of one of `names`, or of
    `run`, `call` or `exec` on one of `modules`. The names are looked up and not
    spelled into a pattern, which would try each of them at every word."""
    if not names and not modules:
        return {}
    return {m.end(): m.group(0) for m in _CALLED.finditer(view)
            if m.group(1) in (modules if m.group(2) else names)}


def _commands(program, at, name):
    parts = program.call(at)
    if parts and parts[0][1]:
        parts = program.bound(parts[0][1]) + parts[1:]
    if program.language == "perl" and name.startswith("open"):
        return _perl_open(name, [part for part in parts if part[0]])
    if program.language == "python" and _REPEATS_ARGV0.match(name):
        while parts and not parts[0][0]:
            # `os.spawnvp(os.P_WAIT, "op", […])` leads with its mode.
            parts = parts[1:]
        parts = parts[:1] + parts[2:]
    return _spell(parts)


def _perl_open(name, parts):
    """Perl's `open` runs a command only where its mode holds a pipe; `open2`
    and `open3` run one after their handles."""
    if name != "open":
        return _spell(parts)
    if not parts or "|" not in parts[0][0]:
        return []
    command = parts[0][0].strip().strip("|-").strip()
    return _spell(([(command, None)] if command else []) + parts[1:])


def _spell(parts):
    """The command lines a call's arguments run: the first one as written, and
    all of them as the words of one command."""
    if not parts or not parts[0][0]:
        return []
    first = parts[0][0]
    if len(parts) == 1 or len(first.split()) > 1:
        return [first]
    return [first, " ".join(_quote(text) for text, _name in parts)]


def _quote(word):
    if not word:
        return "_"
    return word if _PLAIN.match(word) else "'" + word.replace("'", "'\\''") + "'"
