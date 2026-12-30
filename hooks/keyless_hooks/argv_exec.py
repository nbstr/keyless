"""An interpreter one-liner that runs its OWN arguments as a command.

`perl -e 'alarm 90; exec @ARGV' <cmd>` is how a machine with no `timeout` binary
spells one, and `python3 -c 'os.execvp(sys.argv[1], sys.argv[1:])' <cmd>` is the
same act. The words after the script are a command line exactly as they are after
`timeout 90`. Whether a script does this is a property of its text and not of its
head, so the head walk's wrapper table cannot say it, and this module can.

Only the idiom counts: a process call whose FIRST argument is the script's argv.
`subprocess.run(["wc", "-l", sys.argv[1]])` runs `wc`, and its trailing words
are data.

A script may take arguments of its own first — `alarm shift; exec @ARGV`,
`sys.argv[2:]` — and then the command starts that many words later. Every start
up to that one is reported: a wrong extra candidate costs a refusal on a
spelling nobody types, and a missing one is a bypass.

# debt: a pattern over the script text, for a script on the command line. Not
#       seen: a script fed through a here-document or read from a file (`python3
#       run.py <cmd>`), an argv walked in a loop or copied through more than one
#       name, and a program that joins its argv with anything before running it
#       but a space.
#       Upgrade trigger: a replayed session or an adversarial row reaches a
#       print verb through one of those.
"""

import re

from .languages import FOREIGN

__all__ = ["command_starts"]

# Short options whose value is attached or next and is not code, so their last
# letter says nothing: `-Mre`, `-Ilib/e`, `-ropen3e`, `-Wignore`.
_VALUED = {"perl": "MmIxCF", "ruby": "rICEFKW", "python": "WXm", "python2": "WXm",
           "python3": "WXm", "node": "r", "php": "dcfz"}
_LONG_CODE = ("--eval", "--print")

_JS_SPAWN = r"(?<![\w$])(?:spawn(?:Sync)?|exec(?:File)?(?:Sync)?|Command)\s*\(\s*"
_ARGV_N = r"ARGV\s*(?:\[\s*(\d+))?"

# These patterns run over text a call chose, inside a hook that lets the call
# through when it times out, so none may cost more than its input's length. Two
# rules keep them so: `_tidy` leaves no run of spaces for adjacent `\s*` to share
# out, and every gap that is not a space is `_GAP` characters at most.
_GAP = "{0,200}"
_SPACES = re.compile(r"\s+")

# Per language: the rewrites that give every spelling of the argv one name, then
# the process call whose first argument is it. The call's groups are indexes to
# add up; `skips` counts the arguments a script removes before the call.
_SKIPS = {
    "perl": re.compile(r"(?<![\w$@%&>{-])shift\b(?!\s*\(?\s*@(?!ARGV))"),
    "ruby": re.compile(r"\bARGV\s*\.\s*shift\b"),
    "js": re.compile(r"\bprocess\s*\.\s*argv\s*\.\s*shift\b"),
    "python": re.compile(r"\bargv\s*\.\s*pop\s*\(\s*[01]\s*\)|\bdel\s+(?:sys\.)?argv\b"),
    "php": re.compile(r"\barray_shift\s*\(\s*\$argv\b"),
}
_CALLS = {
    "perl": re.compile(
        r"(?<![\w$@%&>-])(?:exec|system)\b\s*\(?\s*(?:\{[^{}]" + _GAP + r"\}\s*)?"
        r"(?:\"|join\b[^,;]" + _GAP + r",\s*)?(?:@ARGV\b\s*(?:\[\s*(\d+)\s*\.\.)?|\$ARGV\s*\[\s*(\d+))"
        r"|(?<![\w$@%&>-])open\b[^;|]" + _GAP + r"\|[^;@]" + _GAP + r",\s*@ARGV\b()()"),
    "ruby": re.compile(
        r"(?<![\w$@:])(?:exec|system|spawn|popen\w*|capture\w*)\b\s*\(?\s*\[?\s*\*?" + _ARGV_N),
    "js": re.compile(
        _JS_SPAWN + r"(?:\[\s*)?(?:\.\.\.)?ARGV(?:\s*\[\s*(\d+)|\s*\.\s*slice\s*\(\s*(\d+))?"),
    "python": re.compile(
        r"(?<!\w)(?:exec[lv]p?e?|spawn[lv]p?e?|spawn|posix_spawnp?|run|call|check_call|"
        r"check_output|Popen|system|popen|getoutput|getstatusoutput|"
        r"create_subprocess_(?:exec|shell))\s*\(\s*(?:os\s*\.\s*P_\w+\s*,\s*)?"
        r"(?:args\s*=\s*)?(?:\*|list\s*\(\s*|(?:['\"] ['\"]|shlex)\s*\.\s*join\s*\(\s*)?"
        + _ARGV_N + r"\s*:?\s*\]?\s*(?:\[\s*(\d+))?"),
    "php": re.compile(
        r"(?<![\w$>:])(?:exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*"
        r"(?:(?:implode|join)\s*\([^,()]" + _GAP + r",\s*)?(?:array_slice\s*\(\s*\$argv\s*,\s*(\d+)"
        r"|\$argv\s*\[\s*(\d+))"),
}
# What the first argument is called: `argv[0]` names the script in Python, Node
# and PHP, and is the first argument in Perl and Ruby.
_FIRST = {"python": 1, "js": 1, "php": 1, "perl": 0, "ruby": 0}
_LANGUAGE = {"python": "python", "python2": "python", "python3": "python", "perl": "perl",
             "ruby": "ruby", "node": "js", "bun": "js", "php": "php"}

# `my ($t, @cmd) = @ARGV`, `t, *cmd = ARGV`, `cmd = sys.argv[1:]`, `[, c, ...a] =
# process.argv`: other names for the argv or for one word of it.
_ALIASED = re.compile(r"(?<![=!<>])=\s*@?ARGV\b"
                      r"(?:\s*\.\s*slice\s*\(\s*(\d+)|\s*\[\s*(\d+))?")
_TARGETS = 200

# A script that skips more of its arguments than this is not one this idiom has.
_MAX_SKIP = 8


def command_starts(head, words):
    """Indexes into `words` where a command the script runs may start.

    `words` are the statement's words after `head`, raw. [] for a statement that
    does not run its own arguments, which is nearly every one.
    """
    language = _LANGUAGE.get(head)
    if language is None:
        return []
    code, first = _script(head, words)
    if not code or first >= len(words):
        return []
    skipped = _skipped(language, code)
    if skipped is None:
        return []
    return [k for k in range(first, min(first + skipped, first + _MAX_SKIP) + 1)
            if k < len(words)]


def _script(head, words):
    """(the inline code, the index of the first word after it)."""
    letters = FOREIGN[head]
    code = []
    first = 0
    i = 0
    while i < len(words):
        tok = words[i]
        i += 1
        if tok == "--" and code:
            return "\n".join(code), i
        if tok in _LONG_CODE or _is_code_flag(head, tok, letters):
            if i < len(words):
                code.append(_plain(words[i]))
                i += 1
                first = i
            continue
        attached = _attached(tok, letters)
        if attached:
            code.append(_plain(attached))
            first = i
            continue
        if code and not tok.startswith("-"):
            break
    return "\n".join(code), first


def _is_code_flag(head, tok, letters):
    return len(tok) > 1 and tok[0] == "-" and tok[1] != "-" and tok[-1] in letters \
        and tok[1] not in _VALUED.get(head, "") and tok[1:].isalnum()


def _attached(tok, letters):
    """The code in `-e'…'`, or ""."""
    m = re.match(r"-\w*([A-Za-z])(?=['\"])", tok)
    return tok[m.end():] if m and m.group(1) in letters else ""


def _plain(tok):
    """The script as the interpreter gets it, near enough to search: the outer
    quotes and the backslashes a double-quoted word needs are gone."""
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        tok = tok[1:-1]
    return tok.replace("\\", "")


def _skipped(language, code):
    """How many arguments the script takes before the command, or None when it
    does not run its arguments."""
    if "ARGV" not in code and "argv" not in code:
        return None
    code = _tidy(code)
    skips = len(_SKIPS[language].findall(code))
    if language == "python":
        code = re.sub(r"\b(?:sys\s*\.\s*)?argv\b", "ARGV", code)
    elif language == "js":
        code = re.sub(r"\bprocess\s*\.\s*argv\b", "ARGV", code)
    calls = _CALLS[language]
    found = _indexes(calls, code)
    for name, at in _aliases(code):
        named = re.sub(r"(?<![\w.])%s\b" % re.escape(name), "ARGV", code)
        found.extend(at + index for index in _indexes(calls, named))
    if not found:
        return None
    return max(max(found) - _FIRST[language], 0) + skips


def _tidy(code):
    """`code` with each run of white space made one character, a newline when the
    run holds one: it still ends a statement."""
    return _SPACES.sub(lambda m: "\n" if "\n" in m.group(0) else " ", code)


def _aliases(code):
    """[(name, the argv index it starts at)], the names a script binds."""
    out = []
    for m in _ALIASED.finditer(code):
        targets = re.split(r"[;{}\n]", code[max(0, m.start() - _TARGETS):m.start()])[-1]
        start = int(m.group(1) or m.group(2) or 0)
        for k, target in enumerate(targets.strip().rstrip(")]").split(",")):
            name = re.search(r"([A-Za-z_]\w*)\s*\Z", target)
            if name:
                out.append((name.group(1), start + k))
    return out[:_MAX_SKIP]


def _indexes(rx, code):
    """The argv index each process call of `code` starts at."""
    return [sum(int(g) for g in m.groups() if g) for m in rx.finditer(code)]
