"""Which FILES a command line runs as shell, read so their statements can be scanned.

`executed.command_texts` answers which texts inside a tool call are command lines:
substitutions, interpreter payloads, here-document bodies fed to a shell. Every
one of those is IN the tool call. A script file is not — `bash deploy.sh` carries
the word `deploy.sh`, and the shell then reads and runs whatever that file says.
A gate that scans only the tool call is walked past by writing the act into a
file first, and on 2026-12-04 a session did exactly that with a vendor runner:
the call `bash /tmp/x.sh` was clean and the runner inside it executed.

So this module names the statements that hand the shell a FILE to run, resolves
the file against the call's working directory, and returns its text for the same
scan the tool call gets:

    bash|sh|zsh|dash|ksh|fish … FILE      the interpreter's script operand
    ./FILE, dir/FILE, /abs/FILE           a path run directly — a shell script
                                          by its `#!` line, or a text file with
                                          none, which the shell runs as `sh`
    source FILE, . FILE                   read into the running shell
    bash < FILE, cat FILE | bash          the script arrives on stdin
    make, npm|pnpm|yarn|bun run           `manifests.py`

`cd`/`pushd` to a literal directory moves the base that later relative paths
resolve against, because `cd /tmp && bash x.sh` runs `/tmp/x.sh`. After `cd X;` the
shell may still stand where it was, so the script is read beside both (`cwdwalk`).

The text returned is the file's text with its COMMENTS blanked. A comment that
quotes an act — `# never \\`<runner> -- env\\` here` — is prose about the act,
and without the blanking its backticks read as a command substitution and its
`;` starts a statement. Strings need no such step: the statement scan already
reads a quoted word as an argument, never as a command.

A file the tool call WRITES and also runs — `cat > x.sh <<'EOF' … EOF; bash
x.sh` — is recorded in `Reading.unread`, and KL-RUNNER refuses on it. The hook
runs before the call, so it would read the file as it was (or find nothing)
while the shell runs what the call is about to put there. Writing in one call
and running in the next costs one turn, and the file is then read like any
other. Only the call's OWN statements count as writes: a script read out of a
file was read whole, and its own writes are its business.

A file over the size bound is not read and not refused; `scriptpaths.py` carries
that debt and the measurement that decided it.

KL-VAULT and KL-RUNNER read every statement of these files. KL-FILE, KL-ENV and
KL-SWITCH read them through `filetexts.py`, which says which statements count.

debt: a function the read scripts DEFINE and never call is scanned as if run —
      the pack's rule for an inline `f() { … }` — so a library defining an
      unused runner function refuses every script that sources it.
      Upgrade trigger: a replayed session refused on an uncalled function.

"Writes" is decided with the allowlist on the CLOSED side: a redirect onto the
path always counts, and so does any other statement naming the path unless it is
known to leave the content alone. Its head is one of `_NON_WRITERS`, a small
closed set of programs that only read, list or change modes; or
`statement_writes` reads the operator that would write and finds none — `sed`
without `-i`, `git diff`. A writer nobody listed fails toward refusing. A copy, an
output option inside a longer word and a compiler are read by `output_names`.

A script that does not exist and that nothing in the call writes is silence: the
shell cannot run it either (`scriptpaths.py`).
"""

import os
import re
from bisect import bisect_left

from .cwdwalk import MOVERS, Walk
from .genuine_heads import Heads
from .languages import FOREIGN
from .manifests import NPM_HEADS, make_lines, npm_lines
from .output_names import (COPIERS, attached_outputs, compiled_outputs, copies,
                           is_binary)
from .scriptpaths import (MAX_SCRIPT_BYTES, MAX_TOTAL_BYTES, executable,
                          read, regular, resolve, size)
from .shellview import (_walk_head, head_of, heredocs, rest_after_head,
                        statement_spans, statements_before, stripped, unquote, words)

from .statement_writes import statements_of

__all__ = ["SHELLS", "Reading", "scripts_in", "blank_comments"]

# Interpreters whose script operand is a SHELL script. A language of its own —
# `python3 x.py` — is out: its statements are not shell, and reading them as
# shell is what `languages.py` exists to stop.
SHELLS = frozenset(["bash", "sh", "zsh", "dash", "ksh", "mksh", "yash", "fish",
                    "csh", "tcsh", "rbash"])

# debt: `vaultscan` follows scripts `_SCRIPT_DEPTH` levels deep, so a runner four
#       scripts down is not read. How MANY one call reads is bounded by their
#       bytes alone, `MAX_TOTAL_BYTES`.
#       Upgrade trigger: an adversarial case or a replayed session reaches a
#       runner at depth four.

# Bytes read from a path-run file to decide whether it is a shell script.
_SNIFF = 4096

# `bash` / `zsh` long options that consume the next word.
_VALUED_LONG = frozenset(["--rcfile", "--init-file"])

_PAREN = re.compile(r"[()]")
_REDIRECT = re.compile(r"^\d*[<>]")
_WRITE_REDIRECT = re.compile(r"^(?:\d*|&)(?:>>|>\||>)(.*)$")

# Programs that never write a file named as their operand. CLOSED on purpose:
# a program missing from here that names a script path the call also runs reads
# as a write, which refuses — the safe direction. A redirect onto the path is a
# write whatever the head.
_NON_WRITERS = frozenset([
    "cat", "less", "more", "head", "tail", "wc", "ls", "stat", "file", "chmod",
    "chown", "chgrp", "test", "[", "[[", "grep", "egrep", "fgrep", "rg",
    "shellcheck", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "diff",
    "cmp", "bat", "echo", "printf", "realpath", "readlink", "dirname",
    "basename", "xxd", "od", "hexdump", "nl", "strings", "du", "source", ".",
    "cd", "pushd",
]) | SHELLS
_STDIN_REDIRECT = re.compile(r"^0?<(?![<&>(])(.*)$")


class Reading(object):
    """What one Bash call's script files hold, and what could not be read."""

    __slots__ = ("call", "unread", "refused", "bytes", "seen", "overrun")

    def __init__(self, call=""):
        self.call = call     # the whole text of the call
        self.refused = set()
        self.seen = set()    # paths already read: a file sourced four times is one text
        self.unread = []     # (path, "written"): the call writes it and runs it
        self.bytes = 0
        self.overrun = False  # the scan stopped before it had read every text

    def refuse(self, path, reason):
        if path not in self.refused:
            self.refused.add(path)
            self.unread.append((path, reason))


def blank_comments(text):
    """`text` with every shell comment blanked, length preserved.

    A `#` starts a comment only at the start of a word, outside quotes, and
    outside a here-document body — `$#`, `${#A}` and `a#b` are not comments, and
    a heredoc body is data whose own scanners decide what it is.
    """
    if not text or "#" not in text:
        return text or ""
    skip = set()
    for doc in heredocs(text):
        for a, b in doc.spans:
            skip.update(range(a, b))
    out = list(text)
    n = len(text)
    i = 0
    quote = ""
    while i < n:
        if i in skip:
            i += 1
            continue
        c = text[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            if c == quote[-1]:
                quote = ""
            i += 1
            continue
        if c == "$" and text.startswith("$'", i):
            # ANSI-C quoting, where the backslash above DOES escape.
            quote = "$'"
            i += 2
            continue
        if c in ("'", '"'):
            quote = c
            i += 1
            continue
        if c == "#" and (i == 0 or text[i - 1].isspace() or text[i - 1] in ";&|()"):
            end = text.find("\n", i)
            end = n if end < 0 else end
            for k in range(i, end):
                out[k] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _runs_as_shell(head_bytes):
    """Does a file run DIRECTLY by path execute as a shell script?

    By its `#!` line when it has one. With none, a text file is run by the shell
    as `sh` (ENOEXEC), and a binary — a NUL in its first bytes — is not a script.
    """
    if head_bytes.startswith(b"#!"):
        line = head_bytes[2:].split(b"\n", 1)[0].decode("utf-8", "replace").split()
        if not line:
            return False
        prog = line[0].rsplit("/", 1)[-1]
        if prog == "env":
            rest = [w for w in line[1:] if not w.startswith("-") and "=" not in w]
            prog = rest[0].rsplit("/", 1)[-1] if rest else ""
        return prog in SHELLS
    return b"\0" not in head_bytes


def _shell_operand(stmt):
    """(kind, word) for a shell statement — what it runs, and from where.

        ("file", W)    the script operand W
        ("stdin", "")  the script arrives on stdin: `-s`, or no operand at all
        ("inline", W)  `-c W`, with W an UNQUOTED word — `bash -c ./x.sh` runs
                       `./x.sh` as a command. A quoted `-c` string is already
                       scanned by `interpreter_payloads`, and returned as none.
        ("none", "")   `-n` parses and runs nothing
    """
    rest = rest_after_head(stmt)
    toks = [rest[a:b] for a, b in words(rest)]
    skip = False
    stdin = False
    i = 0
    while i < len(toks):
        tok = toks[i]
        i += 1
        if skip:
            skip = False
            continue
        if tok == "--":
            if i < len(toks) and not stdin:
                return "file", toks[i]
            return "stdin", ""
        if tok.startswith("--"):
            skip = tok in _VALUED_LONG
            continue
        if _REDIRECT.match(tok):
            if tok.strip("<>&|0123456789") == "":
                skip = True
            continue
        if len(tok) > 1 and tok[0] in "-+":
            letters = tok[1:]
            if "c" in letters:
                inline = toks[i] if i < len(toks) else ""
                if inline and inline[0] not in ("'", '"'):
                    return "inline", inline
                return "none", ""
            if tok[0] == "-" and "n" in letters:
                return "none", ""
            if "s" in letters:
                stdin = True
            skip = letters[-1:] in ("o", "O")
            continue
        return ("stdin", "") if stdin else ("file", tok)
    return "stdin", ""


def _stdin_file(stmt):
    """The FILE in a `< FILE` redirect on this statement, or None."""
    toks = [stmt[a:b] for a, b in words(stmt)]
    for k, tok in enumerate(toks):
        m = _STDIN_REDIRECT.match(tok)
        if not m:
            continue
        if m.group(1):
            return m.group(1)
        if k + 1 < len(toks):
            return toks[k + 1]
    return None


def _positionals(stmt):
    rest = rest_after_head(stmt)
    out = []
    skip = False
    for a, b in words(rest):
        tok = rest[a:b]
        if skip:
            skip = False
            continue
        if _REDIRECT.match(tok):
            skip = tok.strip("<>&|0123456789") == ""
            continue
        if tok.startswith("-"):
            continue
        out.append(tok)
    return out


def _raw_head(stmt):
    """The head word as WRITTEN, so a path run directly keeps its directory."""
    _name, end, _w = _walk_head(stmt)
    if end < 0:
        return ""
    for a, b in words(stmt):
        if b == end:
            return unquote(stmt[a:b])
    return ""


def _piped_from_cat(text, view, spans, before, idx):
    """The files `cat F… |` pipes into the statement at `idx`, or []."""
    k = before[idx]
    if k < 0:
        return []
    prev_start, prev_end = spans[k]
    between = view[prev_end:spans[k + 1][0]]
    if between.count("|") != 1 or "||" in between:
        return []
    prev = text[prev_start:prev_end]
    if head_of(prev) != "cat":
        return []
    return _positionals(prev)


def _admit(path, reading, by_path):
    """The script's text with comments blanked, or None.

    None for a file already read in this call, one the shell would not run, and
    one over the size bound. A file run BY PATH must carry the execute bit — the
    shell refuses it otherwise — which is also what keeps a quoted data path in
    a heredoc body (`"logs/audit.jsonl"`) from reading as a script.
    """
    if path in reading.seen or not regular(path):
        return None
    nbytes = size(path)
    if nbytes < 0:
        return None
    if by_path:
        if not executable(path):
            return None
        sniff = read(path, _SNIFF)
        if sniff is None or not _runs_as_shell(sniff):
            return None
    if nbytes > MAX_SCRIPT_BYTES or reading.bytes + nbytes > MAX_TOTAL_BYTES:
        return None
    reading.seen.add(path)
    raw = read(path, MAX_SCRIPT_BYTES)
    if raw is None:
        return None
    reading.bytes += len(raw)
    return blank_comments(raw.decode("utf-8", "replace"))


def _operands(text, view, spans, before, idx, stmt, head, arguments):
    """[(word, run by path)] — the files this one statement hands the shell."""
    if head in SHELLS:
        kind, word = _shell_operand(stmt)
        if kind == "file":
            return [(word, False)]
        if kind == "inline":
            return [(word, True)]
        if kind != "stdin":
            return []
        redirected = _stdin_file(stmt)
        if redirected:
            return [(redirected, False)]
        return [(w, False) for w in _piped_from_cat(text, view, spans, before, idx)]
    if head in ("source", "."):
        args = _positionals(stmt)
        return [(args[0], False)] if args else []
    raw = _raw_head(stmt)
    return [(raw, True)] if "/" in raw and idx not in arguments else []


_EXPANDED = re.compile(r"\$(?:\{[!#]?)?([A-Za-z_]\w*)")
_ARRAY_NAME = re.compile(r"([A-Za-z_]\w*)\+?\Z")


def _arguments(text, view, spans, stmts, heads):
    """The indexes of the statements whose words are arguments and name no program:
    the elements of an array, `A=(a/b c/d)`, and the rest of a command whose argument
    was a substitution: `git diff $(git merge-base a b) origin/main` is cut at the
    `)`, and `origin/main` is an argument of `git` and no program. After an
    assignment, or where the substitution IS the command, `X=$(y) ./run.sh`, the
    word is the program.

    Both hold only where nothing runs the words: the command before the substitution
    is `inert`, and so is every statement that expands the array."""
    if ")" not in view:
        return frozenset()
    opened = {}
    waiting = []
    starts = [a for a, _b in spans]
    out = set()
    coming = 0
    run = None
    for m in _PAREN.finditer(view):
        while coming < len(starts) and starts[coming] <= m.start():
            # The innermost bracket around a statement is the one it belongs to.
            if waiting and view[waiting[-1] - 1:waiting[-1]] == "=":
                if run is None:
                    run = {name for stmt, _head, _ats in stmts
                           if "$" in stmt and not heads.inert(stmt)
                           for name in _EXPANDED.findall(stmt)}
                end = waiting[-1] - 1
                name = _ARRAY_NAME.search(view[max(0, end - 64):end])
                if name and name.group(1) not in run:
                    out.add(coming)
            coming += 1
        if m.group(0) == "(":
            waiting.append(m.start())
        elif waiting:
            opened[m.start()] = waiting.pop()
    for idx, start in enumerate(starts):
        end = start - 1
        while end >= 0 and view[end] in " \t":
            end -= 1
        at = opened.get(end, 0)
        if not at or view[at - 1] not in "$<>":
            continue
        outer = bisect_left(starts, at) - 1
        if outer < 0:
            continue
        before = text[starts[outer]:at - 1]
        if heads.inert(before) if before.strip() else outer in out:
            out.add(idx)
    return out


# The idioms a script uses to name its OWN directory. Inside a script read from
# a known path they are static, and leaving them unresolved made `cd "$(dirname
# "${BASH_SOURCE[0]}")/.."; source scripts/lib.sh` unreadable — so keyless's own
# `verify.sh` never saw the `pass()` its library defines, and read its calls as
# the `pass` vault verb.
_SCRIPT_DIR = re.compile(
    r'\$\(\s*dirname\s+(?:--\s+)?"?\$(?:0|\{0\}|\{BASH_SOURCE(?:\[0\])?\}|BASH_SOURCE)"?\s*\)'
    r'|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}')
_CD_PWD = re.compile(r'\$\(\s*cd\s+"?([^"$`()]+?)"?\s*(?:&&|;)\s*pwd(?:\s+-P)?\s*\)')


def _script_dir(text, origin):
    """`text` with its own-directory idioms replaced by the literal directory."""
    if not origin or "$" not in text:
        return text
    here = os.path.dirname(origin)
    text = _SCRIPT_DIR.sub(lambda _m: here, text)
    return _CD_PWD.sub(lambda m: m.group(1), text)


_JUDGED_FLOOR = 1 << 20


class _Writers(object):
    """Which statements of one text may write which path.

    Asked once per script the text runs, so the statements are read once and
    looked up by path. Comparing every statement with every run is quadratic, and
    a call running several hundred scripts outlasted the hook's timeout.
    """

    __slots__ = ("text", "spans", "stmts", "naming", "judged", "found", "native",
                 "heads", "anything", "left")

    def __init__(self, text, spans, stmts, heads):
        self.text = text
        self.spans = spans
        self.stmts = stmts
        self.naming = None
        self.judged = None
        self.found = {}
        self.native = set()
        self.heads = heads
        # Statements that may write any file, for all this can say.
        self.anything = []
        # Judging one word reads its whole statement, so a statement naming a script
        # a thousand times costs the square of its length. Past this many characters
        # a word is taken as written, which refuses.
        self.left = _JUDGED_FLOOR + 8 * len(text)

    def write(self, run_idx, path, by_path):
        """True when a statement other than the one at `run_idx` may write `path`. A
        program the call compiles is no script when it is run `by_path`, and is one
        to a shell that is handed it."""
        if path not in self.found:
            self.found[path] = self._writing(path)
        if path in self.native and not by_path:
            return True
        run_start, run_end = self.spans[run_idx]
        if self.anything:
            found = self.found[path] + self.anything
        else:
            found = self.found[path]
        # Not the run itself, nor another reading of the same words: `perl -e
        # 'exec @ARGV' bash x.sh` is also the statement `bash x.sh`.
        return any(a >= run_end or run_start >= b for a, b in found)

    def _writing(self, path):
        """The spans of the statements that may write `path`."""
        if self.naming is None:
            self.naming = self._names()
        out = []
        for k, tok, start in self.naming.get(path, ()):
            if start is not None and self.left > 0:
                self.left -= len(self.stmts[k][0]) * len(self.stmts[k][2])
                if self.judged is None:
                    self.judged = statements_of(self.text, self.text)
                if not any(self.judged[k].writes(tok, start, path, at, lambda p: p == path)
                           for at in self.stmts[k][2]):
                    continue
            out.append(self.spans[k])
        return out

    def _names(self):
        """{path: [(statement, word, its offset, or None for a redirect target)]}
        for every word that could be a write of the path it names."""
        out = {}
        copied = []
        binary = {}
        starts = {}
        for a, b in self.spans:
            starts[b] = max(a, starts.get(b, a))
        for k, (stmt, head, ats) in enumerate(self.stmts):
            raw = _raw_head(stmt)
            own = [resolve(raw, at) for at in ats]
            # An interpreter that runs its own argv names what that command names,
            # and the command is judged as the statement it also is.
            reads = head in _NON_WRITERS or (
                head in FOREIGN and starts[self.spans[k][1]] > self.spans[k][0])
            spans = words(stmt)
            compiled = compiled_outputs(stmt, self.heads.genuine(stmt)
                                        if "-o" in stmt else "")
            for j, (a, b) in enumerate(spans):
                tok = stmt[a:b]
                if tok in compiled:
                    name = tok[2:] if tok.startswith("-o") else tok
                    self.native.update(filter(None, (resolve(name, at) for at in ats)))
                    continue
                m = _WRITE_REDIRECT.match(tok)
                if m:
                    target = m.group(1) or (stmt[spans[j + 1][0]:spans[j + 1][1]]
                                            if j + 1 < len(spans) else "")
                    entry = (k, tok, None)
                elif reads or head in COPIERS:
                    # A copy writes its destination, which `copies` names; what it
                    # copies FROM is read, or gone.
                    continue
                else:
                    target, entry = tok, (k, tok, a)
                named = [(target, entry)]
                if not m:
                    named.extend((name, (k, tok, None)) for name in attached_outputs(tok))
                for name, entry in named:
                    for path in {resolve(name, at) for at in ats} if name else ():
                        # Running the same file again is a run, not a write.
                        if path and path not in own:
                            out.setdefault(path, []).append(entry)
            if head in COPIERS:
                for at in ats:
                    made = copies(stmt, head, at)
                    if made is None:
                        self.anything.append(self.spans[k])
                        break
                    copied.extend((k, resolve(source, at), path) for source, path in made)
        for k, source, made in copied:
            # A copy of a program that is not text makes no script, unless the call
            # writes the source as well.
            if source not in binary:
                binary[source] = source in self.native or is_binary(source)
            if made != source and (source in out or not binary[source]):
                out.setdefault(made, []).append((k, "", None))
        return out


def scripts_in(text, cwds, reading, outer=True, origin=None):
    """[(text, origin, cwd)] for every file `text` hands the shell to run, `cwds`
    the directories `text` runs in.

    One level only: the caller feeds each result back through its own scan and
    calls this again on it, which is where the depth bound is applied.

    `outer` is False for a text read out of a script file. The write-then-run
    refusal applies only to the tool call's OWN statements: a script that writes
    a file and later runs it is a script that was read whole before anything
    ran, and attributing its writes to the call refused a dispatcher that
    writes and then sources its own state file, on a call that wrote nothing.

    `origin` is the path the text was read from, which makes `$(dirname "$0")`
    and its siblings a literal directory.
    """
    out = []
    if not text or not text.strip():
        return out
    text = _script_dir(text, origin)
    view = stripped(text)
    spans = statement_spans(text)
    # (statement, head, the directories it may run in): a `cd` can fail, and the
    # shell then runs the script beside where it stood. Computed whole first,
    # because a write AFTER the run in the text can still be a write BEFORE it in
    # time (`bash x.sh & cat > x.sh <<EOF …`).
    stmts = []
    for (start, end), ats in zip(spans, Walk(text, cwds).cwds):
        stmt = text[start:end]
        stmts.append((stmt, head_of(stmt), ats))
    heads = Heads(reading.call, text, {head for _stmt, head, _ats in stmts})
    writers = _Writers(text, spans, stmts, heads)
    arguments = _arguments(text, view, spans, stmts, heads)
    before = statements_before(spans)
    for idx, (stmt, head, ats) in enumerate(stmts):
        if not head or head in MOVERS:
            continue
        operands = () if head == "make" or head in NPM_HEADS else \
            _operands(text, view, spans, before, idx, stmt, head, arguments)
        for at in ats:
            if head == "make":
                out.extend(make_lines(stmt, at))
            elif head in NPM_HEADS:
                out.extend(npm_lines(stmt, head, at))
            for word, by_path in operands:
                path = resolve(word, at)
                if not path:
                    continue
                if outer and writers.write(idx, path, by_path):
                    reading.refuse(path, "written")
                    continue
                body = _admit(path, reading, by_path)
                if body is not None and body.strip():
                    out.append((body, path, at))
    return out
