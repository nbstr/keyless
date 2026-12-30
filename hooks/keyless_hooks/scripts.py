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
resolve against, because `cd /tmp && bash x.sh` runs `/tmp/x.sh`.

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
without `-i`, the source of a `cp`, `git diff`. A writer nobody listed fails
toward refusing.

A script that does not exist and that nothing in the call writes is silence: the
shell cannot run it either (`scriptpaths.py`).
"""

import os
import re

from .languages import FOREIGN
from .manifests import NPM_HEADS, make_lines, npm_lines
from .scriptpaths import (MAX_SCRIPT_BYTES, MAX_TOTAL_BYTES, executable, home,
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

    __slots__ = ("unread", "bytes", "seen", "overrun")

    def __init__(self):
        self.seen = set()    # paths already read: a file sourced four times is one text
        self.unread = []     # (path, "written"): the call writes it and runs it
        self.bytes = 0
        self.overrun = False  # the scan stopped before it had read every text

    def refuse(self, path, reason):
        if all(p != path for p, _r in self.unread):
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


def _cd(stmt, cwd):
    """The working directory after a `cd` / `pushd`, or None if it cannot be named."""
    args = _positionals(stmt)
    if not args:
        return home()
    if args[0] == "-":
        return None
    target = resolve(args[0], cwd)
    return target if target and os.path.isdir(target) else None


def _piped_from_cat(text, view, spans, idx):
    """The files `cat F… |` pipes into the statement at `idx`, or []."""
    k = statements_before(spans)[idx]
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


def _operands(text, view, spans, idx, stmt, head):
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
        return [(w, False) for w in _piped_from_cat(text, view, spans, idx)]
    if head in ("source", "."):
        args = _positionals(stmt)
        return [(args[0], False)] if args else []
    raw = _raw_head(stmt)
    return [(raw, True)] if "/" in raw else []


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


class _Writers(object):
    """Which statements of one text may write which path.

    Asked once per script the text runs, so the statements are read once and
    looked up by path. Comparing every statement with every run is quadratic, and
    a call running several hundred scripts outlasted the hook's timeout.
    """

    __slots__ = ("text", "spans", "stmts", "naming", "judged", "found")

    def __init__(self, text, spans, stmts):
        self.text = text
        self.spans = spans
        self.stmts = stmts
        self.naming = None
        self.judged = None
        self.found = {}

    def write(self, run_idx, path):
        """True when a statement other than the one at `run_idx` may write `path`."""
        if path not in self.found:
            self.found[path] = self._writing(path)
        run_start, run_end = self.spans[run_idx]
        # Not the run itself, nor another reading of the same words: `perl -e
        # 'exec @ARGV' bash x.sh` is also the statement `bash x.sh`.
        return any(a >= run_end or run_start >= b for a, b in self.found[path])

    def _writing(self, path):
        """The spans of the statements that may write `path`."""
        if self.naming is None:
            self.naming = self._names()
        out = []
        for k, tok, start in self.naming.get(path, ()):
            if start is not None:
                if self.judged is None:
                    self.judged = statements_of(self.text, self.text)
                if not self.judged[k].writes(tok, start, path, self.stmts[k][2],
                                             lambda p: p == path):
                    continue
            out.append(self.spans[k])
        return out

    def _names(self):
        """{path: [(statement, word, its offset, or None for a redirect target)]}
        for every word that could be a write of the path it names."""
        out = {}
        starts = {}
        for a, b in self.spans:
            starts[b] = max(a, starts.get(b, a))
        for k, (stmt, head, at) in enumerate(self.stmts):
            own = resolve(_raw_head(stmt), at)
            # An interpreter that runs its own argv names what that command names,
            # and the command is judged as the statement it also is.
            reads = head in _NON_WRITERS or (
                head in FOREIGN and starts[self.spans[k][1]] > self.spans[k][0])
            spans = words(stmt)
            for j, (a, b) in enumerate(spans):
                tok = stmt[a:b]
                m = _WRITE_REDIRECT.match(tok)
                if m:
                    target = m.group(1) or (stmt[spans[j + 1][0]:spans[j + 1][1]]
                                            if j + 1 < len(spans) else "")
                    entry = (k, tok, None)
                elif reads:
                    continue
                else:
                    target, entry = tok, (k, tok, a)
                path = resolve(target, at) if target else None
                # Running the same file again is a run, not a write.
                if path and path != own:
                    out.setdefault(path, []).append(entry)
        return out


def scripts_in(text, cwd, reading, outer=True, origin=None):
    """[(text, origin, cwd)] for every file `text` hands the shell to run.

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
    # (statement, head, the cwd it runs in), with `cd` followed — computed whole
    # first, because a write AFTER the run in the text can still be a write
    # BEFORE it in time (`bash x.sh & cat > x.sh <<EOF …`).
    stmts = []
    for start, end in spans:
        stmt = text[start:end]
        head = head_of(stmt)
        stmts.append((stmt, head, cwd))
        if head in ("cd", "pushd"):
            cwd = _cd(stmt, cwd)
    writers = _Writers(text, spans, stmts)
    for idx, (stmt, head, cwd) in enumerate(stmts):
        if not head or head in ("cd", "pushd"):
            continue
        if head == "make":
            out.extend(make_lines(stmt, cwd))
            continue
        if head in NPM_HEADS:
            out.extend(npm_lines(stmt, head, cwd))
            continue
        for word, by_path in _operands(text, view, spans, idx, stmt, head):
            path = resolve(word, cwd)
            if not path:
                continue
            if outer and writers.write(idx, path):
                reading.refuse(path, "written")
                continue
            body = _admit(path, reading, by_path)
            if body is not None and body.strip():
                out.append((body, path, cwd))
    return out
