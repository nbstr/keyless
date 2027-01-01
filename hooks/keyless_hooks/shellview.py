"""Three views of a shell command, and the statement/head primitives.

Every trigger in this pack answers two questions that look like one: *is this an
act, or a mention of the act*, and *what exactly is it acting on*. Those need
different views of the same string.

    both-stripped   quoted spans and heredoc bodies blanked  -> detect the ACT
    raw             nothing blanked                          -> read the OPERANDS

Stripping replaces characters with spaces rather than deleting them, so every
offset in a stripped view indexes the same character in the raw string. That is
what lets a check match on one view and slice the other.

`bash -c "cat .env"` is the case that decides the design: on the both-stripped
view the statement head is `bash`, and the operand `.env` exists only in the raw
text. A check reading one view sees a harmless `bash` invocation; a check reading
the other sees `.env` with no idea what touches it. It takes both.
"""

import bisect
import re

from .arithmetic import arithmetic_end as _arithmetic_end
from .delegation import delegated_ranges, may_delegate, operands_for
from .dollar_quotes import quoted_text, shell_value
from .heredoc_lex import HEREDOC_OPEN, Heredoc, heredocs
from .languages import FOREIGN, runs_inline_code
from .wrappers import (AMBIGUOUS, FLAG, GRAMMAR, OPTIONAL, STRING, UNKNOWN, VALUE,
                       WRAPPERS)
from .parseonce import parse_once

__all__ = [
    "strip_quoted", "strip_heredocs", "heredocs", "Heredoc", "stripped",
    "statement_spans", "statements_before", "statements", "head_of", "head_or_wrapper", "words",
    "candidate_operands", "file_operands", "file_operands_spanned",
    "expand_local_assignments", "expansion",
    "interpreter_payloads", "interpreter_payloads_at", "code_words", "rest_after_head",
    "first_positional",
    "positional_span", "delegated_head", "delegated_heads", "delegated_spans",
    "head_readings",
    "option_values", "wrapper_command_strings", "Reading", "HEREDOC_OPEN",
    "flatten_substitutions", "substitution_payloads", "substitution_spans",
    "assignment_split", "is_wrapper", "unquote", "tokens",
]

# Shell keywords after which a COMMAND begins. Omitting these is the classic
# hole: `for f in *; do cat .env; done` puts the real verb after `do`.
#
# `in` is not one. In `for`, `select` and `case` it introduces WORDS — a list to
# iterate or a pattern to match — and no shell starts a command there. Cutting
# after it made the first list word a statement head, so `for w in pass fail; do
# echo $w; done` was refused as the vault read `pass fail`. The list stays inside
# the `for` statement, where its words are still operands: `for f in .env; do cat
# $f; done` is refused on `.env` exactly as before, now under the head `for`.
_KEYWORDS = frozenset(["do", "then", "else", "elif", "while", "until", "if"])

_ASSIGN_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIRECT_TOKEN = re.compile(r"^\d*(?:>>|>&|>\||&>>|&>|>|<<<|<<|<&|<)")

# A candidate operand: the character set a filesystem path can be spelled with,
# plus the substitution characters a path can arrive through, plus the glob
# metacharacters — without those, `cat .e*v` is extracted as `.e` and `v` and the
# glob is invisible before the matcher ever gets a chance to expand it.
# Deliberately one quantifier over one class: no adjacent quantifiers over
# overlapping sets, so there is no backtracking cliff on a long command.
_OPERAND = re.compile(r"[A-Za-z0-9_.~$@{}\[\]*?/+:=-]+")


@parse_once
def strip_quoted(cmd):
    """Blank quoted interiors AND backslash escapes, preserving length.

    Single quotes are literal in every shell. Double quotes still interpolate,
    but for ACT detection the distinction does not matter: text inside either is
    an argument, not a command position.

    A backslash escape is the same statement in one character. `\\;`, `\\(`,
    `\\|` and `\\&` are LITERALS the shell hands to the program as ordinary
    argument characters — that is the entire reason they are written with a
    backslash. Leaving the escaped character standing in a view whose only job is
    to say where a COMMAND begins has the escaping exactly backwards, and it made
    the separator scan cut a `find` expression at its own parentheses:

        find ~ -maxdepth 2 \\( -name ".netrc" -o -name ".pgpass" \\)

    cut after `\\(`, so the tail carried no command word, `.netrc` was read as the
    head, and a filesystem sweep was refused as a credential read. The same cut
    lands on `find . -name x -exec grep -l TOKEN {} \\;` and on every line
    continuation, where `ls -la \\<newline> .netrc` was refused for naming a file
    `ls` cannot print.

    Blanking BOTH characters is what keeps this from becoming a hole. `\\\\;` is
    an escaped backslash followed by a REAL separator: the pair is consumed as a
    unit, the `;` after it is never reached by the escape branch, and it still
    cuts. Genuine separators are untouched — they are the ones nothing escapes
    and no quote covers.
    """
    if not cmd:
        return ""
    out = list(cmd)
    i, n = 0, len(cmd)
    while i < n:
        c = cmd[i]
        if c == "\\":
            out[i] = " "
            if i + 1 < n:
                out[i + 1] = " "
            i += 2
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "'":
            # ANSI-C quoting, where a backslash DOES escape: `$'\''` is one quote
            # character and the string is closed. Read as '…', the `'` after the
            # backslash closed it early, the next `'` opened a string the shell
            # never sees, and the commands after it were blanked out of every
            # act-detecting view — `echo $'\''; <verb>; echo ''` ran unseen.
            j = i + 2
            while j < n and cmd[j] != "'":
                out[j] = " "
                if cmd[j] == "\\" and j + 1 < n:
                    out[j + 1] = " "
                    j += 1
                j += 1
            i = j + 1
            continue
        if c in ("'", '"'):
            quote = c
            j = i + 1
            while j < n:
                if cmd[j] == "\\" and quote == '"':
                    out[j] = " "
                    if j + 1 < n:
                        out[j + 1] = " "
                    j += 2
                    continue
                if cmd[j] == quote:
                    break
                out[j] = " "
                j += 1
            i = j + 1
            continue
        i += 1
    return "".join(out)


@parse_once
def strip_heredocs(cmd):
    """Blank here-document bodies, preserving length.

    A runbook, a README or a generated script written through a heredoc is text
    ABOUT commands. A check that reads the raw command fires on the prose inside
    the body instead of on the command that carries it; this is that class closed
    once, for every check, rather than per check.

    The blanking is about ACT detection — is this a command, or a mention of one.
    It is not a claim that a body holds nothing worth reading: a body redirected
    into a file IS that file's content, and `checks/heredoc_write` reads it
    through `heredocs()` above, which walks the same spans this function blanks.
    """
    if not cmd or "<<" not in cmd:
        return cmd or ""
    out = list(cmd)
    for doc in heredocs(cmd):
        for start, end in doc.spans:
            for k in range(start, end):
                out[k] = " "
    return "".join(out)


def stripped(cmd):
    """The both-stripped view: quotes blanked, heredoc bodies blanked."""
    return strip_quoted(strip_heredocs(cmd))


def _separator_positions(view):
    """Offsets where a shell would begin reading a new COMMAND, over a stripped view.

    Returns a sorted list of offsets. Offset 0 is included only for a non-empty
    string: an empty command has no command positions at all, which is different
    from having one at 0.
    """
    if not view.strip():
        return []
    pos = [0]
    n = len(view)
    # Arithmetic words are variables and operators, never commands: cut at the
    # `(` of `$((pass + 1))` and it became a statement headed `pass` — refused as
    # a vault read. A `$( … )` nested inside the arithmetic is NOT masked.
    masked = _arithmetic_mask(view)
    i = 0
    while i < n:
        c = view[i]
        if i in masked:
            i += 1
            continue
        # `{` opens a group only when a space follows, and `}` closes one only
        # when a space precedes. Without that test `cat ${F}` is cut into `cat $`
        # and `F}`, which destroys the operand this whole module exists to read.
        if c == "{" and not (i + 1 < n and view[i + 1].isspace()):
            i += 1
            continue
        if c == "}" and not (i > 0 and (view[i - 1].isspace() or view[i - 1] == ";")):
            i += 1
            continue
        if c == "|" and i > 0 and view[i - 1] == ">":
            # `>|` is one redirect, and what follows it is a file.
            i += 1
            continue
        if c in ";\n&|(){}":
            j = i + 1
            # Absorb a two-character operator so the position lands past it.
            if j < n and view[j] in "&|":
                j += 1
            pos.append(j)
            i = j
            continue
        i += 1
    # After a shell keyword, a command begins.
    for m in re.finditer(r"(?:^|[\s;&|(){}\n])(%s)(?=[\s\n])" % "|".join(_KEYWORDS), view):
        pos.append(m.end(1))
    return sorted(set(p for p in pos if p <= n))


def _past_negation(view, start, end):
    """The offset past a `!` that negates the command starting at `start`, or `start`
    when there is none. The caller asks again, so `! ! cmd` is `cmd`.

    `! cmd` runs `cmd` and turns its exit code round, so the statement is `cmd`, and
    every reader of its first word is right without knowing `!` exists. Only a `!`
    that is a word of its own where a statement begins is the negation: `!foo` is a
    history reference and `!(x)` a glob. `[[ a && ! -f F ]]` is cut at its `&&`, and
    its `!` negates a test; no command starts with a dash, which tells the two apart.
    """
    at = start + 1
    if view[start] != "!" or at < end and not view[at].isspace():
        return start
    while at < end and view[at].isspace():
        at += 1
    return start if at < end and view[at] == "-" else at


@parse_once
def statement_spans(cmd):
    """(start, end) spans of each statement, as offsets into the RAW command."""
    if not cmd:
        return []
    view = stripped(cmd)
    cuts = _separator_positions(view)
    if not cuts:
        return []
    spans = []
    for idx, start in enumerate(cuts):
        end = cuts[idx + 1] if idx + 1 < len(cuts) else len(cmd)
        # Trim the separator characters themselves off the front of the slice —
        # and an arithmetic command, `(( pass += 1 ))`, whose words run nothing.
        # Trimming its `((` as separators left `pass += 1` standing as a command.
        while start < end:
            arith_end = _arithmetic_end(view, start)
            if arith_end:
                start = arith_end
                continue
            if view[start] in ";&|(){}\n" or view[start].isspace():
                start += 1
                continue
            past = _past_negation(view, start, end)
            if past == start:
                break
            start = past
        # And off the back — but only a closer with no opener of its own inside
        # the slice, so `$(env)` yields the statement `env` while `cat ${F}`
        # keeps its brace. A statement carrying a trailing `)` is not the same
        # token as the command it names, and every downstream verb test fails on
        # the difference.
        while end > start:
            last = view[end - 1]
            if last.isspace() or last in ";&|\n":
                end -= 1
                continue
            if last in ")}":
                slice_ = view[start:end]
                opener = "(" if last == ")" else "{"
                if slice_.count(last) > slice_.count(opener):
                    end -= 1
                    continue
            # A trailing opener — `echo $(` of `echo $(env)` — stays: it is
            # how `statement_writes` knows the NEXT statement is the body of a
            # substitution this one redirects onto, `> $(…)`.
            break
        if start < end and cmd[start:end].strip():
            spans.append((start, end))
            spans.extend(_alternate_spans(cmd, start, end))
    return spans


def _alternate_spans(cmd, start, end):
    """The other readings of one statement's head, as statements of their own.

    `sudo --frobnicate x op read …` is headed `x` on its primary reading and `op`
    on the reading where the unknown option took `x` as its value. The second
    becomes the statement `op read …`, a suffix of the first, so every check that
    walks statements judges it with no check having to know readings exist.

    So does `perl -e 'exec @ARGV' op read …`: the script runs the words after it,
    and they are the statement `op read …` (`argv_exec.py`). That command is read
    by the same rules again, however many such scripts are stacked. One in the
    middle of a stack ends where its command begins, because the command is a
    statement already: spelling the rest of the line once per level would make
    every check quadratic in the depth.

    And so does the command after `find`'s `-exec`, `-execdir`, `-ok` or
    `-okdir` (`delegated_spans`), with its own readings.
    """
    out = _readings_spans(cmd, start, end)
    for a, b in delegated_spans(cmd, start, end):
        out.append((a, b))
        out.extend(_readings_spans(cmd, a, b))
    return sorted(set(out))


def delegated_spans(cmd, start, end):
    """(start, end) of each command a delegating operand of this statement runs,
    `delegation.delegated_ranges` over its words."""
    text = strip_heredocs(cmd[start:end])
    if not may_delegate(text):
        return []
    spans = words(text)
    return [(start + spans[a][0], start + spans[b - 1][1])
            for a, b in delegated_ranges([text[x:y] for x, y in spans], head_of(text))]


def _readings_spans(cmd, start, end):
    """The head readings and argv commands of one statement, `_alternate_spans`'
    first two kinds."""
    text = strip_heredocs(cmd[start:end])
    walk = _head_walk(text)
    runners = "argv" in text or "ARGV" in text
    toks = [text[a:b] for a, b in walk.spans] if runners else []
    out = []
    seen = set()
    pending = [(0, walk)]
    while pending:
        index, walk = pending.pop()
        primary = walk.readings[0].start
        for r in walk.readings:
            if r.name and r.start != primary and r.start not in seen:
                seen.add(r.start)
                out.append((start + r.start, end))
            for k in _argv_commands(walk.spans, toks, r) if runners else ():
                at = walk.spans[k][0]
                if at in seen:
                    continue
                seen.add(at)
                inner = _head_walk(text, k, walk.spans)
                nested = [j for x in inner.readings
                          for j in _argv_commands(walk.spans, toks, x)]
                stop = start + walk.spans[min(nested) - 1][1] if nested else end
                out.append((start + at, stop))
                if nested or len(inner.readings) > 1:
                    pending.append((k, inner))
    return out


def _argv_commands(spans, toks, reading):
    """Word indexes where a command that an interpreter's inline script runs from
    its own arguments may begin. A number is a script's own argument, the seconds
    of `alarm shift`, and never a command."""
    if reading.name not in FOREIGN:
        return []
    # Imported at its use: its patterns cost a millisecond to compile, and nearly
    # no call has a script that names its argv.
    from .argv_exec import command_starts
    first = bisect.bisect_left(spans, (reading.end, reading.end))
    return [first + k for k in command_starts(reading.name, toks[first:])
            if not _WRAPPER_ARG.match(toks[first + k])]


def statements_before(spans):
    """For each of `spans`, the index of the last statement written before the one
    it belongs to, or -1. Other readings of a statement lie inside it, so the one
    before a pipe is not always the one before in the list."""
    out = []
    outer, past = 0, -1
    for k, (start, end) in enumerate(spans):
        if start >= past:
            outer, past = k, end
        out.append(outer - 1)
    return out


def statements(cmd):
    """The raw text of each statement."""
    return [cmd[a:b] for a, b in statement_spans(cmd)]


def words(text):
    """(start, end) spans of shell words, quotes grouping rather than splitting.

    Offsets index `text`. A quoted span is one word even when it contains spaces,
    which is what makes `-c "cat .env"` two words and not three.

    A backslash-newline is DELETED by the shell before it tokenizes anything, so
    it neither starts a word nor ends one. It reaches this function now only
    because `strip_quoted` stopped cutting statements there; without the skip
    below, `cmd a \\<newline> b` yields a word made of the continuation itself,
    and `_walk_head` would name that as the command.
    """
    out = []
    n = len(text)
    i = 0
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        if text[i] == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            continue
        start = i
        while i < n and not text[i].isspace():
            c = text[i]
            if c == "\\":
                i += 2
                continue
            if c == "$" and i + 1 < n and text[i + 1] == "'":
                # ANSI-C quoting: a backslash escapes, see `strip_quoted`.
                i += 2
                while i < n and text[i] != "'":
                    i += 2 if text[i] == "\\" else 1
                i += 1
                continue
            if c in ("'", '"'):
                quote = c
                i += 1
                while i < n:
                    if text[i] == "\\" and quote == '"':
                        i += 2
                        continue
                    if text[i] == quote:
                        i += 1
                        break
                    i += 1
                continue
            i += 1
        out.append((start, min(i, n)))
    return out


def unquote(tok):
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        return tok[1:-1]
    return tok


def tokens(text):
    """The shell words of `text`, each with its enclosing quotes removed."""
    return [unquote(text[a:b]) for a, b in words(text)]


def assignment_split(token, declared=False):
    """`(name, raw_value)` for a shell assignment word, or None.

    The value is returned EXACTLY as written — quotes, expansions and all —
    because the caller's whole question is whether it is a literal, and
    unquoting here would delete the evidence.

    Built on `_ASSIGN_PREFIX`, the same regex `_walk_head` and `file_operands`
    use to decide that a leading word is an assignment rather than a command.
    A second copy of that pattern in a check module drifts the first time this
    one is corrected, and the two would then disagree about where a statement's
    assignment prefix ends.

    `declared` collapses quotes and backslashes out of the NAME before matching,
    and it exists because the two positions genuinely behave differently. Run on
    bash, zsh and sh:

        FOO""_BAR=hello              -> command not found; FOO_BAR is UNSET
        export FOO""_BAR=hello       -> FOO_BAR is hello
        env FOO""_BAR=hello sh -c …  -> FOO_BAR is hello

    In assignment-prefix position the name must be unquoted or the word is a
    COMMAND, so collapsing there would invent an assignment the shell never
    makes. After `export`, `declare`, `local`, `readonly` or a wrapper the word
    is an ARGUMENT: quote removal happens first and the builtin then parses
    `NAME=value` out of the result. The pack already collapses both marks on the
    VALUE side, where `gh""p_<literal>` is caught; a name a tokenizer cannot read
    was the same six-character bypass wearing the other hat.
    """
    if not token:
        return None
    m = _ASSIGN_PREFIX.match(token)
    if m:
        return token[:m.end() - 1], token[m.end():]
    if not declared:
        return None
    eq = token.find("=")
    if eq <= 0:
        return None
    name = token[:eq].replace("'", "").replace('"', "").replace("\\", "")
    if not _ASSIGN_PREFIX.match(name + "="):
        return None
    return name, token[eq + 1:]


def is_wrapper(name):
    """True when `name` TAKES a command as its argument — `env`, `sudo`, `timeout`.

    Public because a check that needs to know where a statement's assignment
    PREFIX ends walks the same list `head_of` does: in `env FOO=1 cmd` the
    assignment sits AFTER `env` and before the real head, so a walk that treats
    `env` as the command reads `FOO=1` as an argument and stops looking.
    """
    return name in WRAPPERS


# A wrapper's own positional argument: `timeout 5 cmd`, `nice 10 cmd`,
# `timeout 1m cmd`. Without this the head of `timeout 5 op read …` is `5`, and
# every check that looks up a binary name misses — measured, `timeout 5 op read`
# walked past the vault gate while the bare form was blocked.
_WRAPPER_ARG = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")


# Programs that run a child command given after a subcommand and a `--`:
# `cq run [--kind k] -- <cmd>`, the job queue every heavy command on this machine
# goes through. Unlike `env` or `sudo`, the bare program is a command of its own
# (`cq status`), so it wraps only with its subcommand AND the separator. Without
# `--` nothing here can tell a flag's value from the command, and the statement
# keeps `cq` as its head, as it always did.
_SUBCOMMAND_RUNNERS = {"cq": "run"}


def _runner_separator(stmt, spans, index, name):
    """Index of the `--` ending `<runner> <subcommand> [flags] --`, or -1."""
    sub = _SUBCOMMAND_RUNNERS.get(name)
    if sub is None or index + 1 >= len(spans):
        return -1
    first = spans[index + 1]
    if unquote(stmt[first[0]:first[1]]) != sub:
        return -1
    for k in range(index + 2, len(spans)):
        tok = stmt[spans[k][0]:spans[k][1]]
        if tok == "--":
            return k
    return -1


class Reading(object):
    """One way the shell can read a statement's head.

    `name`/`start`/`end` are the command word, or ("", -1, -1) when nothing
    follows the wrappers. `last_wrapper` is (name, end) of the last wrapper word,
    which IS the command when it stands alone: `env` dumps the environment.
    `wrapped_at` is the offset of the first wrapper word, or -1.
    """

    __slots__ = ("name", "start", "end", "last_wrapper", "wrapped_at")

    def __init__(self, name, start, end, last_wrapper, wrapped_at):
        self.name = name
        self.start = start
        self.end = end
        self.last_wrapper = last_wrapper
        self.wrapped_at = wrapped_at

    def __repr__(self):
        return "Reading(%r@%d, wrapper=%r)" % (self.name, self.start, self.last_wrapper)


class _Walk(object):
    """Everything one head walk learns, across all of its readings.

    `strings` are (start, end, joined) spans of command-string option values;
    `values` the offsets of words consumed as an option's value or a wrapper's
    positional, which are never the command.
    """

    __slots__ = ("stmt", "spans", "readings", "seen", "stack", "strings", "values")

    def __init__(self, stmt, spans=None):
        self.stmt = stmt
        self.spans = list(words(stmt)) if spans is None else spans
        self.readings = []
        self.seen = set()
        self.stack = []
        self.strings = []
        self.values = set()


# State of one reading: (word index, wrapper, options open, positionals left,
# pending, last_wrapper, wrapped_at, runner_until). `pending` is what the next
# word is: None, "value", "string" or "redirect".
_START = (0, None, False, 0, None, ("", -1), -1, -1)


def _head_walk(stmt, index=0, spans=None):
    """Every reading of the statement's head, the primary one first.

    The primary reading takes each option the way the old walk did: a known
    option by its grammar, an unknown one as a flag. Wherever the grammar cannot
    decide — an option `wrappers` does not know, one that takes a value in one
    variant and none in another, a positional that is not shaped like one — the
    OTHER reading is walked too, so `sudo --frobnicate x <verb>` yields both `x`
    and `<verb>` as candidate heads and every check judges both. That is the
    fail-closed direction: a wrong extra candidate costs a refusal on a spelling
    nobody types, a missing one is a bypass.

    States are deduplicated, so the readings stay linear in the statement's
    length however many ambiguous options it carries. `index` is the word the walk
    starts at, for a command inside `stmt`, whose words are `spans`.
    """
    walk = _Walk(stmt, spans)
    walk.stack.append((index,) + _START[1:])
    while walk.stack:
        state = walk.stack.pop()
        if state in walk.seen:
            continue
        walk.seen.add(state)
        walk.readings.append(_advance(walk, state))
    return walk


def _fork(walk, state):
    if state not in walk.seen:
        walk.stack.append(state)


def _advance(walk, state):
    """Run one reading from `state` to its head, forking where it must."""
    stmt, spans = walk.stmt, walk.spans
    i, g, opts, pos, pend, last, wrapped_at, runner_until = state
    while i < len(spans):
        start, end = spans[i]
        tok = stmt[start:end]
        index = i
        i += 1
        if not tok or index <= runner_until:
            # Inside `cq run … --`: its own flags and the separator.
            continue
        if pend is not None:
            # The operand of a bare redirect operator, or an option's value.
            # Without the first, the head of `env > /tmp/e` is `e` — the
            # redirect's TARGET read as the command.
            if pend != "redirect":
                walk.values.add(start)
                if pend == "string":
                    walk.strings.append((start, end, False))
            pend = None
            continue
        if _REDIRECT_TOKEN.match(tok):
            if not tok.strip("<>&|0123456789"):
                pend = "redirect"
            continue
        if _ASSIGN_PREFIX.match(tok):
            continue
        if last[1] >= 0 and assignment_split(tok, declared=True):
            # After a wrapper the word is an ARGUMENT, and `env` and `sudo`
            # parse `NAME=value` out of it after quote removal: in
            # `env "TOKEN=x" cmd` the command is `cmd`, not `TOKEN=x`.
            continue
        gram = GRAMMAR.get(g) if g else None
        if tok.startswith("-"):
            if gram is None or not opts:
                # A flag of a statement that starts with one, or a word after a
                # wrapper's options ended: no head we can name.
                continue
            if tok == "--":
                opts = False
                continue
            if tok == "-":
                continue
            fork = (i, g, opts, pos, "value", last, wrapped_at, runner_until)
            if tok.startswith("--"):
                pend, pos = _long_option(walk, gram, tok, start, fork, pos)
            else:
                pend, pos = _short_option(walk, gram, tok, start, end, state_at=(
                    i, g, opts, pos, last, wrapped_at, runner_until))
            continue
        if gram is not None and pos > 0:
            # `timeout DURATION`, `chroot NEWROOT`, `flock FILE`, `su LOGIN`,
            # `script FILE` — read as the head, `script -q /dev/null op read …`
            # was a statement headed `null`.
            if gram.shape and not re.match(gram.shape, unquote(tok)):
                _fork(walk, (index, g, False, 0, None, last, wrapped_at, runner_until))
            walk.values.add(start)
            pos -= 1
            # A wrapper reading a command string after its positional keeps its
            # options open for it: `flock FILE -c CMD`, `su LOGIN -c CMD`.
            opts = gram.strings_after
            continue
        name = unquote(tok)
        # A line continuation is deleted before the shell tokenizes, so it joins
        # rather than separates: `ca\<newline>t` invokes `cat`. Removing the pair
        # here is what keeps the head a NAME after the separator scan stopped
        # cutting at it.
        if "\\\n" in name:
            name = name.replace("\\\n", "")
        if name.startswith("\\"):
            name = name[1:]
        if "/" in name:
            name = name.rsplit("/", 1)[-1]
        if not name:
            continue
        if last[1] >= 0 and _WRAPPER_ARG.match(name):
            continue
        if tok == "!" and last[0] == "time" and stmt.startswith("time", wrapped_at):
            # `time` is a word of the shell's own grammar and `!` may follow it.
            # After any other wrapper, `env ! x`, it names a program.
            continue
        if gram is not None and gram.args_are_string:
            # `watch` joins its words and hands them to `sh -c`.
            walk.strings.append((start, len(stmt), True))
        if name in WRAPPERS:
            last = (name, end)
            g = name
            opts = True
            pos = GRAMMAR[name].positionals
            if wrapped_at < 0:
                wrapped_at = start
            continue
        separator = _runner_separator(stmt, spans, index, name)
        if separator >= 0:
            runner_until = separator
            last = (name, spans[separator][1])
            g = None
            continue
        return Reading(name, start, end, last, wrapped_at)
    return Reading("", -1, -1, last, wrapped_at)


def _long_option(walk, gram, tok, start, fork, pos):
    """(pending, positionals) after a `--long` option."""
    name, eq, _value = tok[2:].partition("=")
    kind = gram.long.get(name, UNKNOWN)
    if eq:
        # `--opt=value` carries its own value, known option or not.
        if kind == STRING:
            walk.strings.append((start + 3 + len(name), start + len(tok), False))
        return None, pos
    if kind == VALUE:
        return "value", pos
    if kind == STRING:
        return "string", pos
    if kind in (UNKNOWN, AMBIGUOUS):
        _fork(walk, fork)
    return None, pos


def _short_option(walk, gram, tok, start, end, state_at):
    """(pending, positionals) after a `-abc` cluster, forking at each letter the
    grammar cannot decide."""
    i, g, opts, pos, last, wrapped_at, runner_until = state_at
    body = tok[1:]
    if gram.numeric_option and body.isdigit():
        # `nice -5 cmd`, the historical spelling of `-n 5`.
        return None, pos
    for k, letter in enumerate(body):
        kind = gram.short.get(letter, UNKNOWN)
        if letter in gram.drops_positional:
            pos = 0
        rest = body[k + 1:]
        if kind == FLAG:
            continue
        if kind == OPTIONAL:
            # A value only when attached, and the rest of the cluster is it.
            return None, pos
        if kind in (VALUE, STRING):
            if not rest:
                return ("string" if kind == STRING else "value"), pos
            if kind == STRING:
                walk.strings.append((start + 2 + k, end, False))
            return None, pos
        # UNKNOWN or AMBIGUOUS: also read it as taking a value — the rest of
        # the cluster when there is one, the next word when there is not.
        _fork(walk, (i, g, opts, pos, None if rest else "value", last,
                     wrapped_at, runner_until))
    return None, pos


def _walk_head(stmt):
    """(name, end_offset, last_wrapper) — the primary reading of the head walk."""
    r = _head_walk(stmt).readings[0]
    return r.name, r.end, r.last_wrapper


def head_readings(stmt):
    """Every `Reading` of the statement's head, the primary one first."""
    if not stmt or not stmt.strip():
        return []
    return _head_walk(stmt).readings


def option_values(stmt):
    """Offsets of the words a wrapper consumes as an option's VALUE or as its own
    positional, in any reading. `env -u NAME` prints the environment: `NAME` is
    `-u`'s value, not an argument that makes the dump something else."""
    if not stmt or not stmt.strip():
        return set()
    return _head_walk(stmt).values


def wrapper_command_strings(stmt):
    """The command lines a statement hands a wrapper as a STRING — `script -c`,
    `su -c`, `runuser -c`, `flock -c`, `env -S`, and `watch`'s joined words. Of
    nested `watch`es the outermost joins the rest, and its string holds them."""
    if not stmt or not stmt.strip():
        return []
    out = []
    whole = False
    for start, end, joined in sorted(_head_walk(stmt).strings):
        if joined and whole:
            continue
        whole = whole or joined
        text = stmt[start:end]
        out.append(" ".join(tokens(text)) if joined else quoted_text(text) or unquote(text))
    return out


def head_of(stmt):
    """The command name a statement actually invokes, or "" when undecidable.

    Assignment prefixes, wrapper words, wrapper options and their values,
    wrapper positional arguments and redirections are absorbed. A leading path
    and a leading backslash are stripped, so `/usr/bin/cat`, `\\cat` and `cat`
    are one name.

    This is the PRIMARY reading. The others reach every check as statements of
    their own — see `statement_spans`.

    "" means "I could not tell", never "it is safe" — every caller treats it as
    no opinion about the head and falls back to the operand evidence.
    """
    if not stmt or not stmt.strip():
        return ""
    return _walk_head(stmt)[0]


def head_or_wrapper(stmt):
    """(name, end_offset), where a lone wrapper counts as the command.

    For a check whose subject IS a wrapper word — `env` printing the
    environment — the absorbed head is the wrong answer and the raw first token
    is also the wrong answer, because `sudo env printenv` runs `printenv`. This
    absorbs everything and then falls back to the last wrapper only when nothing
    followed it.

    When ANY reading leaves the wrapper standing alone, that is the answer:
    `env --frobnicate NAME` either runs `NAME` or dumps the environment, and the
    check asking this question is the one that has to see the dump.
    """
    if not stmt or not stmt.strip():
        return "", -1
    readings = _head_walk(stmt).readings
    for r in readings:
        if not r.name and r.last_wrapper[0]:
            return r.last_wrapper
    r = readings[0]
    if r.name:
        return r.name, r.end
    return r.last_wrapper


def candidate_operands(text):
    """Every substring of the RAW text that could name a file.

    Deliberately generous. It runs over raw text, so an operand inside quotes,
    after a `<` redirect, or inside `$(...)` is found — those are exactly the
    forms that walk past a tokenizer. Precision is the protected-path matcher's
    job, not this one's; a candidate that names nothing costs one dict lookup.
    """
    if not text:
        return []
    return [m.group(0) for m in _OPERAND.finditer(text)]


def file_operands(stmt, head, interpreters):
    """Candidate filenames a statement touches, with quoted spans judged by role.

    A quoted span is DATA everywhere except as the argument of a program whose
    argument is a program. That single distinction settles four cases a simpler
    rule gets wrong in one direction or the other:

        cat "$HOME/.aws/credentials"     quoted, one word    -> an operand
        git commit -m "fix .env load"    quoted, a sentence  -> a mention
        bash -c "cat .env"               quoted, a sentence, head executes it -> an operand
        echo .env                         unquoted           -> an operand, and `echo`
                                                                cannot print a file anyway

    Blanking quotes for the whole scan loses the first case, which is how most
    real paths are spelled. Keeping them loses the second, and a guard that fires
    on a commit message about `.env` is a guard people uninstall.

    Two spellings get their own handling because both defeat tokenization:

      *quote splicing* — `.en''v` is `.env` to the shell and two fragments to any
      tokenizer. Collapsing the quotes out of a token recovers it, but only when
      the result has no whitespace, or `"fix .env"` collapses into an operand and
      every commit message about a dotfile becomes a block.

      *flag-attached operands* — `dd if=.env` carries the path on the right of an
      `=`. Splitting there is only safe AFTER the head word: before it, `X=.env
      docker compose up` is an environment assignment for a program that has
      every right to read it.
    """
    return [cand for cand, _start in file_operands_spanned(stmt, head, interpreters)]


def file_operands_spanned(stmt, head, interpreters):
    """`file_operands`, each candidate paired with the start offset of the TOKEN
    it was extracted from.

    The offset is provenance, and one caller needs it. The first positional of a
    pattern tool is a regex, a script or a filter — never a path — and neither is
    any fragment `candidate_operands` carves out of it. Comparing the candidate
    STRING against the pattern cannot express that, in either direction:

        grep -E "^.*\\bcf\\b" log      `.*` is a fragment of the pattern, not the
                                       whole of it, so a string comparison misses
                                       it and the glob expands against the cwd
        grep .env .env                 the same string in both roles, and the
                                       SECOND one really is a read

    Offsets are into `strip_heredocs(stmt)`, which preserves length, so they are
    `stmt` coordinates and align with `positional_span`.
    """
    if not stmt:
        return []
    body = strip_heredocs(stmt)
    out = []
    executes = head in interpreters
    past_head = False
    for start, end in words(body):
        tok = body[start:end]
        quoted = ("'" in tok) or ('"' in tok)
        collapsed = tok.replace("'", "").replace('"', "")
        if quoted:
            inner = tok.replace("'", " ").replace('"', " ")
            if executes or len(inner.split()) == 1:
                out.extend((c, start) for c in candidate_operands(inner))
            if collapsed and not any(c.isspace() for c in collapsed):
                out.extend((c, start) for c in candidate_operands(collapsed))
        else:
            out.extend((c, start) for c in candidate_operands(tok))
        if past_head and "=" in collapsed and "==" not in collapsed:
            # `==` is a COMPARISON, never a flag assignment. Splitting on it turns
            # the jq filter `.name=="staging.env"` into the operand `staging.env`,
            # which matches `*.env` and refuses a filter as a credential file.
            # `dd if=.env` and `--file=.env` have a single `=` and are unaffected.
            out.extend((c, start)
                       for c in candidate_operands(collapsed.rsplit("=", 1)[1]))
        if not past_head and not _REDIRECT_TOKEN.match(tok) and \
                not _ASSIGN_PREFIX.match(tok) and not tok.startswith("-"):
            past_head = True
    return out


_SUBST_OPEN = "$("


def flatten_substitutions(cmd):
    """The command with substitution delimiters blanked, length preserved.

    `cat $(echo .env)` puts the path in a statement whose head is `echo`, which
    cannot read a file — so the per-statement rule correctly clears it and the
    path still reaches `cat`. Blanking the delimiters inlines the inner words
    into the enclosing statement, where the head is the program that gets the
    result.

    Quotes are NOT touched here. Removing them would inline every commit message
    into its own command, which is the false positive this module spends most of
    its length avoiding.
    """
    if not cmd or ("$(" not in cmd and "`" not in cmd):
        return cmd or ""
    out = list(cmd)
    for i, c in enumerate(cmd):
        if c == "`" or c == ")":
            out[i] = " "
        elif c == "$" and i + 1 < len(cmd) and cmd[i + 1] == "(":
            out[i] = " "
            out[i + 1] = " "
    return "".join(out)


def substitution_payloads(cmd, depth=2):
    """The inner text of every `$( … )` and back-quoted span.

    A command substitution is a COMMAND, including inside double quotes where the
    quote-stripping view blanks it out of existence. `echo "$(cat .env)"` is a
    read of `.env` performed by `cat`, and every view that treats the quoted span
    as one word disagrees.
    """
    out = []
    if not cmd or depth <= 0:
        return out
    for start, end, backquoted in substitution_spans(cmd):
        inner = cmd[start:end]
        out.append(inner)
        if not backquoted:
            out.extend(substitution_payloads(inner, depth - 1))
    return out


def _arithmetic_mask(text):
    """Offsets of `text` inside arithmetic — `$(( … ))` or `(( … ))`, delimiters
    included. None of them can begin a command.

    A command substitution NESTED in the arithmetic is masked here too, and that
    is safe: `substitution_spans` returns it as a command line of its own, the
    same path every `$( … )` takes, so `$(( $(pass show x) + 1 ))` is still read
    as the vault read it is. One path, so the mutation proving it can fail.
    """
    masked = set()
    n = len(text)
    i = 0
    while i < n:
        end = _arithmetic_end(text, i)
        if end:
            masked.update(range(i, end))
            i = end
        else:
            i += 1
    return masked


def substitution_spans(text):
    """(start, end, backquoted) of each OUTERMOST substitution body in `text`.

    Offsets index `text`, so a caller that finds the spans on a blanked view can
    slice the body out of the raw string. That is what lets `command_texts` look
    for substitutions only where the shell will run them while still handing back
    the body as written — a body sliced from the blanked view loses every quoted
    argument inside it, `$(sh -c 'op read x')` included.
    """
    out = []
    if not text:
        return out
    n = len(text)
    i = 0
    while i < n:
        arith_end = _arithmetic_end(text, i)
        if arith_end:
            # `$(( … ))` is ARITHMETIC, not a command: `$((pass + 1))` runs no
            # program named `pass`. But `$(( $(cmd) + 1 ))` runs `cmd`, so the
            # substitutions NESTED in the arithmetic are still returned.
            body = i + (3 if text[i] == "$" else 2)
            out.extend((body + a, body + b, bq)
                       for a, b, bq in substitution_spans(text[body:arith_end - 2]))
            i = arith_end
            continue
        if text[i] == "$" and i + 1 < n and text[i + 1] == "(":
            depth_paren = 1
            j = i + 2
            while j < n and depth_paren:
                if text[j] == "(":
                    depth_paren += 1
                elif text[j] == ")":
                    depth_paren -= 1
                j += 1
            end = j - 1 if depth_paren == 0 else n
            if text[i + 2:end].strip():
                out.append((i + 2, end, False))
            i = j
            continue
        if text[i] == "`":
            j = text.find("`", i + 1)
            end = j if j != -1 else n
            if text[i + 1:end].strip():
                out.append((i + 1, end, True))
            i = (j + 1) if j != -1 else n
            continue
        i += 1
    return out


def interpreter_payloads(cmd, interpreters, depth=2):
    """Quoted strings that a statement hands to a program which EXECUTES them.

    `bash -c "op read op://vault/item"` is an `op read`, and a check anchored on
    the statement head sees only `bash`. Returning the inner text lets every
    command-shaped check re-scan it as what it is, at one level of nesting per
    call and a bounded total.
    """
    return [text for _at, text in interpreter_payloads_at(cmd, interpreters, depth)]


def interpreter_payloads_at(cmd, interpreters, depth=2):
    """[(offset, text)] — `interpreter_payloads`, each with the offset in `cmd`
    of the statement that hands the text on, which is where it runs."""
    out = []
    if not cmd or depth <= 0:
        return out
    for at, end in statement_spans(cmd):
        stmt = cmd[at:end]
        # `script -c`, `su -c`, `flock -c`, `env -S`, `watch`: a wrapper handed
        # its command as a STRING. It is a command line whatever the head is.
        for scripted in wrapper_command_strings(stmt):
            if scripted.strip():
                out.append((at, scripted))
                out.extend((at, t) for t in interpreter_payloads(scripted, interpreters,
                                                                 depth - 1))
        head = head_of(stmt)
        if head not in interpreters:
            continue
        spans = words(stmt)
        if not runs_inline_code(head, [stmt[a:b] for a, b in spans]):
            # `python3 find.py 'pass received'` hands the script an ARGUMENT.
            # Only a shell runs its arguments; see `languages`.
            continue
        for inner in code_words(stmt, spans):
            out.append((at, inner))
            out.extend((at, t) for t in interpreter_payloads(inner, interpreters, depth - 1))
    return out


def code_words(stmt, spans):
    """The code each quoted word of `stmt` hands the program, `spans` its words.

    A word that is one quoted string gives its inside as written. A word the
    shell JOINS from quoted pieces gives the joined text too: `bash -c 'op
    '"read x"` runs `op read x`, which neither piece spells, and `'o''p read x'`
    is one string to a reader of its first and last characters with the inner
    quotes still in it. Both readings are kept, the way an operand is read raw
    and collapsed, because the joined one is a guess wherever `shell_value`
    leaves a parameter as written.
    """
    out = []
    for start, end in spans:
        word = stmt[start:end]
        inner = quoted_text(word)
        if inner is not None and inner.strip():
            out.append(inner)
        if "'" not in word and '"' not in word:
            continue
        joined = shell_value(word)
        if joined is not None and joined != inner and joined.strip():
            out.append(joined)
    return out


# Flags that supply a pattern from somewhere ELSE, so no positional is the
# pattern and every positional is a path. `grep -f patterns.txt secrets.env` reads
# both files, and skipping the first one would be a hole rather than a fix.
_PATTERN_FROM_FLAG = re.compile(
    r"(?:^|\s)(?:-[A-Za-z]*[ef]|--regexp|--file|--from-file)(?:[= ]|$)")


def first_positional(stmt):
    """The first non-flag word after the head, or "" when there is none.

    For a tool whose first argument is a PATTERN — `grep`, `sed`, `awk`, `jq` —
    this is the regex, the script or the filter, and it is the one operand that
    is never a path. Everything after it is.

    "" when a flag supplies the pattern instead, because then every positional is
    a path and there is nothing to skip. "" is also the answer when the statement
    has no positional at all; both mean "skip nothing", which is the safe default.
    """
    return positional_span(stmt)[0]


def positional_span(stmt, index=0):
    """The `index`-th non-flag word after the head, with its offset into `stmt`.

    `("", -1)` when a flag supplied the pattern, when there is no such positional,
    or when the statement has no head — all of which mean "skip nothing", the safe
    default.

    `index` exists for a head whose own first positional is a SUBCOMMAND rather
    than an argument: `git grep -nE "<re>"` puts the pattern one place further
    along, and reading position 0 there yields the word `grep`.

    Offsets are into `strip_heredocs(stmt)` so they align with
    `file_operands_spanned`, which is the only reason this returns one at all.
    """
    if not stmt:
        return "", -1
    body = strip_heredocs(stmt)
    _name, end, _wrapper = _walk_head(body)
    if end < 0:
        return "", -1
    tail = body[end:]
    rest = tail.strip()
    if not rest or _PATTERN_FROM_FLAG.search(rest):
        return "", -1
    offset = end + (len(tail) - len(tail.lstrip()))
    seen = 0
    for start, stop in words(rest):
        tok = rest[start:stop]
        if tok.startswith("-") or _ASSIGN_PREFIX.match(tok) or _REDIRECT_TOKEN.match(tok):
            continue
        if seen == index:
            return unquote(tok), offset + start
        seen += 1
    return "", -1


def delegated_heads(stmt):
    """Every program a statement hands its own matches to, in order.

    `find` is on the non-reader list because `find -name .netrc` prints a PATH and
    never opens the file. `find -name .env -exec cat {} \\;` opens every one of
    them, and a check that skips the statement on its head alone cannot tell the
    two apart — it reads `find` and stops.

    Keyed on the OPERAND rather than on `find`, because the operand is what makes
    the claim: a word after `-exec` is a command by `find`'s own grammar, and a
    rule spelled that way stays true for `-execdir`, `-ok` and `-okdir` without
    naming them one program at a time.

    EVERY operand counts, not the first: `-exec ls {} \\; -exec cat {} \\;` runs
    both, and stopping at `ls` cleared the statement on a non-reader. The program
    is found by the shared head walk, so `-exec /bin/cat` and `-exec sudo -u x
    cat` both answer `cat`, and an ambiguous wrapper option yields every
    candidate.
    """
    if not stmt or not may_delegate(stmt):
        return []
    operands = operands_for(head_of(stmt))
    out = []
    for start, end in words(stmt):
        if stmt[start:end] in operands:
            for reading in head_readings(stmt[end:]):
                if reading.name and reading.name not in out:
                    out.append(reading.name)
    return out


def delegated_head(stmt):
    """The first program `delegated_heads` names, or ""."""
    heads = delegated_heads(stmt)
    return heads[0] if heads else ""


def rest_after_head(stmt):
    """The statement text following its head word, wrappers and assignments gone.

    A check that reads a subcommand needs the arguments as written — flags
    included, quotes intact — because `security find-generic-password -w` and the
    same command without `-w` print entirely different things.

    It shares `_walk_head`, and that sharing is the point: a private walk here
    disagreed with `head_of` about `timeout 5 op read`, so the table was keyed on
    `op` while the subcommand text still began with `5`. Nothing matched, and the
    gate was silent on a command it had correctly identified.
    """
    if not stmt:
        return ""
    _name, end, _wrapper = _walk_head(stmt)
    if end < 0:
        return ""
    return stmt[end:].strip()


_SIMPLE_ASSIGN = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"$`]*\"|'[^']*'|[A-Za-z0-9_.~/@+-]*)$")
_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")

# An expansion stops substituting once it has added this much to its input.
# `F='$F$F'; echo $F` doubles at every pass, and a hook that times out lets the
# call through.
_MAX_GROWTH = 1 << 16


def expand_local_assignments(cmd, limit=64):
    """Substitute variables assigned by literals EARLIER IN THE SAME command.

    `F=.env; cat $F` is the same act as `cat .env` and every naive operand
    scanner misses it. Only literal assignments are followed — no substitution,
    no other variable — so this can resolve a path but can never invent one.

    Returns the expanded text. The caller scans BOTH this and the raw command,
    because expansion is best-effort: a variable set in an earlier tool call is
    not visible here and never will be.
    """
    return "\n".join(_expanded(cmd, limit)[1::2]) if cmd and "$" in cmd else cmd


def expansion(cmd):
    """`cmd` with the same variables substituted IN PLACE, every separator and
    delimiter kept, or None when it grew past `_MAX_GROWTH`. A `$( … )` stays the
    substitution it is, which one line per statement does not keep."""
    if not cmd or "$" not in cmd:
        return cmd
    out = "".join(_expanded(cmd, None))
    return out if len(out) <= len(cmd) + _MAX_GROWTH else None


def _expanded(cmd, limit):
    """[between, statement, between, … statement, rest], the statements expanded.
    At most `limit` names are followed."""
    env = {}
    room = [_MAX_GROWTH]

    def value(m):
        found = env.get(m.group(1) or m.group(2))
        if found is None or room[0] < 0:
            return m.group(0)
        room[0] -= len(found)
        return found

    out = []
    past = 0
    for a, b in statement_spans(cmd):
        if a < past:
            # Another reading of the statement just written out. Written again,
            # it would be a new line, and each expansion of the result longer.
            continue
        out.append(cmd[past:a])
        past = b
        stmt = cmd[a:b]
        out.append(_VAR_REF.sub(value, stmt) if env else stmt)
        for start, end in words(stmt):
            m = _SIMPLE_ASSIGN.match(stmt[start:end])
            if m and (limit is None or len(env) < limit):
                env[m.group(1)] = unquote(m.group(2))
    out.append(cmd[past:])
    return out
