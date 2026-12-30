"""A sealed run, as the gates read it: which command it seals, and when a seal
stops counting.

`keyless run --sealed … -- <cmd>` withholds every byte `<cmd>` and everything
it starts write to stdout and stderr: they are counted and dropped by the
binary, never relayed, and the child starts with no terminal and no inherited
descriptor beyond its three streams (`src/cmd/run/sealed.rs`, and the ADR in
docs/adr/ titled "a sealed run withholds its output"). So a
print verb inside one cannot put a value in this transcript by printing it,
which is the only thing KL-VAULT and KL-RUNNER refuse it for — and they lift
for an act inside a seal, and only there.

Three things decide whether a seal counts, and each is answered here:

**The seal is read off the GRAMMAR, never off the word.** `--sealed` seals a
run only where the binary's own parser reads it as the flag: after the `run`
verb, before the child command, and not as the operand of a flag that takes
one. `keyless run -s --sealed -- …`, `keyless run -- echo --sealed`, `echo
keyless run --sealed -- …` and `git commit -m '--sealed'` seal nothing.

**A seal is not a seal when the same call shadows `keyless`.** A function or
alias named `keyless` defined anywhere the call runs decides what `keyless run
--sealed` executes, so no seal in that call counts.

**A seal does not count while its command writes its output to a file.** The
threat model is accident, not intent (docs/guide/threat-model.md): a capable
agent taking a shortcut. The shortcut out of a seal is `> out.txt` and a read of
`out.txt` in the next call — the debugging reflex — so a redirect onto anything
but the seal's own streams, and `tee` onto a file, anywhere inside a sealed
command or a script it runs, keeps every seal in the call from lifting. Writing
the value elsewhere by a program's own means — an output-file flag, `cp`, a
network call — is the deliberate act no gate here confines; masking states the
same limit for a relayed run.
"""

import re

from .shellview import (_arithmetic_mask, head_of, rest_after_head, stripped,
                        unquote, words)

__all__ = ["keyless_run_tail", "innermost_child", "escapes", "shadows_keyless", "breach"]


# `keyless` options that take a separate operand, globally or on `run`. A word
# after one of these is its value, never the child command and never a flag.
_KEYLESS_VALUED = frozenset(["-s", "--secret", "--config", "--audit", "--env"])

_SEAL_FLAG = "--sealed"


def keyless_run_tail(stmt):
    """(child command, sealed) for `keyless run … [--] <cmd>`, or ("", False).

    `keyless run -s X -- infisical run -- sh -c '…'` masks X and nothing the
    inner runner injects, and `keyless run -s X -- <print verb>` prints a value
    keyless never saw. Both are the act the vault gates refuse, reached through
    the one spawn the refusal recommends — so the child command is read as a
    command line of its own rather than as arguments to `keyless`.

    For a sealed run the child command is returned without the statement's own
    redirections: `keyless run --sealed -- <cmd> > f` redirects keyless's fixed
    line, not the child's output, which the seal withholds wherever it goes.
    """
    if head_of(stmt) != "keyless":
        return "", False
    rest = rest_after_head(stmt)
    spans = words(rest)
    at, sealed = _child_at(rest, spans, 0)
    return ("", False) if at < 0 else (_child(rest, spans[at:], sealed), sealed)


def innermost_child(tail, seals):
    """The command at the end of `keyless run … -- keyless run … -- <cmd>`, and
    whether any run on the way seals it. A stack is walked word by word and not a
    text per level: spelling the rest of the line once for each is quadratic, and
    a hook that times out lets the call through."""
    if not tail.lstrip().startswith("keyless"):
        return tail, seals
    spans = words(tail)
    at = 0
    sealed = False
    while at < len(spans) and tail[spans[at][0]:spans[at][1]] == "keyless":
        inner, seal = _child_at(tail, spans, at + 1)
        if inner < 0 or inner >= len(spans):
            break
        at = inner
        sealed = sealed or seal
    return (_child(tail, spans[at:], sealed) if at else tail), seals or sealed


def _child_at(rest, spans, first):
    """(index of the child command's first word, sealed) for the arguments of
    `keyless` starting at word `first`, or (-1, False) when they run nothing."""
    seen_run = False
    sealed = False
    takes_value = False
    for idx in range(first, len(spans)):
        start, end = spans[idx]
        raw = rest[start:end]
        tok = unquote(raw)
        if takes_value:
            takes_value = False
            continue
        redirect = _REDIRECT_OP.match(raw)
        if redirect and (redirect.end() == len(raw) or raw[redirect.end()] != "("):
            # The shell takes a redirect, and its target, out of the argv
            # before keyless sees it, wherever it is written.
            takes_value = redirect.end() == len(raw)
            continue
        if tok == "--":
            if not seen_run:
                return -1, False
            return idx + 1, sealed
        if tok.startswith("-"):
            takes_value = tok in _KEYLESS_VALUED
            if seen_run and tok == _SEAL_FLAG:
                sealed = True
            continue
        if not seen_run:
            if tok != "run":
                # A different keyless verb; nothing it runs is a child command.
                return -1, False
            seen_run = True
            continue
        return idx, sealed
    return -1, False


def _child(rest, spans, sealed):
    if not spans:
        return ""
    if not sealed:
        return rest[spans[0][0]:].strip()
    kept = []
    skip = False
    for start, end in spans:
        tok = rest[start:end]
        if skip:
            skip = False
            continue
        m = _REDIRECT_OP.match(tok)
        if m and (m.end() == len(tok) or tok[m.end()] != "("):
            # A redirect with its target attached, or one whose target is the
            # next word.
            skip = m.end() == len(tok)
            continue
        kept.append(tok)
    return " ".join(kept)


# The operators that open a file for writing: `>`, `>>`, `>|`, `&>`, `&>>`,
# `>&` (a FILE when its operand is not a descriptor number), and `<>`, which
# opens for reading AND writing.
_REDIRECT_OP = re.compile(r"\d*(?:&>>|&>|>>|>\||>&|<>|>)")

# Where a sealed command's output may go and stay sealed: nowhere, or the very
# streams the binary withholds.
_SEAL_STREAMS = frozenset(["/dev/null", "/dev/stdout", "/dev/stderr",
                           "/dev/fd/1", "/dev/fd/2"])

_DESCRIPTOR = re.compile(r"\d+-?|-")


def escapes(text):
    """Every place `text` sends output to that is not the seal's own streams:
    a redirect onto a file, and a `tee` operand. [] when there is none.

    Read on the view with quoted strings, here-document bodies and arithmetic
    blanked, so `echo "a > b"` and `(( n > 3 ))` are not redirects. A string an
    interpreter runs, and a body fed to a shell, are texts of their own and are
    read when the caller reaches them.
    """
    if not text or (">" not in text and "tee" not in text):
        return []
    view = stripped(text)
    arithmetic = _arithmetic_mask(view)
    if arithmetic:
        view = "".join(" " if k in arithmetic else c for k, c in enumerate(view))
    out = []
    for m in _REDIRECT_OP.finditer(view):
        if m.start() > 0 and view[m.start() - 1] in "<>&|":
            continue
        op = m.group(0)
        after = m.end()
        if after < len(view) and view[after] == "(":
            # `>(…)`, a process substitution: its body is a statement of this
            # same text, read on its own, and writes to the sealed streams.
            continue
        target = _operand(text, after)
        if target is None:
            continue
        if op.endswith(">&") and _DESCRIPTOR.fullmatch(target):
            continue
        if target.startswith(">(") or target in _SEAL_STREAMS:
            continue
        out.append(target)
    out.extend(_tee_targets(text, view))
    return out


# The characters that end an unquoted shell word as well as whitespace does:
# `2>&1;` is the descriptor `1` and then a separator, never a file named `1;`.
_WORD_END = frozenset(";&|()<>")


def _operand(text, at):
    """The redirect target starting at or after `at`, quotes removed, or None
    when the line ends first.

    The word ends where the SHELL ends it: at unquoted whitespace, or at an
    unquoted metacharacter — `;`, `&`, `|`, `(`, `)`, `<`, `>`. Reading it as a
    whitespace-delimited word glued the separator onto the target, so
    `>/dev/null 2>&1;` was read as a write onto a file named `1;`.
    """
    n = len(text)
    i = at
    while i < n and text[i] in " \t":
        i += 1
    if i >= n or text[i] == "\n":
        return None
    out = []
    quote = None
    while i < n:
        c = text[i]
        if quote:
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < n:
                i += 1
                out.append(text[i])
            else:
                out.append(c)
        elif c in ("'", '"'):
            quote = c
        elif c == "\\" and i + 1 < n:
            i += 1
            out.append(text[i])
        elif c.isspace() or c in _WORD_END:
            break
        else:
            out.append(c)
        i += 1
    return "".join(out) or None


def _tee_targets(text, view):
    out = []
    for m in re.finditer(r"(?:^|[\s;&|(/])tee(?=\s)", view):
        stmt_end = len(view)
        for sep in (";", "|", "&", "\n", ")"):
            k = view.find(sep, m.end())
            if k >= 0:
                stmt_end = min(stmt_end, k)
        rest = text[m.end():stmt_end]
        for start, end in words(rest):
            tok = unquote(rest[start:end])
            if tok.startswith("-") or tok.startswith(">(") or tok in _SEAL_STREAMS:
                continue
            out.append(tok)
    return out


# `keyless()`, `function keyless`, and `alias keyless=…`.
_SHADOW = re.compile(
    r"(?m)(?:^|[\s;&|(])(?:function[ \t]+keyless\b|keyless[ \t]*\(\s*\)|"
    r"alias[ \t]+(?:-\S+[ \t]+)*keyless=)")


def shadows_keyless(text):
    """True when `text` defines a function or an alias named `keyless`."""
    return bool(text) and "keyless" in text and bool(_SHADOW.search(stripped(text)))


def breach(texts):
    """Why the seals in one call do not count, or "" when they do.

    `texts` is `vaultscan._texts`'s [(text, origin, sealed)]. One finding
    revokes EVERY seal in the call, not only the one it sits in: a script read
    once is attributed to the first seal that reached it, so a second seal
    redirecting that same script's output would otherwise be judged by a
    reading that never saw its redirect.
    """
    if any(shadows_keyless(text) for text, _origin, _sealed in texts):
        return ("This command defines a function or alias named `keyless`, so "
                "what `keyless run --sealed` runs here is not keyless, and its "
                "seal does not lift this gate.")
    for text, origin, sealed in texts:
        if not sealed:
            continue
        targets = escapes(text)
        if targets:
            subject = ("%s, a script the sealed command runs," % origin
                       if origin else "the sealed command")
            return ("The command is inside `keyless run --sealed`, and %s sends "
                    "output to `%s` — a file this session could "
                    "read in its next call, which is the way out of a seal. A seal "
                    "lifts this gate only while everything it runs writes to its "
                    "own stdout and stderr, or to /dev/null. Drop the redirect or "
                    "the `tee`, and check what the command did by its exit code "
                    "instead, inside the seal: `… | grep -q <pattern>`."
                    % (subject, targets[0]))
    return ""
