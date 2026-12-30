"""Every command line a Bash call has THIS machine's shell run, each with the
directory it runs in.

`executed.command_texts` answers which texts any interpreter runs. KL-FILE and
KL-ENV ask something narrower. A glob handed to `ssh` names nothing in this
directory, `env` inside a container prints the container's environment, and
`bash pq.sh '.*'` hands a script two characters — so a quoted word is a command
line here only where a LOCAL shell runs it as code.

Three extractors, applied to each other's output:

    $( … ) and back-quoted spans    read on `executed.executed_view`, so the same
                                    characters in single quotes, in a quoted
                                    here-document or behind a backslash are prose
    bash -c '…', eval …             `shellglob.local_shell_payloads`
    bash <<EOF                      a here-document body fed to a local shell

Each text keeps its here-document bodies; a caller reading operands blanks them.

The texts at one level are disjoint pieces of the level above, but for a
substitution inside shell code, which both extractors find; so the work is the
length of the call times a constant, and no count of texts is needed.

debt: `_DEPTH` levels, `executed.command_texts`' own bound.
      Upgrade trigger: a replayed session reads a protected file nested deeper.
"""

import collections

from .cwdwalk import Walk
from .executed import executed_view
from .scripts import SHELLS, _shell_operand
from .shellglob import LOCAL_SHELLS, local_shell_payloads
from .shellview import (HEREDOC_OPEN, head_of, heredocs, statement_spans,
                        strip_heredocs, substitution_spans)

__all__ = ["CALL", "SUBSTITUTION", "SHELL_CODE", "FED", "Text", "local_texts",
           "feeds_a_shell"]

CALL = "call"
SUBSTITUTION = "substitution"
SHELL_CODE = "shell code"
FED = "fed here-document"

_DEPTH = 3

Text = collections.namedtuple("Text", "kind text cwds")


def local_texts(cmd, start):
    """[Text] — the call itself first, then everything it nests."""
    out = []
    seen = set()
    frontier = [Text(CALL, cmd or "", start)]
    for level in range(_DEPTH + 1):
        nested = []
        for item in frontier:
            key = (item.text, tuple(item.cwds))
            if not item.text.strip() or key in seen:
                continue
            seen.add(key)
            out.append(item)
            if level < _DEPTH:
                nested.extend(_inside(item))
        frontier = nested
    return out


def _inside(item):
    text = item.text
    out = []
    walk = None
    if "$(" in text or "`" in text:
        walk = Walk(text, item.cwds)
        for a, b, _backquoted in substitution_spans(executed_view(text)):
            out.append(Text(SUBSTITUTION, text[a:b], walk.at(a)))
    if any(shell in text for shell in LOCAL_SHELLS):
        # A here-document's body is text, not statements of this command.
        code = strip_heredocs(text)
        walk = walk or Walk(text, item.cwds)
        for a, b in walk.spans:
            out.extend(Text(SHELL_CODE, payload, walk.at(a))
                       for payload in local_shell_payloads(code[a:b], depth=1))
        if "<<" in text:
            for doc in heredocs(text):
                if doc.spans and feeds_a_shell(doc):
                    out.append(Text(FED, doc.body, walk.at(doc.spans[0][0] - 1)))
    return out


def feeds_a_shell(doc):
    """Does a local shell read this here-document as its PROGRAM?

    `bash <<EOF` and `cat <<EOF | sh` do. `bash build.sh; cat > notes.md <<EOF`
    has a shell on the same line and feeds it nothing, and `bash x.sh <<EOF`
    hands a script its input.
    """
    line = doc.opener
    spans = statement_spans(line)
    for index, (a, b) in enumerate(spans):
        m = HEREDOC_OPEN.search(line[a:b])
        if not m or m.group(2) != doc.tag:
            continue
        reader = line[a:b]
        if head_of(reader) not in SHELLS and index + 1 < len(spans):
            following = spans[index + 1][0]
            if line[b:following].strip() not in ("|", "|&"):
                return False
            reader = line[following:spans[index + 1][1]]
        return head_of(reader) in SHELLS and _shell_operand(reader)[0] == "stdin"
    return False
