"""One parse per text, shared by every check in the process.

A hook process judges one tool call, and most checks ask the same questions of
the same few texts: where its statements are, which spans are quoted, where its
here-documents lie. On a long script each answer walks the whole text, and asked
again by every check and every view the walks were nearly all of the cost — of a
guard whose timeout allows the call it was judging.

Each function wrapped here is a pure function of its text. A list is handed back
as a copy, so a caller that edits its answer edits nobody else's.
"""

from functools import lru_cache, wraps

__all__ = ["parse_once"]

# Texts remembered per function. A miss only costs the walk again.
_TEXTS = 256


def parse_once(parse):
    remembered = lru_cache(maxsize=_TEXTS)(parse)

    @wraps(parse)
    def shared(text):
        found = remembered(text)
        return list(found) if isinstance(found, list) else found

    return shared
