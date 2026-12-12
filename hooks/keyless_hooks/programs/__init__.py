"""Does the program an interpreter is handed WRITE a path, or only read it?

`python3 -c 'json.load(open(p))'` names a settings file and reads it. A check
that judged every interpreter statement naming the file as a write refused that
read in every session, and the only spelling it left a session for looking at
the file was the one it was never told about. This package answers the question
the check actually has: for one statement and one path, is the path written?

    source      what program the statement runs — `-c`/`-e`/`--eval` code, a
                here-string, a here-document, or text piped from `echo`/`printf`
    python      Python, read through Python's own parser
    scripted    Perl, Ruby, JavaScript and PHP, read by a token scan

A program that cannot be recovered, or is in a language not read here, WRITES:
that is how every interpreter statement was judged before, and an answer this
package cannot give is never turned into a read.
"""

from ..shellview import candidate_operands
from . import python, scripted
from .shellword import produced_program
from .source import LANGUAGE, doc_for, source_of

__all__ = ["Program", "program_of", "produced_program", "doc_for", "LANGUAGE"]


class Program(object):
    """One statement's program, ready to be asked about one path at a time."""

    __slots__ = ("source",)

    def __init__(self, source):
        self.source = source

    @property
    def stdin(self):
        return self.source.stdin

    def fed(self, text):
        return Program(self.source.fed(text))

    def writes(self, names):
        """True when this program may write a path `names` accepts.

        `names(value)` answers for one string the program holds: does it denote
        the path, or a directory above or below it?
        """
        src = self.source
        if not src.known or src.inplace or src.stdin:
            return True
        for text in src.texts:
            if src.language == "python":
                if python.writes(text, names):
                    return True
            elif scripted.writes(src.language, text):
                return True
        return False

    def candidates(self):
        """Every string in the program text that could name a file."""
        out = []
        for text in self.source.texts:
            blanked = text.replace("'", " ").replace('"', " ").replace("`", " ")
            out.extend(candidate_operands(blanked))
        return out

    def spelled(self):
        return "\n".join(self.source.texts)


def program_of(stmt, head, doc=None):
    """The `Program` this statement runs, or None for a head that is not an
    interpreter this package reads."""
    source = source_of(stmt, head, doc)
    return None if source is None else Program(source)
