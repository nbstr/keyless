"""KL-SEEN prescribes rotation on evidence, not on a name.

`API_KEY=<something>` in a tool's output matches because of the name on the left,
which whoever printed it chose. `fingerprint` calls that NAME-KEYED and keeps it
apart from a vendor's shape and from the grammar around a value, which are
proof. The message follows the class (nbstr/keyless#92).

Every value is a decoy, and every name is invented.

Runnable alone:
    python3 tests/test_seen_evidence.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
from harness import DECOY, Suite, drive  # noqa: E402

NAMED = "ACME_API_KEY=%s\n" % DECOY["generic"]
VENDOR = "left over: %s\n" % DECOY["github_pat"]
POSITIONAL = "postgres://admin:%s@db.example.com/prod\n" % DECOY["generic"]

# What `keyless items` and `keyless fields` print: names, stores and the
# `-s ENV=NAME` a note carries. No value, so nothing to say.
LISTINGS = [
    "NAME                       STORE      STATE\n"
    "ACME_S3_SECRET_ACCESS_KEY  infisical  active\n"
    "ACME_DAYTONA_API_KEY       proton     active\n",
    "ACME_S3_SECRET_ACCESS_KEY  infisical  use -s "
    "AWS_SECRET_ACCESS_KEY=ACME_S3_SECRET_ACCESS_KEY\n",
    "ACME_DAYTONA_API_KEY  proton  -s DAYTONA_API_KEY=ACME_DAYTONA_API_KEY\n",
    "Router\n  username  text\n  password  concealed\n  api_key   concealed\n",
]


def _output(text):
    return drive({"hook_event_name": "PostToolUse", "tool_name": "Bash",
                  "tool_input": {"command": "x"},
                  "tool_response": {"stdout": text, "stderr": ""},
                  "cwd": harness.fixtures(), "session_id": "test-session"})


def run():
    s = Suite("seen-evidence")
    v = _output(NAMED)
    s.check("a name-keyed match is still reported", v.kind, "warn")
    s.check_in("it offers the discharge", "nothing needs doing", v.message)
    s.check_in("it says what the match rests on", "name on the left", v.message)
    s.check("it prescribes no rotation", "rotate" in v.message, False)
    s.check("it prints no value", DECOY["generic"] in v.message, False)
    for label, text in (("a vendor shape", VENDOR), ("a connection string", POSITIONAL),
                        ("a vendor shape beside a name", NAMED + VENDOR),
                        ("a name beside a vendor shape", VENDOR + NAMED)):
        v = _output(text)
        s.check("%s warns" % label, v.kind, "warn")
        s.check_in("%s still prescribes rotation" % label, "rotate", v.message)
        s.check("%s offers no discharge" % label,
                "nothing needs doing" in v.message, False)
    for index, text in enumerate(LISTINGS):
        s.check("a listing of names is silent: %d" % index, _output(text).kind, "silent")
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
