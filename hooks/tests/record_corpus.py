#!/usr/bin/env python3
"""Record real tool calls as parity cases, with every literal replaced.

    python3 hooks/tests/record_corpus.py --transcript <file.jsonl> [...]
    python3 hooks/tests/record_corpus.py --self-test

The third parity corpus of the ADR "the binary is the only artifact", and the
only one never committed: it writes `tests/hook_parity/recorded.jsonl`, which
`.gitignore` keeps out of the repository. It reads ONLY the transcript files it is given; it never looks for
one on its own, so nothing is recorded that somebody did not name.

Each tool call keeps its structure (the tool, which fields it has, the shell
grammar around every word) and loses every literal:

  * a credential-shaped value, as the fingerprint classifier finds it, becomes a
    canary with the same prefix, alphabet and length;
  * a word the engine has a table for (a command, a protected file name, a
    shell keyword, a vault verb) is kept, because it is what the engine decides
    on;
  * every other word becomes a stand-in of the same character classes, the
    same word always the same stand-in within one recording, from a key that
    is drawn fresh for the recording and kept nowhere;
  * the session's working directory becomes the battery's fixture tree, so a
    path keeps its basename's class and loses where it was.

Then two detectors read the output, and a case either passes both or is not
written: the fingerprint classifier must find nothing but canaries this run
made, and every word must be a kept table word, a stand-in or a canary. No
value reaches the file, and no person's path or project name either.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOOKS_ROOT = os.path.dirname(HERE)
REPO = os.path.dirname(HOOKS_ROOT)
OUT = os.path.join(REPO, "tests", "hook_parity", "recorded.jsonl")

sys.path.insert(0, HERE)
sys.path.insert(0, HOOKS_ROOT)

from keyless_hooks import config as C  # noqa: E402
from keyless_hooks import fingerprint  # noqa: E402

TOOLS = ("Bash", "Read", "Write", "Edit", "MultiEdit", "Grep", "Glob", "NotebookEdit",
         "NotebookRead")

_WORD = re.compile(r"[A-Za-z0-9_]+")

SHELL_WORDS = frozenset("""
if then else elif fi for while until do done case esac in function select time
export unset set declare local readonly source eval exec command builtin env
echo printf cat head tail less more grep sed awk cut sort uniq tr wc tee xargs
find ls cd pwd cp mv rm mkdir touch chmod ln diff git npm npx pnpm yarn node
python python3 pip ruby perl php bash sh zsh curl wget docker kubectl make cargo
go true false null HOME PATH USER PWD TMPDIR EOF PY JS
""".split())


def _vocabulary():
    """Every word the engine's own tables name, plus the shell's."""
    words = set(SHELL_WORDS)
    cfg = C.Config()
    for key in ("protected", "allowed", "non_readers", "interpreters", "pattern_tools",
                "pattern_subcommands", "secret_segments"):
        for item in getattr(cfg, key):
            for x in (item if isinstance(item, (list, tuple)) else [item]):
                if isinstance(x, str):
                    words.update(_WORD.findall(x))
    for row in list(cfg.vault_verbs) + list(cfg.vendor_runners):
        for x in row:
            if isinstance(x, str):
                # A regex cell: keep its plain words only.
                words.update(w for w in _WORD.findall(x) if len(w) > 1)
    return frozenset(w for w in words if not w.isdigit())


class Masker(object):
    def __init__(self, key=None):
        self.key = key or secrets.token_bytes(32)
        self.vocab = _vocabulary()
        self.standins = set()
        self.canaries = set()

    def _stream(self, label, word):
        return hmac.new(self.key, ("%s\0%s" % (label, word)).encode(), hashlib.sha256).digest()

    def _same_class(self, word, label):
        stream = self._stream(label, word)
        out = []
        for i, ch in enumerate(word):
            b = stream[i % len(stream)] ^ (i // len(stream))
            if ch.isdigit():
                out.append("0123456789"[b % 10])
            elif ch.isupper():
                out.append("ABCDEFGHIJKLMNOPQRSTUVWXYZ"[b % 26])
            elif ch.islower():
                out.append("abcdefghijklmnopqrstuvwxyz"[b % 26])
            else:
                out.append(ch)
        return "".join(out)

    def canary(self, value):
        """Same prefix (up to the first separator), same alphabet, same length."""
        m = re.match(r"^([A-Za-z]{1,8}[_\-.])", value)
        prefix = m.group(1) if m else ""
        body = value[len(prefix):]
        masked = []
        word = "CANARY"
        for i, ch in enumerate(body):
            if ch.isalpha():
                c = word[i % len(word)]
                masked.append(c if ch.isupper() else c.lower())
            elif ch.isdigit():
                masked.append("0")
            else:
                masked.append(ch)
        out = prefix + "".join(masked)
        self.canaries.add(out)
        return out

    def _word(self, word):
        if word in self.vocab or word.isdigit() and len(word) <= 4:
            return word
        out = self._same_class(word, "w")
        if out in self.vocab:
            out = self._same_class(word + "\0", "w")
        self.standins.add(out)
        return out

    def text(self, s):
        if not s:
            return s
        found = sorted(fingerprint.scan(s), key=lambda f: f.start)
        pieces, at = [], 0
        for f in found:
            start, end = f.start, f.end
            if start < at:
                continue
            pieces.append(_WORD.sub(lambda m: self._word(m.group(0)), s[at:start]))
            pieces.append(self.canary(s[start:end]))
            at = end
        pieces.append(_WORD.sub(lambda m: self._word(m.group(0)), s[at:]))
        return "".join(pieces)

    def path(self, p, cwd, root):
        """A path under `cwd` lands under `root`; any other loses its directories.
        The basename's class survives: a table word stays, the rest is stood in."""
        if p.startswith(cwd.rstrip("/") + "/"):
            rel = p[len(cwd.rstrip("/")) + 1:]
            return root + "/" + "/".join(self.text(seg) for seg in rel.split("/"))
        if p.startswith("/"):
            return root + "/" + self.text(os.path.basename(p))
        return self.text(p)

    def value(self, v, cwd, root, key=None):
        if isinstance(v, str):
            if key in ("file_path", "path", "notebook_path"):
                return self.path(v, cwd, root)
            if cwd and cwd in v:
                v = v.replace(cwd, root)
                return root.join(self.text(part) for part in v.split(root))
            return self.text(v)
        if isinstance(v, dict):
            return dict((k, self.value(x, cwd, root, k)) for k, x in v.items())
        if isinstance(v, list):
            return [self.value(x, cwd, root) for x in v]
        return v


class Refused(Exception):
    pass


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def detect(masker, payload, root):
    """Both detectors. Raises Refused naming what survived."""
    for s in _strings(payload):
        for f in fingerprint.scan(s):
            span = s[f.start:f.end]
            if span not in masker.canaries and not any(span in c for c in masker.canaries):
                raise Refused("the classifier found a %s that is no canary" % f.kind)
        for w in _WORD.findall(s.replace(root, " ")):
            if (w in masker.vocab or w in masker.standins or w.isdigit()
                    or any(w in c for c in masker.canaries)):
                continue
            raise Refused("a word survived masking unreplaced")


def tool_calls(lines):
    """(tool, input, cwd) for every tool call in a Claude Code transcript."""
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        msg = row.get("message") if isinstance(row, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if not isinstance(content, list):
            continue
        for block in content:
            if (isinstance(block, dict) and block.get("type") == "tool_use"
                    and block.get("name") in TOOLS and isinstance(block.get("input"), dict)):
                yield block["name"], block["input"], row.get("cwd") or ""


def record(lines, masker, root):
    """Masked payloads, and how many calls were refused."""
    out, refused = [], 0
    for tool, tool_input, cwd in tool_calls(lines):
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool,
                   "tool_input": masker.value(tool_input, cwd, root),
                   "cwd": root, "session_id": "recorded-session"}
        try:
            detect(masker, payload["tool_input"], root)
        except Refused:
            refused += 1
            continue
        out.append(payload)
    return out, refused


def _fixture_root():
    """The battery's fixture tree id, as the committed corpus names it."""
    path = os.path.join(REPO, "tests", "hook_parity", "generated.jsonl")
    with open(path) as fh:
        first = json.loads(fh.readline())
    return "@TREE:%s@" % first["trees"][0], first["trees"][0]


def _case(payload, tree):
    stdin = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    digest = hashlib.sha256(stdin.encode()).hexdigest()[:12]
    return {"id": "recorded/%s#%s" % (payload["tool_name"], digest), "source": "recorded",
            "site": "recorded.%s" % payload["tool_name"], "stdin": stdin, "env": {},
            "trees": [tree]}


def self_test():
    """A synthetic transcript, decoys only, through the real masker."""
    import harness
    secret = harness.DECOY["github_pat"]
    cwd = "/somewhere/acme-project"
    transcript = [json.dumps({"cwd": cwd, "message": {"content": [
        {"type": "tool_use", "name": "Bash",
         "input": {"command": "cd %s/payments && GH=%s gh pr list | grep invoice" % (cwd, secret)}},
        {"type": "tool_use", "name": "Read", "input": {"file_path": cwd + "/billing/.env"}},
        {"type": "tool_use", "name": "Write",
         "input": {"file_path": cwd + "/notes.md", "content": "acme quarterly figures\n"}},
    ]}})]
    m = Masker(key=b"\0" * 32)
    root = "@TREE:fixture@"
    cases, refused = record(transcript, m, root)
    blob = json.dumps(cases)
    problems = []
    for leaked in (secret, "acme", "payments", "billing", "somewhere", "invoice", "quarterly"):
        if leaked in blob:
            problems.append("%r reached the output" % leaked)
    if len(cases) != 3 or refused:
        problems.append("%d cases, %d refused; want 3 and 0" % (len(cases), refused))
    kept = cases[0]["tool_input"]["command"] if cases else ""
    for word in ("cd", "gh", "grep"):
        if not re.search(r"\b%s\b" % word, kept):
            problems.append("the table word %r was not kept" % word)
    if not any(c.startswith("ghp_") and len(c) == len(secret) for c in m.canaries):
        problems.append("the credential's canary lost its prefix or length")
    if cases and not cases[1]["tool_input"]["file_path"].endswith("/.env"):
        problems.append("a protected basename lost its class")
    # Control: a masker that lets one word through is refused by the detector.
    leaky = Masker(key=b"\0" * 32)
    real_word = leaky._word
    leaky._word = lambda w: w if w == "invoice" else real_word(w)
    _, leaky_refused = record(transcript, leaky, root)
    if leaky_refused != 1:
        problems.append("the detector let a surviving word through (%d refused)" % leaky_refused)
    # Control: a masker that lets a credential through is refused too.
    blind = Masker(key=b"\0" * 32)
    blind.canary = lambda v: v
    _, blind_refused = record(transcript, blind, root)
    if blind_refused < 1:
        problems.append("the detector let a credential through")
    for p in problems:
        sys.stderr.write("FAIL  %s\n" % p)
    print("record_corpus self-test: %s" % ("ok" if not problems else "%d failures" % len(problems)))
    return 1 if problems else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--transcript", action="append", default=[],
                    help="a transcript file to read; nothing is read unless named")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.transcript:
        ap.error("name at least one --transcript; this tool never looks for one")
    root, tree = _fixture_root()
    masker = Masker()
    cases, refused = [], 0
    for path in args.transcript:
        with open(path, encoding="utf-8", errors="replace") as fh:
            got, bad = record(fh, masker, root)
        cases.extend(got)
        refused += bad
    seen = {}
    for payload in cases:
        c = _case(payload, tree)
        seen[c["id"]] = c
    with open(OUT, "w", encoding="utf-8") as fh:
        for cid in sorted(seen):
            fh.write(json.dumps(seen[cid], sort_keys=True, ensure_ascii=False) + "\n")
    print("recorded %d cases, refused %d" % (len(seen), refused))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
