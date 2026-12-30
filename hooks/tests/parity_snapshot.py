"""Snapshots and placeholders for the parity corpus.

A case must replay on any machine, so every temporary directory it names is
captured as a content-addressed tree and every machine path becomes a
placeholder. `export_corpus.py` documents the placeholders; this module is the
machinery behind them, shared by the exporter and the generated source.
"""

import base64
import hashlib
import inspect
import json
import os
import re
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))

# Files larger than this are not snapshotted. No fixture comes near it; a tree
# that does is a test pointing a payload at something it did not build.
_MAX_FILE = 4 << 20
_MAX_ENTRIES = 2000

# A run of one character at least this long is stored as [char, count]. The
# battery's size caps are tested with megabyte payloads of one repeated
# character, and the corpus carries the cap's rule without carrying the bytes.
_RUN = 4096
_RUN_RE = re.compile(r"(.)\1{%d,}" % (_RUN - 1), re.S)


def pack(text):
    """`{"text": t}`, or `{"runs": [[piece, count], ...]}` when `t` holds a long run."""
    if len(text) < _RUN or not _RUN_RE.search(text):
        return {"text": text}
    runs, at = [], 0
    for m in _RUN_RE.finditer(text):
        if m.start() > at:
            runs.append([text[at:m.start()], 1])
        runs.append([m.group(1), m.end() - m.start()])
        at = m.end()
    if at < len(text):
        runs.append([text[at:], 1])
    return {"runs": runs}


class ExportRefused(Exception):
    """The export would carry something it must not. Nothing is written."""


# ── temp roots: which directories a case depends on ────────────────────────

def _temp_bases():
    base = tempfile.gettempdir()
    out = {base, os.path.realpath(base), "/tmp", "/private/tmp"}
    return sorted(out, key=len, reverse=True)


_BASES = _temp_bases()
_ROOT_RE = re.compile("(%s)/([A-Za-z0-9._-]+)" % "|".join(re.escape(b) for b in _BASES))


def _listing():
    out = set()
    for base in _BASES:
        try:
            out.update(os.path.join(base, name) for name in os.listdir(base))
        except OSError:
            continue
    return frozenset(out)


# What the temp directories held before any suite ran. None of it is a fixture:
# a test that names `/tmp/x` means a path, and copying whatever another program
# keeps there would publish that program's file.
#
# debt: a file another program creates there DURING the export is still copied.
#       Upgrade trigger: a corpus diff shows a tree no suite wrote.
_NOT_OURS = _listing()


# A sibling reached relatively: `../<name>` from a case whose cwd is a tree.
# `../../x` climbs out of the tree and names no sibling called `..`.
_SIBLING_RE = re.compile(r"\.\./(?!\.\.?(?:/|$))([A-Za-z0-9._-]+)")


def _roots_in(text):
    """Existing directories and files, direct children of a temp base, that
    `text` names: absolutely, or as `../<name>` beside another one."""
    found = []
    for m in _ROOT_RE.finditer(text):
        path = m.group(0)
        if path not in _NOT_OURS and not os.path.islink(path) and (
                os.path.isdir(path) or os.path.isfile(path)):
            found.append(path)
    base = tempfile.gettempdir()
    for m in _SIBLING_RE.finditer(text):
        path = os.path.join(base, m.group(1))
        if path not in _NOT_OURS and os.path.isdir(path) and not os.path.islink(path):
            found.append(path)
    return found


# ── snapshots ───────────────────────────────────────────────────────────────

def _file_root_name(root):
    """A file root's name inside its tree. `mkstemp` names are random, and a
    random name would make the export differ on every run, so only the
    extension, which a reader may act on, survives."""
    return "file" + os.path.splitext(root)[1]


# What `hook-decisions.jsonl` stamps each row with. A state directory a test
# hands `drive` carries earlier rows; the engine only appends to that file, so
# their timestamps are not an input, and left in they would change every run.
_TS_RE = re.compile(r'"ts":"[0-9T:Z-]+"')
_TS_FIXED = '"ts":"1970-01-01T00:00:00Z"'

# A socket a test names under `/tmp` carries the test process's pid. Nothing
# listens there in a replay either way, and the pid would change every run.
_PID_RE = re.compile(r"(/tmp/[A-Za-z0-9._]+)-%d-" % os.getpid())


def _entries(root):
    """Every entry under `root`, sorted, as (relpath, kind, mode, payload).

    A root that is a file is a tree holding that one file, so a config written
    with `mkstemp` replays at `@TREE:<id>@/<its name>`."""
    if os.path.isfile(root):
        with open(root, "rb") as fh:
            data = fh.read()
        if len(data) > _MAX_FILE:
            raise ExportRefused("%s is %d bytes; no fixture is that large" % (root, len(data)))
        return 0o700, [(_file_root_name(root), "file", os.stat(root).st_mode & 0o7777, data)]
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, root)
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            mode = st.st_mode & 0o7777
            if os.path.islink(full):
                out.append((rel, "symlink", mode, os.readlink(full)))
            elif os.path.isdir(full):
                out.append((rel, "dir", mode, None))
            elif os.path.isfile(full):
                if st.st_size > _MAX_FILE:
                    raise ExportRefused("%s is %d bytes; no fixture is that large"
                                        % (rel, st.st_size))
                try:
                    with open(full, "rb") as fh:
                        data = fh.read()
                    if name == "hook-decisions.jsonl":
                        data = _TS_RE.sub(_TS_FIXED, data.decode("utf-8", "replace")).encode()
                    out.append((rel, "file", mode, data))
                except OSError:
                    # An unreadable file is a fixture too (a permission test).
                    out.append((rel, "file", mode, b""))
            # sockets and fifos are a live server's, never a fixture
            if len(out) > _MAX_ENTRIES:
                raise ExportRefused("%s holds more than %d entries" % (root, _MAX_ENTRIES))
    try:
        root_mode = os.stat(root).st_mode & 0o7777
    except OSError:
        root_mode = 0o700
    return root_mode, out


class Normaliser(object):
    """Turns machine paths into placeholders and snapshots what they name."""

    def __init__(self, state_dir):
        self.state_dir = state_dir
        self.home = os.path.expanduser("~")
        self.trees = {}           # id -> tree record
        self._ids = {}            # root path -> id (per case; contents can change)

    # Order matters: the longest, most specific spelling first.
    def _fixed(self):
        pairs = []
        for path, token in ((self.state_dir, "@STATE@"), (REPO, "@REPO@"),
                            (self.home, "@HOME@"),
                            (tempfile.gettempdir(), "@TMPBASE@")):
            if path:
                pairs.append((os.path.realpath(path), token))
                pairs.append((path, token))
        return pairs

    def text(self, s, ids, self_root=None):
        """Replace every known root in `s`. `ids` maps root path -> tree id."""
        subs = []
        for root, tid in ids.items():
            if root == self_root:
                subs.append((os.path.realpath(root), "@SELF@"))
                subs.append((root, "@SELF@"))
            elif os.path.isfile(root):
                name = _file_root_name(root)
                subs.append((os.path.realpath(root), "@REALTREE:%s@/%s" % (tid, name)))
                subs.append((root, "@TREE:%s@/%s" % (tid, name)))
            else:
                subs.append((os.path.realpath(root), "@REALTREE:%s@" % tid))
                subs.append((root, "@TREE:%s@" % tid))
                # Trees are built side by side, so a sibling is `../<id>`.
                subs.append(("../" + os.path.basename(root), "../@TREENAME:%s@" % tid))
        subs.extend(self._fixed())
        # Longest first, and never re-substitute inside a placeholder.
        subs.sort(key=lambda p: len(p[0]), reverse=True)
        seen = set()
        uniq = []
        for a, b in subs:
            if a and a not in seen:
                seen.add(a)
                uniq.append((a, b))
        s = _PID_RE.sub(r"\1-0-", s)
        if not uniq:
            return s
        pattern = re.compile("|".join(re.escape(a) for a, _ in uniq))
        table = dict(uniq)
        return pattern.sub(lambda m: table[m.group(0)], s)

    def roots(self, texts):
        """The closure of temp roots named by `texts` and by the files they hold."""
        pending = []
        for t in texts:
            pending.extend(_roots_in(t))
        found = []
        while pending:
            r = pending.pop()
            if r in found or self._is_state(r):
                continue
            found.append(r)
            _, entries = _entries(r)
            for _rel, kind, _mode, data in entries:
                if kind == "file":
                    pending.extend(_roots_in(data.decode("utf-8", "replace")))
                elif kind == "symlink":
                    pending.extend(_roots_in(data))
        # Nested roots: a root inside another root is reached through it.
        return sorted(found)

    def _is_state(self, path):
        sd = self.state_dir
        return bool(sd) and (path == sd or os.path.realpath(path) == os.path.realpath(sd))

    def snapshot(self, roots):
        """Snapshot every root and return {root: tree id}. Ids are content hashes."""
        raw = {r: _entries(r) for r in roots}
        # Each tree's hash is taken over its contents with every root (its own
        # included) replaced by a stable ordinal token, then over the ids of the
        # trees it names. Content-addressed, so the same fixture built by two
        # tests is one tree.
        provisional = {r: "R%d" % i for i, r in enumerate(roots)}
        ids = {}
        for _ in range(len(roots) + 1):
            changed = False
            for r in roots:
                h = hashlib.sha256()
                mode, entries = raw[r]
                h.update(b"mode:%o\n" % mode)
                names = dict((x, ids.get(x, provisional[x])) for x in roots)
                for rel, kind, emode, data in entries:
                    h.update(("%s\0%s\0%o\0" % (rel, kind, emode)).encode())
                    if kind == "file":
                        h.update(self.text(data.decode("utf-8", "surrogateescape"),
                                           names, self_root=r).encode("utf-8", "surrogateescape"))
                    elif kind == "symlink":
                        h.update(self.text(data, names, self_root=r).encode())
                    h.update(b"\n")
                tid = h.hexdigest()[:16]
                if ids.get(r) != tid:
                    ids[r] = tid
                    changed = True
            if not changed:
                break
        for r in roots:
            tid = ids[r]
            if tid in self.trees:
                continue
            mode, entries = raw[r]
            out = []
            for rel, kind, emode, data in entries:
                e = {"path": rel, "kind": kind, "mode": emode}
                if kind == "file":
                    try:
                        e.update(pack(self.text(data.decode("utf-8"), ids, self_root=r)))
                    except UnicodeDecodeError:
                        e["b64"] = base64.b64encode(data).decode()
                elif kind == "symlink":
                    e["target"] = self.text(data, ids, self_root=r)
                out.append(e)
            self.trees[tid] = {"id": tid, "mode": mode, "entries": out}
        return ids


# ── cases ───────────────────────────────────────────────────────────────────

def _site():
    """The test function that made this call: `module.function`."""
    for frame in inspect.stack()[2:]:
        mod = os.path.basename(frame.filename)
        if mod.startswith("test_") and mod.endswith(".py"):
            return "%s.%s" % (mod[:-3], frame.function)
    return "unknown"


class Recorder(object):
    def __init__(self, normaliser, source):
        self.n = normaliser
        self.source = source
        self.cases = {}
        self.order = []
        self.counts = {}

    def record(self, stdin_bytes, env_overrides, site, state=None, observed=None,
               hooks_json=None):
        env = dict((k, v) for k, v in (env_overrides or {}).items())
        texts = [stdin_bytes.decode("utf-8", "replace")] + list(env.values())
        if hooks_json is not None:
            texts.append(hooks_json)
        roots = self.n.roots(texts)
        state_tree = None
        if state is not None and not self.n._is_state(state):
            roots = sorted(set(roots + [state]))
        ids = self.n.snapshot(roots)
        if state is not None and state in ids:
            state_tree = ids[state]

        def norm(s):
            out = self.n.text(s, ids)
            if state is not None:
                out = out.replace(state, "@STATE@")
            return out

        case = {"source": self.source, "site": site}
        try:
            text = stdin_bytes.decode("utf-8")
            packed = pack(norm(text))
            if "text" in packed:
                case["stdin"] = packed["text"]
            else:
                case["stdin_runs"] = packed["runs"]
        except UnicodeDecodeError:
            case["stdin_b64"] = base64.b64encode(stdin_bytes).decode()
        case["env"] = dict((k, norm(v)) for k, v in sorted(env.items()))
        if hooks_json is not None:
            case["hooks_json"] = norm(hooks_json)
        case["trees"] = sorted(set(ids.values()))
        if state_tree:
            case["state_tree"] = state_tree
        if observed is not None:
            case["observed"] = observed
        key = json.dumps(dict((k, v) for k, v in case.items()
                              if k not in ("site", "observed")), sort_keys=True)
        digest = hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()[:12]
        case["id"] = "%s/%s#%s" % (self.source, site, digest)
        self.counts[site] = self.counts.get(site, 0) + 1
        if case["id"] not in self.cases:
            self.cases[case["id"]] = case
            self.order.append(case["id"])
        return case["id"]


def _observed(verdict):
    return {"kind": verdict.kind, "exit": verdict.exit_code}
