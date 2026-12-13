#!/usr/bin/env python3
"""Break each rule of the path port and the path resolver on purpose, and
require the named test to notice.

    python3 -I tests/hook_paths/mutate.py            every mutant
    python3 -I tests/hook_paths/mutate.py --only S4,S5  some, by id prefix
    python3 -I tests/hook_paths/mutate.py --keep DIR    reuse DIR's build cache

The spec is `mutants.json` beside this file: per mutant, the file, an exact
`find` that must occur ONCE, its `replace`, and the cargo test arguments that
must fail. Every mutant runs in a copy of this checkout under a scratch
directory, never in the tree it was started from, and is judged three ways:

    killed           it compiled, and the test failed
    survived         it compiled, and the test passed: a rule nothing tests
    did not compile  no evidence either way, and reported as a failure of the
                     spec, because a mutant that does not compile kills nothing

Exit 0 only when every mutant was killed. Heavy: run it through `cq run`.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SPEC = os.path.join(HERE, "mutants.json")
TIMEOUT_S = 1500


def copy_tree(dest):
    listed = subprocess.run(
        ["git", "-C", REPO, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, stdout=subprocess.PIPE).stdout.split(b"\0")
    for raw in listed:
        if not raw:
            continue
        rel = raw.decode()
        src = os.path.join(REPO, rel)
        if not os.path.lexists(src):
            continue
        dst = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst, follow_symlinks=False)


def run(tree, target, args):
    env = dict(os.environ, CARGO_TARGET_DIR=target)
    try:
        proc = subprocess.run(["cargo", "test"] + args, cwd=tree, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return "killed (timed out)", ""
    text = proc.stdout.decode("utf-8", "replace")
    if proc.returncode == 0:
        return "survived", text
    if "could not compile" in text or "error[E" in text:
        return "did not compile", text
    return "killed", text


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only")
    parser.add_argument("--keep", help="a scratch directory to reuse")
    opts = parser.parse_args()
    with open(SPEC) as fh:
        mutants = json.load(fh)
    if opts.only:
        wanted = set(opts.only.split(","))
        mutants = [m for m in mutants if m["id"].split("-")[0] in wanted or m["id"] in wanted]
    scratch = opts.keep or tempfile.mkdtemp(prefix="kl-path-mutants-")
    tree = os.path.join(scratch, "tree")
    target = os.path.join(scratch, "target")
    if os.path.isdir(tree):
        shutil.rmtree(tree)
    copy_tree(tree)
    results = []
    for m in mutants:
        path = os.path.join(tree, m["file"])
        with open(path) as fh:
            pristine = fh.read()
        count = pristine.count(m["find"])
        if count != 1:
            results.append((m["id"], "dead anchor (%d matches)" % count))
            print("%-44s dead anchor (%d matches)" % (m["id"], count), flush=True)
            continue
        with open(path, "w") as fh:
            fh.write(pristine.replace(m["find"], m["replace"], 1))
        try:
            verdict, text = run(tree, target, m["test"])
        finally:
            with open(path, "w") as fh:
                fh.write(pristine)
        results.append((m["id"], verdict))
        print("%-44s %s" % (m["id"], verdict), flush=True)
        if verdict == "did not compile":
            tail = [l for l in text.splitlines() if l.startswith("error")][:3]
            print("    " + "\n    ".join(tail), flush=True)
    killed = sum(1 for _, v in results if v.startswith("killed"))
    print("\n%d mutants, %d killed (scope: %s)" % (
        len(results), killed, ", ".join(sorted({m["file"] for m in mutants}))))
    if not opts.keep:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0 if killed == len(results) and results else 1


if __name__ == "__main__":
    sys.exit(main())
