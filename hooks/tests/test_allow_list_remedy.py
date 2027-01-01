"""Contract: the refusals that offer the allow-list prescribe a config that works.

`config._merge_list` reads a bare list key as a REPLACEMENT and `<key>_add` as
an extension. So the key a refusal names decides what its reader's config does:

* **The premise.** `{"allowed": [x]}` leaves x alone in the list and every default
  exemption gone — `.env.example` is read as a credential file again — while
  `{"allowed_add": [x]}` keeps every default and adds x. Held through the loader
  and through a whole hook call, from the person's file and from the project's.
* **The file gates** (KL-CLOBBER, KL-DEST, KL-FILE, KL-HEREDOC, KL-WRITE) name
  `allowed_add` through `secretpaths.ALLOW_LIST_REMEDY`, and never "add it to
  `allowed`".
* **The vault gates** (KL-VAULT, KL-RUNNER) never offer the allow-list at all: no
  row in `vault_verbs` or `vendor_runners` reads it, and a config exempting every
  path leaves both verdicts as they were. Each names its own key instead.

Runnable alone:
    python3 tests/test_allow_list_remedy.py
"""

import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import Suite, bash, drive  # noqa: E402

from keyless_hooks import config  # noqa: E402
from keyless_hooks.checks import (clobber, dest_write, file_read,  # noqa: E402
                                  heredoc_write, literal_write)
from keyless_hooks.secretpaths import ALLOW_LIST_REMEDY  # noqa: E402

ENV = "." + "env"
EXAMPLE = ENV + ".example"
EXTENDING = "`allowed_add` in ~/.config/keyless/hooks.json"
REPLACING = "to `allowed` in"


def run():
    s = Suite("allow-list-remedy")
    work = tempfile.mkdtemp(prefix="keyless-remedy-")
    del _LOADS[:]
    try:
        _the_bare_key_replaces_and_the_add_key_extends(s, work)
        _a_whole_call_agrees_with_the_loader(s, work)
        _every_file_gate_names_the_extending_key(s)
        _the_vault_gates_never_offer_the_list(s, work)
        _the_list_is_read_in_one_place(s)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return s


_LOADS = []


def _config_file(work, name, body):
    path = os.path.join(work, name)
    with open(path, "w") as fh:
        json.dump(body, fh)
    return path


def _load(work, person_body=None, project_body=None):
    # Fixed names under `work`, never `mkdtemp`: a random name would reach a
    # recorded case and make every corpus export differ from the last.
    _LOADS.append(None)
    project = os.path.join(work, "project-%d" % len(_LOADS))
    os.mkdir(project)
    if project_body is not None:
        _config_file(project, ".keyless-hooks.json", project_body)
    person = _config_file(work, "person-%s.json" % os.path.basename(project),
                          person_body or {})
    saved = os.environ.get("KEYLESS_HOOKS_CONFIG")
    os.environ["KEYLESS_HOOKS_CONFIG"] = person
    try:
        return config.load(project)
    finally:
        if saved is None:
            os.environ.pop("KEYLESS_HOOKS_CONFIG", None)
        else:
            os.environ["KEYLESS_HOOKS_CONFIG"] = saved


def _the_bare_key_replaces_and_the_add_key_extends(s, work):
    defaults = list(config.DEFAULT_ALLOWED)
    s.check("the defaults exempt the example file", EXAMPLE in defaults, True)
    s.check("the bare key from the person's file replaces the defaults",
            _load(work, {"allowed": ["fixtures/.env"]}).allowed, ["fixtures/.env"])
    s.check("the add key from the person's file keeps every default",
            _load(work, {"allowed_add": ["fixtures/.env"]}).allowed,
            defaults + ["fixtures/.env"])
    s.check("the bare key from the project file replaces the defaults",
            _load(work, None, {"allowed": ["fixtures/.env"]}).allowed,
            ["fixtures/.env"])
    s.check("the add key from the project file keeps every default",
            _load(work, None, {"allowed_add": ["fixtures/.env"]}).allowed,
            defaults + ["fixtures/.env"])
    # The same through `_merge_list` itself, by length: one entry, one list of
    # one; one entry added, one more than the defaults. The default count is
    # read, never written here, so a change to the defaults moves both sides.
    bare = config._merge_list(config.DEFAULT_ALLOWED, {"allowed": ["x"]}, "allowed")
    add = config._merge_list(config.DEFAULT_ALLOWED, {"allowed_add": ["x"]}, "allowed")
    s.check("_merge_list: a bare key of one is a list of one", len(bare), 1)
    s.check("_merge_list: the bare key drops the example file", EXAMPLE in bare, False)
    s.check("_merge_list: an add key of one is the defaults plus one",
            len(add), len(config.DEFAULT_ALLOWED) + 1)
    s.check("_merge_list: the add key keeps the example file", EXAMPLE in add, True)


def _the_list_is_read_in_one_place(s):
    # The vault gates can say "no row here reads it" only while that is true.
    # `cfg.allowed` is consulted by `secretpaths.is_allowed` alone; every file
    # gate reaches it through that function, and no module in the vault arm —
    # `vault_cli`, `vendor_runner`, `vaultscan` — names the attribute at all.
    root = os.path.dirname(config.__file__)
    readers = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if not name.endswith(".py"):
                continue
            path = os.path.join(dirpath, name)
            with open(path) as fh:
                for line in fh:
                    code = line.split("#", 1)[0]
                    if re.search(r"\bcfg\.allowed\b", code):
                        readers.append(os.path.relpath(path, root))
    s.check("cfg.allowed is read in secretpaths alone",
            sorted(set(readers)), ["secretpaths.py"])
    for name in ("checks/vault_cli.py", "checks/vendor_runner.py", "vaultscan.py"):
        with open(os.path.join(root, name)) as fh:
            code = "\n".join(ln.split("#", 1)[0] for ln in fh)
        s.check("%s reads no allow-list" % name,
                bool(re.search(r"\.allowed\b|is_allowed|is_protected", code)), False)


def _a_whole_call_agrees_with_the_loader(s, work):
    tree = os.path.join(work, "tree")
    os.mkdir(tree)
    for name in (EXAMPLE, "fixture" + ENV):
        with open(os.path.join(tree, name), "w") as fh:
            fh.write("HOST=example\n")
    bare = _config_file(work, "bare.json", {"allowed": ["fixture" + ENV]})
    add = _config_file(work, "add.json", {"allowed_add": ["fixture" + ENV]})

    # A shell read, because the Read tool is redirected to a names-only view
    # rather than refused, and only the refusal offers the allow list.
    cat = lambda name: bash("cat " + name, tree)  # noqa: E731
    s.check("with no config the example file reads",
            drive(cat(EXAMPLE)).kind, "silent")
    s.check("the bare key refuses the example file it dropped",
            drive(cat(EXAMPLE), env={"KEYLESS_HOOKS_CONFIG": bare}).kind, "deny")
    s.check("the add key still lets the example file read",
            drive(cat(EXAMPLE), env={"KEYLESS_HOOKS_CONFIG": add}).kind, "silent")
    s.check("the add key exempts the path it names",
            drive(cat("fixture" + ENV), env={"KEYLESS_HOOKS_CONFIG": add}).kind,
            "silent")
    refused = drive(cat("fixture" + ENV))
    s.check("unlisted, the same path is refused", refused.kind, "deny")
    s.check_in("the refusal a reader acts on names the extending key",
               EXTENDING, refused.message)


def _offers(s, label, message):
    s.check_in(label + " names the shared remedy", ALLOW_LIST_REMEDY, message)
    s.check_in(label + " names allowed_add", EXTENDING, message)
    s.check(label + " never names the replacing key", REPLACING in message, False)


def _every_file_gate_names_the_extending_key(s):
    _offers(s, "KL-CLOBBER replace", clobber._replace_message("ln", "/p/.env", ENV))
    _offers(s, "KL-CLOBBER remove", clobber._remove_message("rm", "/p/.env", ENV))
    _offers(s, "KL-DEST", dest_write._deny_text("/p/.env", ENV, [], "", "Edit"))
    _offers(s, "KL-FILE", file_read._deny_text("/p/.env", ENV, [], "", "Read"))
    _offers(s, "KL-HEREDOC", heredoc_write._deny_message("x.sh", ["GitHub token"]))
    _offers(s, "KL-WRITE rewrite", literal_write._rewrite_message(
        ".env", ["github"], ["GitHub token"], ["TOKEN"], []))
    _offers(s, "KL-WRITE unsound", literal_write._unsound_message(".env", ["TOKEN"]))
    _offers(s, "KL-WRITE deny", literal_write._deny_message(
        "a.json", ["github"], ["GitHub token"]))
    s.check("the remedy leads with the extending key",
            ALLOW_LIST_REMEDY.startswith("`allowed_add` in "), True)
    s.check_in("the remedy warns off the replacing key",
               "the bare `allowed` key REPLACES the defaults", ALLOW_LIST_REMEDY)


def _never_offers(s, label, message, key):
    s.check_in(label + " names the key of its own row",
               "is in `%s` in ~/.config/keyless/hooks.json" % key, message)
    s.check(label + " never offers the shared remedy", ALLOW_LIST_REMEDY in message, False)
    s.check(label + " never names allowed_add", "allowed_add" in message, False)
    s.check_in(label + " says the allow-list changes nothing",
               "so putting this command there changes nothing.", message)


def _the_vault_gates_never_offer_the_list(s, work):
    everything = _config_file(work, "everything.json", {"allowed": ["*", "/*", "**"]})
    for label, cmd, key in (
            ("KL-VAULT", "op read op://v/i/f", "vault_verbs"),
            ("KL-RUNNER", "infisical run --env=prod -- npm start", "vendor_runners")):
        plain = drive(bash(cmd))
        s.check(label + " refuses", plain.kind, "deny")
        _never_offers(s, label, plain.message, key)
        exempt = drive(bash(cmd), env={"KEYLESS_HOOKS_CONFIG": everything})
        s.check(label + " is unmoved by an allow-list of every path",
                (exempt.kind, exempt.message), (plain.kind, plain.message))


if __name__ == "__main__":
    suite = run()
    raise SystemExit(0 if suite.report() else 1)
