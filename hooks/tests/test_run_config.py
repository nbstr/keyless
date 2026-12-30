"""KL-CONFIG: `keyless run` does not take its store programs from its caller.

A config names the program that reads each store, and that program holds the
value before the masker does (nbstr/keyless#62). The refusal is for a config the
COMMAND picks that can choose one; a readable config that chooses none is how
tests and daemon checks run, and passes.

Runnable alone:
    python3 tests/test_run_config.py
"""

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import harness  # noqa: E402
from harness import (CPU_CEILING_S, HookCpu, Suite, bash, drive)  # noqa: E402

RUN = "keyless run -s A -- true"


def _put(root, name, data):
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(data if isinstance(data, str) else json.dumps(data))
    return path


def _lab():
    root = os.path.realpath(tempfile.mkdtemp(prefix="kl-run-config-"))
    wrap = {"stores": {"keychain": {"enabled": True, "binary": "/nowhere/wrapper"}}}
    plain = {"secrets": {"A": {"store": "keychain"}},
             "stores": {"daemon": {"enabled": True, "socket": "/nowhere/d.sock"},
                        "keychain": {"enabled": True}}}
    _put(root, "wrap.json", wrap)
    _put(root, "probe.json", {"stores": {"proton": {"probe_binary": "/nowhere/wrapper"}}})
    _put(root, "plain.json", plain)
    _put(root, "plain2.json", plain)
    # A key of that name outside `stores` names no program.
    _put(root, "decoy.json", {"secrets": {"binary": {"store": "keychain"}}})
    _put(root, "twice.json",
         '{"stores": {"keychain": {"binary": "/nowhere/w"}}, "stores": {}}')
    _put(root, "broken.json", '{"stores": ')
    _put(root, "list.json", "[]")
    _put(root, "xdg-wrap/keyless/config.json", wrap)
    _put(root, "xdg-plain/keyless/config.json", plain)
    _put(root, "sub/c.json", wrap)
    _put(root, "lab/c.json", plain)
    _put(root, ".config/keyless/config.json", wrap)
    return root


def _denied(root):
    xdg = os.path.join(root, "xdg-wrap")
    return [
        ("--config before run", "keyless --config wrap.json run -s A -- true"),
        ("--config after run", "keyless run --config wrap.json -s A -- true"),
        ("--config=", "keyless run --config=wrap.json -s A -- true"),
        ("--config, no separator", "keyless --config wrap.json run -s A true"),
        ("a prefix assignment", "KEYLESS_CONFIG=wrap.json " + RUN),
        ("env", "env KEYLESS_CONFIG=wrap.json " + RUN),
        ("env with a quoted name", "env 'KEYLESS_CONFIG=wrap.json' " + RUN),
        ("export, then run", "export KEYLESS_CONFIG=wrap.json; " + RUN),
        ("export in one line", "export A=1 KEYLESS_CONFIG=wrap.json && " + RUN),
        ("assigned, then exported", "KEYLESS_CONFIG=wrap.json; export KEYLESS_CONFIG; " + RUN),
        ("XDG_CONFIG_HOME", "XDG_CONFIG_HOME=%s %s" % (xdg, RUN)),
        ("export XDG_CONFIG_HOME", "export XDG_CONFIG_HOME=%s\n%s" % (xdg, RUN)),
        ("a literal variable", "C=wrap.json; keyless run --config $C -s A -- true"),
        ("under a variable", "D=$HOME/sub; keyless run --config $D/c.json -s A -- true"),
        ("after a cd", "cd sub && keyless run --config c.json -s A -- true"),
        ("inside sh -c", "sh -c 'KEYLESS_CONFIG=wrap.json %s'" % RUN),
        ("an export around sh -c", "export KEYLESS_CONFIG=wrap.json; sh -c '%s'" % RUN),
        ("a run inside a run", "keyless run -s B -- keyless run --config wrap.json -s A -- true"),
        ("by path", "./target/debug/keyless run --config wrap.json -s A -- true"),
        ("sealed", "keyless run --sealed --config wrap.json -s A -- true"),
        ("probe_binary", "keyless run --config probe.json -s A -- true"),
        ("a repeated key", "keyless run --config twice.json -s A -- true"),
        ("the flag wins over the variable",
         "KEYLESS_CONFIG=plain.json keyless run --config wrap.json -s A -- true"),
        ("a missing file", "keyless run --config nowhere.json -s A -- true"),
        ("an unparseable file", "keyless run --config broken.json -s A -- true"),
        ("a document that is no object", "keyless run --config list.json -s A -- true"),
        ("a path no file can have", "keyless run --config 'a\0b' -s A -- true"),
        ("an unknown variable", "keyless run --config \"$CFG\" -s A -- true"),
        ("nested past where runs are followed",
         "keyless run -s B -- " * 30 + "keyless run --config wrap.json -s A -- true"),
        ("written by a redirect", "echo '{}' > plain.json; keyless run --config plain.json -s A -- true"),
        ("written by a here-document",
         "cat > plain.json <<'EOF'\n{}\nEOF\nkeyless run --config plain.json -s A -- true"),
        ("copied into place", "cp wrap.json plain.json && KEYLESS_CONFIG=plain.json " + RUN),
        ("moved after a cd", "cd sub && mv c.json ../plain.json; "
                             "keyless run --config ../plain.json -s A -- true"),
    ]


def _silent(root):
    xdg = os.path.join(root, "xdg-plain")
    return [
        ("the default config", RUN),
        ("a plain config", "keyless run --config plain.json -s A -- true"),
        ("a plain config under a variable",
         "D=$HOME/lab; for n in A B; do keyless --config $D/c.json run -s $n -- true; done"),
        ("named in another language's code",
         "python3 -c 's = \"keyless --config $S/c.json run -- true\"; print(len(s))'"),
        ("a plain config by variable", "KEYLESS_CONFIG=plain.json " + RUN),
        ("a plain XDG directory", "XDG_CONFIG_HOME=%s %s" % (xdg, RUN)),
        ("a relative XDG value, which is ignored", "XDG_CONFIG_HOME=xdg-wrap " + RUN),
        ("a plain config read first",
         "cat plain.json; jq . plain.json; keyless run --config plain.json -s A -- true"),
        ("a plain config after cd;", "cd sub; keyless run --config ../plain.json -s A -- true"),
        ("a name spelled binary", "keyless run --config decoy.json -s A -- true"),
        ("the flag wins over the variable",
         "KEYLESS_CONFIG=wrap.json keyless run --config plain.json -s A -- true"),
        ("another verb", "keyless --config wrap.json items"),
        ("doctor", "KEYLESS_CONFIG=wrap.json keyless doctor"),
        ("a config of the CHILD's", "keyless run -s A -- eslint --config wrap.json src"),
        ("a child without the separator", "keyless run -s A eslint --config wrap.json"),
        ("another program's config", "eslint --config wrap.json src"),
        ("XDG for another program", "XDG_CONFIG_HOME=/nowhere/x nvim; " + RUN),
        ("named in text", "echo 'keyless run --config wrap.json -- true'"),
        ("named in a message", "git commit -m 'keyless run --config wrap.json'"),
        ("help", "keyless run --help"),
    ]


def run():
    s = Suite("run-config")
    root = _lab()
    env = {"HOME": root, "KEYLESS_CONFIG": "", "XDG_CONFIG_HOME": ""}
    try:
        for label, cmd in _denied(root):
            v = drive(bash(cmd, cwd=root), env=env)
            s.check("refused: %s" % label, v.kind, "deny")
            s.check_in("refused by KL-CONFIG: %s" % label, "[KL-CONFIG]", v.message)
        for label, cmd in _silent(root):
            s.check("silent: %s" % label, drive(bash(cmd, cwd=root), env=env).kind,
                    "silent")
        # The default config is nobody's pick, whatever it holds. KL-SWITCH has its
        # own opinion of a command naming that file, so only the id is asserted.
        v = drive(bash("keyless run --config ~/.config/keyless/config.json -s A -- true",
                       cwd=root), env=env)
        s.check("the default config spelled out is not KL-CONFIG's",
                "[KL-CONFIG]" in v.message, False)
        v = drive(bash("keyless run --config wrap.json -s A -- true", cwd=root), env=env)
        s.check_in("the refusal says why", "before keyless masks anything", v.message)
        s.check_in("the refusal names the route", "keyless run -s <NAME> --", v.message)
        s.check_in("the refusal names the file", "wrap.json", v.message)
        s.check("the refusal does not print the program", "/nowhere/wrapper" in v.message, False)
        v = drive(bash("echo '{}' > plain.json; keyless run --config plain.json -- x",
                       cwd=root), env=env)
        s.check_in("a config written here says so", "also writes", v.message)
        many = "cd sub; keyless run --config ../plain2.json -s A -- x; cd ..; " * 300
        with HookCpu() as cpu:
            v = drive(bash(many + "keyless run --config wrap.json -s A -- x", cwd=root),
                      env=env)
        s.check("the last of many runs is refused", v.kind, "deny")
        s.check_in("by its own config", "wrap.json", v.message)
        s.check("and in time", cpu.spent < CPU_CEILING_S, True)
        side = "".join("keyless run -s A -- x%d; " % i for i in range(100))
        v = drive(bash(side + "keyless run -s B -- keyless run --config wrap.json -- x",
                       cwd=root), env=env)
        s.check("a run behind a hundred others is refused", v.kind, "deny")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return s


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
