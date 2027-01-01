"""Contract for KL-FILE over other coding agents' login stores (#208).

A Claude Code session must not read another agent's credentials by path: the
Codex CLI's, the Gemini CLI's, the GitHub Copilot CLI's and Grok Build's. Three
classes of case, each against decoys in a temporary home:

  * a read of every store is refused — `cat`, the Read tool, `cp` out, an
    interpreter opening it, a script file the call runs;
  * the files beside each store stay readable — its settings, its hooks, its MCP
    configuration — and so do a project's own `auth.json` and `config.json` and
    keyless's own config, because every entry is a PATH and never a basename;
  * each agent's own variable moves its home, and the moved store is refused
    while the default one still is; an empty variable moves nothing, and a home
    whose name holds glob characters protects that one directory and no other.
"""

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import DECOY, Suite, bash, drive, read  # noqa: E402
from keyless_hooks import agent_stores, config, paths  # noqa: E402
from keyless_hooks.checks import file_read  # noqa: E402

# Each store, by its path under the home, and the files beside it that are not
# credentials.
STORES = [
    ".codex/auth.json",
    ".gemini/oauth_creds.json",
    ".gemini/gemini-credentials.json",
    ".gemini/mcp-oauth-tokens.json",
    ".gemini/a2a-oauth-tokens.json",
    ".copilot/config.json",
    ".copilot/providers.json",
    ".copilot/mcp-oauth-config/server.json",
    ".copilot/mcp-secrets/index.json",
    ".grok/auth.json",
    ".grok/mcp_credentials.json",
]
BESIDE = [
    ".codex/config.toml",
    ".codex/hooks.json",
    ".gemini/settings.json",
    ".gemini/antigravity/mcp_config.json",
    ".copilot/settings.json",
    ".copilot/mcp-config.json",
    ".copilot/hooks/hooks.json",
    ".grok/config.toml",
    ".grok/hooks.json",
    ".config/keyless/config.json",
]


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def _tree():
    root = tempfile.mkdtemp(prefix="keyless-agents-")
    home = os.path.join(root, "home")
    for rel in STORES:
        _write(os.path.join(home, rel),
               json.dumps({"access_token": DECOY["generic"]}) + "\n")
    for rel in BESIDE:
        _write(os.path.join(home, rel), '{"model": "m"}\n')
    project = os.path.join(root, "project")
    for name in ("auth.json", "config.json"):
        _write(os.path.join(project, name), '{"route": "/login"}\n')
    _write(os.path.join(project, "read.sh"), "cat ~/.codex/auth.json\n")
    return root, home, project


def run():
    s = Suite("contract-agent-stores")
    root, home, project = _tree()
    try:
        env = {"HOME": home}
        _refused(s, home, project, env)
        _beside_is_silent(s, home, project, env)
        _moved(s, root, home, project)
        _escaped(s)
        _needle(s)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return s


def _refused(s, home, project, env):
    for rel in STORES:
        tilde = "~/" + rel
        full = os.path.join(home, rel)
        s.check("refused: cat %s" % tilde,
                drive(bash("cat %s" % tilde, cwd=project), env=env).kind, "deny")
        s.check("refused: cat %s, spelled absolute" % rel,
                drive(bash("cat %s" % full, cwd=project), env=env).kind, "deny")
        s.check("rewritten: Read %s" % rel,
                drive(read(full, cwd=project), env=env).kind, "rewrite")
        s.check("refused: cp %s out" % tilde,
                drive(bash("cp %s ./copied.json" % tilde, cwd=project),
                      env=env).kind, "deny")
        s.check("refused: an interpreter opening %s" % rel,
                drive(bash("python3 -c \"print(open('%s').read())\"" % full,
                           cwd=project), env=env).kind, "deny")
    s.check("refused: a script file that prints ~/.codex/auth.json",
            drive(bash("bash read.sh", cwd=project), env=env).kind, "deny")


def _beside_is_silent(s, home, project, env):
    for rel in BESIDE:
        s.check("silent: cat ~/%s" % rel,
                drive(bash("cat ~/%s" % rel, cwd=project), env=env).kind, "silent")
        s.check("silent: Read %s" % rel,
                drive(read(os.path.join(home, rel), cwd=project), env=env).kind,
                "silent")
    # The basenames every agent store shares with ordinary projects.
    for name in ("auth.json", "config.json"):
        s.check("silent: a project's own %s" % name,
                drive(bash("cat %s" % name, cwd=project), env=env).kind, "silent")
        s.check("silent: Read a project's own %s" % name,
                drive(read(os.path.join(project, name), cwd=project),
                      env=env).kind, "silent")
        s.check("silent: a project's own %s, spelled absolute" % name,
                drive(bash("cat %s/%s" % (project, name), cwd=project),
                      env=env).kind, "silent")


def _moved(s, root, home, project):
    moved = os.path.join(root, "moved")
    cases = [
        # (variable, value, the store it moves, a non-credential beside it)
        ("CODEX_HOME", os.path.join(moved, "codex"), "auth.json", "config.toml"),
        ("GEMINI_CLI_HOME", os.path.join(moved, "gem"), ".gemini/oauth_creds.json",
         ".gemini/settings.json"),
        ("COPILOT_HOME", os.path.join(moved, "cp"), "config.json", "settings.json"),
        ("COPILOT_HOME", os.path.join(moved, "cp"), "mcp-oauth-config/s.json",
         "hooks/hooks.json"),
        ("GROK_HOME", os.path.join(moved, "gk"), "auth.json", "config.toml"),
        ("GROK_HOME", os.path.join(moved, "gk"), "mcp_credentials.json",
         "config.toml"),
    ]
    default = {"CODEX_HOME": ".codex/auth.json",
               "GEMINI_CLI_HOME": ".gemini/oauth_creds.json",
               "COPILOT_HOME": ".copilot/config.json",
               "GROK_HOME": ".grok/auth.json"}
    for var, where, store, beside in cases:
        _write(os.path.join(where, store), '{"token": "%s"}\n' % DECOY["generic"])
        _write(os.path.join(where, beside), '{"model": "m"}\n')
        target = os.path.join(where, store)
        cmd = "cat %s" % target
        on = {"HOME": home, var: where}
        s.check("moved by %s: %s is refused" % (var, store),
                drive(bash(cmd, cwd=project), env=on).kind, "deny")
        s.check("moved by %s: Read %s is rewritten" % (var, store),
                drive(read(target, cwd=project), env=on).kind, "rewrite")
        s.check("moved by %s: the default %s is still refused" % (var, default[var]),
                drive(bash("cat ~/%s" % default[var], cwd=project), env=on).kind,
                "deny")
        s.check("moved by %s: %s beside it stays silent" % (var, beside),
                drive(bash("cat %s" % os.path.join(where, beside), cwd=project),
                      env=on).kind, "silent")
        s.check("control: %s unset, the moved %s is silent" % (var, store),
                drive(bash(cmd, cwd=project), env={"HOME": home}).kind, "silent")
        s.check("control: %s empty, the moved %s is silent" % (var, store),
                drive(bash(cmd, cwd=project), env={"HOME": home, var: ""}).kind,
                "silent")
    # GEMINI_CLI_HOME is the directory `.gemini` sits in, not `.gemini` itself.
    gem = os.path.join(moved, "gem")
    _write(os.path.join(gem, "oauth_creds.json"), '{"model": "m"}\n')
    s.check("GEMINI_CLI_HOME: a store outside its .gemini is not the store",
            drive(bash("cat %s/oauth_creds.json" % gem, cwd=project),
                  env={"HOME": home, "GEMINI_CLI_HOME": gem}).kind, "silent")


def _escaped(s):
    # A home whose name is itself a glob: unescaped, `c[x]*` matches `cx1` too.
    root = tempfile.mkdtemp(prefix="keyless-agents-glob-")
    try:
        odd = os.path.join(root, "c[x]*")
        sibling = os.path.join(root, "cx1")
        for d in (odd, sibling):
            _write(os.path.join(d, "auth.json"), '{"token": "%s"}\n' % DECOY["generic"])
        on = {"HOME": os.path.join(root, "home"), "CODEX_HOME": odd}
        s.check("a home named like a glob: its own store is protected",
                drive(read(os.path.join(odd, "auth.json"), cwd=root), env=on).kind,
                "rewrite")
        s.check("a home named like a glob: a directory the glob would match is not",
                drive(read(os.path.join(sibling, "auth.json"), cwd=root),
                      env=on).kind, "silent")
        resolved = paths.resolve(environ={"HOME": "/h", "CODEX_HOME": "/a/c[x]*?/"})
        s.check("the moved pattern escapes every glob character",
                agent_stores.moved(resolved), ["/a/c[[]x][*][?]/auth.json"])
        s.check("no variable set, nothing is added",
                agent_stores.moved(paths.resolve(environ={"HOME": "/h"})), [])
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _needle(s):
    # An all-glob basename (`mcp-secrets/*`) once gave the needle an empty
    # alternative, which matches every text, so every script a call ran was read
    # as if it named a store.
    needle = file_read._needle(config.Config())
    s.check("the default needle does not match a text naming no store",
            needle.search("echo hello"), None)
    s.check("the needle still matches a text naming an all-glob store",
            bool(needle.search("cat ~/.copilot/mcp-secrets/index.json")), True)


if __name__ == "__main__":
    raise SystemExit(0 if run().report() else 1)
