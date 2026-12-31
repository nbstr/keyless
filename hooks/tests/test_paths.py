"""One rule for where keyless keeps its files, in both languages.

`keyless_hooks/paths.py` and `src/paths/resolve.rs` are the same rule written
twice, so neither may be trusted on its own reading: both are run against the
table in `hooks/tests/paths_resolver.json`, this file here and `resolver_table` in
`src/paths/resolve_tests.rs` there. Then the rule is driven through the hook
itself, because a resolver nobody calls fixes nothing:

  * a guards' switch under a custom `XDG_CONFIG_HOME` turns this engine off
   , with the same payload refused while the switch is absent;
  * the installer's user-scope settings file follows `CLAUDE_CONFIG_DIR`;
  * `served` reads keyless's config where the CLI does, and takes a daemon
    answer with no `names` field as the empty list `keylessd` means by it.
"""

import json
import os
import shutil
import socket
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import install  # noqa: E402
from harness import Suite, bash, drive  # noqa: E402
from keyless_hooks import paths, served  # noqa: E402

# Inside hooks/, so a copy of the pack (tests/mutate.py) carries it too.
TABLE = os.path.join(HERE, "paths_resolver.json")


def _table(suite):
    with open(TABLE) as fh:
        cases = json.load(fh)["cases"]
    compared = 0
    for case in cases:
        for key in case["env"]:
            suite.check("%s: %s is a variable the rule reads" % (case["name"], key),
                        key in paths.VARIABLES, True)
        passwd = case["passwd"]
        got = paths.resolve(environ=case["env"], passwd=lambda: passwd,
                            claude_dir_flag=case["claude_dir_flag"])
        suite.check("%s: every path is expected" % case["name"],
                    sorted(got), sorted(case["expect"]))
        for key, want in case["expect"].items():
            suite.check("%s: %s" % (case["name"], key), list(got.get(key, ())), want)
            compared += 1
    suite.check("the table compared every path of every case",
                compared >= 18 * 13 and compared == len(cases) * 13, True)


def _switch_under_xdg(suite):
    root = tempfile.mkdtemp(prefix="keyless-paths-")
    try:
        xdg = os.path.join(root, "xdg")
        # `drive` points KEYLESS_HOOKS_CONFIG at a file that does not exist;
        # empty is unset, so the rule falls through to XDG_CONFIG_HOME.
        env = {"KEYLESS_HOOKS_CONFIG": "", "XDG_CONFIG_HOME": xdg}
        refused = drive(bash("cat .env"), env=env)
        suite.check("control: with no switch the read is refused", refused.kind, "deny")
        os.makedirs(os.path.join(xdg, "keyless"))
        with open(os.path.join(xdg, "keyless", "hooks.json"), "w") as fh:
            json.dump({"enabled": False}, fh)
        off = drive(bash("cat .env"), env=env)
        suite.check("a switch under XDG_CONFIG_HOME turns the engine off",
                    off.kind, "silent")
        # The same file under ~/.config, with XDG_CONFIG_HOME set elsewhere, is
        # not the switch: the rule names exactly one file.
        home = os.path.join(root, "home")
        os.makedirs(os.path.join(home, ".config", "keyless"))
        shutil.copy(os.path.join(xdg, "keyless", "hooks.json"),
                    os.path.join(home, ".config", "keyless", "hooks.json"))
        other = dict(env, HOME=home, XDG_CONFIG_HOME=os.path.join(root, "empty"))
        suite.check("a switch outside the resolved directory is not read",
                    drive(bash("cat .env"), env=other).kind, "deny")
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _installer_follows_claude_config_dir(suite):
    saved = {k: os.environ.get(k) for k in ("CLAUDE_CONFIG_DIR", "KEYLESS_CLAUDE_DIR")}
    try:
        os.environ.pop("KEYLESS_CLAUDE_DIR", None)
        os.environ["CLAUDE_CONFIG_DIR"] = "/elsewhere/claude"
        suite.check("the installer's settings file follows CLAUDE_CONFIG_DIR",
                    install.settings_path("user"), "/elsewhere/claude/settings.json")
        os.environ["KEYLESS_CLAUDE_DIR"] = "/mine"
        suite.check("KEYLESS_CLAUDE_DIR outranks CLAUDE_CONFIG_DIR",
                    install.settings_path("user"), "/mine/settings.json")
        suite.check("--claude-dir outranks both",
                    install.settings_path("user", "/flag"), "/flag/settings.json")
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _stand_in(path, reply):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)
    # Bounded, so a lookup that never dials fails this check instead of
    # hanging the battery.
    listener.settimeout(5)

    def serve():
        try:
            conn, _ = listener.accept()
        except OSError:
            listener.close()
            return
        with conn:
            conn.recv(65536)
            conn.sendall(reply)
        listener.close()
    thread = threading.Thread(target=serve)
    thread.start()
    return thread


def _served_reads_the_resolved_config(suite):
    root = tempfile.mkdtemp(prefix="kl-srv-", dir="/tmp")
    saved = {k: os.environ.get(k) for k in ("KEYLESS_CONFIG", "XDG_CONFIG_HOME", "KEYLESS_SOCKET")}
    try:
        xdg = os.path.join(root, "xdg")
        os.makedirs(os.path.join(xdg, "keyless"))
        sock = os.path.join(root, "d.sock")
        with open(os.path.join(xdg, "keyless", "config.json"), "w") as fh:
            json.dump({"secrets": {"DECLARED": {}},
                       "stores": {"daemon": {"enabled": True, "socket": sock}}}, fh)
        os.environ.pop("KEYLESS_CONFIG", None)
        os.environ.pop("KEYLESS_SOCKET", None)
        os.environ["XDG_CONFIG_HOME"] = xdg
        thread = _stand_in(sock, b'{"v":1,"status":"info"}\n')
        got = served.served()
        thread.join()
        suite.check("served reads the config under XDG_CONFIG_HOME, and a daemon "
                    "serving no name is a complete answer",
                    (sorted(got.names), got.complete), (["DECLARED"], True))
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(root, ignore_errors=True)


def run():
    suite = Suite("test_paths")
    _table(suite)
    _switch_under_xdg(suite)
    _installer_follows_claude_config_dir(suite)
    _served_reads_the_resolved_config(suite)
    return suite


if __name__ == "__main__":
    sys.exit(0 if run().report() else 1)
