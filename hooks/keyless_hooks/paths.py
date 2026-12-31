"""Where every file of keyless lives, decided in one place.

The same rule as `src/paths/resolve.rs`, in this language. Setup, `disable`,
`enable`, `doctor` and the Rust engine resolve through that file; this engine
resolves through this one; and both are held to one table of cases,
`hooks/tests/paths_resolver.json`, by `hooks/tests/test_paths.py` here and by
`resolver_table` there. While each reader resolved its own paths they
disagreed: `keyless disable` wrote the guards' switch under `$XDG_CONFIG_HOME`
and this engine read `~/.config`, so the switch did nothing (#142).

Every variable is read the same way: set and non-empty, or as good as unset.

    home             HOME, trailing / dropped; the password database; "."
    config home      XDG_CONFIG_HOME when absolute; <home>/.config
    state home       XDG_STATE_HOME when absolute; <home>/.local/state
    config           KEYLESS_CONFIG; <config home>/keyless/config.json
    audit            KEYLESS_AUDIT; <state home>/keyless/audit.jsonl
    receipt          KEYLESS_RECEIPT; <state home>/keyless/setup-receipt.json
    hooks_config     KEYLESS_HOOKS_CONFIG; <config home>/keyless/hooks.json
    hooks_state      KEYLESS_HOOKS_STATE; <state home>/keyless
    claude_dir       --claude-dir; KEYLESS_CLAUDE_DIR; CLAUDE_CONFIG_DIR;
                     <home>/.claude
    codex_home       CODEX_HOME; <home>/.codex
    gemini_dir       GEMINI_CLI_HOME/.gemini; <home>/.gemini
    copilot_home     COPILOT_HOME; <home>/.copilot
    grok_home        GROK_HOME; <home>/.grok

The last four are other coding agents' homes, each moved by that agent's own
variable. They are not keyless's files: `config.py` protects the credential
files inside them, and it needs a moved home to know where those files went.

A relative XDG value is ignored, as the XDG Base Directory specification
requires. An explicit override is taken as written. Each answer is a
`(path, source)` pair, the source naming what chose it.
"""

import os

__all__ = ["VARIABLES", "passwd_home", "resolve", "path"]

VARIABLES = (
    "HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "KEYLESS_CONFIG",
    "KEYLESS_AUDIT", "KEYLESS_RECEIPT", "KEYLESS_HOOKS_CONFIG",
    "KEYLESS_HOOKS_STATE", "KEYLESS_CLAUDE_DIR", "CLAUDE_CONFIG_DIR",
    "CODEX_HOME", "GEMINI_CLI_HOME", "COPILOT_HOME", "GROK_HOME",
)

CLAUDE_DIR_FLAG = "--claude-dir"

_NAME = "keyless"


def passwd_home():
    """The calling user's home directory from the password database, or None."""
    try:
        import pwd
        home = pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, KeyError, OSError):
        return None
    return home or None


def _trimmed(home):
    return home.rstrip("/") or "/"


def resolve(environ=None, passwd=passwd_home, claude_dir_flag=None):
    """Every path by the rule above, as `{name: (path, source)}`.

    `environ` defaults to the process environment and `passwd` to the password
    database, so a test supplies both. Never raises.
    """
    env = os.environ if environ is None else environ

    def var(name):
        value = env.get(name)
        return value if value else None

    raw = var("HOME")
    if raw is not None:
        home = (_trimmed(raw), "HOME")
    else:
        found = passwd()
        home = (found, "passwd") if found else (".", "cwd")

    def base(name, *fallback):
        value = var(name)
        if value is not None and value.startswith("/"):
            return (value, name)
        return (os.path.join(home[0], *fallback), home[1])

    config_home = base("XDG_CONFIG_HOME", ".config")
    state_home = base("XDG_STATE_HOME", ".local", "state")

    def file(name, under, *tail):
        value = var(name)
        if value is not None:
            return (value, name)
        return (os.path.join(under[0], _NAME, *tail), under[1])

    if claude_dir_flag:
        claude_dir = (claude_dir_flag, CLAUDE_DIR_FLAG)
    elif var("KEYLESS_CLAUDE_DIR") is not None:
        claude_dir = (var("KEYLESS_CLAUDE_DIR"), "KEYLESS_CLAUDE_DIR")
    elif var("CLAUDE_CONFIG_DIR") is not None:
        claude_dir = (var("CLAUDE_CONFIG_DIR"), "CLAUDE_CONFIG_DIR")
    else:
        claude_dir = (os.path.join(home[0], ".claude"), home[1])

    def agent(name, inside, default):
        """`<$name>/<inside>` when the variable is set, else `<home>/<default>`."""
        value = var(name)
        if value is not None:
            return (os.path.join(value, inside) if inside else value, name)
        return (os.path.join(home[0], default), home[1])

    return {
        "home": home,
        "config_home": config_home,
        "state_home": state_home,
        "config": file("KEYLESS_CONFIG", config_home, "config.json"),
        "audit": file("KEYLESS_AUDIT", state_home, "audit.jsonl"),
        "receipt": file("KEYLESS_RECEIPT", state_home, "setup-receipt.json"),
        "hooks_config": file("KEYLESS_HOOKS_CONFIG", config_home, "hooks.json"),
        "hooks_state": file("KEYLESS_HOOKS_STATE", state_home),
        "claude_dir": claude_dir,
        "codex_home": agent("CODEX_HOME", "", ".codex"),
        "gemini_dir": agent("GEMINI_CLI_HOME", ".gemini", ".gemini"),
        "copilot_home": agent("COPILOT_HOME", "", ".copilot"),
        "grok_home": agent("GROK_HOME", "", ".grok"),
    }


def path(name):
    """One resolved path from the process environment."""
    return resolve()[name][0]
