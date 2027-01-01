"""Other coding agents' credential files, at the home each agent's variable moved.

`config.DEFAULT_PROTECTED` names every file below at its default home (`~/.codex/
auth.json`, ...). An agent's own variable moves that home, and then the same
file sits somewhere no `~/` entry names; `moved` writes the protected entries
for it from `paths.resolve`, which reads those variables by the one rule both
engines share. `src/hook/agent_stores.rs` is this file in the other language.
"""

import os

__all__ = ["AGENT_STORES", "moved"]

# Where each agent's credential files sit inside its home, by the home's name in
# `paths.resolve`. When the agent's own variable moves that home, `load` protects
# the same files at the moved path too. Sources, read 2026-12-31:
#
#   Codex CLI — "Codex caches login details locally in a plaintext file at
#     ~/.codex/auth.json", and "`file` stores credentials in auth.json under
#     CODEX_HOME (defaults to ~/.codex)" (learn.chatgpt.com/docs/auth). Its MCP
#     OAuth fallback, `.credentials.json`, is the basename entry above.
#   Gemini CLI — `mcp-oauth-tokens.json` is in its docs (docs/tools/mcp-server.md);
#     the login files are in its source: `gemini-credentials.json` is the
#     keychain's file fallback, encrypted under a key derived from the host and
#     user names, so any local process can open it; `oauth_creds.json` is the
#     older plaintext login it still migrates from; `a2a-oauth-tokens.json`
#     holds agent tokens. GEMINI_CLI_HOME is "the root directory for Gemini CLI's
#     user-level configuration and storage", with `.gemini` inside it.
#   GitHub Copilot CLI — without a keychain the token is stored "in a plaintext
#     configuration file, by default at ~/.copilot/config.json"; `providers.json`
#     holds API keys "stored as plain text"; `mcp-oauth-config/` and
#     `mcp-secrets/` are the MCP token fallbacks. "COPILOT_HOME replaces the
#     entire ~/.copilot path" (docs.github.com, Copilot CLI config directory
#     reference). `settings.json` is its configuration and stays readable.
#   Grok Build (formerly the Cursor CLI) — "Grok stores credentials in
#     ~/.grok/auth.json", with MCP OAuth tokens in `~/.grok/mcp_credentials.json`
#     (its user guide, 02-authentication.md); `$GROK_HOME` sets the home
#     (docs.grok.com/build/settings). `config.toml` is configuration and stays
#     readable.
AGENT_STORES = [
    ("codex_home", ["auth.json"]),
    ("gemini_dir", ["oauth_creds.json", "gemini-credentials.json",
                    "mcp-oauth-tokens.json", "a2a-oauth-tokens.json"]),
    ("copilot_home", ["config.json", "providers.json", "mcp-oauth-config/*",
                      "mcp-secrets/*"]),
    ("grok_home", ["auth.json", "mcp_credentials.json"]),
]

# The variable that moves each home, as `paths.resolve` names its source.
_AGENT_VARIABLES = {
    "codex_home": "CODEX_HOME",
    "gemini_dir": "GEMINI_CLI_HOME",
    "copilot_home": "COPILOT_HOME",
    "grok_home": "GROK_HOME",
}


def _glob_escaped(text):
    """`text` as a glob that matches only itself: `*`, `?` and `[` each in a
    set of its own, as `glob.escape` writes them."""
    return "".join("[%s]" % c if c in "*?[" else c for c in text)


def moved(resolved):
    """The `AGENT_STORES` files at each home its agent's variable moved, as
    anchored patterns. A home at its default adds nothing: the `~/` entries in
    `DEFAULT_PROTECTED` already name it."""
    out = []
    for name, files in AGENT_STORES:
        where, source = resolved[name]
        if source != _AGENT_VARIABLES[name]:
            continue
        home = _glob_escaped(os.path.normpath(where))
        out.extend(home.rstrip("/") + "/" + f for f in files)
    return out
