# One binary, one adapter per agent

_Status: proposed._

`keyless` guards one agent today, Claude Code. ADR 0006 already draws the seam this decision builds on: an adapter is the only code that knows an agent's wire format, and adding an agent is an adapter, its recorded payloads and expected outputs, and setup writing that agent's pointers. This decision says what the seam has to carry before a second agent fits through it, what each of the agents in view can actually honour, and how `keyless setup` registers with every agent it finds on a machine.

The agents in view are OpenAI's Codex CLI, Cursor, Google's Gemini CLI and GitHub Copilot. Every fact below about them comes from the vendor's own documentation, read on 2026-12-31 at the addresses listed under Sources. Where the documentation is silent, this decision says so and treats the behaviour as unknown until a recorded payload settles it. Vendor surfaces have already moved under this design once, so every agent's facts are re-read from its documentation when its adapter is built.

Two of the four are not what their names suggest today:

- **Cursor is now Grok Build.** `cursor.com` carries the banner "Cursor is now Grok Build", and its hooks pages redirect to `docs.grok.com`. The desktop app (the "Agents Window") still reads `.cursor/hooks.json` and `~/.cursor/hooks.json`. The terminal agent, Grok Build's TUI, has its own hook files under `~/.grok/hooks/` and also reads `.cursor/hooks.json` and `.claude/settings.json`.
- **Gemini CLI is retired for individual users.** Google's post of 2026-05-19 says Gemini CLI stopped serving Google AI Pro, Ultra and free users on 2026-06-18, with Antigravity CLI as its replacement; Gemini Code Assist Standard and Enterprise customers keep Gemini CLI. Antigravity CLI keeps hooks with a different format.

So the adapters this decision designs are `codex`, `cursor` (the Agents Window; the Grok Build TUI comes later, decision 5), `antigravity`, `gemini-cli` and `copilot`.

## What every agent offers

### Codex CLI

- **Session start: yes.** `SessionStart` with `source` of `startup`, `resume`, `clear`, `compact` or `fork`. Plain text on stdout is added as developer context, or JSON `hookSpecificOutput.additionalContext`.
- **Pre-tool: yes.** `PreToolUse`. Input: `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `model`, `permission_mode`, `turn_id`, `tool_name`, `tool_use_id`, `tool_input`. Shell calls and unified exec (`exec_command`) match `Bash`, with the command at `tool_input.command`; file edits are `apply_patch`, with the patch text at `tool_input.command`; MCP tools arrive as `mcp__<server>__<tool>` with their own arguments as `tool_input`.
- **Deny:** `hookSpecificOutput.permissionDecision: "deny"` with `permissionDecisionReason`; the older `{"decision": "block", "reason"}` and exit 2 with the reason on stderr are also accepted. The shape is Claude Code's.
- **Rewrite:** `updatedInput`, and only together with `permissionDecision: "allow"`; for `Bash` and `apply_patch` it must carry a string `command`. The documentation does not say whether that `allow` also skips Codex's own approval prompt.
- **Context:** `hookSpecificOutput.additionalContext` with no decision.
- **Post-tool: yes.** `PostToolUse` with `tool_response`; it also runs after a shell command that exits non-zero, and a block cannot undo what ran.
- **Tools the hook sees:** shell, `exec_command`, `apply_patch`, MCP tools the model calls, and other local function tools. Hosted tools such as `WebSearch`, direct MCP Apps calls and `write_stdin` are not seen. No separate file-read tool is documented, so a read is expected to be a shell call; a recorded payload has to confirm it.
- **Timeout:** `timeout` in seconds, default 600.
- **Failure:** unsupported output fields mark the run failed and the call continues. The local behaviour on a crash, a missing command, an exit other than 2 or a timeout is not documented; for cloud orchestration "A `PreToolUse` error, timeout, or malformed response can let the tool run". The page itself says to treat hooks as "a useful guardrail, not a complete enforcement boundary".
- **Config:** user `$CODEX_HOME/hooks.json` (`~/.codex/hooks.json`), or `[hooks]` inline in `config.toml`; project `.codex/hooks.json` once trusted; system `/etc/codex/hooks.json`. Hooks are on by default and off with `[features] hooks = false`.
- **Trust:** every non-managed hook must be reviewed and trusted, by hash, in the `/hooks` view before it runs, and a changed entry is skipped until trusted again. Setup cannot trust its own entry, and must not use `--dangerously-bypass-hook-trust`, which exists for automated tests.
- **Uninstall:** exact, by the receipt's record of the entries setup merged into `hooks.json`, as for Claude Code.
- **Instructions fallback:** `~/.codex/AGENTS.md`, read once per run. Not needed while `SessionStart` exists.
- **Re-verify against the vendor docs at implementation time.**

### Cursor (Grok Build's Agents Window)

- **Session start: yes, with two limits.** `sessionStart` returns `additional_context` and `env`. It is fire-and-forget, so the agent loop does not wait for it, and it does not run in cloud agents.
- **Pre-tool: yes.** `preToolUse` sees every tool, with `tool_name` values including `Shell`, `Read`, `Write`, `Grep`, `Delete`, `Task` and `MCP:<tool_name>`. Input: `conversation_id`, `generation_id`, `model`, `hook_event_name`, `cursor_version`, `workspace_roots`, `user_email`, `transcript_path`, `tool_name`, `tool_input`, `tool_use_id`, `cwd`. The narrower `beforeShellExecution`, `beforeMCPExecution` and `beforeReadFile` events also exist; `preToolUse` already covers what they see.
- **Deny:** `{"permission": "deny", "user_message", "agent_message"}`, or exit 2.
- **Rewrite:** `updated_input`. Whether it needs `permission: "allow"` is not documented.
- **Context:** none on `preToolUse`; `additional_context` exists on `postToolUse`, `postToolUseFailure` and `sessionStart` only.
- **Post-tool: yes.** `postToolUse`, with `additional_context` and, for MCP tools only, `updated_mcp_tool_output`.
- **Timeout:** `timeout` in seconds, "platform default" with no number given for the Agents Window.
- **Failure:** fail-open by default: another exit code, a crash, a timeout or no output lets the call through unless `failClosed: true`. **Invalid JSON, or JSON that does not match the hook's schema, blocks a permission hook** even without `failClosed`.
- **Config:** user `~/.cursor/hooks.json`, project `.cursor/hooks.json`, enterprise `/Library/Application Support/Cursor/hooks.json`, `/etc/cursor/hooks.json` or `C:\ProgramData\Cursor\hooks.json`, and team hooks from the dashboard. One file of `{"version": 1, "hooks": {<event>: [entries]}}`.
- **Uninstall:** exact, by the receipt's record of the merged entries.
- **Cloud agents** run project, team and enterprise hooks only, never user hooks, so setup cannot reach them.
- **Re-verify against the vendor docs at implementation time.**

### Antigravity CLI (Gemini CLI's successor)

- **Session start: yes.** `SessionStart` receives the common fields only. It adds context through `injectSteps` (for example a `systemMessage` step), not `additionalContext`.
- **Pre-tool: yes.** `PreToolUse`. Input: `conversationId`, `workspacePaths`, `transcriptPath`, `artifactDirectoryPath`, `modelName`, `lastUserInput`, `hookEventName`, `cwd`, `rootConversationId`, `stepIdx`, and `toolCall` with `id`, `name` and `args`.
- **Deny:** `{"decision": "deny", "reason"}`. Other decisions are `allow`, `auto_approve`, `ask`, `force_ask` and `deny_unless_prior_grant`.
- **Rewrite:** `overwrite`, shallow-merged into `toolCall.args`.
- **Context:** not documented on `PreToolUse`.
- **Post-tool: yes.** `PostToolUse`.
- **Tools the hook sees:** `read_file`, `write_file`, `edit_file`, `run_command`, `manage_task`, `schedule`, MCP as `call_mcp_tool`, `list_resources`, `read_resource` or `mcp_<server>_<tool>`, subagent tools, `search_web`. Retired names (`view_file`, `write_to_file`, `replace_file_content`) are not mapped.
- **Timeout:** default 30 seconds.
- **Failure:** for user and workspace hooks, a non-zero exit, a timeout, invalid JSON, a missing binary or an unknown decision is logged and ignored: fail-open. Organisation-required `PreToolUse` hooks fail closed.
- **Config:** global `~/.gemini/config/hooks.json`, workspace `.agents/hooks.json`; hooks in `~/.gemini/antigravity-cli/settings.json` are not loaded. Each top-level entry is named and holds its own events, and `"enabled": false` turns one off without removing it. The same locations serve the Antigravity app, IDE and ACP clients.
- **Uninstall:** exact, by removing the one named entry setup wrote.
- **Re-verify against the vendor docs at implementation time.**

### Gemini CLI (enterprise only)

- **Session start: yes.** `SessionStart`, `hookSpecificOutput.additionalContext`; startup is never blocked.
- **Pre-tool: yes.** `BeforeTool`. Input: `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp`, `tool_name`, `tool_input`, `mcp_context`, `original_request_name`. Tools include `run_shell_command` and `read_file`; MCP tools are `mcp_<server>_<tool>`.
- **Deny:** `{"decision": "deny", "reason"}` (`block` is an alias), or exit 2 with the reason on stderr.
- **Rewrite:** `hookSpecificOutput.tool_input`, merged over the model's arguments, with no decision required.
- **Context:** not documented on `BeforeTool`; `AfterTool` and `SessionStart` take `additionalContext`.
- **Post-tool: yes.** `AfterTool`.
- **Timeout:** milliseconds, default 60000.
- **Failure:** an exit other than 0 or 2 warns and proceeds with the original parameters; stdout that is not JSON is read as allow. Fail-open.
- **Config:** project `.gemini/settings.json`, user `~/.gemini/settings.json`, system `/etc/gemini-cli/settings.json`, under `hooks`. Project hooks are fingerprinted and re-confirmed when they change.
- **Uninstall:** exact, by the receipt's record of the merged entries.
- **Re-verify against the vendor docs at implementation time.**

### GitHub Copilot

Copilot CLI, the VS Code agent and the GitHub Copilot app share one hook runtime; the cloud coding agent runs a subset of it.

- **Session start: yes.** `sessionStart`; only `additionalContext` is consumed, in the CLI and the cloud agent. The VS Code page lists the event without naming the field.
- **Pre-tool: yes.** `preToolUse` receives `sessionId`, `timestamp`, `cwd`, `toolName`, `toolArgs`. Registered under the PascalCase name `PreToolUse` it receives `hook_event_name`, `session_id`, `timestamp`, `cwd`, `tool_name`, `tool_input` instead, with Claude-style tool names (`Bash`, `Read`, `Edit`).
- **Deny:** top-level `{"permissionDecision": "deny", "permissionDecisionReason"}`, or exit 2. No `hookSpecificOutput` form is documented. `ask` is treated as deny in the cloud agent and in autopilot.
- **Rewrite:** `modifiedArgs` replaces the arguments. Whether it needs `allow` is not documented.
- **Context:** not documented on `preToolUse`; `postToolUse` takes `additionalContext`.
- **Post-tool: yes.** `postToolUse` with `toolResult`, returning `modifiedResult` or `additionalContext`.
- **Tools the hook sees:** `bash`, `powershell` (not in the cloud agent), `view`, `create`, `edit`, `grep`, `glob`, `web_fetch`, `task`, `ask_user`, `run_program`. MCP tool naming is not documented.
- **Timeout:** `timeoutSec`, default 30. **A timeout is fail-open, for every event.**
- **Failure: a command `preToolUse` hook fails closed.** "A crash or non-zero exit (including exit 2) denies the tool call." So a registration whose binary is gone exits 127 and refuses every tool call in every session, the hazard ADR 0006 rejected `onFailure: "block"` for. Invalid JSON falls through to default behaviour.
- **Config:** user `~/.copilot/hooks/*.json` (or `$COPILOT_HOME/hooks/`) and inline `hooks` in `~/.copilot/settings.json`; repository `.github/hooks/*.json`; policy `/etc/github-copilot/policy.d/*.json`. Copilot also reads a repository's `.claude/settings.json`. A file is `{"version": 1, "hooks": {<event>: [entries]}}` with `bash`, `powershell`, `command`, or `exec` and `args` with no shell. VS Code's `chat.useHooks` turns off repository and custom-agent hooks, not user hooks.
- **Uninstall:** exact and simple: setup owns a whole file, `~/.copilot/hooks/keyless.json`, and removes it when its digest matches the receipt.
- **The cloud coding agent** loads only the cloned repository's `.github/hooks/*.json`, in a sandbox with no `keyless` binary and no user files. Setup cannot reach it.
- **Re-verify against the vendor docs at implementation time.**

## The capability matrix

What each agent can carry of a verdict, as the adapter will declare it.

- **Claude Code:** guard yes; rewrite yes, with no decision; context on pre-tool yes; post-tool yes; guidance at session start yes; a missing binary fails open.
- **Codex CLI:** guard yes; rewrite only with `allow`, so keyless denies instead (decision 1); context on pre-tool yes; post-tool yes; guidance yes; failure behaviour on a missing binary undocumented; runs only once the person trusts the entry.
- **Cursor:** guard yes; rewrite through `updated_input`, the decision it needs undocumented; context on pre-tool no; post-tool yes; guidance yes but not awaited and absent in cloud agents; a missing binary fails open, malformed output fails closed.
- **Antigravity CLI:** guard yes; rewrite through `overwrite`; context on pre-tool no; post-tool yes; guidance through `injectSteps`; fails open.
- **Gemini CLI:** guard yes; rewrite through `tool_input`, no decision needed; context on pre-tool no; post-tool yes; guidance yes; fails open.
- **Copilot CLI and VS Code:** guard yes; rewrite through `modifiedArgs`, the decision it needs undocumented; context on pre-tool no; post-tool yes; guidance yes; **a missing binary fails closed**.
- **Copilot cloud agent:** none from setup. Only a repository can register there, and the sandbox has no binary.

## Decision

### The adapter boundary

The wire half stays the `Adapter` trait in `src/hook/adapter/mod.rs`, and grows what a second agent needs:

```rust
pub trait Adapter: Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> Capabilities;
    /// The agent's payload as a `Call`, or `None`: not JSON, not an object, the
    /// wrong event, or not this agent's shape.
    fn parse(&self, event: Event, stdin: &[u8]) -> Option<Call>;
    /// The verdict as this agent's stdout, after `degrade` has fitted it to
    /// `capabilities`.
    fn render(&self, call: &Call, verdict: &Verdict) -> Option<Vec<u8>>;
    fn session_start(&self, guide: &str) -> Vec<u8>;
    /// What the deadline's refusal calls this agent: "Codex", "Cursor".
    fn display_name(&self) -> &'static str;
}

pub struct Capabilities {
    pub rewrite: Rewrite,          // Free | OnlyWithAllow | No
    pub context_before: bool,      // advice reaches the model before the call
    pub after_tool: bool,
}
```

- **`parse` owns the agent's vocabulary.** It sets `ToolKind` from the agent's tool name, fills `command`, `file_path` and `content` from wherever the agent keeps them (`toolCall.args`, `toolArgs`, a patch in `command`), and records which input key each came from, so a rewrite is written back to the agent's own key. It rejects another agent's payload by its shape (`hook_event_name` against `hookEventName`, `tool_input` against `toolArgs` and `toolCall`), because Copilot and Grok Build read `.claude/settings.json` and could start the wrong adapter.
- **One function, `degrade`, fits a verdict to an agent, and it is shared.** A rewrite on an agent with `Rewrite::No` becomes the deny carrying the rewrite's message, as `Capabilities::rewrite` does today, and on Codex the rewritten command as well (decision 1). Advice on an agent with no `context_before` is dropped and a decision-log row records that it was not delivered; it is never turned into a deny (decision 6). The engine never sees an agent.
- **The checks stop naming Claude Code's tools.** Today three places do: `vaultscan::scan` returns early unless `call.tool == "Bash"` (`src/hook/vaultscan/mod.rs:158`), `file_read::run` judges `Search` only when `call.tool == "Grep"` (`src/hook/checks/file_read/mod.rs:46`), and its refusals print `Read` and `Grep` as literals (`:109`, `:121`, `:155`, `:166`). Each becomes a `ToolKind` test, with `Search` split into `ContentSearch` and `NameSearch`, and each message names `call.tool`. `deadline::MESSAGE` (`src/hook/deadline.rs:61`) takes the adapter's `display_name`. This is #207. `Call::permission_mode` stays, empty where an agent sends none.

The setup half is a second trait beside it, so `keyless hook` never links registration code it does not run:

```rust
pub trait Registration {
    fn agent(&self) -> &'static str;
    /// Whether this agent is on the machine: its config directory exists.
    fn detect(&self, paths: &SetupPaths) -> Option<Found>;
    /// Every file the run would touch, for the plan setup prints first.
    fn plan(&self, found: &Found) -> Vec<PlannedWrite>;
    fn register(&self, found: &Found, bin: &Path, receipt: &mut Receipt) -> Outcome;
    fn unregister(&self, found: &Found, receipt: &Receipt) -> Outcome;
    fn doctor(&self, found: &Found, bin: &Path) -> Vec<Row>;
}
```

- **Detection is a directory, never a binary on `PATH`.** `~/.claude`, `~/.codex` (or `$CODEX_HOME`), `~/.cursor`, `~/.gemini/config` for Antigravity, `~/.gemini` with a `settings.json` for Gemini CLI, `~/.copilot` (or `$COPILOT_HOME`). An absent directory is a named skip, as Claude Code's is today. Setup never creates another program's directory.
- **The receipt records each agent's slice under its own key.** `Receipt::claude` (`src/cmd/receipt.rs:116`) becomes a map from agent name to the entries setup merged, or to a `FileRecord` where setup owns the whole file (`~/.copilot/hooks/keyless.json`, a named Antigravity entry). Uninstall removes exactly what its slice names and nothing a person added.
- **Each agent's pointers register the binary, the verb and the agent, and nothing else**, per ADR 0006, with that agent's own timeout field set to the same limit as `--registered-timeout`, converted to the agent's unit (seconds for Codex, Cursor and Copilot, milliseconds for Gemini CLI).
- **`keyless doctor` reports each detected agent on its own rows**: registered or not, the limit, whether the binary the pointer names is there, and what nobody can see from a file: a Codex entry still waiting for trust, a Cursor session-start answer that is not awaited, and a Copilot registration whose binary is missing, which is `broken` because Copilot then refuses every tool call (decision 2).

### What setup writes per agent

- **Claude Code:** unchanged from ADR 0006.
- **Codex:** `SessionStart`, `PreToolUse` and `PostToolUse` entries in `~/.codex/hooks.json`, each `{"type": "command", "command": "<bin> hook pre-tool-use --agent codex --registered-timeout 60", "timeout": 60, "statusMessage": "keyless"}`, and a closing line that the person has to trust them in `/hooks`.
- **Cursor:** `sessionStart`, `preToolUse` and `postToolUse` in `~/.cursor/hooks.json`, `timeout` 60, `failClosed` absent.
- **Antigravity:** one named entry `keyless` in `~/.gemini/config/hooks.json` holding `SessionStart`, `PreToolUse` and `PostToolUse`.
- **Gemini CLI:** `SessionStart`, `BeforeTool` and `AfterTool` under `hooks` in `~/.gemini/settings.json`, `timeout` 60000.
- **Copilot:** `~/.copilot/hooks/keyless.json` holding `sessionStart`, `PreToolUse` and `PostToolUse`, the tool events in their PascalCase form (decision 4). Each entry is `exec` with the binary's absolute path and `args`, with no shell and no guard (decision 2).
- **No instructions file anywhere.** Every agent in view has a session-start surface, and ADR 0006 removed the last copy of the guide outside the binary. Where a surface is missing (Cursor's and Copilot's cloud agents) setup says so and writes nothing; a person who wants guidance there can commit `keyless guide` output to the repository themselves, as unguarded guidance.

### Parity and tests

- **Fixtures are recorded, per agent.** `tests/hook_adapters/<agent>/` holds payloads captured from a live session of that agent (one per tool kind and event, plus session start), each with the agent's version, and the stdout each must produce. A fixture written from documentation instead is marked `"synthetic": true` and does not count toward an adapter being shipped; the adapter ships when every synthetic fixture has a recorded twin.
- **Parse is tested against each agent's recorded payloads**, including another agent's payload, which every adapter must reject.
- **Render is tested per verdict per agent**, and `degrade` per capability, so a rewrite on an agent that cannot carry one is a test that fails if it ever runs the call.
- **The parity corpus runs through every adapter.** Each case in `tests/hook_parity/` is projected into every agent's payload shape where that agent has the tool kind, and the engine's verdict must be the same before rendering. A check that names an agent's tool instead of its kind fails this.
- **Setup is tested per agent** against scratch homes: register, re-register (no change), unregister (byte-identical file when nothing else changed), and a person's own entry left alone.

## Decisions on what the documentation leaves open

1. **Codex: a rewrite becomes a deny.** Codex honours `updatedInput` only with `permissionDecision: "allow"`, and ADR 0006 rules `allow` out because it can skip the harness's own approval. So the Codex adapter declares `Rewrite::No`: `degrade` turns a rewrite into a deny whose message carries the rewritten command (for `apply_patch`, the rewritten patch), so the agent can issue it itself and Codex's own approval applies to it. keyless never sends `allow` to Codex. Codex documents no separate read tool, so the rewrite that matters most, a credential file read turned into its names-only view, does not arise there. **Upgrade trigger:** a recorded Codex session proving that a `PreToolUse` `allow` carrying `updatedInput` does not skip Codex's own approval prompt. Then the adapter declares `Rewrite::OnlyWithAllow` and sends `allow` only with `updatedInput`.
2. **Copilot: registered through `exec` and `args`, with no shell and no guard in the pointer.** Setup refuses to register Copilot unless the binary's path is absolute and executable, and says which of the two failed. `keyless doctor` reports a Copilot registration whose binary is missing as `broken`. Copilot's command `preToolUse` fails closed, so a missing binary blocks every tool call. That is a visible failure; a `[ -x <bin> ] || exit 0` guard would turn it into an invisible one, a session that looks guarded and is not.
3. **Antigravity CLI first; Gemini CLI only on demand.** Gemini CLI no longer serves individual users.
4. **Copilot: the `PreToolUse` form with Copilot's own top-level output** (`permissionDecision`, `permissionDecisionReason`, `modifiedArgs`), settled by the first recorded session.
5. **Grok Build's TUI comes later**, as its own adapter, `grok`. It reads `~/.grok/hooks/*.json`, `.cursor/hooks.json` and `.claude/settings.json`, sends `hookEventName`, `toolName` and `toolInput`, maps Claude Code's tool names, and gives `PreToolUse` 5 seconds by default. Until it exists, the Claude Code adapter rejects any payload that is not Claude Code's by its shape, Copilot's and Grok Build's included (#213).
6. **Advice an agent cannot carry before the call is dropped, and a log row records it.** Cursor, Antigravity, Gemini CLI and Copilot take no context on the pre-tool event. The advice is not moved to the post-tool event, where it would arrive after the call it was about.
7. **Other agents' credential files are a separate fix, #208**, outside this decision: the protected-file defaults name `.claude.json` (`src/hook/defaults.rs:40`) and no other agent's login store, which a Claude Code session can read today.

## Sources

Every page was read on 2026-12-31.

- Codex hooks: https://developers.openai.com/codex/hooks (redirects to https://learn.chatgpt.com/docs/hooks); https://learn.chatgpt.com/codex/hooks.md
- Codex AGENTS.md: https://learn.chatgpt.com/codex/guides/agents-md
- Cursor hooks: https://cursor.com/docs/hooks and https://cursor.com/docs/agent/hooks (both redirect to https://docs.grok.com/build/agents-window/hooks); https://cursor.com
- Grok Build TUI hooks: https://docs.x.ai/build/features/hooks (redirects to https://docs.grok.com/build/features/hooks)
- Gemini CLI hooks: https://geminicli.com/docs/hooks/; https://geminicli.com/docs/hooks/reference/; https://geminicli.com/docs/cli/gemini-md/
- Gemini CLI retirement: https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/
- Antigravity hooks: https://antigravity.google/docs/hooks
- Copilot hooks: https://docs.github.com/en/copilot/reference/hooks-reference; https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference
- Copilot instructions: https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions
- VS Code agent hooks: https://code.visualstudio.com/docs/copilot/customization/hooks
