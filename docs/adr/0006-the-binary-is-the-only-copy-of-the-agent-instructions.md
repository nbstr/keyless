# The binary is the only copy of the agent instructions, and an agent's configuration only points at it

_Status: proposed._

`keyless setup` writes a skill file, `~/.claude/skills/keyless/SKILL.md`, from text compiled into the binary, and leaves that file alone once its content differs from what setup recorded writing. That rule protects a person's edits, and it also means a skill that is stale or edited keeps agents on the guidance it holds, whatever binary is installed. Where the skill on disk differs from the binary's text and the receipt has no record of writing it, every setup run reports the file as somebody else's and leaves it in place, and that is how the `--require` guidance of #124 and #127 never reached an agent. Upgrading `keyless` upgraded the text inside the binary and nothing an agent reads.

The instructions now reach an agent only from the binary, at the moment a session starts. What setup writes into an agent's configuration is a pointer, and holds no text: one `SessionStart` hook whose command is `keyless guide --session-start`, beside the guards it already registers. The binary answers that hook with the instructions it was built with, as `additionalContext`. `keyless guide` prints the same text for a person, or for an agent whose harness has no session hook. Setup writes no skill file. The pointer is the same in every version, so an upgrade changes what an agent receives without setup running again, and there is no second copy to fall behind.

## Considered Options

| Option | Install | Text from the binary | Change on upgrade | Other agents | Context per session | Guards stay armed | Exact uninstall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Skill file written by setup** (before this ADR) | `keyless setup` | No: a copy, frozen once edited | Re-run setup, and an edited file blocks it | Claude Code only | Its description until loaded, then the whole skill | Same as the guards | By receipt, unless edited |
| **`SessionStart` pointer to the binary** (chosen) | `keyless setup` | Yes, every session | None | Codex, Copilot, Gemini CLI, Cursor and Devin CLI each have a session-start hook that adds context | 3718 bytes of text every session | Same registration as the guards | By receipt |
| **Claude Code plugin from a marketplace** | `claude plugin install keyless --marketplace nbstr/keyless` | Only if its hook calls the binary, which is the chosen option inside a plugin | Plugin update, or none if it only points | Claude Code only; each other agent has its own plugin format | Same as the chosen option | A plugin cannot carry `permissions.deny`; `claude plugin disable` turns it off | `claude plugin uninstall` |
| **Plugin with a `command` source** (`keyless` prints the plugin directory) | Same as above | Yes, once the per-session re-run lands | Re-run in the background once per session, then a reload | Claude Code only | Same as the chosen option | Same as the plugin above | Same as the plugin above |
| **MCP server whose `instructions` carry the text** | `claude mcp add` per agent | Yes | None | Codex, Gemini CLI and OpenCode document using `instructions`; Cursor, Copilot, Devin and Cline do not | Instructions plus a long-lived process | Unrelated to the guards | Per agent |
| **`keyless guide` alone, named in `AGENTS.md`** | One line in a file the person owns | Yes, when the agent runs it | None | Every agent that reads `AGENTS.md` | Only when run | Unrelated | Remove the line |

- **Keep the skill and overwrite it on every run.** Rejected: it deletes a person's edits, which is the rule setup exists to keep, and it still needs setup to run after every upgrade.
- **A Claude Code plugin as the carrier.** Rejected as the one route, kept open as a second one. It holds no text either way, because its hook would call the same `keyless guide --session-start`, so it adds a distribution surface (a marketplace file, a version, a cache) without removing a copy. It reaches Claude Code only, and it cannot carry the `permissions.deny` rules the guards rely on when a hook fails. Shipping one later changes nothing in this decision.
- **A plugin with a `command` source.** Rejected for the same reasons. Its re-run happens in the background after the session has started, so the first session after an upgrade can still carry the old text.
- **An MCP server.** Rejected: a process running in every session to deliver a constant, and four of the seven other harnesses surveyed document no use of `instructions`, which the protocol leaves as optional ("MAY be added to the system prompt").
- **A short pointer at session start ("run `keyless guide`") instead of the whole text.** Rejected: what failed was an agent not knowing `--require` existed, and an agent decides to look something up only once it knows there is something to look up. The whole text is 3718 bytes.
- **`keyless guide` alone.** Kept as the route for a harness with no session hook, and rejected as the only route for the same reason as the short pointer.

## Consequences

- The instructions cost context in every session, not only when a skill would have loaded: 3718 bytes and 621 words, measured as the hook's `additionalContext` (3886 bytes of hook output), which is roughly a thousand tokens. A test holds the text under Claude Code's 10,000-character cap on `additionalContext`, above which the harness keeps a 2,000-character preview and a file path that nothing asks the agent to read.
- `keyless guide` reads no config, reaches no store and writes no audit row. The text is a constant in the binary.
- The pointer runs `keyless` from `PATH`, as the guards' own advice already assumes. A harness whose `PATH` does not reach the binary gets no instructions, and `keyless doctor` reports that from the hook's own command line.
- The text keeps the rules the skill's text kept: no value, and no off switch, because an agent reads it. Its closing line, which says `keyless setup` installed it and `keyless uninstall` removes it, is no longer true of a session's copy and changes to name `keyless guide`.
- The guards' own registration is not yet a pointer: it names `python3 <pack>/hooks/keyless_hook.py`, and the pack is found through `KEYLESS_PACK_DIR` or the directory the binary was built in, so a binary copied to another machine registers no guards. Giving the guards the same shape (`keyless hook <event>`, with the pack carried by the binary) is what makes a copied binary complete, and it is a decision of its own.
- Every harness that has a session-start hook gets the same pointer, written by setup into that harness's own hook configuration. The field that carries the text differs (`additionalContext` in Claude Code, Codex, Gemini CLI and Devin CLI; `additional_context` in Cursor), so `--session-start` grows a value naming the harness when the second one is added.

## Migration

`keyless setup`, run once with the new binary, does this to an existing install:

- **A skill the receipt records, with the recorded digest:** setup wrote it and nobody changed it. It is removed, and so is its receipt row.
- **A skill that differs from its receipt row, or that has none:** a person wrote or edited it. It is left exactly as it is. Setup and `keyless doctor` both say that a file at that path now duplicates what the binary gives every session, that it may contradict it, and that removing it is the person's call.
- **The `SessionStart` pointer** is merged and recorded in the receipt like the guards' entries, and is never re-added after somebody removes it, unless `--restore` asks.

`--no-skill` becomes `--no-guide` and turns off the pointer. The old flag is accepted with a warning for one release.

## Uninstall

`keyless uninstall` removes the pointer through the receipt, as it removes the guards' entries. There is no skill file left to remove, except one the receipt still records from an older setup, and it goes by the rule above. The binary keeps printing `keyless guide`, because the text is part of it.
