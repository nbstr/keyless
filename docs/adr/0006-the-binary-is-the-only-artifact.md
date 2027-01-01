# The binary is the only artifact, and an agent's configuration only points at it

_Status: proposed._

Everything `keyless` gives an agent comes from the `keyless` binary at the moment the agent asks: the guide when a session starts, and a guard's verdict on every tool call. What `keyless setup` writes into an agent's configuration is a pointer, an entry that names the binary and a verb and holds no text and no logic. An upgrade is replacing the binary. No interpreter, no checkout and no file copied out of the binary is needed for any of it.

Two copies sat outside the binary, and each failed in its own way. The skill file `~/.claude/skills/keyless/SKILL.md` was written once from text compiled into the binary and then left alone once it differed from what setup recorded, so a stale or edited skill kept every agent on the guidance it held whatever binary was installed; that is how the `--require` guidance of #124 and #127 never reached an agent. The guards were 9,411 lines of Python in the repository's `hooks/` directory, registered as `python3 <checkout>/hooks/keyless_hook.py` and found through `KEYLESS_PACK_DIR` or the directory the binary was built in, so a binary copied to another machine registered no guards, every machine needed `python3`, and every tool call paid an interpreter start. And the registration fails closed when the script it names is gone, as the next section sets out, although the engine behind it fails open.

## The pointers

Setup registers three entries in Claude Code's settings, each with no matcher and `statusMessage: "keyless"`:

| Event | Command | Timeout |
| --- | --- | --- |
| `SessionStart` | `<bin> guide --session-start --agent claude-code` | 10 s |
| `PreToolUse` | `<bin> hook pre-tool-use --agent claude-code --registered-timeout 60` | 60 s |
| `PostToolUse` | `<bin> hook post-tool-use --agent claude-code --registered-timeout 60` | 60 s |

The guards get 60 seconds and the command says so; the section on the limit, under the contract, says why.

`<bin>` is the absolute path at which `PATH` finds `keyless` when setup runs, not that path's resolved target, so the unversioned link a package manager keeps (`/opt/homebrew/bin/keyless`, `~/.cargo/bin/keyless`) survives an upgrade. An absolute path reaches the binary from a harness started outside a login shell, whose `PATH` often reaches neither directory. A pointer whose path no longer reaches a binary makes the shell exit 127, which the harness treats as a hook error and lets the call through, and `keyless doctor` reports it.

A pointer that names an interpreter and a script fails closed, and that is half of why the pointer names the binary. The registration `python3 <checkout>/hooks/keyless_hook.py` makes `python3` exit 2 the moment the script is not at that path, Claude Code reads exit 2 from a `PreToolUse` hook as a block, and so a checkout that moves, or a pull that deletes the pack, refuses every tool call in every session until somebody edits the settings file by hand. A pointer that names the binary has no second file to lose: a missing binary exits 127, which fails open.

There is no matcher because a matcher scopes the whole handler, and every branch for a tool outside it would be code that never runs and never errors. The guards stay registered in `permissions.deny` as well, for the opaque credential stores, because a permission rule holds when a hook does not run at all.

## The guide

The guide is one file, `src/cmd/guide/text.md`, compiled into the binary with `include_str!`. `keyless guide` prints it as Markdown. `keyless guide --session-start --agent <agent>` prints it in the shape that agent's session-start hook adds to a session, and the two flags come together or not at all. `main` answers `guide` before it resolves a path or loads the config, so nothing on disk can change, break or delay it. For Claude Code that is one object, `{"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": <the guide>}}`, and nothing else: no field that acts on the session. The shape is the agent adapter's (`Adapter::session_start`), so an agent added later brings its own shape and `guide` does not change. An agent the binary has no adapter for gets nothing on stdout, one line on stderr naming it and the agents it knows, and exit 0, as `keyless hook` answers one, because the pointer runs as a hook and a session must still start.

Until the migration removes it, the skill file setup writes is the skill's frontmatter followed by the guide's file, byte for byte, built from the same `include_str!`, and a test fails the day the two differ. There is no second copy of the text to edit.

The guide teaches only commands the binary answers. `tests/guide.rs` reads every `keyless <verb>` the printed guide writes, with the flags it passes, and every flag it names on its own, and requires each verb in `keyless --help` and each flag in that verb's own help. The verbs it teaches are pinned in the same test, so a parser that matches nothing cannot pass.

## The `keyless hook` contract

`keyless hook <event> --agent <agent> [--registered-timeout <seconds>]` reads one JSON object, the agent's own hook payload, from stdin, decides, writes at most one JSON object to stdout, and exits 0. `<event>` is `pre-tool-use` or `post-tool-use`; a payload whose own event name disagrees gets no opinion. `--agent` is required, and an agent the binary has no adapter for gets no opinion and one line on stderr naming it. `--registered-timeout` is the entry's `timeout`, below.

For Claude Code the answer is:

| Verdict | stdout |
| --- | --- |
| deny, `PreToolUse` | `{"hookSpecificOutput": {"hookEventName", "permissionDecision": "deny", "permissionDecisionReason"}}` |
| deny, `PostToolUse` | `{"decision": "block", "reason"}` |
| rewrite | `{"hookSpecificOutput": {"hookEventName", "updatedInput", "additionalContext"}}`, where `updatedInput` is the whole tool input with the check's fields replaced, and no `permissionDecision` |
| warn | `{"hookSpecificOutput": {"hookEventName", "additionalContext"}}` |
| nothing to say | empty |

The engine never emits `allow`. `allow` suppresses the harness's own permission prompt and overrides every other guard's opinion of the same call, and Claude Code honours `updatedInput` with no `permissionDecision` at all, so a rewrite grants nothing.

Every check for the event runs in one process, in the registry's order, and the first deny returns at once, above every check not yet run, so nothing with a side effect runs on a call that is being refused. A check's tier bounds what it may do: a `block` check may deny, rewrite or warn; a `rewrite` check may rewrite or warn; a `warn` check that returns deny is degraded to advice; an `observe` check, or any check while `KEYLESS_HOOKS_OBSERVE=1` or `"observe": true` in `hooks.json` is set, records what it would have done and adds it as context. `KEYLESS_HOOKS_DISABLE=1` or `"enabled": false` in `hooks.json` turns the engine off. The project file `.keyless-hooks.json` can extend the lists but can set neither switch.

**Failure fails open.** Exit 0 with JSON is the only way the engine signals, and it never exits 2. stdout is written once, after the decision, so a failure leaves nothing partial on it. A payload that does not parse, a config that does not parse and a daemon that does not answer each leave the call with no opinion from whatever needed them, and a config that does not parse leaves the defaults standing rather than turning anything off.

**A call it cannot judge in time is refused, and that is not a failure.** Claude Code kills a hook that outlives its entry's `timeout` and lets the call through, so an engine that is slow on one input would wave through exactly the input it could not judge. Realistic inputs reach that: at 256 KB a `cd nN; cp a d; bash d/a;` chain costs 14.2 s of CPU, and at 64 KB 3.5 s (#185, #197). So the guard entries register 60 seconds where they registered 10, and the engine watches its own clock: at four fifths of the limit its command names, it answers with the deny `Too long to judge: …`, which tells the session to split the call, and appends one `KL-DEADLINE` row carrying `deadline_ms`. Session-wide observe mode records it and adds it as context instead, as it does a check's deny. The answer is built before the first check runs, so at the deadline nothing is decided, only written: the Python engine writes it from a `SIGALRM` handler, which runs between bytecodes and inside a long `re` match where a thread would wait on the lock, and leaves through `os._exit(0)`, which no `except` in a check can catch; the Rust engine writes it from a watchdog thread, and a one-shot flag decides which of the two writers answers, so stdout never holds two objects.

The clock is the wall's, because the agent's is. On a starved host a call needing one second of CPU passed thirty of wall, and the parity harness measured a 953 ms case at 13.5 s of wall under load, so a CPU budget would let the harness's timer fire first. The fifth left over covers the process start before the clock is read and the write after it.

The limit travels in the command. Setup writes `timeout` and `--registered-timeout` into the same entry, in one write, and the engine reads its own argv; nothing is read at run time. The engine cannot know which entry started it: the user, project, local and managed settings layers can each register one, a forwarder's limit is in its own entry, and a settings file that does not parse would leave it no limit at all. Cost does not decide it: reading and parsing a 26 KB settings file and probing three more layers costs 0.16 ms at the median, the argv 0.05 ms. An entry without the flag was written when every entry registered 10 seconds, so the engine's default is 10 and its deadline 8 s, and an install not yet moved refuses before its 10 seconds, not before 60. A value that is not a decimal number of seconds from 1 ms to a day leaves the default standing, so a wrong flag never lifts the deadline.

Re-running setup moves an existing entry that names the pack directly: a `timeout` below 60 is raised to 60, a longer one is kept, and on the `python3 <script>` form setup writes the flag is set to the timeout. A shell-program entry keeps its words, because a word appended to a program can change what runs; its timeout is raised and it keeps the 8 s deadline. A forwarder's entry is not touched. `keyless doctor` reports an entry whose limit is not setup's as `stale`, and one whose deadline falls at or after its timeout as `broken`.

What fails open is still a guard that is missing or crashes. The deadline is the engine's own timer, so a binary that is not there, a pack that does not import or an engine that aborts leaves nothing behind to answer, and the harness lets the call through. Claude Code's `"onFailure": "block"` (2.1.295) would close the slow case as well and is rejected for that reason: it makes a crashed or missing guard block every tool call in every session.

**A check that panics is skipped, and only that check.** The engine runs each check inside `std::panic::catch_unwind`. A panicking check gives no opinion and appends one `error` row naming the check and nothing from the payload; the checks after it still run, and the first deny among them still wins. This is the Python engine's per-check isolation, kept exactly, and the parity harness tests it as a property: with a test-only check that always panics registered first, every corpus case must still get the verdict it gets without it.

Isolation needs a panic to unwind, and the rest of the binary relies on a panic aborting: `src/secret.rs` documents the scrub's limit on the panic path against it, and a `keylessd` thread that unwound would die alone and leave the daemon serving without it. So the release profile is `panic = "unwind"`, and the first statement of `keyless`'s and `keylessd`'s `main` installs a panic hook that aborts the process after the default report, unless the panic happens inside a check the engine is isolating, where it writes nothing at all and the engine records the check's id. Everywhere else a panic still aborts before a single frame unwinds or a destructor runs, which is what `panic = "abort"` did; a test drives a panic through each entry point, through `KEYLESS_TEST_PANIC`, which a debug build reads and a release build does not compile, and requires the process to end on a signal before it unwinds (a driven panic ends on `SIGKILL`, because macOS files a crash report for every `SIGABRT`), and it replaces the test in `src/secret.rs` that pins the profile, so the scrub's documented limit stays tied to a fact. A panic inside the engine itself, outside any check, aborts too, as the last resort: the process ends on `SIGABRT`, a non-zero exit that is not 2, and the harness lets the call through. Unwinding makes the stripped release `keyless` 363,872 bytes larger (1,597,776 to 1,961,648, 22.8%) and `keylessd` 314,336 bytes larger (1,399,840 to 1,714,176, 22.5%), the unwind tables. It costs nothing measurable at startup: over 200 interleaved rounds `keyless --version` took 7.04 ms at the median against 6.92 ms aborting, and `keyless guide --session-start` 6.99 ms against 7.10 ms, both within the noise. `catch_unwind` costs nothing on a path that does not panic.

The checks are still written so they cannot panic. The hook module denies `clippy::unwrap_used`, `expect_used`, `indexing_slicing`, `string_slice`, `panic`, `unreachable`, `todo` and `unimplemented`, and a fuzz target drives arbitrary payloads through every check.

The engine reaches no store and writes no audit row. It reads the two config files, the files a check is about (a credential file's names, a script a command will run), and asks `keylessd` for `Op::Names` with a 200 ms deadline when a refusal's remedy needs to know what is served. It writes two things: one row per fire in `$XDG_STATE_HOME/keyless/hook-decisions.jsonl` (or `$KEYLESS_HOOKS_STATE`), which never holds a value, and a names-only view of a credential file in `keyless-hook-views/` under `$KEYLESS_HOOKS_STATE` or `$TMPDIR`, which never holds a value either. `keyless hook` is dispatched before the CLI loads its own config or opens the audit log.

### Latency

A hook sits in front of every tool call, so its cost decides whether it stays installed. Measured on an Apple M3 Max (Python 3.14.7, load average 42), 60 rounds interleaved, payload on stdin:

| Process | Median | p90 |
| --- | --- | --- |
| `/usr/bin/true` | 5.2 ms | 6.7 ms |
| `python3 -c pass` | 37.7 ms | 44.6 ms |
| Python engine, a `Bash` call no check fires on | 58.1 ms | 67.7 ms |
| Python engine, a `Write` no check fires on | 58.9 ms | 66.9 ms |
| `keyless --version` | 7.5 ms | 9.1 ms |
| `keyless guide --session-start` | 7.1 ms | 9.1 ms |

The Python engine's own battery, in a run at load average 152, measured a `Read` rewritten to a names-only view at 72.3 ms median and a 100 KB `Write` scanned for literals at 115.6 ms. A Python call pays about 38 ms for the interpreter and about 20 ms for the pack's imports before any check decides anything.

The Rust engine's budget is stated as time over the binary's own `keyless --version`, measured interleaved, because the machine's load moves both terms together: at most 2 ms at the median for a call no check fires on, and at most 20 ms for a 100 KB `Write` scan. On the machine above that is a call every session pays at about 10 ms instead of 58 ms. A latency test asserts both deltas, the way `hooks/tests/test_latency.py` asserts the Python engine's.

## Where the engine's data lives

Nothing is read from a checkout.

| Data | Python engine | Rust engine |
| --- | --- | --- |
| Default lists: protected files, allowed files, non-readers, interpreters, pattern tools and subcommands, vault verbs, vendor runners, secret segments and pairs | `config.py` | Compiled in |
| Classifier tables and patterns: credential fingerprints, secret paths, interpreter languages, `kubectl` resources, vendor recipes | The `keyless_hooks` modules | Compiled in |
| Every refusal, rewrite and advisory message | The check modules | Compiled in, byte for byte |
| The person's overrides | `$KEYLESS_HOOKS_CONFIG`, else `hooks.json` under `$XDG_CONFIG_HOME/keyless` or `~/.config/keyless`, by the one rule in `src/paths/resolve.rs` | The same file, schema and merge rules: a key replaces a list, `<key>_add` extends it |
| A project's overrides | `<cwd>/.keyless-hooks.json` | The same |
| What `keyless` serves, for a refusal's remedy | `served.py` re-reads `config.json` and speaks the socket protocol itself | The crate's own config types and IPC client |
| The permission rules setup adds | `hooks/settings-fragment.json` | Compiled into setup |
| Registration, removal and the receipt's `claude` slice | `hooks/install.py`, `install.sh`, `uninstall.sh` | `keyless setup`, `keyless uninstall` |

`KEYLESS_HOOKS_DIR` and the `hooks/` entries of `packaged` go with the pack. `packaged` stays for `install/install.sh`, the root step that stands up `keylessd`, which a person runs and no agent session reaches.

## Agent adapters

An adapter is the only code that knows an agent's wire format. It turns the agent's payload into a call the checks read (event, tool name, tool kind, the tool's input fields, cwd, session id), turns the engine's verdict into the bytes that agent expects on stdout, and turns the guide into what that agent's session-start hook adds to a session. The tool kind is one of shell, file read, search and file write, and the checks decide on it; the tool's own name stays on the call because refusal messages name it. An adapter also declares what its agent honours. Where an agent cannot rewrite a tool's input, a rewrite becomes a deny carrying the rewrite's own message, so the agent is told what the rewrite would have said and the call does not run with the credential in it; its decision row is a `deny` whose detail names the fields and carries `"unrewritable": true`.

Claude Code is the first adapter and the only one this decision ships. Adding another agent is an adapter, its recorded payloads and expected outputs as fixtures, and setup writing that agent's pointers into that agent's own hook configuration. No check changes.

## Setup and migration

`keyless setup`, run once with a binary that carries the engine, does this to an existing install, in one atomic write of the settings file so there is no moment with neither registration:

- **A `python3 … keyless_hook.py` entry** is replaced in place by the matching pointer, whether or not the receipt records it, because the file it names is not shipped any more and a missing script exits 2, which refuses every call. Setup says which entries it replaced, and the receipt records the pointers.
- **A handler that reaches the pack through somebody's own script** (a forwarder whose file runs `keyless_hook.py`) is never edited, because that script is not keyless's. Setup and `keyless doctor` both name the file and the line to change to the pointer.
- **A skill file the receipt records with the recorded digest** was written by setup and changed by nobody, so it is removed with its receipt row.
- **A skill file that differs from its receipt row, or has none,** is somebody's. It is left exactly as it is, and setup and `keyless doctor` both say that it duplicates what the binary gives every session, may contradict it, and that removing it is the person's call.
- **The `SessionStart` pointer** is added and recorded like the guards' pointers, and, like them, is never re-added after somebody removes it unless `--restore` asks.

`--no-skill` becomes `--no-guide` and leaves the `SessionStart` pointer out; the old flag is accepted with a warning for one release.

`hooks/keyless_hook.py` stays in the repository as a stub of a few lines that reads the payload's event and executes `keyless hook <event> --agent claude-code`, or exits 0 when no `keyless` can be found. A checkout pulled before setup runs again then keeps its guards, through the binary, instead of refusing every call.

```
# debt: a Python stub kept for registrations that predate the pointer.
#       Upgrade trigger: 1.0, whose release notes list its removal.
```

## Uninstall

`keyless uninstall` removes through the receipt exactly what setup added: the three pointers, the permission rules it added and not the ones that were already there, and a skill file the receipt still records with its digest. It removes nothing the receipt does not record, never a forwarder, never an edited skill, and never `hooks.json`, which holds the person's own decisions. There is no pack directory left to remove. The binary keeps answering `keyless guide`, because the text is part of it.

## Doctor

`keyless doctor` reports, at the top, beside the guards' switch:

- each pointer the receipt records, present or removed, with `--restore` named for a removed one;
- whether each pointer's path reaches a binary, and whether it is this binary, by path and version;
- a live probe: doctor runs each `hook` pointer's command line exactly as written, with a payload reading a synthetic credential file it creates in a temporary directory, and requires the deny or rewrite it expects. A registration is not proof that the guards fire;
- any `python3 … keyless_hook.py` entry, red, because its script exits 2 the day the file goes, and named as refusing every tool call now when the path it names does not exist. That row ships in lane L5 ahead of the migration, so a machine whose checkout has already moved is told before anything else changes;
- any forwarder that still runs the Python pack, red, naming the file;
- `disableAllHooks: true` in any settings layer it can read, red;
- a skill file setup did not write, as described under migration.

## What stays true, and the gap that closes

The Rust engine keeps every property the Python one held: it never emits `allow`; no value from a payload, a credential file or a store reaches its stdout, stderr, decision log or view files; it fails open on every failure, and a check that panics costs that check alone; it refuses a call it cannot judge before the agent's timeout would let it through; one engine gives one verdict, so a deny and an advisory from two guards cannot be merged into a call that runs; refusals never name a way to turn the guards off; `disable` and `uninstall` ask a person at a terminal; and `KL-SWITCH` refuses a tool call that would turn the pack off or rewrite `hooks.json`, `.keyless-hooks.json` or anything in `config.json` other than a new name under `secrets`.

`KL-SWITCH` does not protect the entries that register the pack. A session can edit `~/.claude/settings.json` to drop the `PreToolUse` entry, or set `disableAllHooks: true` in any settings layer, and every later session runs unguarded. That is the same shortcut as rewriting `hooks.json`, taken one file over, and it closes now: in the Python engine, ahead of the port, so the port carries it like every other rule and the gap does not stay open for the length of the port.

- A tool write to a Claude Code settings file (`settings.json` or `settings.local.json` in a `.claude` directory at any depth) is judged on the document it would produce, as a write to `config.json` is. It is refused when a hook entry naming `keyless` or `keyless_hook.py` is removed or changed, when a `permissions.deny` rule the receipt records is removed, or when `disableAllHooks` becomes true. Everything else in the file stays editable, because settings are edited all day for unrelated reasons and a gate that refuses that gets switched off.
- A shell write to a settings file that holds a keyless entry, or whose command names `disableAllHooks`, is refused, because its content cannot be judged before it runs. Reading the file is allowed by the same closed list of reader programs.
- A write whose result cannot be determined is refused: an absent or unparseable document, or an `old_string` that matches nothing or more than once.

Replacing the binary a pointer names is outside this. The threat model is a capable agent taking a shortcut, not an adversary, and overwriting an executable is not a shortcut around a refusal.

## The port

The Rust engine is a port of the Python one, and each check family ships behind a differential parity harness. The harness runs both engines on the same input and requires the same decision and byte-equal messages, unless the difference is listed with its justification:

- **Where.** `hooks/tests/export_corpus.py` records every payload the Python battery drives, through `harness.drive`, the one function most layers call, and through the sites that reach the engine without it: the latency layer's spawns, the fail-open layer's spawn of a broken copy and its in-process `engine.evaluate`, and the in-process `literal_write.run` and `vault_cli.run` calls, whose `Config` becomes the `hooks.json` that loads back into it. What such a site does around the call (a stubbed function, a truncated module, a check that raises) is the test's condition and not part of the case. Each case is a JSON line with the environment overrides, any `hooks.json`, and the fixture trees it names: every temporary directory a payload, an override or a fixture file names is snapshotted at the moment of the call into a content-addressed tree, and its path becomes a placeholder. `tests/hook_parity.rs` builds those trees once, runs `python3 hooks/keyless_hook.py` and `keyless hook` on each case under the same isolated `HOME`, state directory and config paths, with no socket, rebuilding the case's state directory at the same path between the two so both print the same paths, and compares. `keyless hook` is given `post-tool-use` for a payload naming `PostToolUse` and `pre-tool-use` for everything else, including stdin that does not parse. Both go when the Python engine goes.
- **What is compared.** The exit status class; stdout parsed as JSON, with every string in it byte-equal; the decision-log rows less their timestamp; and the bytes of any names-only view written. Whitespace between JSON tokens is not compared, because Python separates them with spaces and `serde_json` does not.
- **Per-check isolation.** A test-only check that always panics is registered first for one full pass over every corpus, and every case must still get the verdict, messages and rows it gets without it, plus that check's `error` row wherever the engine reaches its checks and can write its decision log. A case the engine answers before any check runs (a payload that does not parse, the engine switched off) or whose state directory refuses the row has none; a second probe that aborts at the top of the check loop is what tells the two apart, and at least nine cases in ten must carry the row. A panic in one check unguarding the others fails the harness. The check's id is `KL-TEST-PANIC`, and `KEYLESS_HOOK_TEST_PANICKING_CHECK=1` registers it; only a build with `debug_assertions` reads that variable, so no release binary carries the check or the switch.
- **Listed differences.** `tests/hook_parity/differences.toml` holds each allowed difference with the facets it excuses (`exit`, `stdout`, `rows`, `views`), the cases it covers and why. Every case an entry lists must differ on one of those facets and be held by some corpus, or the harness fails, so the list cannot outlive what it excuses. Before the harness is trusted it is proved: the Python engine against itself agrees on every case, and a control engine with one difference seeded into one facet is caught on that facet, wherever it changed something, and on no other.
- **The corpus.** Three sources. The battery's own cases, committed. A generated corpus of shell grammar, quoting, here-documents and interpreter payloads, from a fixed seed, committed; `export_corpus.py --check` regenerates both and fails on drift. And a recorded corpus of real tool calls, which is never committed: `hooks/tests/record_corpus.py` reads only the transcripts it is named, keeps each call's structure and replaces every literal with a stand-in of the same shape (a fingerprinted credential becomes a canary with the same prefix, alphabet and length; a path keeps its basename class; a word the engine has no table for becomes a stand-in of the same character classes, from a key drawn for the recording and kept nowhere), then runs two detectors over its output and refuses to write any case in which either finds something: the fingerprint classifier, which must find nothing but canaries, and a word check, under which every word must be a table word, a stand-in or a canary. The binary's own masking is a filter over values it already holds and has nothing to match an unknown literal against, so it is not one of the two. No value reaches the corpus, and no person's paths or project names reach the repository.

- **Pending is not agreement.** Until every family is ported, the pass compares the cases whose Python decision rows name only checks the Rust registry carries, and every other case is pending. Each run prints the pending count per check id and the pending total, a test fails if that total is not reported, and no pending case is ever counted as agreeing. A family that lands turns its cases from pending to compared by being registered, with nothing to edit in the harness. The flip requires zero pending cases as well as the shadow soak below.

- **Infrastructure is compared call by call.** A verdict reaches the shell grammar only through a check that calls it, so the grammar (`src/hook/shell/`) has a differential harness of its own: `hooks/tests/export_grammar.py` traces every call the battery and the generated parity corpus make into `shellview`, `shellglob`, `languages`, `executed`, `bindings` and `pattern_token`, adds seeded grammar edge cases, and records Python's answer to each; `tests/hook_grammar.rs` requires the port's answer to equal it on every one, and runs each rewritten lookaround against Python's `re` on every input it sees. Offsets are code points in Python and bytes in the port, and a Python view blanks a character with one space where the port blanks it with one per byte; the harness bridges those two and nothing else.

The order is the shared infrastructure first (the payload, adapter, registry, config, decision log and engine loop; the shell grammar; the path and served classifiers), then the families in any order. Each family is merged when the harness passes over every corpus.

The switchover is staged. In **shadow mode**, set with `"engine": "shadow"` in `hooks.json`, which `KL-SWITCH` already protects, the pointer runs the Rust engine and the Python engine on the same payload, emits the Python engine's answer byte for byte, and appends a row for every disagreement to `hook-shadow.jsonl`: the check, both verdicts, a digest of each message and the payload's shape, never its values. **The flip** makes the Rust engine the only one, once every corpus passes with zero pending cases and the shadow log holds no unlisted disagreement over at least seven days and 20,000 `PreToolUse` calls. The release after the flip deletes the Python engine and leaves the stub above.

### Choosing the engine until the flip

The person's `hooks.json` names the engine with its `engine` key, and `src/hook/engines/` reads it on every call:

| `engine` | What answers |
| --- | --- |
| `"python"` | The Python engine, as a child of `keyless hook` |
| `"shadow"` | The Python engine, with the Rust engine beside it |
| `"rust"` | The Rust engine, in process |
| absent, or any other value | `"python"`, until the flip makes it `"rust"` |

- **Only the person's file names the engine.** A project's `.keyless-hooks.json` is in every checkout of its repository, and it cannot choose the engine any more than it can set `enabled` or `observe`.
- **A missing engine is the Rust engine; a failing one is no opinion.** When the mode needs the Python engine and none is found, or `python3` cannot be started, the Rust engine decides, so a binary on a machine with no pack still guards. Once the Python engine has started, its answer is Python's own fail-open exactly: stdout counts only when it exits 0, and an engine that exits non-zero, dies on a signal or fails to import gives no opinion and the call goes through, with one stderr line saying so. That is not an occasion for the Rust engine to decide instead. In python mode a crash leaves the call unguarded, as this ADR already accepts. A Rust fallback there would make the answer depend on how the Python engine broke, and the soak would then be measuring a mix of the two engines.
- **The Python engine is `hooks/keyless_engine.py` and nothing else**, under `KEYLESS_PACK_DIR`, then under the `pack_dir` the setup receipt records, each only when absolute. Never `keyless_hook.py`, which is the stub that executes `keyless hook`, so finding it would loop stub, binary, stub until the agent's timeout. Never the working directory and never a guessed checkout, because the call's directory is the session's project.
- **It runs as its registration ran it:** `python3 <engine> --registered-timeout <s>`, `python3` from `PATH`, the payload on stdin, the same environment and working directory, and its stderr passed through. The `--registered-timeout` value is the call's own limit. The deadline is this process's: at four fifths of the limit from the first statement of `keyless hook`, the child is killed through its own handle and `keyless hook` writes the `KL-DEADLINE` refusal and row. The child's own deadline is measured from its own start, which is later, so it would answer too late.
- **Shadow mode keeps Python's answer Python's.** The Python child starts first. The Rust engine then runs on a thread of the same process inside `panics::isolate`, so a Rust panic, even outside a check, is recorded as a Rust failure and cannot abort the process that is about to give Python's answer. The Rust engine's decision rows go to a capture rather than `hook-decisions.jsonl`, which holds the Python engine's rows alone. Its names-only views are collected rather than written, so the file the agent is pointed at is the one the Python engine wrote. Python's answer is written the moment it is known. The Rust engine gets until the same deadline, and one still running then is counted as answering with the deadline's refusal, which it would have given alone. The process exits only after the comparison is recorded.
- **What is compared** is the harness's set: the exit class (`ok`, `failed`, `deadline`), stdout parsed as JSON with every string byte-equal, and the bytes of each view the Rust engine would have written against the file the Python engine left at that path.
- **What is recorded.** Both go in the hook state directory, beside `hook-decisions.jsonl`:
  - `hook-shadow.jsonl` gets one row per disagreement, holding: the event; the tool, session and working directory, cut as the decision log cuts them; the facets that differ; the payload's SHA-256 prefix, byte length and shape (each tool-input key with its JSON type and length); and for each engine its exit class, decision, a digest of its answer, the check ids its answer names and its elapsed time. No value from the payload or from either answer is recorded. A row is at most `PIPE_BUF`, and its shape is dropped first. Before an append would take the log past 4 MiB, it is renamed to `hook-shadow.jsonl.1`, replacing the previous one.
  - `hook-shadow-counts.json` counts every shadow call and every disagreement, per event, from its first call. Rotation never touches it, so the 20,000 `PreToolUse` calls and the seven days are read from it.
  - Both are changed under `hook-shadow.lock`, waited on for at most 500 ms.
- **`doctor` reads it all through one function,** `keyless::hook::engines::status::status(&Env) -> EngineStatus`. It returns the configured value, the mode it selects, the plan a call would run, where the Python engine was found or every path tried, and the shadow counters.

## Considered Options

| Option | Interpreter needed | Per-call cost | Copies outside the binary | Exact uninstall |
| --- | --- | --- | --- | --- |
| **Python pack in a checkout** (before this ADR) | `python3` | 58 ms | The whole pack, and a skill file | By receipt; a moved checkout refuses every call |
| **Pack embedded in the binary, unpacked to a cache directory** | `python3` | 58 ms | A cache someone can edit | By receipt, plus the cache |
| **Python embedded in the binary** | None | An interpreter start, and a larger binary | None | By receipt |
| **Native engine in the binary** (chosen) | None | About 10 ms | None | By receipt |

- **Keep the guards in Python and have the binary unpack them.** Rejected: it keeps `python3` as a requirement on every machine, keeps the 58 ms on every call, and creates a second copy on disk that can drift or be edited.
- **Embed an interpreter.** Rejected: it pays an interpreter start on every call, adds an interpreter's size to a binary that holds credentials, and keeps the rules in two languages.
- **Translate without a harness.** Rejected: the engine is nine thousand lines of classifiers whose behaviour is the specification, and nothing but running both on the same inputs shows a port kept it.
- **A separate `keyless-hook` binary.** Rejected: it is a second artifact to install, upgrade and keep in step.
- **`PATH` lookup in the pointer.** Rejected: a harness started outside a login shell often has a `PATH` that reaches no package manager's directory, and then no guard runs and nothing says so.
- **Keep `panic = "abort"`, so a panic in one check ends the whole call.** Rejected: it unguards every check on that call where the Python engine unguarded one.
- **`panic = "unwind"` with nothing else.** Rejected: a panic in `run` or in a `keylessd` thread would unwind and carry on, where the secret path's documented limits and the daemon's threads assume the process ends.
- **A forked child per call, re-forked past a check that aborted.** Rejected: it keeps `abort` everywhere but adds a fork to every tool call and a supervisor to the engine, to buy what an abort-unless-isolating panic hook gives with neither.
- **A Claude Code plugin as the carrier.** Rejected as the one route, kept open as a second: its hooks would call the same binary, it reaches Claude Code only, and it cannot carry `permissions.deny`.
- **An MCP server whose `instructions` carry the guide.** Rejected: a process in every session to deliver a constant, and four of the seven other harnesses surveyed document no use of `instructions`.
- **A short pointer at session start ("run `keyless guide`") instead of the whole text.** Rejected: what failed was an agent not knowing `--require` existed, and an agent looks something up only once it knows there is something to look up.

## Consequences

- The guide costs context in every session, roughly 1,300 tokens. It has to stay under Claude Code's 10,000-character cap on `additionalContext`, above which the harness keeps a 2,000-character preview and a path nothing asks the agent to read, and a test holds it there.
- `keyless guide` reads no config, reaches no store and writes no audit row. The guide's closing line names `keyless guide` rather than a skill file.
- `python3` stops being a requirement of `keyless`. The binary grows by the engine; its size is measured at the flip.
- The `vault_verbs` and `vendor_runners` tables are regular expressions in Python's dialect, a person's `hooks.json` can replace or extend them, and the defaults use lookahead. Those tables compile with `fancy-regex`, which accepts lookaround and runs any pattern without it on `regex`'s linear engine, so an existing override keeps working; `keyless doctor` names an override that does not compile, which the Python engine skipped in silence. Every pattern compiled into the engine uses `regex`, which has no lookaround: the 15 such uses outside the tables each become a match plus an explicit test, and the harness is what shows the two agree.
- `keylessd` and `install/install.sh` stay as they are. The daemon is its own binary and its install needs root; no agent session reaches either, and this decision does not cover them.
