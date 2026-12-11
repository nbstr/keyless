# A required run refuses where a run would degrade

ADR-0002 keeps the never-block default: a run whose name gets no verdict starts its child without the value. For most commands that is right, because a tool that blocks the work gets removed. For a command whose fallback is worse than not running, it is the wrong default: a CLI such as `gh` given no `GH_TOKEN` falls back to whatever login its own config holds, so a degraded run acts as another identity rather than failing. `keyless run --require` makes that run all or nothing: on every path that would degrade it — a store or daemon that errors, is silent or cannot be reached, an ambiguous route, a value holding a NUL byte, a value the kernel will not start the child with, and a `-s` that does not parse — it exits 64 without starting the child and names each secret and why. It covers every `-s` of the run. Without it, a run is unchanged.

## Considered Options

- **Fail closed by default, with an `--optional` opt-out.** Rejected: it reverses ADR-0002 for every caller to serve the few whose fallback is dangerous, and the callers that rely on never-block would learn of it from an outage.
- **`--require` per name (`-s NAME!` or `--require NAME`).** Rejected: what a caller requires is that its command never runs half-equipped, which is a property of the run rather than of one name, and a change to the name grammar reaches every caller's parser.
- **`KEYLESS_REQUIRE=1` or a config key.** Rejected: an environment variable is inherited by every `keyless run` beneath the one that set it, and a config key covers every command on the machine, so either turns the never-block default off for commands that rely on it — and neither is visible on the command line it changes.
- **A distinct exit code for a required refusal.** Rejected: one run can refuse for an unknown name and a silent store at once, so no single code could name the cause; 64 answers whether the command ran, and stderr says which reason applied to which name.

## Consequences

- A required run refused for a silent store is recorded as `REFUSED`, not `DEGRADED`, so alerting that watches degraded runs does not see it. The refusal is on the caller's stderr and in the audit row's unresolved names.
- The environment retry is not taken under `--require`: it exists only to run the child without its values, which is what the caller asked never to happen.
