# keyless

keyless hands a command the credentials it names, read from a vault through one daemon, so no value passes through the caller's transcript.

## Names and stores

**Store**:
A vault backend the daemon reads values from: Proton Pass, the keychain, a file.
_Avoid_: backend, provider, vault (when the backend is meant)

**Name**:
What a caller asks for, and the environment variable's source: `GITHUB_TOKEN`, `DEMO_API_KEY__API_KEY`, or an item title.
_Avoid_: key, secret id

**Address**:
A name that denotes exactly one value, and the only thing `run` binds: `ITEM__FIELD` on a store whose items carry fields, the name itself on a flat store. `password` is a field like any other.
_Avoid_: path, reference (that is a `pass://` URI)

**Item name**:
What an item's title mints, and the prefix of each of its addresses. It is not an address: `run` refuses it and lists the item's addresses.
_Avoid_: bare name

**Field state**:
What `fields` says of one address: `filled`, `empty`, `unknown` (the store cannot answer now) or `collision` (two fields mint it). Never a value, never a length.

**Minted name**:
A name the catalogue derives from an item title and a field, rather than one declared in the daemon's config.
_Avoid_: generated name, auto name

**Catalogue**:
The daemon's index from minted names to the item and field each one reads.
_Avoid_: cache, registry

## How a store answers

**Verdict**:
A store's answer to a lookup: the value, or that it holds no such name.
_Avoid_: response, result

**Unknown name**:
A name whose store answered that it holds no such item or field, after the catalogue was rebuilt.
_Avoid_: missing secret, guessed name

**Silence**:
A store giving no verdict within its timeout. Silence says nothing about whether the name exists.
_Avoid_: outage, timeout (as a noun for the state), unreachable

## Serving a value

**Freshness window**:
How long a value read from a store is served from memory without asking the store again.

**Stale window**:
The span after the freshness window in which the older value is still served while a refresh runs, whether or not the store is healthy.
_Avoid_: grace period

**Silent window**:
The span in which the last value read is served because the store fell into silence. It never covers a name the store disowned.
_Avoid_: stale window (for this case), offline cache

## Outcomes of a run

**Injected run**:
A `keyless run` whose child started with every value it named.

**Refused run**:
A `keyless run` that exits without starting its child, because a name is unknown or empty, the caller failed attestation, or a required run's name did not arrive.
_Avoid_: failed run, blocked run

**Degraded run**:
A `keyless run` whose child started without a value, because no store gave a verdict on the name — silence the silent window did not cover, a store or daemon that errored, an ambiguous route — or because the request never parsed or the value could not go into an environment.
_Avoid_: partial run, soft failure

**Required run**:
A `keyless run --require`, which refuses wherever an ordinary run would degrade, so its child starts with every value it named or not at all.
_Avoid_: strict run, fail-closed mode

**Sealed run**:
A `keyless run --sealed`, whose child's stdout and stderr are withheld from the caller: counted and dropped, never relayed. The caller gets one fixed-shape line and the child's exit code. KL-VAULT and KL-RUNNER allow a print verb or a runner inside one, and only while nothing it runs sends output to a file. See ADR-0007.
_Avoid_: quiet run, silent mode, redacted run (redaction is what masking does to a relayed run)

**Canary**:
A scheduled `keyless run` of a junk item, whose only purpose is to show the path from caller to store works end to end.
_Avoid_: probe (that is a deliberate miss someone types), health check

## Agents

**Guide**:
The agent instructions compiled into the binary from `src/cmd/guide/text.md`: what `keyless guide` prints, and what a session-start hook hands an agent. The skill file setup writes is that file behind a frontmatter, and nothing else holds the text. See ADR-0006.
_Avoid_: skill (that is a file a harness loads), prompt

**Pointer**:
An entry setup writes into an agent's configuration that names the `keyless` binary and a verb, and holds no text or logic of its own, so it is the same in every version. See ADR-0006.
_Avoid_: shim, wrapper

**Guard**:
A check `keyless hook` runs on an agent's tool call, which may deny it, rewrite its input, or add context, and never approves it: `KL-FILE`, `KL-VAULT`, `KL-SWITCH`.
_Avoid_: rule, policy, hook (that is the harness's mechanism that runs the engine)

**Agent adapter**:
The code that turns one agent's hook payload into the call the guards read, and their verdict into the bytes that agent expects. Claude Code's is the first.
_Avoid_: driver, integration

**Shadow mode**:
The guards' state during the port, in which the Python engine's answer is the one given and the Rust engine runs beside it, recording every disagreement.
_Avoid_: dry run, observe mode (that is a guard recording instead of blocking)

## The audit log

**Chain**:
Each audit row records `sha256(previous row's hash || its own payload)`, so editing or removing a row in the middle breaks every row after it.

**Torn line**:
One line of the audit log holding two or more whole rows, each verifying against its own `prev`, left by a writer from before audit schema v2 that died between a row and its newline. It proves each row on it was written whole and in order; it does not prove a row on it that no later row chains to is unaltered. See ADR-0005.
_Avoid_: corrupt row, broken line (that is a row that does not verify)
