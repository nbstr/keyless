# keyless

**Use your keys without ever holding one.**

You name a credential. The command you run receives it. You never see it, your
shell history never records it, and your AI agent's transcript never contains
it.

```console
$ keyless run -s DATABASE_URL -- psql
$ keyless run -s GITHUB_TOKEN -- gh pr list
$ keyless run -s STRIPE_KEY=stripe-live -- ./deploy.sh
```

The secret is read from a store, placed in the child process's environment, and
scrubbed out of the child's stdout and stderr on the way back. `-s NAME` injects
the secret `NAME` as `$NAME`. `-s ENV=NAME` injects the secret `NAME` under a
different variable, so what a store calls something and what a program expects
never have to agree.

Two rules shape everything else, and both are structural rather than advisory:

- **[`keyless run` never blocks your command on a
  failure.](docs/guide/reference.md#rule-1-it-never-blocks-your-command-on-a-failure)** A broken
  config, an unreachable store or a dead daemon warns on stderr and runs your
  command anyway, with an unmodified environment. It refuses only a name its
  store does not hold, an empty name, or a caller that fails attestation: exit
  64, the command never starts, and stderr names what to ask for instead.
  `--require` turns every degrade of one run into that refusal, for a command
  that must not run without its credential.
- **[No verb prints a value.](docs/guide/reference.md#rule-2-there-is-no-verb-that-prints-a-value)**
  There is no `get`, no `--reveal`, no debug flag. If a command needs a
  credential, run the command under `keyless run`.

When a command may print a value keyless never saw, such as a vendor CLI
whose only way to set a variable also prints the whole table, run it sealed:

```console
$ keyless run --sealed -s V=DEPLOY_KEY -- sh -c 'railway variables --service api --set "DEPLOY_KEY=$V"'
keyless: sealed — exit 0; withheld 2310 bytes of stdout and 0 bytes of stderr
$ keyless run --sealed -- sh -c 'railway variables --service api --kv | grep -q "^DEPLOY_KEY="'
keyless: sealed — exit 0; withheld 0 bytes of stdout and 0 bytes of stderr
```

None of the command's output reaches you, not even masked. You get its exit
code and a byte count, so you check its effect by exit code. The hook pack's
vault gates allow a print verb inside a sealed run and nowhere else. See
[ADR-0007](docs/adr/0007-a-sealed-run-withholds-its-output.md).

On its own that is a good habit around a store your own uid can read. Add
[`keylessd`](docs/guide/keylessd.md#keylessd--the-uid-boundary) and it becomes a boundary: the store
moves behind a second uid, your sessions ask over a socket, and the socket
carries names and results but never the store credential.

macOS today. MIT licensed.

---

## Contents

- [Why this exists](docs/guide/why-this-exists.md)
- [Install](docs/guide/install.md)
- [The first five minutes](docs/guide/first-five-minutes.md)
- [Names, the config, and what `items` is telling you](docs/guide/names-and-config.md)
- [Stores](docs/guide/stores.md)
  - [Infisical — a verb that hands back a process, not a value](docs/guide/store-infisical.md)
  - [Proton Pass — verified against `pass-cli` 2.7.0](docs/guide/store-proton.md)
  - [1Password — one vault, named once](docs/guide/store-1password.md)
- [Finding what to bind](docs/guide/finding-names.md)
- [Declaring a name — `keyless declare`, never a hand edit](docs/guide/declaring-a-name.md)
- [Storing a secret](docs/guide/storing-a-secret.md)
- [What this protects you from, and what it does not](docs/guide/threat-model.md)
- [`keylessd` — the uid boundary](docs/guide/keylessd.md)
- [The hook pack — closing the other paths](docs/guide/hook-pack.md)
- [Reference](docs/guide/reference.md)
- [Not built yet](docs/guide/not-built-yet.md)
- [Development](docs/guide/development.md)

## The audit log

Append-only JSONL at `~/.local/state/keyless/audit.jsonl`, mode 0600.

```json
{"hash":"9f2c…","v":2,"ts":"2000-01-01T00:00:00.123Z","ts_ms":946684800123,
 "verb":"run","state":"INJECTED","cwd":"/Users/you/src/app",
 "names":["DATABASE_URL"],"unresolved":[],
 "argv":["psql","--dbname=[keyless:DATABASE_URL]"],
 "argv_truncated":false,"exit_code":0,"prev":"4ab1…"}
```

`ts` is `ts_ms` rendered and nothing else, so the two can never disagree.

**A value is never in here.** Not raw, not encoded, not hashed. The argv is
redacted with the same masker that filters the child's output, so a value typed
as a literal flag — the habit this tool replaces — is recorded as
`[keyless:NAME]` rather than as itself.

A `run` whose names did not all arrive adds `failures`: for each such name, a
short fixed `kind` to group by (`unavailable`, `backend`, `misconfigured`,
`refused`, `not-found`, `ambiguous`, …) and the `reason` stderr gave, masked and
clipped. A row too full for every reason keeps every kind and drops reasons from
the last name back. The daemon's row for a lookup its store failed carries the
store's words in `reason`, beside `decision`.

Text typed where `-s`, `new`, `put`, `declare` or `undeclare` takes a name is
recorded, and printed, only when it reads like a name, or is known to be one: it
is declared, a store answered for it, or a value was just stored under it. A
value pasted there by mistake is replaced whole by
`(withheld: does not look like a name)`. Two limits:

- A value made of ordinary words reads like a name and is shown; its shape does
  not tell the two apart.
- An unusually spelled name can be withheld when nothing answers for it, such as
  one only the daemon's config declares while its store is down. The lookup still
  happens, so the name works again as soon as its store answers.

Many agent sessions append concurrently. Reading the last row and appending the
next one happen under an exclusive advisory lock, so the chain stays linear, and a
row and its newline leave in one `write` under `O_APPEND`, capped below
`PIPE_BUF` (4096 on macOS), so a writer killed at any instant leaves its whole
row or none of it. An oversized argv is truncated to fit. The lock is waited on
for at most ten seconds: a run that cannot take it runs anyway, writes no row, and
says `audit row not written` on stderr.

A log written before audit schema v2 can hold a **torn line** — two whole rows on
one line, left by a writer that died between a row and its newline. `keyless
doctor` names each one by line number and verifies the chain across it; see
[ADR-0005](docs/adr/0005-one-write-per-row.md) for exactly what it accepts and
what such a line does not prove.

#### The chain, and what it is worth

Each row carries `sha256(previous_row_hash || this_row_bytes)`. The hash covers
the payload and links to the previous *hash*, so editing or removing any row
breaks every row after it. `keyless doctor` verifies it.

**Its integrity is bounded by who can write the file.** A process that can append
can also rewrite the file and recompute every hash — about four lines of work.
So the chain detects accidental truncation, partial writes and tampering by
anything that cannot rewrite the file, and detects nothing at all about a writer
who can.

**The chain is the detector. The file mode is the boundary.** They are different
things and only one of them is cryptography:

| | log written by | mode | can a session forge it? |
|---|---|---|---:|
| without the daemon | your own session | `0600` yours | **yes** |
| with the daemon | `_keyless` | `0640` `_keyless:keyless` | no |

Under the daemon your sessions can read the log and cannot write it, so a
rewrite is refused by the kernel before the chain is ever consulted. Without the
daemon the chain is worth exactly what it says above and no more.

A test asserts *both* halves, including the uncomfortable one:
`a_wholesale_rewrite_is_not_detected_by_the_chain_alone` rebuilds a log from
scratch and confirms it verifies perfectly — so the limit stays a checked
property rather than a caveat someone quietly drops.

Neither half survives `sudo`.

## Licence

MIT.
