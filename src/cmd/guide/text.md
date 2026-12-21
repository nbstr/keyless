# keyless

A credential reaches one child process's environment and nothing else.
You never receive the value, and this transcript never contains it.

## Find it, then bind exactly one value

```
keyless items acme                          1. find the item
keyless fields ACME_HOSTING                 2. its addresses, and which are filled
keyless run -s TOKEN=ACME_HOSTING__API_TOKEN -- cmd     3. bind one address
```

`run` binds an ADDRESS, a name that denotes exactly one value: `ITEM__FIELD`
for an item with fields, the name itself for a flat store (`items` marks
those `address`). An item name alone is refused. `password` is a field like
any other: `ITEM__PASSWORD`. `-s ADDRESS` sets `$ADDRESS`; `-s VAR=ADDRESS`
sets `$VAR`. Add `--json` to `items` or `fields` for
`[{address, item, field, store, state}]`.

A state is `filled`, `empty`, `unknown` (the store cannot answer right now)
or `collision` (two fields mint one address; the user renames one in the
store). Ask the user for a new credential ONLY when `fields` shows nothing
filled: an empty `password` usually means the credential sits in another
field of the same item.

## REFUSED and DEGRADED

**`REFUSED`, exit 64: your command did not run.** The name is not an
address, the store holds no such name, the address collides, or this caller
failed attestation. stderr lists the item's addresses with their states and a
`retry:` line: pick the filled field and run again. One refused name refuses
the whole run.

**`DEGRADED`: your command ran without the secret.** The store or the daemon
could not answer, so the child runs with an untouched environment and a
missing credential arrives as your program's own 401, at your program's own
exit code. The exit code cannot tell you the credential arrived, so read
stderr for `DEGRADED`. The name is not the problem; retrying later may work,
and `keyless doctor` says what is not answering.

**`--require` turns every DEGRADED into REFUSED.**

```
keyless run --require -s GH_TOKEN -- gh api user
```

Pass it when the command, run without its secret, would act as another
account or on another target instead of failing: `gh`, `aws`, `railway`,
`psql` and their kind fall back to a login, profile or host of their own. It
covers every `-s` in the run: if any name does not arrive, the command never
starts, and stderr has one `` `NAME`: required, and <why> `` line per name.
Leave it off for a command that fails cleanly by itself without the value.
A required refusal is `REFUSED`, exit 64, never `DEGRADED`, so alerting that
watches for `DEGRADED` does not see it. No env var or config key sets it:
pass it on each run that needs it.

## Quoting

The variable is set in the CHILD, so only the child's own shell can expand it:

```
keyless run -s TOKEN=ACME_HOSTING__API_TOKEN -- sh -c 'printf "%s" "$TOKEN" | acme login --token-stdin'
```

Single-quote the body. Double quotes let YOUR shell expand `$TOKEN` first,
where it is unset, and an empty credential is sent instead of a missing one.

## Keep the value out of argv

`run` keeps the value out of the command you typed. It cannot keep it out of
what the child does next. A child shell that expands `$TOKEN` into a program's
arguments puts the value in that program's argv, which every process on the
machine can list with `ps`, which `set -x` echoes, and which a failing tool may
quote back in its own error. Output masking covers the child's output, never
another process's argument list.

So the value stays in the environment until the program that uses it reads it:

- A program that reads its own variable (`GH_TOKEN`, `PGPASSWORD`,
  `AWS_SECRET_ACCESS_KEY`): bind the address to that name and pass nothing.
  For Postgres, bind the password field to `PGPASSWORD` and give the host,
  user and database as flags, never a URL that carries the password.
- `curl` 8.3 or later reads the variable itself:
  `curl --variable %TOKEN --expand-header 'Authorization: Bearer {{TOKEN}}' URL`,
  no shell needed. An unset variable is curl exit 2, and no request is sent.
- A program with a stdin flag: pipe it from `printf`, as above. `printf` is a
  shell builtin, so its arguments are no process's argv.

While a secret is in play, list processes without their arguments:
`ps -o pid,stat,etime,comm` and `pgrep -l`, never `ps aux`, `ps -ef` or
`pgrep -fl`. Another run's child may carry a value in its argv, and on macOS
even a bare `ps -p PID` prints the whole command line.

## Run it sealed when its output may hold a value

Masking hides the values keyless injected, and only those. Some commands print
values it was never given: a vendor CLI's variable table, a store's own runner,
a key you piped in. When that verb is also the only way to WRITE a value
(`railway variables --set`, `fly secrets set`, `vercel env add`), run it
sealed:

```
keyless run --sealed -s V=DEPLOY_KEY -- sh -c 'railway variables --service api --set "DEPLOY_KEY=$V"'
openssl genpkey -algorithm ed25519 | keyless run --sealed -- sh -c 'railway variables --service api --set "DEPLOY_KEY=$(cat)"'
```

Nothing the command writes to stdout or stderr reaches you, not even masked.
You get one line, `keyless: sealed — exit N; withheld X bytes of stdout and Y
bytes of stderr`, and the command's exit code. stdin is passed through. The
command has no terminal and no other inherited descriptor, so it cannot prompt.

To check what it did, compare inside the seal and read the exit code:

```
keyless run --sealed -- sh -c 'railway variables --service api --kv | grep -q "^DEPLOY_KEY="'
```

Exit 0 means the variable is there, and 1 means it is not. Only the exit code
comes back. The vault gates allow a print verb inside a seal, inline or in a
script the seal runs, and nowhere else. The seal stops counting when the
command sends output to a file (`>`, `>>`, `tee`) that you could read next.

## Where a name points

A name's declaration says which store, vault, item and field it reads. To add
or change one, use the verb: a shell write to the config file is refused.

```
keyless declare DEMO_KEY --store proton --vault Personal --item Router --field password
keyless declare DEMO_KEY ... --retarget     move a name already declared
keyless undeclare DEMO_KEY
```

It writes only once that address returns a non-empty value, and prints the old
and the new pointer. Pass `--retarget` only when moving the name is the task:
everyone who uses that name gets the new credential.

## There is no way to see the value

No verb prints one, no flag prints one, and none is coming. If a command
needs the credential, run that command under `keyless run`. If it might print
one, run it under `keyless run --sealed`.

*`keyless guide` prints this from the installed binary.*
