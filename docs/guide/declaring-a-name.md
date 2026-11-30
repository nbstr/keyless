# Declaring a name

A declaration is a pointer: `secrets.<NAME>` in the config says which store,
vault, item and field a name's value is read from. `keyless declare` writes one,
`keyless undeclare` removes one, and neither ever prints a value.

```console
$ keyless fields --store proton --vault Personal --item "demo api key"
API Key	custom	Hidden	item.content.extra_fields[0]
…
$ keyless declare DEMO_KEY --store proton --vault Personal --item "demo api key" --field "API Key"
declared	DEMO_KEY	{"field":"API Key","item":"demo api key","store":"proton","vault":"Personal"}
verified	DEMO_KEY	proton answered with a non-empty value
backup	/Users/you/.config/keyless/config.json.bak
```

**This is the route for an agent session as well as for a person.** The hook
pack refuses a shell write to `config.json` whatever it contains — a redirect's
content does not exist yet when the guard has to decide — so `jq … > config.json`
is refused, and the refusal names this verb.

## What each store takes

| `--store` | coordinates | required |
|---|---|---|
| `proton` | `--vault`, `--item`, `--field` | all three |
| `onepassword` | `--vault`, `--item`, `--field`, `--section` | `--item` |
| `infisical` | `--env`, `--path`, `--key` | `--env` |
| `keychain` | `--service`, `--account` | none |

Every store also takes `--note` (a sentence `ls` shows) and `--var` (another
variable the value is injected as). A flag the named store does not read is
refused rather than written: a Proton entry carrying `--env` would be stored,
ignored by every lookup, and read by the next person as if it meant something.
Leaving `--note` or `--var` off keeps what was there; passing an empty string
removes it.

`--store` is always required. A declaration this verb writes pins its store, so
it cannot start resolving somewhere else when another backend is enabled.

## A new pointer is proven before it is written

Before anything is written, the lookup `keyless run` would make is made once,
against the config as it would be after the write. The write happens only when
that lookup returns a non-empty value. The value never leaves the function that
checks it, and neither does its length.

| exit | meaning | nothing was written because |
|---|---|---|
| `0` | written, or already exactly this | — |
| `64` | the flags do not describe a declaration | a flag the store does not read, a missing coordinate, an unknown store |
| `65` | the store holds nothing usable there | no item, no field, or an EMPTY field; for `undeclare`, the name is not declared |
| `69` | the store could not answer | nothing was decided about the address; try again once it answers |
| `74` | the file could not be written | the config is untouched |
| `77` | it would move a name already declared | `--retarget` was not passed |
| `78` | the config cannot be edited as it stands | it does not load, or the daemon is enabled |

Against Proton the check is one vendor read, recorded in Proton's own log like
any other. Changing only `--note` or `--var` reads nothing: the value is read
from exactly where it was.

## Moving a name needs `--retarget`

A name already declared that would read from anywhere else — another store,
vault, item, field or account — is refused, and both pointers are printed:

```console
$ keyless declare DEMO_KEY --store proton --vault Personal --item "demo api key" --field password
keyless: `DEMO_KEY` is declared already, and this moves where its value is read from:
  was  {"field":"API Key","item":"demo api key","store":"proton","vault":"Personal"}
  now  {"field":"password","item":"demo api key","store":"proton","vault":"Personal"}
Every caller of `DEMO_KEY` would get the new credential with nothing where they call it saying so. If that is the intent, run the same command again with --retarget.
```

Every coordinate counts, the field included: another field of the same item is
another credential. A coordinate the flags do not repeat is not carried over —
a stale one left beside the new address could still be the one a lookup reads.

**Why a flag, and not a confirmation at a terminal.** The boundary on what a
session can read is the identity a store is read through — the reader token's
vault, the keychain's prompt, the daemon's uid — and never this file: a session
may already declare a NEW name at any item that identity can see. So a retarget
grants no read a fresh declaration would not. What it can do is change what an
existing name means to everyone else who uses it, and the answer to that is that
it is never accidental and never invisible: the flag has to be typed, both
pointers are printed, the audit row carries both, and the previous file is kept.
A confirmation at a terminal would add nothing to those, and would make the verb
useless to the sessions it exists for.

## What it touches, and what it keeps

- **`secrets.<NAME>` and nothing else.** Not `stores`, where every backend's
  binary path lives; not another name; not the hook pack's own `hooks.json`,
  which is a different file. Keys this build does not recognise elsewhere in
  the file are kept: the edit is made on the JSON document, not round-tripped
  through the loader, which ignores them. Key order is not kept.
- **One writer at a time.** A lock beside the config serialises concurrent
  sessions, so two declarations at once both land.
- **Never half a file.** The new config is written to a sibling and renamed into
  place. A config that is a symlink is written through, and stays a link.
- **The previous bytes** go to `config.json.bak`, replaced by each write.
- **Every invocation is recorded**, refused or not, in the audit log —
  `--no-audit` does not apply. The row's `decision` is the first word printed
  (`declared`, `retargeted`, `relabelled`, `unchanged`, `undeclared`) or the
  refusal (`refused-retarget`, `refused-absent`, `refused-empty`, `unverified`,
  …), and its `reason` carries the old and the new pointer.
- **Not under the daemon.** Behind `keylessd` the daemon's own config says where
  a name lives; a declaration here would be listed by `ls` and read by nothing,
  and the check would be answered from the daemon's config instead of the one
  being written. Both verbs refuse, exit `78`.

`keyless undeclare NAME` removes the declaration and nothing else. The value in
the store is untouched, and `run` of an undeclared name falls back to the
default lookup for it, if there is one.
