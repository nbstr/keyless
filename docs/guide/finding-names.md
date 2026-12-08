# Finding what to bind

`run` binds an **address**: a name that denotes exactly one value. For a store
whose items carry fields (Proton, 1Password) an address is `ITEM__FIELD`; for a
flat store (keychain, file, Infisical) the name already is the address. An item
name alone is not one, and `password` is a field like any other —
`ITEM__PASSWORD`.

Three steps find one:

```console
$ keyless items demo
DEMO_API_KEY   item     → keyless fields DEMO_API_KEY
DECOY_TOKEN    address  filled  (keychain)

$ keyless fields DEMO_API_KEY
DEMO_API_KEY__PASSWORD     empty
DEMO_API_KEY__API_KEY      filled
DEMO_API_KEY__EXPIRY_DATE  filled

$ keyless run -s TOKEN=DEMO_API_KEY__API_KEY -- cmd
```

`items [PREFIX]` matches case-insensitively and reads `-` as `_`, so a store
title (`demo-api-key`) and a minted name (`DEMO_API_KEY`) find the same item.
Nothing matching exits 1 with the nearest names on stderr.

A state is `filled`, `empty`, `unknown` (the store cannot answer right now) or
`collision` (two fields mint one address, so neither is served — rename one in
the store). **Neither verb prints a value, nor a value's length** — a length is
information about a secret, and `doctor --probe` has always refused to print
one. Empty or not is the one bit said, and it is the bit that matters: an item's
`password` is often empty while its credential sits in a custom field.

`--json` prints `[{address, item, field, store, state}]` instead of the table.
The table is for people; the JSON is the contract an agent reads.

## What `run` says about a name that is not an address

```console
$ keyless run -s TOKEN=DEMO_API_KEY -- cmd
keyless: REFUSED — 1 of 1 names refused; the command was not run
keyless:   `TOKEN=DEMO_API_KEY`: … `DEMO_API_KEY` is an item, not an address …
keyless:     DEMO_API_KEY__PASSWORD     empty
keyless:     DEMO_API_KEY__API_KEY      filled
keyless:   retry: -s TOKEN=DEMO_API_KEY__<FIELD>
```

Exit 64, and the command never starts. `run` never picks a field for you, even
when only one is filled: an item that later gains a password would silently
change what the name means. A DEGRADED name carries the same address list.

## Under the daemon

Both verbs ask the daemon, and list only what it serves — the vaults in its
config, never the rest of the account. Naming one item to `fields` is a lookup
rather than an enumeration: the REFUSED message above already discloses the
same list. Every row is minted names and states; no title, vault or value
leaves the daemon.

A daemon pin on a field-bearing store must itself be an address: `keylessd`
refuses to load `secrets.DEMO_LOGIN` with `field: password`, and names the
rename, `DEMO_LOGIN__PASSWORD`.

## Without a daemon

`items` asks every enabled store that can enumerate (Proton, 1Password,
Infisical) plus the names the config declares; `--store` and `--vault` narrow
it. `fields ITEM` reads the item's fields from the store that holds it. A
declared name is listed as an address under whatever name it was declared.

## How the Proton path keeps the value out of the output

`pass-cli item view` is the only verb that reveals an item's field names, and it
prints the values too. There is no vendor flag that stops it. So the plaintext
enters the process whether anyone wants it or not, and everything between arrival
and the first byte of output is the mechanism:

- the bytes land in a capture buffer that zeroizes on drop;
- they are parsed into a guard type with no `Display`, no `Serialize`, a `Debug`
  that prints `ItemView(<redacted>)`, and a `Drop` that zeroizes **every string
  in the JSON tree** — which covers the early-return and panic paths as well;
- exactly two rules produce output, and there is no third. An array element
  carrying a label key beside a value key contributes its **label**; anything
  else contributes a **key**. Nothing recurses into a value container, so
  `content` and `value` are read as structure and never as data;
- the type column (`Hidden`, `Timestamp`) is the *key* of the object wrapping the
  value, so reporting it never goes near the value;
- every error message on the path is built from stderr only, as everywhere else
  in this tool, because stdout is where the value is.

Requiring a field descriptor to be an **array element** is load-bearing rather
than tidy. The vendor's own top-level `item` object carries a `content` key, so an
`item` that ever gained a `name` would be read as one field descriptor and every
real field would silently vanish from the listing. A shape that puts a descriptor
outside an array falls back to emitting keys — a worse listing, never a leak.

Measured against `pass-cli` 2.2.5, and **the two shapes are not the same**:

| Source | label | value |
|---|---|---|
| `item view --output json` | `item.content.extra_fields[N].name` | `…[N].content` |
| `item create custom --get-template` | `sections[].fields[].field_name` | `…value` |

The template's shape is the only one of the two you can read without printing a
credential, so it is the tempting thing to build against — and it is wrong for a
real item. Both are handled.

## Infisical lists keys through the same verb it reads them through

Infisical's CLI has no listing verb: `infisical secrets`, `infisical secrets get`
and `infisical export` all print the values, and `--silent` does not suppress
them. So the listing is not taken from its output at all. `infisical run` puts
the secrets at a coordinate into a child process's environment — and `keyless`
is that child:

```console
$ keyless items --store infisical --env staging:/demo
DEMO_API_KEY       address  unknown  (infisical)
DEMO_DATABASE_URL  address  unknown  (infisical)

$ keyless items --store infisical          # every coordinate your config declares
```

The child reads its own environment and writes back the NAMES. **A value cannot
be smuggled out as a name**, and that is a property of the environment rather
than of a filter: the environment is an array of NUL-terminated C strings split
at the FIRST `=`, so a value containing a newline, a tab, a further `=`, a JSON
brace or an ANSI escape is still one entry with one split point. This is exactly
what a text filter cannot promise — strip the values off a vendor's output and a
value containing a newline produces a following line with no `=` in it, which the
filter passes straight through as though it were a key.

Three things that follow, none of them hidden:

- **There is no default environment, here either.** With `--env` / `--vault` you
  list the coordinate you named. Without one you get the coordinates your config
  already declares, and no others — the catalogue is an allowlist, so
  enumerating a coordinate nobody wrote down is something you do on purpose.
- **A secret whose NAME is `HOME`, `PATH`, `TMPDIR`, `INFISICAL_*`, an
  `SSL_CERT_*` or a proxy variable is not listed.** Those are forwarded into the
  cleared environment the vendor runs in, because it needs them to authenticate
  and to reach the network, and nothing afterwards says whether the store
  overwrote one. `keyless doctor --probe` is the exact check for a single name.
- **An Infisical key is listed as `unknown`.** The listing carries names and
  never a value, so whether one is empty is not known without reading it.

The REST API would return JSON, where a typed `secretKey` could not carry a
fragment of a value — but reaching it needs a credential to be held and spoken,
and `keyless` never holds one. It spawns the vendor's CLI, which either has its
own login or is handed a machine identity it reads out of its environment;
neither is a value this tool parses or stores, it opens nothing in the vendor's
state directory, it has no config field a token fits in, and it carries no HTTP
client.

## 1Password lists the one vault it is pinned to

`op item list` prints ids, titles and categories and no field content, so the
listing is read directly — confined to the pinned vault, with archived items
shown and marked:

```console
$ keyless items --store onepassword
DB_PASSWORD   item     → keyless fields DB_PASSWORD
DEMO_API_KEY  item     → keyless fields DEMO_API_KEY

$ keyless fields DEMO_API_KEY
DEMO_API_KEY__API_KEY     filled
DEMO_API_KEY__CREDENTIAL  filled
DEMO_API_KEY__USERNAME    empty
```

`fields` runs `op item get <id> --vault <vault> --format json`, whose output
carries every field's **value** beside its label — the same situation as the
Proton path, handled the same way: the JSON is parsed into a guard type that
prints `ItemView(<redacted>)`, zeroizes every string in the tree on drop, and
has one accessor that reads labels, types, section labels and whether a value is
empty, and never the value.

## Two backends say why they cannot do this

A verb that works in one backend and leaks in another is worse than one that is
plainly absent in the second, because you learn to trust it from the backend
where it is safe. So:

| Backend | `items` | `fields` | Why |
|---|---|---|---|
| `proton` | yes | yes | `item list` and `item view`, with the extraction above |
| `onepassword` | the pinned vault only | yes | `item list` prints no content; `item get` does, and is scrubbed as above. Another vault is refused, not listed |
| `infisical` | yes | no | the environment `infisical run` builds is the listing; a secret is one value, so there is no field to name |
| `keychain` | no | no | `security` has no verb listing one service's items without dumping the whole keychain file, and one extra flag on that dump prints values |
| `daemon` | what it serves | yes | it answers with minted names and states only; a client never sees a title, a vault or the rest of the account |

---
