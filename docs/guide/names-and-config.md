# Names, the config, and what `items` is telling you

[The first five minutes](first-five-minutes.md#the-first-five-minutes) walks the shortest path
through these. This section is the rest of the answer.

Three ways a value gets into a store, and the third leaves no plaintext
anywhere outside it:

```console
$ security add-generic-password -s keyless -a DATABASE_URL -w   # type it
$ printf '%s' "$from_the_provider" | keyless put DATABASE_URL   # pipe it
$ keyless new DATABASE_URL          # generate it; see Storing a secret below
```

All three work **with no config file at all**: an undeclared name is looked up
as its own account under the default keychain service. What a config buys is
enumerability — a name `keyless` has been told about is one `items` can list and
`doctor --probe` can check, and an undeclared name is invisible to both even
though `run` resolves it perfectly well. Declaring is also what lets one name
point somewhere other than the default. `keyless declare` writes a declaration,
proves it resolves first, and is the one route an agent session has — see
[Declaring a name](declaring-a-name.md#declaring-a-name). The file it edits looks
like this:

```json
{
  "stores": { "keychain": { "service": "keyless" } },
  "secrets": {
    "DATABASE_URL": { "note": "staging read replica" },
    "GITHUB_TOKEN": { "account": "demo-token", "service": "demo" }
  }
}
```

`doctor --probe` asks each declared name whether it resolves, marking it `proven`
or `absent` — never a value, and never a length, because a length is still
information about a secret. It READS each credential to do so, which is why it is
not the default: against Proton that is one vendor call and one permanent
off-machine audit entry per name. It may also trigger a keychain access prompt,
which a plain `doctor` does not.

A plain `doctor` still checks every **store**, and that costs no credential at
all. A store is `proven` when a read path answered — for the keychain, a search
that reached the item database; for Infisical, a fetch of a non-credential key;
for Proton, a vault listing as this session.

`proven` is deliberately not `ok`. It is a verdict on a measurement, not on the
credential: an expired token, an account-wide one and somebody else's all resolve
identically. Every report therefore carries the boundary, probed or not:

```console
SCOPE
  ~ scope   unproven   not checked, and never will be
      a name that resolves proves a store answered. It proves nothing about
      what the credential may DO or WHOSE it is. A declared note claiming a scope
      is prose; ask the provider to enumerate its own grant, and read that.
```

See [Why there is no capability check](threat-model.md#why-there-is-no-capability-check).

`items` lists every declared name as an address with its state, beside the
items the enumerable stores hold; `--json` gives the same rows as
`[{address, item, field, store, state}]`. See
[Finding what to bind](finding-names.md#finding-what-to-bind).

```console
$ keyless items
DATABASE_URL  address  filled  (infisical)
GITHUB_TOKEN  address  filled  (keychain)
```

An Infisical name's environment decides *which real value* comes back, and a
name that declares none degrades until you give it one — `keyless doctor` lists
those.

**Nothing in the config file is ever a secret value.** It holds names,
references, store kinds, paths and timeouts. There is no field a value fits in,
which is why it needs no special permissions and can be committed.

Unknown fields are ignored rather than rejected, so a config written for a newer
build with more backends degrades to "I cannot serve those names" instead of
refusing to parse and therefore serving none.

---
