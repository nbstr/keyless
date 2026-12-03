# An explicit placeholder mode

## What was refused

A verb or a flag that emits a deterministic non-secret value for a named
credential — `keyless placeholder <NAME>`, or a `--placeholder` on an existing
verb — so that a command needing `<NAME>` bound can run with nothing real behind
it.

## Why

**The route already exists, on the axis this pack discriminates on.** The hook
pack judges a shell assignment by its VALUE and never by its NAME, so a
protected name bound to a value with too little variety to be a credential is
already accepted — and KL-ASSIGN's own refusal names that property and shows a
form that satisfies it. A verb would be a second way to do what one already
does, and the one that exists needs no new surface, no new state and no new
flag.

**It would also be a wider hole than the thing it replaced.** A value emitted by
a verb is only recognisable to the scanner as a SENTINEL — a string the scanner
trusts wherever it appears — which clears whatever is pasted beside it. The
property does not: a value shaped to carry no information cannot carry a
credential either, so it cannot be worn by a real one.

## The requests that asked for it

- A session that needed a protected name bound to a value that was not a
  secret, so that a compiled module would load far enough to answer a question
  about it. Finding no remedy spelled anywhere, it assembled the protected name
  out of string fragments instead — a spelling the pack refuses, and one that
  hides the name from whoever reads the command next.
- A session whose boot smoke could not run because a protected name resolved in
  no store, and which wanted a stand-in value rather than a store entry.

Both are answered by the form KL-ASSIGN's refusal prints.

## Whether it still holds

It holds while the scanner discriminates on the value. A pack that moved its
decision to the NAME would take the existing route away and put this back on the
table.
