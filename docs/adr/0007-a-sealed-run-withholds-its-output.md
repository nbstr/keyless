# A sealed run withholds its output

KL-VAULT and KL-RUNNER refuse a print verb and a store's runner because what they print reaches the caller, and an agent's caller is its transcript. For several stores that same verb is the only way to WRITE a value: every spelling of `railway variables` renders the variable table, `--set` included, and `fly secrets`, `heroku config`, `vercel env` and `gh secret` have the same shape. So an agent that had to put a freshly minted key on a service was refused every route and handed the human a command to paste, which is the friction keyless exists to remove. Masking cannot fix this: it hides the values keyless injected, and a vendor table or a key piped in is a value keyless never saw.

`keyless run --sealed` withholds the child's stdout and stderr entirely. Both are pipes this process reads into byte counters and drops, so no byte the child writes is relayed, redacted or not. The caller gets one line of fixed shape, `keyless: sealed — exit N; withheld X bytes of stdout and Y bytes of stderr`, and the child's exit code. The child starts in a session of its own, so it has no controlling terminal to print to or prompt on, and every descriptor above stderr that this process inherited is closed in it, so `>&3` cannot reach a pipe the caller holds. stdin is passed through, so a value can arrive on a pipe. Resolution, refusal, `--require` and the never-block rule are unchanged, and the audit row carries `"sealed":true`.

The vault gates allow a print verb or a runner inside a sealed run, and nowhere else. The seal is read from the binary's grammar, never from the word: `--sealed` counts only after `run`, before the child, and not as the operand of `-s`. Everything reached from a sealed command is sealed too, including its `sh -c` strings, its scripts and a nested `keyless run` without the flag, because their output lands in the same withheld pipes. A text reached both inside a seal and outside one is read as unsealed. A call that defines a function or alias named `keyless` gets no seal. Verification is done by exit code inside the seal: `… | grep -q`, `test`.

## The way out the gates still close: a file

The threat model is accident, not intent (docs/guide/threat-model.md): a capable agent taking a shortcut. The shortcut out of a seal is the debugging reflex, `> out.txt` inside the sealed command and a read of `out.txt` in the next call. So a seal does not lift the gates while anything it runs sends output to a file: a redirect (`>`, `>>`, `>|`, `&>`, `>&file`, `<>`), or `tee` onto a file. Its own streams, `/dev/null` and descriptor duplication are fine. One such write revokes every seal in the call, because a script is read once per call and a second seal redirecting that same script would otherwise be judged by a reading that never saw the redirect. A refusal for this reason names the target and says to check the effect by exit code instead.

A program that writes the value to a file or a socket by its own means (an output-file flag, `cp`, a network call) is not confined, and no gate tries. That is deliberate exfiltration, and a relayed run has the same limit: masking filters a stream and does not confine a process.

## Considered Options

- **Redact the vendor's output instead.** Rejected: redaction needs the value, and a vendor table and a piped key are exactly the values keyless does not have.
- **Allow the write spellings (`railway variables --set`) in the gate table.** Rejected: the table's own measurement is that these spellings print the whole table. Allowing them trades a refusal for a leak.
- **A seal any `--sealed` word grants.** Rejected: a seal forged by text (`echo --sealed`, `-s --sealed`) would turn the gates off with one word.
- **Refuse every write inside a sealed command (`cp`, `dd`, flags).** Rejected: the set of programs that can write is unbounded, so the gate would refuse working sealed commands and still miss writes. The shell's own redirection and `tee` are the accident-shaped spellings, and they are the ones closed.
- **A config key or env var that seals every run.** Rejected for the reason ADR-0004 gives for `--require`: inherited or machine-wide, and invisible on the command line it changes.

## Consequences

- A sealed child is in its own session, so a signal sent to keyless's process group (`Ctrl-C`, a harness timeout that kills the group) ends keyless and not the child. The child's output is withheld either way. This is marked as debt in `src/cmd/run/spawn.rs`, with its upgrade trigger.
- A grandchild that holds the pipes open is waited on for the same two seconds the masking filters wait, and the line says so.
- KL-FILE does not lift inside a seal: its Bash arm does not read through the shared executed-text view yet (nbstr/keyless#82). A sealed command that needs a credential file reads it through `keyless run -s` or a pipe into the seal.
