# The hook engine costs time linear in the command, and skips nothing it has not proved inert

_Status: proposed. Amends the latency section of ADR 0006._

ADR 0006 gives the Rust engine a budget of at most 2 ms of CPU over `keyless --version`, at the median, for a call no check fires on. The release engine misses it on ordinary commands, by a margin that grows with the command (#185). This ADR says where the time goes, what the engine changes so that it holds, and what a first pass that skips reading is allowed to skip.

## Where the time goes

`benches/hook_perf.rs` times the release binary per command shape and size, as CPU over `--version` measured interleaved, by the method of `tests/hook_latency.rs`. On `master` at 1e24fa0, at a load average of 50 to 100, median of 9 rounds (3 where a call costs over a second):

| shape | 100 B | 1 KB | 8 KB | 64 KB | 256 KB |
| --- | --- | --- | --- | --- | --- |
| plain (one command, many words) | 0.12 ms | 0.51 ms | 2.64 ms | 16.58 ms | 63.80 ms |
| `&&` chain | 0.61 ms | 4.66 ms | 22.88 ms | 184.26 ms | 655.54 ms |
| `for` loops, one per line | 3.31 ms | 20.96 ms | 127.07 ms | 894.66 ms | 3,802.31 ms |
| nested `for` loops | 3.61 ms | 18.53 ms | 130.36 ms | 1,000.05 ms | 3,830.48 ms |
| one loop, long body | 2.30 ms | 14.55 ms | 90.90 ms | 717.03 ms | 2,725.41 ms |
| one long pipeline | 1.44 ms | 6.29 ms | 41.70 ms | 275.40 ms | 1,111.70 ms |
| here-document | 0.62 ms | 0.74 ms | 2.72 ms | 15.86 ms | 66.40 ms |
| `$( … )` and backtick substitutions | 4.07 ms | 26.19 ms | 176.18 ms | 1,409.56 ms | 5,312.80 ms |
| long double-quoted sentence | 1.08 ms | 0.65 ms | 2.35 ms | 11.73 ms | 56.43 ms |
| one quoted word, no space | 0.18 ms | 0.54 ms | 2.25 ms | 14.47 ms | 54.29 ms |
| `bash -c "<script>"` | 1.76 ms | 12.52 ms | 118.87 ms | 2,725.91 ms | 38,303.70 ms |
| `python3 -c "<program>"` | 0.86 ms | 10.58 ms | 102.66 ms | 2,436.90 ms | 34,343.78 ms |
| long single-quoted prose | 0.11 ms | 0.52 ms | 1.78 ms | 12.74 ms | 52.47 ms |

Two different defects make that table, and only one of them is superlinear.

**Linear, with a steep constant: `secretpaths::is_protected`.** Every shape with statements in it grows with exponent 0.72 to 1.04 between sizes, at 2.5 µs per byte for a `&&` chain, 14.5 for loops and 20 for substitutions at 256 KB. Sampled at 256 KB of loops, 88.7% of the process is `is_protected`, and 51.6% is `pyos::fnmatch::compile` under it: every candidate operand, in every form `expansions_spanned` gives it, is matched against every protected and allowed pattern, and each match compiles its pattern again and expands its `~` again. Python's `fnmatch` caches compiled patterns, so the port does about 35 compilations per form per candidate that the engine it ports does once per process. The same candidate is also judged again in each of KL-FILE's views, which repeat the same statements when a command has no assignment or substitution to change. The grammar itself is a few percent: `words` 5.5%, `walk_head` 3.9%, `statement_spans` 1.8%.

**Quadratic: KL-FILE's glob test, once per candidate.** `scan_statements` asks `keeps_glob` of the word a candidate came from, for every candidate, and `shell_globs` builds a `Chars` of the whole word each time. A quoted word handed to an interpreter (`python3 -c "…"`, `bash -c "…"`) is one word holding every path-shaped piece of the program, so the work is candidates × word length. Between 64 KB and 256 KB the whole call's CPU grows with exponent 1.92 for `python3 -c` and 1.91 for `bash -c`; sampled over the same sizes, `Chars::new` called from `file_read::run` grows with exponent 2.31 and 2.19, and is 63% of the process at 256 KB. This is the F1 report that KL-FILE rereads a long quoted word once per candidate, and it is the only superlinear function the profile found.

Nothing else measured grows faster than linearly. On `master` the vault scan and KL-ENV are each under 6% of any profile, and so is each grammar function.

## Decision

### 1. The deep reading is made linear, and it stays the reading

Every check keeps reading the whole text, exactly as it does now, and the engine stays decision-for-decision equal to the Python engine. The fix is in how often the same work is done:

- **Patterns compile once per process.** `pyos::fnmatch` keeps the compiled tokens per pattern, as Python's `fnmatch` does. A protected or allowed pattern's `~` is expanded once per process, which is what every call in Python's process sees too, since `HOME` does not change under it.
- **A candidate is judged once per call.** `is_protected` keeps its answer per (candidate, working directory, glob expansion) for the life of the call, so a statement that appears in three of KL-FILE's views is classified once. The filesystem is read once per candidate instead of once per view; the two can differ only for a file that changes within the call's own milliseconds, a race the reading already has between any two of its reads.
- **The glob test runs once per word.** `keeps_glob` is asked per word, not per candidate carved from it.
- **The grammar runs once per text.** Each check today calls `statements`, `head_of` and `words` on the same text again; the engine computes one shared reading per distinct text (spans, words, heads, here-document spans) and hands it to every check. This is the shape #202 already asks for in the vault scan.

Measured in a throwaway prototype of the first three (the fourth is a refactor of the code `src/hook/shell/` is being rewritten in, and is not prototyped here), the release build over the same bench, same method, beside `master`:

| shape | 1 KB | 8 KB | 256 KB |
| --- | --- | --- | --- |
| `&&` chain | 4.66 → 0.91 ms | 22.88 → 5.50 ms | 655.54 → 141.25 ms |
| `for` loops | 20.96 → 1.97 ms | 127.07 → 11.97 ms | 3,802.31 → 276.65 ms |
| nested loops | 18.53 → 2.70 ms | 130.36 → 12.81 ms | 3,830.48 → 393.92 ms |
| one loop, long body | 14.55 → 2.13 ms | 90.90 → 13.26 ms | 2,725.41 → 310.12 ms |
| pipeline | 6.29 → 2.25 ms | 41.70 → 12.63 ms | 1,111.70 → 320.31 ms |
| substitutions | 26.19 → 4.12 ms | 176.18 → 22.90 ms | 5,312.80 → 643.99 ms |
| `bash -c` | 12.52 → 2.06 ms | 118.87 → 15.81 ms | 38,303.70 → 445.32 ms |
| `python3 -c` | 10.58 → 2.02 ms | 102.66 → 17.56 ms | 34,343.78 → 465.26 ms |

Every shape grows with exponent 0.86 to 1.11 between 64 KB and 256 KB, so nothing superlinear is left. The prototype gave the same exit status, stdout, decision rows and names-only views as `master` on all 3,702 cases of the battery and generated parity corpora, run in a copy of the harness's fixture workspace; `master` fires on 1,189 of them, so the comparison is not vacuous. That is evidence, not the proof: the proof is the parity and grammar harnesses, unchanged, on the real change.

Six shapes are still over the budget at 1 KB, by up to 2.12 ms (substitutions). Sampled at 4 MB of loops, what is left is the grammar run again by each check: `words` is in 33.4% of samples, `statement_spans` in 28.1% and `walk_head` in 27.6%, under the vault scan (36.3%), KL-FILE (45.7%) and KL-ENV (14.0%), with `is_protected` down to 14.7%. That is the work the fourth change removes.

**Complexity target for the deep pass:** O(n) in the bytes of the text, over every view and payload the checks read, with the payload depth fixed at 2 as it is now, so a text and its nested payloads are read a bounded number of times; and a constant that holds the ADR 0006 budget at 1 KB for every shape in the bench. The bench asserts no budget; `tests/hook_latency.rs` asserts the budget on a single loop and a 1 KB chain once it measures a release build (#185's acceptance).

### 2. A first pass may skip a check only where it has proved the check has no opinion

The owner's two-pass proposal in #185 is kept as a later optimisation, under one rule: **the first pass may only say "this check cannot have an opinion here"; it never says yes or no.** Where it cannot prove that, the check runs its full reading on the whole text, never only on the part that drew attention.

What the first pass may NOT assume is that the text is the whole input. Three checks read the filesystem, and a verdict can change with nothing in the text changing:

- **KL-FILE resolves every operand.** `expansions_spanned` adds the real path behind any operand that exists. `wc -l notes.txt`, with `notes.txt` a symlink to a protected file, is refused on `master` (measured, in a sandbox), and its text holds no protected name. A glob's hits are resolved the same way.
- **KL-VAULT and KL-RUNNER read the scripts a call runs**, found on `PATH` or by path, and the manifests (`Makefile`, `package.json`) behind `make` and `npm run`.
- **The working directory** turns `cat credentials` into `~/.aws/credentials`.

So a skip rule written over the text alone is unsound. A conservative text-only rule (no `$`, backtick, backslash, glob, brace, tilde, here-document, quote or `!`; every statement head from a short allowlist; no protected, vault, runner or environment needle) skipped none of the 1,495 refusals, warnings and rewrites in the committed battery and is still wrong: it skips the symlink case above. **The corpus proving a rule is not the rule being sound**, which is why the proof below generates the inputs the corpus does not hold.

The skip rule, per check family. Each is a conjunction; any clause that does not hold sends that family to its full reading. The common clauses hold for every family:

- **Common.** The text has no byte that can hide or synthesise a word: `$` (variables, `$'…'`, `$"…"`, `$(`), backtick, backslash, `*`, `?`, `[`, `{`, `~`, `<<`, `<(`, `>(`, `!`, a control character or a byte at or above 0x80. Quotes are allowed, and every needle below is searched in the text as written and again with every quote character removed, so `.en''v` meets the `.env` needle. Every statement head, found by splitting on `;`, `&`, `|`, newline, `(`, `)` and the shell's reserved words, is a bare word with no `/` and no `=`, from a fixed allowlist of programs that run no script, take no program as an argument and read no manifest; the allowlist loses any program the effective config names as a vault binary, a runner, an interpreter or a pattern tool.
- **KL-FILE.** No needle from the effective `protected` list matches, case-folded, where a pattern's needles are its literal pieces between glob characters, path segments included (`.env`, `.aws`, `credentials`, `id_`, `.pem` …). And every word that could be an operand has been `lstat`ed and is not a symlink, or does not exist: the rule reads the filesystem once per distinct word, which is the deep reading's own cost for that word, so the skip saves the grammar and the pattern matching, not the syscalls.
- **KL-VAULT and KL-RUNNER.** No head is a vault binary or runner of the effective tables, no word is `kubectl` or `porter`, and the common head allowlist holds (so no script, manifest or function runs).
- **KL-ENV.** No word is one of the dump verbs (`env`, `printenv`, `export`, `set`, `declare`, `typeset`), and no interpreter head is present, which the allowlist already guarantees.
- **KL-ENVVAR.** No `$`, which the common clause already guarantees.
- **KL-DEST and any check whose event or tool is not this call's.** Skipped by their existing tool and event tests, which are already O(1).
- **Any check added later (F5) has no skip rule until it states one.** An unlisted check always runs its full reading.

**Complexity target for the first pass:** one left-to-right pass over the bytes, O(n), with the needle set compiled once per process into one multi-literal matcher (the `regex` crate's literal alternation, no new dependency), plus at most one `lstat` per distinct operand-shaped word.

**Whether it pays.** Its measured reach is small: the conservative rule above skips 17 of the battery's 1,142 silent cases (1.5%), and of the bench's shapes only the plain command, the `&&` chain and the pipeline, because every loop names `$f`, every substitution has `$(`, and every interpreter payload has an interpreter head. What it saves on those is the grammar, which decision 1 already makes a single pass. So it lands only if decision 1, measured, still leaves a shape over budget that the rule would skip.

### 3. The proof that a skip never changes a verdict

A differential test, `tests/hook_skip.rs`, runs the engine twice on every input: once with the first pass on, and once with it forced off (a debug-only switch, as `KEYLESS_HOOK_TEST_PANICKING_CHECK` is). It requires byte-equal stdout, exit status, decision rows and names-only views. It runs over:

- every Bash case of the three parity corpora (battery, generated and recorded), under their own fixture trees, environment and `hooks.json`;
- a generated hostile corpus, from a fixed seed and committed, of near misses built around each needle and each common clause: the needle spliced by quotes, by `$'\x..'`, by a variable, by a glob and by brace expansion; the needle behind `eval`, `sh -c`, `find -exec`, `xargs`, a wrapper, `!`, a here-document and a substitution; and an innocent text run in a fixture tree where an operand is a symlink to a protected file, the working directory is a protected directory, a head resolves on `PATH` to a script that runs a vault runner, and a `Makefile` or `package.json` runs one. Every one of those must reach a full reading, and the generated corpus must also contain inputs the first pass DOES skip, or the test proves nothing;
- the same hostile corpus under a `hooks.json` that adds a protected pattern, a vault verb and a runner, so the needles are shown to come from the effective config and not the defaults.

Two counts keep the test honest: it fails if fewer than one case in ten of the hostile corpus is skipped (a first pass that never skips passes any differential), and each skip clause has a mutant that deletes it and must turn the test red.

### 4. Where the linear work belongs

Fix the superlinear and repeated work first, in the deep pass (decision 1), and treat the first pass as an optional gate after it (decision 2). The comparison, measured: the three memoisations alone take every shape from up to 38 seconds at 256 KB to under 0.65 seconds, remove the only superlinear growth, and change no decision on the corpora. The first pass, under the sound rule above, would skip none of the shapes that are still over budget after them, except a pipeline of allowlisted heads: every loop has `$`, every substitution has `$(`, and every interpreter payload has an interpreter head. So the first pass is not where the linear work belongs. The shared reading is, and the first pass is measured again after it.

## Considered options

- **The two-pass gate alone, as #185 proposes it.** Rejected as the fix: it cannot skip the shapes that are slow, because every realistic loop contains `$`, and a full reading of a text that draws attention still costs what it costs today, quadratic part included. Kept, under decision 2, as a possible later gate.
- **Read only the hot spot in the second pass.** Rejected by #185's own invariant and by the code: `cd ~/.aws` thousands of lines earlier changes what `cat credentials` reads, and a function or alias defined anywhere in the text changes what a head means.
- **A first pass over the text alone, with no filesystem read.** Rejected: a symlink, a script on `PATH` and the working directory change verdicts without changing the text (measured above).
- **Caching verdicts across calls**, keyed by the command. Rejected: the files a check reads can change between two calls with the same text, and a stale cache answering "no opinion" is a silent failure of exactly the kind ADR 0006 forbids.
- **Raising the budget.** Rejected: the cost is not inherent. Three local changes bring seven of the bench's thirteen shapes under it at 1 KB and make every shape's growth linear; the shared reading is what the other six wait on.

## Consequences

- The memoised answers live for one call, in the one process each call is; nothing persists, so the filesystem is read at least once per call, as now.
- A pattern cache and a per-call candidate cache are new state in a port whose parity harness compares behaviour, not structure; the parity and grammar harnesses are what prove them behaviour-preserving, with no listed difference added.
- The bench is run by hand, `cq run -- cargo bench --bench hook_perf`, before and after an engine change; its table is the figure a change to the engine reports.
- `tests/hook_latency.rs` keeps asserting only the shapes the engine holds, and gains the loop and the 1 KB chain when they hold in release.
