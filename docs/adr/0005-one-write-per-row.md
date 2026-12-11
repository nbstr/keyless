# An audit row is one write, and a torn line from before that is its own class

An audit row and its newline leave in one `write(2)` under `O_APPEND`, inside an exclusive `flock` on the log that covers reading the tail, hashing and appending. The lock keeps the chain linear under concurrent writers; the single write means a writer killed at any instant leaves its whole row or none of it. Rows written this way are schema version 2.

The writer before version 2 held the same lock but wrote the row and the newline in two calls. A process killed between them released the lock with a whole row and no newline at the end of the file. The next writer appended onto that line, and the tail reader took the line's first hash, so the row after it chained to the first row on the line rather than the last. That leaves a **torn line** and a one-line fork: two whole rows on one line, the second chained to the first, and the next line also chained to the first.

## What `verify` accepts as a torn line

A line that does not verify as one row is a torn line only when all of these hold; otherwise the chain is broken at that line:

- it splits into two or more whole JSON rows with nothing before, between or after them;
- each row's recorded hash is `sha256(its own prev || its own payload)`;
- the first row chains to the row before the line, and each later row chains to the row before it on the line;
- every row on it is version 1, and no version 2 row comes earlier in the log;
- the row after it chains to its first row (what the version 1 writer did) or its last row (what a version 2 writer does), and the line after that chains linearly again.

`doctor` and `keylessd verify` report every torn line by its line number on every run, as a note under a proven chain, and do not count it as a problem. `doctor` stays read-only: nothing re-anchors or rewrites the log.

## What a torn line proves, and what it does not

It proves that each row on it was whole when written, with contents matching its own hash, that the first row continues the chain, and that the rows on it were written in order. It does not prove that a row after the first one the next row chains to is unaltered or complete: no later link covers it, so whoever can rewrite the log can edit that row and recompute its hash, or add such a row to a line written before version 2, and `verify` still accepts the line. Every torn line is named on every run, so one that was not there before is visible. A torn line after the first version 2 row is broken, because the version 2 writer cannot produce one.

## Considered Options

- **Write without the lock when it cannot be taken.** Rejected: two writers that read the same tail both chain to it and the chain forks, which `verify` reports as broken.
- **Block on the lock.** Rejected: a wedged writer holding it would stall every run on the machine, and a run never blocks on its audit row. The wait is bounded by `LOCK_WAIT`; a writer that times out writes no row and says so on stderr, and the run goes on.
- **Accept any line of whole rows anywhere in the log.** Rejected: it gives anyone who can append a way to place rows that no later link covers. Limiting the class to version 1 rows before the first version 2 row confines it to history written before the writer was fixed.
- **Re-anchor the chain after a torn line with a recorded reason.** Rejected: it needs `doctor` to write, and a reason written by the same uid that writes the log proves nothing the line itself does not.

## Consequences

- A run whose writer cannot take the lock within `LOCK_WAIT` has no audit row. Its stderr says `audit row not written`, and its exit code is the child's.
- The daemon waits `DAEMON_LOCK_WAIT` instead, because its row records an access decision and its client waits with it.
- A version 2 row has the same fields as a version 1 row. A reader that ignores `v` reads both the same way.
- A log written only by version 2 writers holds no torn lines; one that appears there is broken.
