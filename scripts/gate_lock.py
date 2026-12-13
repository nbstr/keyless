"""Take one of the staged gate's locks on an inherited file descriptor. Run by
scripts/staged-tree.sh.

    python3 -I scripts/gate_lock.py [--fd N] try          exit 0 taken, 1 held elsewhere
    python3 -I scripts/gate_lock.py [--fd N] wait <secs>  exit 0 taken, 2 still held at <secs>

The caller opens the lock file as fd N -- 9 when `--fd` is not given, the
worktree's own gate lock; 8 is the clone's worktree-registry lock -- and this
process inherits it. The lock is
`flock(2)`, which belongs to the open file DESCRIPTION rather than to this
process, so it outlives this process exiting and is held for exactly as long as
the caller keeps fd N open. When the caller dies, however it dies, the kernel
closes the descriptor and the lock is free. There is no pid to go stale and no
stale-lock removal to race: the shape this replaced, a `mkdir` lock carrying a
pid, needed both, and two waiters reclaiming one dead lock could each remove the
lock the other had just taken.

Not `fcntl.lockf`: a POSIX record lock belongs to the PROCESS, so it would be
released the moment this helper exits, and the gate would run unlocked.

`wait` blocks in the kernel rather than polling, so it takes the lock the moment
the holder lets go, and gives up at the bound by alarm.
"""

import fcntl
import signal
import sys

DEFAULT_FD = 9


def take(fd: int, block: bool) -> None:
    flags = fcntl.LOCK_EX if block else fcntl.LOCK_EX | fcntl.LOCK_NB
    fcntl.flock(fd, flags)


def main(argv: list[str]) -> int:
    fd = DEFAULT_FD
    if len(argv) >= 3 and argv[1] == "--fd" and argv[2].isdigit():
        fd = int(argv[2])
        argv = argv[:1] + argv[3:]
    if len(argv) == 2 and argv[1] == "try":
        try:
            take(fd, block=False)
        except BlockingIOError:
            return 1
        return 0
    if len(argv) == 3 and argv[1] == "wait" and argv[2].isdigit():
        limit = int(argv[2])

        def give_up(_signum, _frame):
            raise TimeoutError

        signal.signal(signal.SIGALRM, give_up)
        signal.alarm(max(limit, 1))
        try:
            take(fd, block=True)
        except TimeoutError:
            return 2
        finally:
            signal.alarm(0)
        return 0
    print("usage: gate_lock.py [--fd N] try | wait <seconds>", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
