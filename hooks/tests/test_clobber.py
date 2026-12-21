"""Contract: KL-CLOBBER — a shell command does not destroy a credential file.

The incident, filed against this check: `ln -sf <main>/<env file> <env file>` ran in
the main checkout after a failed `cd`, and replaced the real file with a link to
itself. The four case classes:

* **Fires.** A forced link onto an existing protected regular file; a link onto
  its own path (any file, any flags); `rm`, `unlink`, `shred` of one; the same
  after `cd X;`, whose failure leaves the call where it started; inside `sh -c`;
  behind a wrapper; with `-t DIR`. `cp` and `mv` onto one stay refused (by
  KL-FILE, which reads them as writers).
* **Silent where nothing is destroyed.** A link where nothing exists — the
  worktree flow — with or without `-f`; `ln -sf` onto an existing SYMLINK; a
  link into a directory; `rm` of a symlink; `rm` of an absent or unprotected
  file; the same commands after `cd X &&`.
* **Silent on a look-alike.** The command named in text.
* **The message** names the path and the pattern, says the content would be
  lost, and names the safe link with `&&`.

Runnable alone:
    python3 tests/test_clobber.py
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from harness import Suite, bash, drive  # noqa: E402

ENV = "." + "env"


def run():
    s = Suite("clobber")
    main = tempfile.mkdtemp(prefix="keyless-clobber-main-")
    empty = tempfile.mkdtemp(prefix="keyless-clobber-wt-")
    linked = tempfile.mkdtemp(prefix="keyless-clobber-linked-")
    try:
        with open(os.path.join(main, ENV), "w") as fh:
            fh.write("SOME_NAME=decoy\n")
        with open(os.path.join(empty, "notes.txt"), "w") as fh:
            fh.write("x\n")
        os.symlink(os.path.join(main, ENV), os.path.join(linked, ENV))
        real = os.path.join(main, ENV)
        _fires(s, main, empty, linked, real)
        _silent(s, main, empty, linked, real)
        _the_message(s, main, empty, real)
    finally:
        for d in (main, empty, linked):
            shutil.rmtree(d, ignore_errors=True)
    return s


def _deny(s, label, cmd, cwd):
    s.check("clobber fires: " + label, drive(bash(cmd, cwd=cwd)).kind, "deny")


def _silent_case(s, label, cmd, cwd):
    s.check("clobber silent: " + label, drive(bash(cmd, cwd=cwd)).kind, "silent")


def _fires(s, main, empty, linked, real):
    _deny(s, "the incident, ln -sf onto itself in place", "ln -sf %s %s" % (real, ENV), main)
    _deny(s, "ln -sf onto a real file from elsewhere", "ln -sf other.txt %s" % ENV, main)
    _deny(s, "ln -f, a hard link", "ln -f other.txt %s" % ENV, main)
    _deny(s, "ln --force --symbolic", "ln --force --symbolic other.txt %s" % ENV, main)
    _deny(s, "a link into the directory that holds it", "ln -sf %s %s" % (real, main), empty)
    _deny(s, "ln -t DIR", "ln -sf -t %s %s" % (main, real), empty)
    _deny(s, "behind a wrapper with -n", "sudo ln -sfn %s %s" % (real, ENV), main)
    _deny(s, "inside sh -c", "sh -c 'ln -sf %s %s'" % (real, ENV), main)
    _deny(s, "a self-link where nothing exists", "ln -s %s %s" % (ENV, ENV), empty)
    _deny(s, "a self-link of any file", "ln -s notes.txt notes.txt", empty)
    _deny(s, "a self-link by absolute path", "ln -s %s/notes.txt %s/notes.txt"
          % (empty, empty), main)
    _deny(s, "rm", "rm %s" % ENV, main)
    _deny(s, "rm -f by absolute path", "rm -f %s" % real, empty)
    _deny(s, "rm after --", "rm -- %s" % ENV, main)
    _deny(s, "unlink", "unlink %s" % ENV, main)
    _deny(s, "shred through a symlink", "shred -u %s/%s" % (linked, ENV), empty)
    _deny(s, "after cd X; the cd can fail",
          "cd %s; ln -sf %s %s" % (empty, real, ENV), main)
    _deny(s, "the lane's exact shape",
          "git worktree add %s/wt b; cd %s/wt; ln -sf %s %s" % (empty, empty, real, ENV),
          main)
    _deny(s, "after a newline-separated cd", "cd %s\nrm %s" % (empty, ENV), main)
    _deny(s, "cp onto it (KL-FILE)", "cp other.txt %s" % ENV, main)
    _deny(s, "mv onto it (KL-FILE)", "mv other.txt %s" % ENV, main)


def _silent(s, main, empty, linked, real):
    _silent_case(s, "a link where nothing exists", "ln -s %s %s/%s" % (real, empty, ENV), main)
    _silent_case(s, "ln -sf where nothing exists", "ln -sf %s %s/%s" % (real, empty, ENV),
                 main)
    _silent_case(s, "ln -sf onto an existing symlink",
                 "ln -sf %s %s/%s" % (real, linked, ENV), main)
    _silent_case(s, "a link into an empty directory", "ln -sf %s %s" % (real, empty), main)
    _silent_case(s, "ln without -f onto the real file",
                 "ln -s other.txt %s" % ENV, main)
    _silent_case(s, "the worktree flow, joined by &&",
                 "git worktree add %s/wt b && cd %s/wt && ln -s %s %s"
                 % (empty, empty, real, ENV), main)
    _silent_case(s, "cd X && ln -sf where X has nothing",
                 "cd %s && ln -sf %s %s" % (empty, real, ENV), main)
    _silent_case(s, "rm of a symlink", "rm %s/%s" % (linked, ENV), empty)
    _silent_case(s, "rm of an absent file", "rm -f %s/%s" % (empty, ENV), empty)
    _silent_case(s, "rm of an unprotected file", "rm notes.txt", empty)
    _silent_case(s, "ln of an unprotected file", "ln -sf a.txt notes.txt", empty)
    _silent_case(s, "the command as text", "echo ln -sf x %s; echo rm %s" % (ENV, ENV), main)


def _the_message(s, main, empty, real):
    v = drive(bash("ln -sf %s %s" % (real, ENV), cwd=main))
    s.check_in("clobber message names itself", "[KL-CLOBBER]", v.message)
    s.check_in("clobber message names the path", real, v.message)
    s.check_in("clobber message says the content is lost", "nothing keeps", v.message)
    s.check_in("clobber message names the safe link",
               "cd <worktree> && ln -s <main checkout>/<file> <file>", v.message)
    v = drive(bash("rm %s" % ENV, cwd=main))
    s.check_in("clobber removal message names the pattern",
               "matched the protected pattern", v.message)
    s.check("clobber message never prints the content", "decoy" in v.message, False)
    v = drive(bash("ln -s notes.txt notes.txt", cwd=empty))
    s.check_in("clobber self-link message says so", "point at its own path", v.message)


if __name__ == "__main__":
    suite = run()
    raise SystemExit(0 if suite.report() else 1)
