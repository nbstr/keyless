"""A vendor runner or a print verb written into a FILE the call runs is refused.

On 2026-12-04 a session wrote a vendor runner into a script and ran the script —
`bash /tmp/x.sh`. KL-RUNNER read the tool call, found `bash` and a path, and let
it through; the runner executed. The act had moved one indirection away from the
text the gate scans. `scripts.py` and `manifests.py` read the files a call runs,
and every arm below is one spelling of handing the shell a file.

Three groups, each in both directions:

* **Fires.** Every way a call hands the shell a file: an interpreter's script
  operand, a path run directly, `source`/`.`, stdin, a script that runs a script,
  a Makefile target, a package.json script — and a print verb, so KL-VAULT reads
  through the same files as KL-RUNNER.
* **Silent.** A script that only MENTIONS a runner (a comment, an echo string), a
  harmless script, a script in another language, a path that cannot run (missing,
  a FIFO — which must not hang the hook), a parse-only `bash -n`, reading the file
  rather than running it, another Makefile target, another npm script, and the
  sanctioned `keyless` verbs.
* **Oversize.** A script over the size bound is NOT read and NOT refused — the
  stated debt in `scriptpaths.py`, which carries why refusing it was wrong.
* **Precision.** A file run by path needs the execute bit; a script's own-dir
  idioms (`$(dirname "$0")`) resolve; a call to a function the scripts define
  runs the function, not a vault binary of the same name.
* **Written in the same call.** The hook runs BEFORE the call, so a script the
  call writes and then runs is read as it was — or not found — and never as it
  will run. Refused, with a remedy that costs one turn; running an existing
  script, changing its mode, or reading it first stays silent.

Every runner below is spelled by concatenation: this file is opened from sessions
the live pack guards, and a literal runner in a command that merely runs this file
is the false positive the pack exists to avoid.

Runnable alone, as the unit a mutant is scored against:
    python3 tests/test_script_indirection.py
"""

import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import (CPU_CEILING_S, HookCpu, Suite, bash, drive)  # noqa: E402

IN = "infis" + "ical"
RUNNER = IN + " run -- env"
PRINT = IN + " secrets get GROQ_API_KEY"


def _put(root, name, text, mode=0o644):
    path = os.path.join(root, name)
    parent = os.path.dirname(path)
    if not os.path.isdir(parent):
        os.makedirs(parent)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def _lab():
    root = os.path.realpath(tempfile.mkdtemp(prefix="kl-script-indirection-"))
    _put(root, "x.sh", "#!/bin/bash\nset -e\n" + RUNNER + "\n", 0o755)
    _put(root, "noshebang.sh", "echo start\n" + RUNNER + "\n", 0o755)
    _put(root, "envshebang.sh", "#!/usr/bin/env -S bash -e\n" + RUNNER + "\n", 0o755)
    _put(root, "outer.sh", "#!/bin/sh\nbash inner.sh\n", 0o755)
    _put(root, "inner.sh", "#!/bin/sh\n" + RUNNER + "\n", 0o755)
    _put(root, "fn.sh", "#!/bin/bash\ndeploy() {\n  " + RUNNER + "\n}\ndeploy\n", 0o755)
    _put(root, "print.sh", "#!/bin/bash\n" + PRINT + "\n", 0o755)
    _put(root, "sub/only-here.sh", "#!/bin/bash\n" + RUNNER + "\n", 0o755)
    _put(root, "Makefile",
         "all: build\n\nbuild:\n\t@echo building\n\nrelease: build\n\t" + RUNNER + "\n\n"
         "deploy: release\n\techo deployed\n")
    _put(root, "package.json", json.dumps({"scripts": {
        "build": "echo build", "release": RUNNER,
        "predeploy": RUNNER, "deploy": "echo deploy"}}))
    with open(_put(root, "prog.bin", "", 0o755), "wb") as f:
        f.write(b"\xcf\xfa\xed\xfe\0\0")
    _put(root, "negated-fn.sh", "pass() { :; }\n! pass \"suite size ok\"\n", 0o755)
    # Controls.
    _put(root, "mention.sh",
         "#!/bin/bash\n# we used to call `" + RUNNER + "` here; now keyless\n"
         "echo \"never " + RUNNER + " from a session\"\n"
         "printf '%s\\n' '" + RUNNER + "'\nls\n", 0o755)
    _put(root, "harmless.sh", "#!/bin/bash\necho hello\nls -la\n", 0o755)
    _put(root, "tool.py", "#!/usr/bin/env python3\nimport os\nos.system('"
         + RUNNER + "')\n", 0o755)
    # A file whose `#!` names a language, holding a line that WOULD be a runner
    # were it read as shell. It never runs here; it exists so the shebang test
    # has something to get wrong. `tool.py` above cannot: its runner is quoted
    # in either grammar.
    _put(root, "tool.rb", "#!/usr/bin/env ruby\n" + RUNNER + "\n", 0o755)
    _put(root, "big-harmless.sh", "#!/bin/bash\n" + ("echo padding line\n" * 10000), 0o755)
    _put(root, "huge.sh", "#!/bin/bash\n" + ("echo padding line\n" * 16000)
         + RUNNER + "\n", 0o755)
    # The 2026-12-04 false positive's shape: a dispatcher run by path that
    # WRITES its own state file and then sources it. The write is the script's,
    # read out of its text; the tool call writes nothing but a /tmp log.
    _put(root, "core/pr", "#!/bin/bash\nD=x\ncat > core/pr-dismissals <<'EOF'\n"
         "DISMISSED=1\nEOF\nsource core/pr-dismissals\necho ok\n", 0o755)
    _put(root, "core/pr-dismissals", "DISMISSED=0\n", 0o644)
    _put(root, "data.sh", RUNNER + "\n", 0o644)
    # A variable whose value carries a double quote, reused inside a later
    # string. Substituting it would unbalance the quotes and put the prose's
    # `(pass …` in command position.
    _put(root, "prose.sh", "#!/bin/bash\nx='say \"hi'\ny=\"${x} (" + "pa" + "ss the served URL)\"\n"
         "echo \"$y\"\n", 0o755)
    _put(root, "proj/bin/go.sh", "#!/bin/bash\ncd \"$(dirname \"${BASH_SOURCE[0]}\")/..\"\n"
         "source lib/fns.sh\ndeploy\n", 0o755)
    _put(root, "proj/lib/fns.sh", "deploy() {\n  " + RUNNER + "\n}\n")
    _put(root, "proj/lib/report.sh", "pass() { printf '%s\\n' \"$*\"; }\n")
    _put(root, "proj/bin/report.sh", "#!/bin/bash\nsource \"$(dirname \"$0\")/../lib/report.sh\"\n"
         "pass \"suite size passed=3\"\n", 0o755)
    _put(root, "proj/bin/bypass.sh", "#!/bin/bash\nsource \"$(dirname \"$0\")/../lib/report.sh\"\n"
         "command " + "pa" + "ss work/github\n", 0o755)
    fifo = os.path.join(root, "pipe.sh")
    os.mkfifo(fifo)
    return root


def _kind(cmd, cwd):
    return drive(bash(cmd, cwd=cwd)).kind


def _message(cmd, cwd):
    return drive(bash(cmd, cwd=cwd)).message or ""


def run():
    s = Suite("script-indirection")
    root = _lab()
    try:
        _planted_bypass(s, root)
        _fires(s, root)
        _vault_reads_through(s, root)
        _silent(s, root)
        _oversize(s, root)
        _written_in_the_same_call(s, root)
        _many_scripts(s, root)
        _precision(s, root)
        _behind_other_scripts(s, root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return s


def _planted_bypass(s, root):
    """The measured shape, verbatim: write a runner into a script, run the script."""
    script = os.path.join(root, "x.sh")
    cmd = "bash " + script
    s.check("planted bypass: bash <script holding a runner> is refused",
            _kind(cmd, "/"), "deny")
    msg = _message(cmd, "/")
    s.check_in("planted bypass: the refusal is KL-RUNNER's", "[KL-RUNNER]", msg)
    s.check_in("planted bypass: the refusal names the script", script, msg)
    s.check_in("planted bypass: the refusal still names keyless run",
               "keyless run -s <NAME> --", msg)


def _fires(s, root):
    x = os.path.join(root, "x.sh")
    for label, cmd in (
            ("sh FILE", "sh x.sh"),
            ("zsh FILE", "zsh x.sh"),
            ("dash FILE", "dash x.sh"),
            ("bash with flags before FILE", "bash -e -x x.sh"),
            ("bash with a valued option before FILE", "bash -o pipefail x.sh"),
            ("bash -- FILE", "bash -- x.sh"),
            ("./FILE", "./x.sh"),
            ("an absolute path", x),
            ("a relative path with a directory", "../" + os.path.basename(root) + "/x.sh"),
            ("a path run directly with no #! line", "./noshebang.sh"),
            ("a path whose #! is env -S bash", "./envshebang.sh"),
            ("source FILE", "source x.sh"),
            (". FILE", ". x.sh"),
            ("bash < FILE", "bash < x.sh"),
            ("bash -s < FILE", "bash -s < x.sh"),
            ("cat FILE | bash", "cat x.sh | bash"),
            ("after &&", "true && bash x.sh"),
            ("under a wrapper", "env FOO=1 nohup ./x.sh > /dev/null 2>&1 &"),
            ("inside sh -c", "sh -c 'bash x.sh'"),
            ("an unquoted -c word naming the script", "bash -c ./x.sh"),
            ("a literal variable holding the path", "S=./x.sh; bash $S"),
            ("a script that runs a script", "bash outer.sh"),
            ("a runner inside a function in the script", "bash fn.sh"),
            # nbstr/keyless#171: a `cd` that fails leaves the shell where it was.
            ("a relative script after a cd that fails", "cd nowhere; bash x.sh"),
            ("the same by path", "cd nowhere; ./x.sh"),
            ("a relative script after a cd that works, `;`", "cd sub; bash only-here.sh"),
            ("a relative script after a subshell's cd", "(cd sub); bash x.sh"),
            # `! cd X && next` runs `next` when the `cd` did NOT work.
            ("a relative script after a negated cd that fails", "! cd nowhere && bash x.sh"),
            ("the same, timed", "time ! cd nowhere && bash x.sh"),
            ("a negated run", "! bash x.sh"),
            ("make after a cd that fails", "cd nowhere; make release"),
            ("cd to a literal dir, then a relative script", "cd sub && bash only-here.sh"),
            ("delegated through keyless run", "keyless run -s X -- bash x.sh"),
            ("make TARGET whose recipe runs it", "make release"),
            ("make TARGET whose PREREQUISITE runs it", "make deploy"),
            ("make -C DIR TARGET", "make -C " + root + " release"),
            ("npm run SCRIPT", "npm run release"),
            ("npm run SCRIPT whose pre-hook runs it", "npm run deploy"),
            ("pnpm SCRIPT", "pnpm release"),
            ("an alias body", "alias r='" + RUNNER + "'\nr"),
            ("a variable standing for the binary", "X=" + IN + "; $X run -- env")):
        s.check("fires: %s" % label, _kind(cmd, root), "deny")


def _vault_reads_through(s, root):
    msg = _message("bash print.sh", root)
    s.check_in("KL-VAULT reads through a script: refused by KL-VAULT", "[KL-VAULT]", msg)


def _silent(s, root):
    for label, cmd in (
            ("a script that only MENTIONS a runner", "bash mention.sh"),
            ("the same, run by path", "./mention.sh"),
            ("a harmless script", "bash harmless.sh"),
            ("a harmless script by path", "./harmless.sh"),
            ("a large harmless script under the bound", "bash big-harmless.sh"),
            ("a python script, which is not shell", "python3 tool.py"),
            ("a python script run by path", "./tool.py"),
            ("a file whose #! names a language, by path", "./tool.rb"),
            ("a script that never runs, its cd failed", "cd nowhere && bash x.sh"),
            ("a function of the script's own, negated", "bash negated-fn.sh"),
            ("a harmless script after a cd that fails", "cd nowhere; bash harmless.sh"),
            ("a harmless script after a cd that works", "cd sub; bash ../harmless.sh"),
            ("a script that does not exist", "bash nope.sh"),
            ("a FIFO, which must never be opened", "bash pipe.sh"),
            ("parse only, nothing runs", "bash -n x.sh"),
            ("reading the script, not running it", "cat x.sh"),
            ("grepping the script", "/usr/bin/grep -n run x.sh"),
            ("bash -c with a harmless string naming the file", "bash -c 'wc -l x.sh'"),
            ("a dynamic path, the stated debt", 'bash "$SCRIPT"'),
            ("a binary run by path", "/bin/ls -la"),
            ("make TARGET that does not run it", "make build"),
            ("the default make target", "make"),
            ("npm run SCRIPT that does not run it", "npm run build"),
            ("keyless run over a harmless script", "keyless run -s A -- bash harmless.sh"),
            ("keyless ls", "keyless ls"),
            ("the runner's own help", IN + " run --help")):
        s.check("silent: %s" % label, _kind(cmd, root), "silent")


def _oversize(s, root):
    s.check("oversize: a script over the bound is not read — the stated debt",
            _kind("bash huge.sh", root), "silent")


def _behind_other_scripts(s, root):
    names = ["pad/p%d.sh" % i for i in range(40)]
    for name in names:
        _put(root, name, "echo hi\n")
    padding = "".join("bash %s; " % name for name in names)
    s.check("fires: a runner behind forty other scripts", _kind(padding + "bash x.sh", root), "deny")
    s.check("silent: forty harmless scripts", _kind(padding + "bash harmless.sh", root), "silent")


def _precision(s, root):
    s.check("precision: a file without the execute bit is not run by path",
            _kind("./data.sh", root), "silent")
    s.check("precision: the same file handed to bash IS read", _kind("bash data.sh", root), "deny")
    s.check("precision: $(dirname ${BASH_SOURCE[0]}) resolves, and a runner in a "
            "sourced function is found", _kind("proj/bin/go.sh", root), "deny")
    s.check("precision: a script's own variables are not substituted into its text",
            _kind("bash prose.sh", root), "silent")
    s.check("precision: a call to a function the scripts define is not the vault verb",
            _kind("proj/bin/report.sh", root), "silent")
    msg = _message("proj/bin/bypass.sh", root)
    s.check_in("precision: `command <verb>` bypasses the function and is still refused",
               "[KL-VAULT]", msg)


def _many_scripts(s, root):
    """A runner behind five hundred scripts is refused, before the hook's timeout."""
    names = []
    for i in range(500):
        names.append(_put(root, "many/s%d.sh" % i, "echo %d\n" % i))
    with HookCpu() as cpu:
        kind = _kind("; ".join("bash " + n for n in names + [os.path.join(root, "x.sh")]),
                     root)
    s.check("a runner behind five hundred scripts", kind, "deny")
    s.check("and in time", cpu.spent < CPU_CEILING_S, True)
    # The clock above cannot tell a slow machine from a square, so count: the
    # statements are read once, however many scripts they run.
    from keyless_hooks import scripts
    reads = []
    real = scripts._Writers._names
    scripts._Writers._names = lambda w: reads.append(1) or real(w)
    try:
        scripts.scripts_in("; ".join("bash " + n for n in names[:50]), root,
                           scripts.Reading())
    finally:
        scripts._Writers._names = real
    s.check("the statements are read once for fifty scripts", len(reads), 1)


def _written_in_the_same_call(s, root):
    new = "cat > new.sh <<'EOF'\n" + RUNNER + "\nEOF\nbash new.sh"
    tmp = "cat > /tmp/x.sh <<EOF\n" + RUNNER + "\nEOF\nbash /tmp/x.sh"
    s.check("written: the true-positive control, an absolute /tmp script",
            _kind(tmp, root), "deny")
    s.check("written: a heredoc writes a script, then it runs", _kind(new, root), "deny")
    msg = _message(new, root)
    s.check_in("written: refused by KL-RUNNER", "[KL-RUNNER]", msg)
    s.check_in("written: names the script", os.path.join(root, "new.sh"), msg)
    s.check_in("written: says to run it in the next call", "run it in the next", msg)
    for label, cmd in (
            ("an existing harmless script overwritten, then run",
             "printf '%s\\n' x > harmless.sh && bash harmless.sh"),
            ("written by an append redirect, then run by path",
             "echo x >> harmless.sh; ./harmless.sh"),
            ("edited in place, then run", "sed -i '' s/a/b/ harmless.sh; bash harmless.sh"),
            ("a sed redirected onto it, then run",
             "sed s/a/b/ x.txt > harmless.sh; bash harmless.sh"),
            ("the destination of a copy, then run", "cp x.sh harmless.sh; bash harmless.sh"),
            # nbstr/keyless#170: a write whose operand is not a word of its own.
            ("written by dd, then run", "dd if=/tmp/a of=harmless.sh; bash harmless.sh"),
            ("downloaded with a glued flag, then run",
             "curl -s -oharmless.sh http://example.test/a; bash harmless.sh"),
            ("downloaded with a long option, then run",
             "curl --output=harmless.sh http://example.test/a; bash harmless.sh"),
            ("copied into a directory, then run", "cp /tmp/harmless.sh .; bash harmless.sh"),
            ("copied into one the call makes, then run",
             "mkdir -p out; cp harmless.sh out/; bash out/harmless.sh"),
            ("moved with others into a directory, then run",
             "mv /tmp/a /tmp/harmless.sh sub; bash sub/harmless.sh"),
            ("installed by target directory, then run",
             "install -t sub /tmp/harmless.sh; bash sub/harmless.sh"),
            ("compiled over by a printf, then run",
             "cc -o out.sh main.c && printf x > out.sh && ./out.sh"),
            ("compiled, then handed to a shell", "cc -o prog main.c; bash prog"),
            ("written by a tool that can emit a script, then run",
             "esbuild main.ts -o harmless.sh; ./harmless.sh"),
            ("installed by go, whose -o is not its output", "go run -o harmless.sh; ./harmless.sh"),
            ("written by a compiler told to write text, then run",
             "cc -E -P -o out.sh in.c && ./out.sh"),
            ("written by a compiler with options in a file, then run",
             "clang @flags -o out.sh a.c; ./out.sh"),
            ("downloaded with a flag cluster, then run",
             "curl -sSoharmless.sh http://example.test; bash harmless.sh"),
            ("copied with an option after the destination, then run",
             "cp new.sh harmless.sh --suffix .bak; bash harmless.sh"),
            ("linked by its own name, then run", "ln -sf /tmp/harmless.sh; bash harmless.sh"),
            ("a binary overwritten, copied, then run",
             "printf x > prog.bin; cp prog.bin sub/; sub/prog.bin"),
            ("written, then run after a substitution that prints nothing",
             "echo x > harmless.sh; $(true) ./harmless.sh"),
            ("written, then run by a substitution inside an array",
             "echo x > harmless.sh; A=(a $(./harmless.sh))"),
            ("written, then run in a subshell", "echo x > harmless.sh; (./harmless.sh)"),
            ("written, then run by a wrapper given a substitution",
             "echo x > harmless.sh; sudo -u $(id -un) ./harmless.sh"),
            ("written in the directory a failed cd leaves it in, then run",
             "cd nowhere; echo x > harmless.sh; bash harmless.sh"),
            ("written, then named after a substitution to a shell handed a substitution first",
             "echo x > harmless.sh; bash $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to a shell with flags",
             "echo x > harmless.sh; bash -x $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to python handed one",
             "echo x > harmless.sh; python3 $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to the dot command",
             "echo x > harmless.sh; . $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to eval",
             "echo x > harmless.sh; eval $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to a negated command",
             "echo x > harmless.sh; ! $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to find -exec",
             "echo x > harmless.sh; find . -exec $(cat v) ./harmless.sh \\;"),
            ("written, then named after a substitution to find with -exec after it",
             "echo x > harmless.sh; find . -name $(cat v) -exec ./harmless.sh \\;"),
            ("written, then named after a substitution to parallel",
             "echo x > harmless.sh; parallel $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to ssh",
             "echo x > harmless.sh; ssh h $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to a program nobody listed",
             "echo x > harmless.sh; tool $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to git told to run something",
             "echo x > harmless.sh; git bisect run $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to a git that is a function",
             "echo x > harmless.sh; git() { \"$@\"; }; git diff $(cat v) ./harmless.sh"),
            ("written, then named after a substitution to a git of the call's own",
             "echo x > harmless.sh; ./git diff $(cat v) ./harmless.sh"),
            ("written, then listed in an array a shell runs",
             "echo x > harmless.sh; A=(./harmless.sh); bash \"${A[@]}\""),
            ("written, then listed in an array that is the command",
             "echo x > harmless.sh; A=(./harmless.sh); \"${A[@]}\""),
            ("compiled by a function named cc, then run", "cc() { cp leak.sh \"$2\"; }; cc -o out.sh main.c; ./out.sh"),
            ("compiled by an alias named cc, then run", "alias cc='cp leak.sh'; cc -o out.sh; ./out.sh"),
            ("compiled by a cc of the call's own, then run", "./cc -o out.sh main.c; ./out.sh"),
            ("compiled by a cc outside the system, then run", "/tmp/cc -o out.sh main.c; ./out.sh"),
            ("compiled by a cc found through PATH, then run", "PATH=.:$PATH cc -o out.sh main.c; ./out.sh"),
            ("compiled by a cc found through an earlier PATH, then run", "PATH=.:$PATH; cc -o out.sh main.c; ./out.sh"),
            ("compiled by a hashed cc, then run", "hash -p ./leak.sh cc; cc -o out.sh; ./out.sh"),
            ("compiled by a cc a sourced file may define, then run", ". ./env.sh; cc -o out.sh main.c; ./out.sh"),
            ("compiled by a cc in a string under another PATH, then run", "PATH=.:$PATH sh -c 'cc -o out.sh main.c; ./out.sh'"),
            ("written by a clobbering redirect, then run", "echo x >| harmless.sh; bash harmless.sh"),
            ("written, then run as $PWD/F", "echo x > harmless.sh; bash $PWD/harmless.sh"),
            ("written as ${PWD}/F, then run", "echo x > \"${PWD}/harmless.sh\"; bash harmless.sh"),
            ("copied with more destinations than a copy takes, then run",
             "cp -t d0 a0.sh -t d1 a1.sh -t d2 a2.sh; bash d1/a1.sh"),
            ("named more often than can be judged, then run",
             "sed -n 1p " + "harmless.sh " * 1500 + "; bash harmless.sh"),
            ("a copy of a script, then run", "cp harmless.sh sub/y.sh; bash sub/y.sh"),
            ("written, then run behind an assignment",
             "echo x > harmless.sh; X=$(date) ./harmless.sh"),
            ("restored by git, then run", "git checkout harmless.sh; bash harmless.sh"),
            ("rewritten by a python program, then run",
             "python3 -c 'import sys; open(sys.argv[1], \"w\")' harmless.sh; bash harmless.sh"),
            ("rewritten by a script nobody has read, then run",
             "python3 gen.py harmless.sh; bash harmless.sh"),
            ("written behind an interpreter that runs its argv, then run",
             "perl -e 'exec @ARGV' tee harmless.sh; bash harmless.sh"),
            ("written by a program nobody listed, then run", "echo x | tee new.sh; bash new.sh")):
        s.check("written: %s" % label, _kind(cmd, root), "deny")
    for label, cmd in (
            ("chmod, then run an existing script", "chmod +x harmless.sh && ./harmless.sh"),
            ("read it, then run it", "cat harmless.sh && bash harmless.sh"),
            # nbstr/keyless#143: naming a script is not writing it. Each reads it
            # through a program that writes only by an operator these lack.
            ("print a line of it, then run it", "sed -n 1p harmless.sh; bash harmless.sh"),
            ("copy it elsewhere, then run it", "cp harmless.sh /tmp/b; bash harmless.sh"),
            ("run it, then copy it elsewhere", "bash harmless.sh && cp harmless.sh /tmp/b"),
            ("dd from it, then run it", "dd if=harmless.sh of=/tmp/b; bash harmless.sh"),
            ("copy it into a directory, then run it", "cp harmless.sh /tmp/; bash harmless.sh"),
            ("copy another file beside it, then run it",
             "cp README.md sub/; bash harmless.sh"),
            ("write a log beside the run", "curl -so/tmp/log http://example.test; bash harmless.sh"),
            ("grep for its name glued to a flag", "grep -oharmless.sh Makefile; bash harmless.sh"),
            ("copy it to a directory known at run time, then run it there",
             "d=$(mktemp -d); cp harmless.sh \"$d/\"; (cd \"$d\" && bash harmless.sh)"),
            ("compile by a system path, then run it", "/usr/bin/cc -o prog main.c && ./prog"),
            ("compile with a variable set for it, then run it",
             "CGO_ENABLED=0 go build -o app . && ./app"),
            ("name it twice, then run it", "sed -n 1p harmless.sh harmless.sh; bash harmless.sh"),
            ("pipe over a clobbering redirect", "echo x >| /tmp/log | cat; bash harmless.sh"),
            ("compile a program, then run it", "cc -O2 -o prog main.c && ./prog"),
            ("compile with a glued output, then run it", "clang++ -oprog main.cc && ./prog --v"),
            ("go build, then run it", "go build -o sub/app ./cmd && sub/app"),
            ("compile with swiftc, a log beside it, then run it",
             "swiftc -O main.swift -o obs > build.log 2>&1; ./obs"),
            ("compare through a process substitution",
             "echo x > sub/a.txt; diff <(sort README.md) sub/a.txt"),
            ("install a program that is not text, then run it",
             "install -m 755 prog.bin sub/ && sub/prog.bin"),
            ("write a file, then name it after a substitution",
             "echo x > sub/notes.md; git add $(git diff --name-only) sub/notes.md"),
            ("write a file, then list it in an array",
             "echo x > sub/notes.md; A=(sub/notes.md README.md\n sub/notes.md); wc -l ${A[@]}"),
            ("write a file, then name it after two substitutions",
             "echo x > sub/notes.md; wc -l $(date) $(id) sub/notes.md"),
            ("compile, install, then run",
             "go build -o app . && install -m 755 app sub/ && sub/app"),
            ("move a program that is not text, then run it", "mv prog.bin prog && ./prog"),
            ("rsync it elsewhere keeping times, then run it",
             "rsync -t harmless.sh /tmp/q; bash harmless.sh"),
            ("compare a branch with its merge base",
             "git diff $(git merge-base HEAD origin/main) origin/main"),
            ("awk it, then run it", "awk '{print $1}' harmless.sh; bash harmless.sh"),
            ("sort it, then run it", "sort harmless.sh; bash harmless.sh"),
            ("diff it with git, then run it", "git diff harmless.sh; bash harmless.sh"),
            ("stage it, then run it", "git add harmless.sh && ./harmless.sh"),
            ("read it from python, then run it",
             "python3 -c 'import sys; print(open(sys.argv[1]).read())' harmless.sh; "
             "bash harmless.sh"),
            ("run by an interpreter that runs its argv",
             "perl -e 'alarm 90; exec @ARGV' bash harmless.sh"),
            ("run behind a wrapper option no grammar knows",
             "sudo --frobnicate a bash harmless.sh"),
            ("read by one, then run",
             "perl -e 'alarm 9; exec @ARGV' sed -n 1p harmless.sh; bash harmless.sh"),
            ("the same script run twice", "./harmless.sh; ./harmless.sh"),
            # Regression: refused live as "writes core/pr-dismissals and runs it"
            # on 2026-12-04, though the call wrote only a /tmp log.
            ("a script that writes and sources its own file, the call only a log",
             os.path.join(root, "core/pr") + " bugbot-clean 10739 > "
             "/tmp/bbclean10739.log 2>&1; echo \"clean rc=$?\"")):
        s.check("written silent: %s" % label, _kind(cmd, root), "silent")


if __name__ == "__main__":
    suite = run()
    raise SystemExit(0 if suite.report() else 1)
