"""The option grammar of every wrapper word — a program that TAKES a command.

The head of `sudo -u x op read …` is `op`. A walk that knows `sudo` is a wrapper
but not that `-u` takes a value reads `x` as the command, and every check keyed
on the head then judges the wrong program: `sudo -u x <verb>`, `timeout -s KILL
5 <verb>` and `env -u NAME <verb>` each walked past the vault gate that way.

So each wrapper carries its real option grammar, read from its man page — macOS
first, then the GNU, util-linux and procps variants a Linux install carries. The
table is the UNION of those variants, and the union is what makes it safe:

    an option that takes a value in every variant that has it   -> VALUE
    one that takes no value in any variant                      -> FLAG
    one that takes a value in one variant and none in another   -> AMBIGUOUS

A variant that lacks an option refuses to run at all, so reading it as a value
can only hide a command that never executes. AMBIGUOUS and UNKNOWN options have
no single right reading, and `shellview`'s head walk takes BOTH: the option took
no value, and the option took the next word. Every candidate head is judged.

`strings` are options whose value is a COMMAND STRING handed to a shell or split
into argv — `su -c`, `script -c`, `flock -c`, `env -S`. They are scanned as
command lines, the way `bash -c` is.
"""

__all__ = ["GRAMMAR", "WRAPPERS", "Grammar", "classify_short", "classify_long"]

FLAG = "flag"
VALUE = "value"
OPTIONAL = "optional"      # a value only when ATTACHED: GNU `xargs -i[R]`
STRING = "string"          # a value that is itself a command line
AMBIGUOUS = "ambiguous"    # a value in one variant, none in another
UNKNOWN = "unknown"


class Grammar(object):
    """One wrapper's options and positionals.

    `positionals` counts the words the wrapper consumes BEFORE the command:
    `timeout DURATION`, `chroot NEWROOT`, `flock FILE`, `su LOGIN`, `script FILE`.
    `shape`, when set, is what a well-formed positional looks like; a word that
    does not match is ALSO read as the command, because a wrapper handed a
    malformed positional is the one place a reading could go either way.

    `strings_after` names wrappers that accept a command-string option AFTER
    their positional: `flock FILE -c CMD`, BSD `su LOGIN -c CMD` (the arguments
    after the login go to the login shell).

    `drops_positional` lists the short options that turn the positional off:
    `runuser -u USER CMD` runs CMD directly, with no login word.

    `args_are_string` is `watch`, which joins its arguments and hands them to
    `sh -c`, so one quoted word is a whole command line.
    """

    __slots__ = ("short", "long", "positionals", "shape", "strings_after",
                 "drops_positional", "numeric_option", "args_are_string")

    def __init__(self, short=None, long=None, positionals=0, shape=None,
                 strings_after=False, drops_positional="", numeric_option=False,
                 args_are_string=False):
        self.short = short or {}
        self.long = long or {}
        self.positionals = positionals
        self.shape = shape
        self.strings_after = strings_after
        self.drops_positional = drops_positional
        self.numeric_option = numeric_option
        self.args_are_string = args_are_string


def _s(flags="", values="", optional="", strings="", ambiguous=""):
    out = {}
    for kind, letters in ((FLAG, flags), (VALUE, values), (OPTIONAL, optional),
                          (STRING, strings), (AMBIGUOUS, ambiguous)):
        for c in letters:
            out[c] = kind
    return out


def _l(flags=(), values=(), optional=(), strings=()):
    out = {}
    for kind, names in ((FLAG, flags), (VALUE, values), (OPTIONAL, optional),
                        (STRING, strings)):
        for name in names:
            out[name] = kind
    return out


_HELP = ("help", "version")

# Each row cites the synopsis it was read from. `man <name>` on macOS for the BSD
# grammar; util-linux, GNU coreutils/findutils/time and procps-ng for Linux.
GRAMMAR = {
    # sudo(8), optstring "+Aa:BbC:c:D:Eeg:Hh::iKklNnPp:R:r:SsT:t:U:u:Vv". `-h`
    # alone is --help and `-h HOST` is a host — sudo looks at the next word to
    # decide — so it is read both ways.
    "sudo": Grammar(
        _s(flags="ABbEeHiKklNnPSsVv", values="aCcDgpRrTtUu", ambiguous="h"),
        _l(flags=("askpass", "bell", "background", "edit", "set-home", "login",
                  "remove-timestamp", "reset-timestamp", "list", "no-update",
                  "non-interactive", "preserve-groups", "stdin", "shell",
                  "validate") + _HELP,
           values=("auth-type", "close-from", "chdir", "group", "host",
                   "login-class", "prompt", "chroot", "role", "type",
                   "command-timeout", "other-user", "user"),
           optional=("preserve-env",))),
    # doas(1), OpenBSD: doas [-Lns] [-a style] [-C config] [-u user] command.
    "doas": Grammar(_s(flags="Lns", values="aCu")),
    # env(1) BSD: [-0iv] [-C altwd] [-P altpath] [-S string] [-u name].
    # GNU: -0 -i -v, -u/--unset, -C/--chdir, -S/--split-string, and the
    # signal options whose value may only be attached.
    "env": Grammar(
        _s(flags="0iv", values="CPu", strings="S"),
        _l(flags=("null", "ignore-environment", "debug",
                  "list-signal-handling") + _HELP,
           values=("unset", "chdir"),
           optional=("block-signal", "default-signal", "ignore-signal"),
           strings=("split-string",))),
    # timeout(1) BSD and GNU: [-fpv] [-k time] [-s signal] duration command.
    "timeout": Grammar(
        _s(flags="fpv", values="ks"),
        _l(flags=("foreground", "preserve-status", "verbose") + _HELP,
           values=("kill-after", "signal")),
        positionals=1, shape=r"^(?:\d+(?:\.\d*)?|\.\d+)[smhd]?$|^inf(?:inity)?$"),
    # nice(1) BSD: [-n increment]; GNU adds --adjustment; both accept `-N`.
    "nice": Grammar(_s(values="n"), _l(values=("adjustment",), flags=_HELP),
                    numeric_option=True),
    # ionice(1) util-linux: [-c class] [-n level] [-t] [-p|-P|-u ID…] | command.
    "ionice": Grammar(
        _s(flags="thV", values="cnpPu"),
        _l(flags=("ignore",) + _HELP,
           values=("class", "classdata", "pid", "pgid", "uid"))),
    # stdbuf(1) BSD: [-e bufdef] [-i bufdef] [-o bufdef]; GNU adds the longs.
    "stdbuf": Grammar(_s(values="eio"),
                      _l(values=("input", "output", "error"), flags=_HELP)),
    # xargs(1) BSD: [-0oprt] [-E eof] [-I r [-R n] [-S n]] [-J r] [-L n]
    # [-n n [-x]] [-P n] [-s n]. GNU adds -a, -d, and -e/-i/-l whose value may
    # only be attached (BSD has no -e, -i or -l at all).
    "xargs": Grammar(
        _s(flags="0oprtx", values="adEIJLnPRSs", optional="eil"),
        _l(flags=("null", "interactive", "no-run-if-empty", "verbose", "exit",
                  "open-tty", "show-limits") + _HELP,
           values=("arg-file", "delimiter", "max-args", "max-procs", "max-chars",
                   "process-slot-var"),
           optional=("eof", "replace", "max-lines"))),
    # nohup(1): nohup [--] utility.
    "nohup": Grammar(),
    # time(1) BSD: [-al] [-h | -p] [-o file]; GNU time: -f/--format, -o/--output,
    # -a, -p, -q, -v.
    "time": Grammar(
        _s(flags="ahlpqv", values="fo"),
        _l(flags=("append", "portability", "quiet", "verbose") + _HELP,
           values=("format", "output"))),
    # The `command` builtin: command [-pVv] name.
    "command": Grammar(_s(flags="pVv")),
    "builtin": Grammar(),
    # The `exec` builtin: exec [-cl] [-a name] [command].
    "exec": Grammar(_s(flags="cl", values="a")),
    # chroot(8) BSD: [-G group,…] [-g group] [-u user] newroot [command];
    # GNU: --groups=, --userspec=, --skip-chdir.
    "chroot": Grammar(
        _s(values="Ggu"),
        _l(flags=("skip-chdir",) + _HELP, values=("groups", "userspec")),
        positionals=1),
    # su(1) BSD: [-] [-flm] [login [args]], the args going to the login shell.
    # util-linux: -c/--command, --session-command, -s/--shell, -g, -G, -w.
    "su": Grammar(
        _s(flags="flmpPhV", values="gGsw", strings="c"),
        _l(flags=("login", "preserve-environment", "fast", "pty") + _HELP,
           values=("shell", "group", "supp-group", "whitelist-environment"),
           strings=("command", "session-command")),
        positionals=1, strings_after=True),
    # runuser(1) util-linux: su's options plus -u USER, after which the
    # remaining words ARE the command and no login word is read.
    "runuser": Grammar(
        _s(flags="flmpPhV", values="gGswu", strings="c"),
        _l(flags=("login", "preserve-environment", "fast", "pty") + _HELP,
           values=("shell", "group", "supp-group", "whitelist-environment", "user"),
           strings=("command", "session-command")),
        positionals=1, strings_after=True, drops_positional="u"),
    # setsid(1) util-linux: [-c] [-f] [-w] program.
    "setsid": Grammar(_s(flags="cfwhV"),
                      _l(flags=("ctty", "fork", "wait") + _HELP)),
    # flock(1) util-linux: [opts] file|dir command | file|dir -c string | fd.
    "flock": Grammar(
        _s(flags="sxeunoFhV", values="wE", strings="c"),
        _l(flags=("shared", "exclusive", "unlock", "nonblock", "nb", "close",
                  "no-fork", "verbose") + _HELP,
           values=("timeout", "wait", "conflict-exit-code"),
           strings=("command",)),
        positionals=1, strings_after=True),
    # caffeinate(8): [-dimsu] [-t timeout] [-w pid] [utility arguments…].
    "caffeinate": Grammar(_s(flags="dimsu", values="tw")),
    # script(1) BSD: [-adeFkpqr] [-t time] [-T fmt] [file [command …]].
    # util-linux: -c CMD, -E, -I, -O, -B, -T FILE, -m, -o, and `-t[FILE]` whose
    # value may only be attached — a value in BSD, optional in util-linux.
    "script": Grammar(
        _s(flags="adeFfkpqrVh", values="BEIOTmo", strings="c", ambiguous="t"),
        _l(flags=("append", "return", "flush", "force", "quiet") + _HELP,
           values=("log-in", "log-out", "log-io", "log-timing", "logging-format",
                   "output-limit", "echo"),
           optional=("timing",),
           strings=("command",)),
        positionals=1),
    # watch(1) procps-ng: [-n secs] [-q cycles] [-d[=permanent]] [flags]
    # command — joined and run by `sh -c` unless -x.
    "watch": Grammar(
        _s(flags="bcCegprtwxhv", values="nq", optional="d"),
        _l(flags=("beep", "color", "no-color", "errexit", "chgexit", "precise",
                  "no-rerun", "no-title", "no-wrap", "exec") + _HELP,
           values=("interval", "equexit"),
           optional=("differences",)),
        args_are_string=True),
    # unbuffer(1), expect: unbuffer [-p] program.
    "unbuffer": Grammar(_s(flags="p")),
    # parallel(1) GNU: parallel [options] [command [arguments]] (::: args |
    # :::: argfiles)…; the command words are joined and run by a shell unless
    # -q. Read from its manual rather than a local binary. An option left out is
    # UNKNOWN, read both ways, which is the fail-closed direction.
    "parallel": Grammar(
        _s(flags="0kquvXmgD", values="jPSaEdLnNsCIM", optional="ile"),
        _l(flags=("null", "keep-order", "ungroup", "quote", "verbose", "dry-run",
                  "eta", "bar", "progress", "tag", "line-buffer", "lb", "group",
                  "no-notice", "pipe", "pipepart", "shebang", "xargs", "transfer",
                  "cleanup", "nonall", "onall", "no-run-if-empty", "will-cite",
                  "citation", "linebuffer", "keeporder", "silent") + _HELP,
           values=("jobs", "max-procs", "sshlogin", "sshloginfile", "slf",
                   "arg-file", "delimiter", "max-lines", "max-args", "max-chars",
                   "colsep", "tmpdir", "joblog", "results", "res", "timeout",
                   "delay", "memfree", "load", "retries", "basefile", "bf",
                   "return", "workdir", "wd", "env", "halt", "termseq",
                   "tagstring", "block", "recend", "recstart", "header", "nice",
                   "shuf", "sshdelay", "ssh"),
           optional=("eof", "replace", "max-replace-args")),
        args_are_string=True),
}

WRAPPERS = frozenset(GRAMMAR)


def classify_short(grammar, letter):
    return grammar.short.get(letter, UNKNOWN)


def classify_long(grammar, name):
    return grammar.long.get(name, UNKNOWN)
