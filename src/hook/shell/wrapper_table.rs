//! The rows of the wrapper grammar: each wrapper's options, read from its man
//! pages, as the Python pack's `wrappers.GRAMMAR` holds them. The types and the
//! lookups are in [`super::wrappers`].

use super::wrappers::{Grammar, Long, Short};

/// `timeout`'s duration, as the Python table spells it.
pub(super) const TIMEOUT_SHAPE_SOURCE: &str = r"^(?:\d+(?:\.\d*)?|\.\d+)[smhd]?$|^inf(?:inity)?$";

const HELP: [&str; 2] = ["help", "version"];

/// Every wrapper, by name. Each row cites the synopsis it was read from, as
/// the Python table does.
pub static GRAMMAR: &[Grammar] = &[
    // sudo(8): `-h` alone is --help and `-h HOST` is a host, so it is read
    // both ways.
    Grammar {
        wrapper: "sudo",
        short: Short {
            flags: "ABbEeHiKklNnPSsVv",
            values: "aCcDgpRrTtUu",
            ambiguous: "h",
            optional: "",
            strings: "",
        },
        long: Long {
            flags: &[
                "askpass",
                "bell",
                "background",
                "edit",
                "set-home",
                "login",
                "remove-timestamp",
                "reset-timestamp",
                "list",
                "no-update",
                "non-interactive",
                "preserve-groups",
                "stdin",
                "shell",
                "validate",
                HELP[0],
                HELP[1],
            ],
            values: &[
                "auth-type",
                "close-from",
                "chdir",
                "group",
                "host",
                "login-class",
                "prompt",
                "chroot",
                "role",
                "type",
                "command-timeout",
                "other-user",
                "user",
            ],
            optional: &["preserve-env"],
            strings: &[],
        },
        ..Grammar::NONE
    },
    // doas(1), OpenBSD: doas [-Lns] [-a style] [-C config] [-u user] command.
    Grammar {
        wrapper: "doas",
        short: Short {
            flags: "Lns",
            values: "aCu",
            ..Short::NONE
        },
        ..Grammar::NONE
    },
    // env(1) BSD and GNU, with GNU's signal options whose value may only be
    // attached.
    Grammar {
        wrapper: "env",
        short: Short {
            flags: "0iv",
            values: "CPu",
            strings: "S",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "null",
                "ignore-environment",
                "debug",
                "list-signal-handling",
                HELP[0],
                HELP[1],
            ],
            values: &["unset", "chdir"],
            optional: &["block-signal", "default-signal", "ignore-signal"],
            strings: &["split-string"],
        },
        ..Grammar::NONE
    },
    // timeout(1) BSD and GNU: [-fpv] [-k time] [-s signal] duration command.
    Grammar {
        wrapper: "timeout",
        short: Short {
            flags: "fpv",
            values: "ks",
            ..Short::NONE
        },
        long: Long {
            flags: &["foreground", "preserve-status", "verbose", HELP[0], HELP[1]],
            values: &["kill-after", "signal"],
            ..Long::NONE
        },
        positionals: 1,
        shape: Some(TIMEOUT_SHAPE_SOURCE),
        ..Grammar::NONE
    },
    // nice(1) BSD: [-n increment]; GNU adds --adjustment; both accept `-N`.
    Grammar {
        wrapper: "nice",
        short: Short {
            values: "n",
            ..Short::NONE
        },
        long: Long {
            values: &["adjustment"],
            flags: &HELP,
            ..Long::NONE
        },
        numeric_option: true,
        ..Grammar::NONE
    },
    // ionice(1) util-linux: [-c class] [-n level] [-t] [-p|-P|-u ID…] | command.
    Grammar {
        wrapper: "ionice",
        short: Short {
            flags: "thV",
            values: "cnpPu",
            ..Short::NONE
        },
        long: Long {
            flags: &["ignore", HELP[0], HELP[1]],
            values: &["class", "classdata", "pid", "pgid", "uid"],
            ..Long::NONE
        },
        ..Grammar::NONE
    },
    // stdbuf(1): [-e bufdef] [-i bufdef] [-o bufdef]; GNU adds the longs.
    Grammar {
        wrapper: "stdbuf",
        short: Short {
            values: "eio",
            ..Short::NONE
        },
        long: Long {
            values: &["input", "output", "error"],
            flags: &HELP,
            ..Long::NONE
        },
        ..Grammar::NONE
    },
    // xargs(1) BSD, plus GNU's -a, -d, and -e/-i/-l whose value may only be
    // attached.
    Grammar {
        wrapper: "xargs",
        short: Short {
            flags: "0oprtx",
            values: "adEIJLnPRSs",
            optional: "eil",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "null",
                "interactive",
                "no-run-if-empty",
                "verbose",
                "exit",
                "open-tty",
                "show-limits",
                HELP[0],
                HELP[1],
            ],
            values: &[
                "arg-file",
                "delimiter",
                "max-args",
                "max-procs",
                "max-chars",
                "process-slot-var",
            ],
            optional: &["eof", "replace", "max-lines"],
            strings: &[],
        },
        ..Grammar::NONE
    },
    // nohup(1): nohup [--] utility.
    Grammar {
        wrapper: "nohup",
        ..Grammar::NONE
    },
    // time(1) BSD: [-al] [-h | -p] [-o file]; GNU time: -f, -o, -a, -p, -q, -v.
    Grammar {
        wrapper: "time",
        short: Short {
            flags: "ahlpqv",
            values: "fo",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "append",
                "portability",
                "quiet",
                "verbose",
                HELP[0],
                HELP[1],
            ],
            values: &["format", "output"],
            ..Long::NONE
        },
        ..Grammar::NONE
    },
    // The `command` builtin: command [-pVv] name.
    Grammar {
        wrapper: "command",
        short: Short {
            flags: "pVv",
            ..Short::NONE
        },
        ..Grammar::NONE
    },
    Grammar {
        wrapper: "builtin",
        ..Grammar::NONE
    },
    // The `exec` builtin: exec [-cl] [-a name] [command].
    Grammar {
        wrapper: "exec",
        short: Short {
            flags: "cl",
            values: "a",
            ..Short::NONE
        },
        ..Grammar::NONE
    },
    // chroot(8) BSD: [-G group,…] [-g group] [-u user] newroot [command];
    // GNU: --groups=, --userspec=, --skip-chdir.
    Grammar {
        wrapper: "chroot",
        short: Short {
            values: "Ggu",
            ..Short::NONE
        },
        long: Long {
            flags: &["skip-chdir", HELP[0], HELP[1]],
            values: &["groups", "userspec"],
            ..Long::NONE
        },
        positionals: 1,
        ..Grammar::NONE
    },
    // su(1) BSD: [-] [-flm] [login [args]], the args going to the login shell.
    // util-linux: -c/--command, --session-command, -s/--shell, -g, -G, -w.
    Grammar {
        wrapper: "su",
        short: Short {
            flags: "flmpPhV",
            values: "gGsw",
            strings: "c",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "login",
                "preserve-environment",
                "fast",
                "pty",
                HELP[0],
                HELP[1],
            ],
            values: &["shell", "group", "supp-group", "whitelist-environment"],
            strings: &["command", "session-command"],
            ..Long::NONE
        },
        positionals: 1,
        strings_after: true,
        ..Grammar::NONE
    },
    // runuser(1) util-linux: su's options plus -u USER, after which the
    // remaining words ARE the command and no login word is read.
    Grammar {
        wrapper: "runuser",
        short: Short {
            flags: "flmpPhV",
            values: "gGswu",
            strings: "c",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "login",
                "preserve-environment",
                "fast",
                "pty",
                HELP[0],
                HELP[1],
            ],
            values: &[
                "shell",
                "group",
                "supp-group",
                "whitelist-environment",
                "user",
            ],
            strings: &["command", "session-command"],
            ..Long::NONE
        },
        positionals: 1,
        strings_after: true,
        drops_positional: "u",
        ..Grammar::NONE
    },
    // setsid(1) util-linux: [-c] [-f] [-w] program.
    Grammar {
        wrapper: "setsid",
        short: Short {
            flags: "cfwhV",
            ..Short::NONE
        },
        long: Long {
            flags: &["ctty", "fork", "wait", HELP[0], HELP[1]],
            ..Long::NONE
        },
        ..Grammar::NONE
    },
    // flock(1) util-linux: [opts] file|dir command | file|dir -c string | fd.
    Grammar {
        wrapper: "flock",
        short: Short {
            flags: "sxeunoFhV",
            values: "wE",
            strings: "c",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "shared",
                "exclusive",
                "unlock",
                "nonblock",
                "nb",
                "close",
                "no-fork",
                "verbose",
                HELP[0],
                HELP[1],
            ],
            values: &["timeout", "wait", "conflict-exit-code"],
            strings: &["command"],
            ..Long::NONE
        },
        positionals: 1,
        strings_after: true,
        ..Grammar::NONE
    },
    // caffeinate(8): [-dimsu] [-t timeout] [-w pid] [utility arguments…].
    Grammar {
        wrapper: "caffeinate",
        short: Short {
            flags: "dimsu",
            values: "tw",
            ..Short::NONE
        },
        ..Grammar::NONE
    },
    // script(1) BSD: [-adeFkpqr] [-t time] [-T fmt] [file [command …]].
    // util-linux: -c CMD, -E, -I, -O, -B, -T FILE, -m, -o, and `-t[FILE]`
    // whose value may only be attached.
    Grammar {
        wrapper: "script",
        short: Short {
            flags: "adeFfkpqrVh",
            values: "BEIOTmo",
            strings: "c",
            ambiguous: "t",
            optional: "",
        },
        long: Long {
            flags: &[
                "append", "return", "flush", "force", "quiet", HELP[0], HELP[1],
            ],
            values: &[
                "log-in",
                "log-out",
                "log-io",
                "log-timing",
                "logging-format",
                "output-limit",
                "echo",
            ],
            optional: &["timing"],
            strings: &["command"],
        },
        positionals: 1,
        ..Grammar::NONE
    },
    // watch(1) procps-ng: [-n secs] [-q cycles] [-d[=permanent]] [flags]
    // command, joined and run by `sh -c` unless -x.
    Grammar {
        wrapper: "watch",
        short: Short {
            flags: "bcCegprtwxhv",
            values: "nq",
            optional: "d",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun",
                "no-title", "no-wrap", "exec", HELP[0], HELP[1],
            ],
            values: &["interval", "equexit"],
            optional: &["differences"],
            strings: &[],
        },
        args_are_string: true,
        ..Grammar::NONE
    },
    // unbuffer(1), expect: unbuffer [-p] program.
    Grammar {
        wrapper: "unbuffer",
        short: Short {
            flags: "p",
            ..Short::NONE
        },
        ..Grammar::NONE
    },
    // parallel(1) GNU: parallel [options] [command [arguments]] (::: args |
    // :::: argfiles)…; the command words are joined and run by a shell unless
    // -q. Read from its manual; an option left out is UNKNOWN, read both ways.
    Grammar {
        wrapper: "parallel",
        short: Short {
            flags: "0kquvXmgD",
            values: "jPSaEdLnNsCIM",
            optional: "ile",
            ..Short::NONE
        },
        long: Long {
            flags: &[
                "null",
                "keep-order",
                "ungroup",
                "quote",
                "verbose",
                "dry-run",
                "eta",
                "bar",
                "progress",
                "tag",
                "line-buffer",
                "lb",
                "group",
                "no-notice",
                "pipe",
                "pipepart",
                "shebang",
                "xargs",
                "transfer",
                "cleanup",
                "nonall",
                "onall",
                "no-run-if-empty",
                "will-cite",
                "citation",
                "linebuffer",
                "keeporder",
                "silent",
                HELP[0],
                HELP[1],
            ],
            values: &[
                "jobs",
                "max-procs",
                "sshlogin",
                "sshloginfile",
                "slf",
                "arg-file",
                "delimiter",
                "max-lines",
                "max-args",
                "max-chars",
                "colsep",
                "tmpdir",
                "joblog",
                "results",
                "res",
                "timeout",
                "delay",
                "memfree",
                "load",
                "retries",
                "basefile",
                "bf",
                "return",
                "workdir",
                "wd",
                "env",
                "halt",
                "termseq",
                "tagstring",
                "block",
                "recend",
                "recstart",
                "header",
                "nice",
                "shuf",
                "sshdelay",
                "ssh",
            ],
            optional: &["eof", "replace", "max-replace-args"],
            strings: &[],
        },
        args_are_string: true,
        ..Grammar::NONE
    },
];
