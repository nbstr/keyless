//! The command shapes the bench times, each built to a target size.

use std::fmt::Write as _;

/// A shape: its label, and a builder giving a command of at least `size` bytes.
pub struct Shape {
    pub label: &'static str,
    pub build: fn(usize) -> String,
}

/// `unit(k)` repeated with `sep` until the text reaches `size` bytes; always
/// at least one unit.
fn repeated(size: usize, sep: &str, unit: impl Fn(usize) -> String) -> String {
    let mut out = unit(0);
    let mut k = 1;
    while out.len() < size {
        out.push_str(sep);
        out.push_str(&unit(k));
        k += 1;
    }
    out
}

pub const SHAPES: &[Shape] = &[
    // One simple command whose words grow: a long argument list.
    Shape {
        label: "plain",
        build: |size| {
            let mut out = "ls -la".to_owned();
            let mut k = 0;
            while out.len() < size {
                let _ = write!(out, " src/mod_{k}.rs");
                k += 1;
            }
            out
        },
    },
    // The latency test's 1 KB chain, scaled: statements joined by `&&`.
    Shape {
        label: "and_chain",
        build: |size| {
            repeated(size, " && ", |k| {
                format!("mkdir -p out/a{k} && cp src/main.rs out/a{k}/ && ls -la out/a{k} | wc -l")
            })
        },
    },
    // Separate `for` loops, one per line.
    Shape {
        label: "loops",
        build: |size| {
            repeated(size, "\n", |k| {
                format!("for f in src/d{k}/*.rs; do wc -l \"$f\"; grep -c \"fn \" \"$f\"; done")
            })
        },
    },
    // Two nested loops per line.
    Shape {
        label: "nested_loops",
        build: |size| {
            repeated(size, "\n", |k| {
                format!(
                    "for d in a{k} b{k} c{k}; do for f in \"$d\"/*.rs; do grep -c \"fn \" \"$f\" \
                     | sort -n; done; done"
                )
            })
        },
    },
    // ONE loop whose body grows: a compound command as long as the text.
    Shape {
        label: "loop_body",
        build: |size| {
            let mut out = repeated(size, "; ", |k| format!("wc -l \"$f\" src/u{k}.rs"));
            out.insert_str(0, "for f in src/*.rs; do ");
            out.push_str("; done");
            out
        },
    },
    // One pipeline whose stages grow.
    Shape {
        label: "pipe",
        build: |size| {
            let mut out = repeated(size, " | ", |k| format!("grep -v pattern_{k}"));
            out.insert_str(0, "cat src/main.rs | ");
            out
        },
    },
    // A here-document whose body grows: an inline Python program.
    Shape {
        label: "heredoc",
        build: |size| {
            let body = repeated(size, "\n", |k| format!("print(\"line {k}\", {k} * 2)"));
            format!("python3 - <<'PY'\n{body}\nPY")
        },
    },
    // Command substitutions, `$( … )` and backticks, as assignments.
    Shape {
        label: "substitutions",
        build: |size| {
            repeated(size, "; ", |k| {
                format!("n{k}=$(wc -l < src/f{k}.rs); m{k}=`git log -1 --format=%h -- src/f{k}.rs`")
            })
        },
    },
    // One double-quoted word that grows, full of path-shaped substrings: every
    // one is a KL-FILE candidate carved from the same word.
    Shape {
        label: "long_dquoted",
        build: |size| {
            let words = repeated(size, " ", |k| format!("src/part_{k}.rs"));
            format!("git commit -m \"{words}\"")
        },
    },
    // One quoted word with no space, made of path-shaped pieces.
    Shape {
        label: "quoted_word",
        build: |size| format!("ls \"{}\"", repeated(size, ":", |k| format!("src/p{k}.rs"))),
    },
    // A script handed to a shell: the same text is read again as code.
    Shape {
        label: "bash_c",
        build: |size| {
            format!(
                "bash -c \"{}\"",
                repeated(size, "; ", |k| format!("wc -l src/b{k}.rs"))
            )
        },
    },
    // A program handed to an interpreter: one long quoted argument the
    // interpreter executes, so every path-shaped piece of it is a candidate.
    Shape {
        label: "python_c",
        build: |size| {
            let code = repeated(size, "; ", |k| {
                format!("n{k} = len(open('src/q{k}.rs').read())")
            });
            format!("python3 -c \"{code}\"")
        },
    },
    // One single-quoted word that grows, with no path in it: prose.
    Shape {
        label: "long_squoted",
        build: |size| {
            let words = repeated(size, " ", |k| format!("word{k}"));
            format!("echo '{words}'")
        },
    },
];
