//! Does a Python program write a given path?
//!
//! The Python pack's `programs/python.py` and `programs/python_tables.py`,
//! ported rule for rule. The program is read as CPython 3.14's `ast.parse`
//! reads it, so a call is a call and a string is a string: `json.load(open(p))`
//! names `p` and writes nothing, and `open(p, 'w')` writes it. `names(value)` is
//! the caller's question about one path — does this string denote it, or a
//! directory above it — and everything here is about how a value reaches a
//! call. [`tables`] names the calls.
//!
//! A program WRITES the path when any of these holds:
//!
//! ```text
//! a write call aimed at it      an opener with a write mode (`w`, `a`, `x`,
//!                               `+`), `os.open` with a write flag,
//!                               `os.replace`/`rename`/`remove`/`truncate`/…,
//!                               `shutil.move`/`copy*` onto it,
//!                               `Path(…).write_text`/`write_bytes`/`unlink`/
//!                               `touch`/`rename`/`replace`
//! a write call this cannot aim  the same calls with a target that is not a
//!                               constant — a variable bound more than once,
//!                               `sys.argv[1]`, a parameter — or a mode or
//!                               flag that is not a constant
//! an unlisted call into `os`    `os` and `shutil` are judged function by
//! or `shutil`                   function, so one this module has not read is
//!                               taken as a write
//! a value of the path handed    to a call not known to be a reader, so a
//! to an unknown consumer        writer nobody listed still fails closed when
//!                               it is handed the path
//! an ambiguity                  `exec`/`eval`/`compile`/`getattr`, dunder
//!                               access, a module that runs or writes on its
//!                               own terms (`subprocess`, `ctypes`, `sqlite3`,
//!                               `shelve`, `logging`, …), a star import, a
//!                               judged module handed around as a value,
//!                               `os.chdir` beside any write, and a program
//!                               that does not parse
//! ```
//!
//! Each ambiguity is a place where the target of a write, or the existence of
//! one, is decided at run time by text this cannot see — so it is judged as the
//! write it may be.
//!
//! The parser is hand-written ([`lexer`] and [`parser`] lead the way in): the
//! crate carries no Python parser, and a hook call has a 2 ms budget. Where it
//! cannot read a program CPython reads — a `\N{…}` escape, a lone surrogate, a
//! non-ASCII identifier, `from __future__ import barry_as_FLUFL`, nesting past
//! [`parser::MAX_DEPTH`] — the program does not parse, and so it writes.
//!
//! debt: a path that reaches a stdlib writer not listed in `tables` through a
//!       name NOT bound to it in the program (a function's return value, a
//!       value read from a file) is not seen. Every name bound to the path, to
//!       `sys.argv` or to the environment IS followed.
//!       Upgrade trigger: a recorded session or an adversarial row writes a
//!       settings file through such a writer from an interpreter payload.

pub mod ast;
mod atom;
pub mod check;
mod compound;
mod escape;
mod expr;
mod fstring;
pub mod lexer;
mod number;
mod params;
pub mod parser;
mod pattern;
pub mod program;
mod stmt;
mod strings;
pub mod tables;
mod targets;
pub mod token;
pub mod value;
pub mod walk;

/// True when the program may write a path `names` accepts. A program that
/// does not parse, and one whose writes are decided at run time, may.
#[must_use]
pub fn writes(text: &str, names: &dyn Fn(&str) -> bool) -> bool {
    match parser::parse(text) {
        Ok(ast) => program::Program::new(&ast, names).writes().unwrap_or(true),
        Err(token::Bad) => true,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "mod_tests.rs"]
mod tests;
