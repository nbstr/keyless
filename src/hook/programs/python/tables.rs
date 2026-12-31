//! The calls the analysis knows by name, and what each does to a path:
//! `hooks/keyless_hooks/programs/python_tables.py`, verbatim.
//!
//! Kept apart from the walk because these are the parts that grow: a writer
//! found in a recorded session is one line here, and the walk does not change.
//! Python's set unions (`JOINING_CALLS = … | PATH_TYPES`) are the functions at
//! the bottom.

/// Open a file; the mode argument decides whether that is a write.
pub const OPENERS: &[&str] = &[
    "open",
    "builtins.open",
    "io.open",
    "codecs.open",
    "gzip.open",
    "bz2.open",
    "lzma.open",
    "io.FileIO",
    "os.fdopen",
];

pub const PATH_TYPES: &[&str] = &[
    "pathlib.Path",
    "pathlib.PosixPath",
    "pathlib.PurePath",
    "pathlib.PurePosixPath",
];

/// Write the path in their first argument.
pub const ONE_TARGET: &[&str] = &[
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.removedirs",
    "os.truncate",
    "os.chmod",
    "os.lchmod",
    "os.chown",
    "os.lchown",
    "os.utime",
    "os.mkfifo",
    "os.mknod",
    "os.setxattr",
    "os.removexattr",
    "os.chflags",
    "os.lchflags",
    "shutil.rmtree",
    "shutil.chown",
];
/// Take the first path away and write the second.
pub const BOTH_TARGETS: &[&str] = &["os.rename", "os.renames", "os.replace", "shutil.move"];
/// Read the first path and write the second.
pub const SECOND_TARGET: &[&str] = &[
    "os.link",
    "os.symlink",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.copytree",
    "shutil.copymode",
    "shutil.copystat",
];
/// Methods that write the path they are called on.
pub const RECEIVER_WRITES: &[&str] = &[
    "write_text",
    "write_bytes",
    "unlink",
    "rmdir",
    "touch",
    "chmod",
    "lchmod",
    "symlink_to",
    "hardlink_to",
];

/// No rule reads this one, in Python either: any flag outside `OS_READ_FLAGS`
/// is already a write. It names, for the reader, the flags that are.
pub const OS_WRITE_FLAGS: &[&str] = &[
    "O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND", "O_EXCL",
];
pub const OS_READ_FLAGS: &[&str] = &[
    "O_RDONLY",
    "O_CLOEXEC",
    "O_NOFOLLOW",
    "O_NONBLOCK",
    "O_DIRECTORY",
    "O_NOCTTY",
    "O_SYNC",
    "O_DSYNC",
];

/// The program decides at run time what it calls or what it writes.
pub const AMBIGUOUS_CALLS: &[&str] = &[
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "breakpoint",
    "os.system",
    "os.popen",
    "os.fork",
    "os.forkpty",
    "os.chroot",
];
pub const AMBIGUOUS_PREFIXES: &[&str] = &["os.exec", "os.spawn", "os.posix_spawn"];
/// Modules that run commands, load code, or write files on their own terms.
pub const AMBIGUOUS_MODULES: &[&str] = &[
    "subprocess",
    "ctypes",
    "importlib",
    "runpy",
    "pty",
    "multiprocessing",
    "code",
    "codeop",
    "pickle",
    "marshal",
    "shelve",
    "dbm",
    "sqlite3",
    "types",
    "posix",
    "_posixsubprocess",
    "cffi",
    "asyncio",
    "fileinput",
    "logging",
    "tarfile",
    "zipfile",
    "tempfile",
    "webbrowser",
    "pdb",
    "builtins",
];
pub const CHDIR: &[&str] = &["os.chdir", "os.fchdir"];
/// Modules whose functions are judged here one by one. A module of these handed
/// around as a VALUE hides which function runs.
pub const JUDGED_MODULES: &[&str] = &[
    "os", "os.path", "shutil", "io", "pathlib", "codecs", "gzip", "bz2", "lzma",
];
/// Attributes of `os` read as values without running anything.
pub const OS_VALUES: &[&str] = &[
    "os.environ",
    "os.sep",
    "os.linesep",
    "os.name",
    "os.curdir",
    "os.pardir",
    "os.devnull",
    "os.pathsep",
    "os.extsep",
    "os.altsep",
];

/// Calls that may be handed a value of the path and only read it, or only look
/// at the string.
pub const SAFE_CALLS: &[&str] = &[
    "print",
    "str",
    "repr",
    "len",
    "bool",
    "format",
    "sorted",
    "list",
    "tuple",
    "set",
    "frozenset",
    "dict",
    "hash",
    "id",
    "type",
    "isinstance",
    "any",
    "all",
    "min",
    "max",
    "sum",
    "enumerate",
    "zip",
    "map",
    "filter",
    "reversed",
    "iter",
    "next",
    "abs",
    "round",
    "int",
    "float",
    "ord",
    "chr",
    "os.fspath",
    "os.stat",
    "os.lstat",
    "os.access",
    "os.listdir",
    "os.scandir",
    "os.walk",
    "os.readlink",
    "os.getenv",
    "os.environ.get",
    "os.makedirs",
    "os.mkdir",
    "os.getcwd",
    "os.write",
    "os.read",
    "os.close",
    "os.fsync",
    "os.fstat",
    "os.lseek",
    "os.isatty",
    "os.getpid",
    "os.cpu_count",
    "os.get_terminal_size",
    "os.strerror",
    "os.urandom",
    "shutil.which",
    "shutil.disk_usage",
    "shutil.get_terminal_size",
    "json.load",
    "json.loads",
    "json.dumps",
    "json.dump",
    "pprint.pprint",
    "pprint.pformat",
    "filecmp.cmp",
    "shlex.quote",
    "shlex.split",
    "sys.stdout.write",
    "sys.stderr.write",
    "sys.exit",
];
pub const SAFE_PREFIXES: &[&str] = &[
    "os.path.",
    "glob.",
    "fnmatch.",
    "re.",
    "hashlib.",
    "textwrap.",
];
pub const SAFE_METHODS: &[&str] = &[
    "read_text",
    "read_bytes",
    "exists",
    "is_file",
    "is_dir",
    "is_symlink",
    "is_absolute",
    "stat",
    "lstat",
    "resolve",
    "absolute",
    "expanduser",
    "iterdir",
    "glob",
    "rglob",
    "joinpath",
    "with_name",
    "with_suffix",
    "with_stem",
    "relative_to",
    "is_relative_to",
    "samefile",
    "as_posix",
    "as_uri",
    "owner",
    "group",
    "readlink",
    "match",
    "startswith",
    "endswith",
    "split",
    "rsplit",
    "strip",
    "lstrip",
    "rstrip",
    "lower",
    "upper",
    "format",
    "encode",
    "count",
    "find",
    "rfind",
    "index",
    "partition",
    "rpartition",
    "splitlines",
    "join",
    "removeprefix",
    "removesuffix",
    "casefold",
    "write",
    "writelines",
    "append",
    "extend",
    "add",
    "insert",
    "get",
    "setdefault",
    "update",
    "keys",
    "values",
    "items",
    "read",
    "readline",
    "readlines",
    "close",
];

/// Calls whose RESULT is the same path, or one beside, above or below it;
/// `PATH_TYPES` join it in [`joining_call`].
const JOINING_BASE: &[&str] = &[
    "str",
    "os.fspath",
    "os.path.join",
    "os.path.expanduser",
    "os.path.expandvars",
    "os.path.abspath",
    "os.path.realpath",
    "os.path.normpath",
];
const TRANSPARENT_EXTRA: &[&str] = &["os.path.dirname", "glob.glob", "glob.iglob"];
pub const TRANSPARENT_METHODS: &[&str] = &[
    "expanduser",
    "resolve",
    "absolute",
    "joinpath",
    "with_name",
    "with_suffix",
    "with_stem",
    "format",
    "glob",
    "rglob",
    "iterdir",
];
pub const SAME_VALUE_METHODS: &[&str] = &["expanduser", "resolve", "absolute"];

pub const DUNDERS_ALLOWED: &[&str] = &["__name__", "__file__", "__doc__", "__version__"];
pub const HOME_CALLS: &[&str] = &["pathlib.Path.home"];
pub const CWD_CALLS: &[&str] = &["os.getcwd", "pathlib.Path.cwd"];
/// Values that come from outside the program and may be the path itself.
pub const EXTERNAL_NAMES: &[&str] = &["sys.argv", "os.environ"];
pub const EXTERNAL_CALLS: &[&str] = &["os.getenv", "os.environ.get"];

/// `name in table`, where a missing name (Python's `None`) is in no table.
#[must_use]
pub fn has(table: &[&str], name: Option<&str>) -> bool {
    name.is_some_and(|n| table.contains(&n))
}

/// `name.startswith(prefixes)`, `False` for a missing name.
#[must_use]
pub fn starts(prefixes: &[&str], name: Option<&str>) -> bool {
    name.is_some_and(|n| prefixes.iter().any(|p| n.starts_with(p)))
}

/// `JOINING_CALLS`.
#[must_use]
pub fn joining_call(name: Option<&str>) -> bool {
    has(JOINING_BASE, name) || has(PATH_TYPES, name)
}

/// `TRANSPARENT_CALLS`.
#[must_use]
pub fn transparent_call(name: Option<&str>) -> bool {
    joining_call(name) || has(TRANSPARENT_EXTRA, name)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::panic
)]
#[path = "tables_tests.rs"]
mod tests;
