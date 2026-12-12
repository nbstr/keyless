"""The calls `programs.python` knows by name, and what each does to a path.

Kept apart from the walk because these are the parts that grow: a writer found
in a recorded session is one line here, and the walk does not change.
"""

# Open a file; the mode argument decides whether that is a write.
OPENERS = frozenset([
    "open", "builtins.open", "io.open", "codecs.open", "gzip.open", "bz2.open",
    "lzma.open", "io.FileIO", "os.fdopen",
])

PATH_TYPES = frozenset([
    "pathlib.Path", "pathlib.PosixPath", "pathlib.PurePath",
    "pathlib.PurePosixPath",
])

# Write the path in their first argument.
ONE_TARGET = frozenset([
    "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.truncate",
    "os.chmod", "os.lchmod", "os.chown", "os.lchown", "os.utime", "os.mkfifo",
    "os.mknod", "os.setxattr", "os.removexattr", "os.chflags", "os.lchflags",
    "shutil.rmtree", "shutil.chown",
])
# Take the first path away and write the second.
BOTH_TARGETS = frozenset(["os.rename", "os.renames", "os.replace", "shutil.move"])
# Read the first path and write the second.
SECOND_TARGET = frozenset([
    "os.link", "os.symlink", "shutil.copy", "shutil.copy2", "shutil.copyfile",
    "shutil.copytree", "shutil.copymode", "shutil.copystat",
])
# Methods that write the path they are called on.
RECEIVER_WRITES = frozenset([
    "write_text", "write_bytes", "unlink", "rmdir", "touch", "chmod", "lchmod",
    "symlink_to", "hardlink_to",
])

OS_WRITE_FLAGS = frozenset(["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC",
                            "O_APPEND", "O_EXCL"])
OS_READ_FLAGS = frozenset(["O_RDONLY", "O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK",
                           "O_DIRECTORY", "O_NOCTTY", "O_SYNC", "O_DSYNC"])

# The program decides at run time what it calls or what it writes.
AMBIGUOUS_CALLS = frozenset([
    "exec", "eval", "compile", "__import__", "getattr", "setattr", "delattr",
    "globals", "locals", "vars", "breakpoint", "os.system", "os.popen",
    "os.fork", "os.forkpty", "os.chroot",
])
AMBIGUOUS_PREFIXES = ("os.exec", "os.spawn", "os.posix_spawn")
# Modules that run commands, load code, or write files on their own terms.
AMBIGUOUS_MODULES = frozenset([
    "subprocess", "ctypes", "importlib", "runpy", "pty", "multiprocessing",
    "code", "codeop", "pickle", "marshal", "shelve", "dbm", "sqlite3", "types",
    "posix", "_posixsubprocess", "cffi", "asyncio", "fileinput", "logging",
    "tarfile", "zipfile", "tempfile", "webbrowser", "pdb", "builtins",
])
CHDIR = frozenset(["os.chdir", "os.fchdir"])
# Modules whose functions are judged here one by one. A module of these handed
# around as a VALUE hides which function runs.
JUDGED_MODULES = frozenset(["os", "os.path", "shutil", "io", "pathlib", "codecs",
                            "gzip", "bz2", "lzma"])
# Attributes of `os` read as values without running anything.
OS_VALUES = frozenset(["os.environ", "os.sep", "os.linesep", "os.name",
                       "os.curdir", "os.pardir", "os.devnull", "os.pathsep",
                       "os.extsep", "os.altsep"])

# Calls that may be handed a value of the path and only read it, or only look
# at the string.
SAFE_CALLS = frozenset([
    "print", "str", "repr", "len", "bool", "format", "sorted", "list", "tuple",
    "set", "frozenset", "dict", "hash", "id", "type", "isinstance", "any", "all",
    "min", "max", "sum", "enumerate", "zip", "map", "filter", "reversed", "iter",
    "next", "abs", "round", "int", "float", "ord", "chr",
    "os.fspath", "os.stat", "os.lstat", "os.access", "os.listdir", "os.scandir",
    "os.walk", "os.readlink", "os.getenv", "os.environ.get", "os.makedirs",
    "os.mkdir", "os.getcwd", "os.write", "os.read", "os.close", "os.fsync",
    "os.fstat", "os.lseek", "os.isatty", "os.getpid", "os.cpu_count",
    "os.get_terminal_size", "os.strerror", "os.urandom",
    "shutil.which", "shutil.disk_usage", "shutil.get_terminal_size",
    "json.load", "json.loads", "json.dumps", "json.dump", "pprint.pprint",
    "pprint.pformat", "filecmp.cmp", "shlex.quote", "shlex.split",
    "sys.stdout.write", "sys.stderr.write", "sys.exit",
])
SAFE_PREFIXES = ("os.path.", "glob.", "fnmatch.", "re.", "hashlib.", "textwrap.")
SAFE_METHODS = frozenset([
    "read_text", "read_bytes", "exists", "is_file", "is_dir", "is_symlink",
    "is_absolute", "stat", "lstat", "resolve", "absolute", "expanduser",
    "iterdir", "glob", "rglob", "joinpath", "with_name", "with_suffix",
    "with_stem", "relative_to", "is_relative_to", "samefile", "as_posix",
    "as_uri", "owner", "group", "readlink", "match", "startswith", "endswith",
    "split", "rsplit", "strip", "lstrip", "rstrip", "lower", "upper", "format",
    "encode", "count", "find", "rfind", "index", "partition", "rpartition",
    "splitlines", "join", "removeprefix", "removesuffix", "casefold", "write",
    "writelines", "append", "extend", "add", "insert", "get", "setdefault",
    "update", "keys", "values", "items", "read", "readline", "readlines",
    "close",
])

# Calls whose RESULT is the same path, or one beside, above or below it.
JOINING_CALLS = frozenset(["str", "os.fspath", "os.path.join",
                           "os.path.expanduser", "os.path.expandvars",
                           "os.path.abspath", "os.path.realpath",
                           "os.path.normpath"]) | PATH_TYPES
TRANSPARENT_CALLS = JOINING_CALLS | frozenset(["os.path.dirname", "glob.glob",
                                                "glob.iglob"])
TRANSPARENT_METHODS = frozenset([
    "expanduser", "resolve", "absolute", "joinpath", "with_name", "with_suffix",
    "with_stem", "format", "glob", "rglob", "iterdir",
])
SAME_VALUE_METHODS = frozenset(["expanduser", "resolve", "absolute"])

DUNDERS_ALLOWED = frozenset(["__name__", "__file__", "__doc__", "__version__"])
HOME_CALLS = frozenset(["pathlib.Path.home"])
CWD_CALLS = frozenset(["os.getcwd", "pathlib.Path.cwd"])
# Values that come from outside the program and may be the path itself.
EXTERNAL_NAMES = frozenset(["sys.argv", "os.environ"])
EXTERNAL_CALLS = frozenset(["os.getenv", "os.environ.get"])
