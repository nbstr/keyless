"""Does a Perl, Ruby, JavaScript or PHP program write anything at all?

These languages are not parsed here, so a write call's TARGET cannot be bound to
a path with confidence: `fs.writeFileSync(p, …)` may be aimed at any `p`. The
question asked of them is therefore narrower than the Python one — does the
program contain a write, or something that decides at run time what it runs? —
and a program that does is judged as writing every path the statement names.
A program with neither only reads, which is the whole of what a session looking
at a settings file needs:

    perl -ne 'print if /keyless/' f      node -e 'fs.readFileSync(p)'
    ruby -e 'puts File.read(p)'          php -r 'echo file_get_contents($p);'

An `open` is a read or a write by its MODE argument, read off the call: a
literal read mode (`<`, `'r'`) or none at all is a read, and anything else — a
write mode, a mode in a variable, Perl's two-argument form with a variable — is
a write.

# debt: a write reached through a name built at run time that none of the
#       ambiguity patterns below spell (a method looked up from a string the
#       program decodes itself) is not seen. Computed member access, `eval`,
#       `send`, process spawning and variable functions all ARE refused.
#       Upgrade trigger: a recorded session or an adversarial row writes a
#       settings file from one of these languages through such a lookup.
"""

import re

__all__ = ["writes"]

_W = r"(?<![\w$.])"

_WRITES = {
    "perl": re.compile(
        _W + r"(?:sysopen|rename|unlink|truncate|link|symlink|chmod|chown|utime|"
        r"rmdir|copy|move|cp|mv|rmtree|remove_tree|write_file|append_file)\b"
        r"|\$\^I|->\s*(?:spew\w*|append\w*|remove|move|copy)\b"),
    "ruby": re.compile(
        r"\b(?:File|IO)\.(?:write|binwrite|rename|delete|unlink|truncate|symlink|"
        r"link|chmod|lchmod|chown|lchown|utime|mkfifo)\b|\bFileUtils\b"
        r"|\bDir\.(?:rmdir|delete|unlink)\b"
        r"|\.(?:binwrite|delete|unlink|rename|truncate|make_symlink|make_link|"
        r"chmod|chown|utime)\b"
        r"|(?<!\$stdout)(?<!\$stderr)(?<!STDOUT)(?<!STDERR)\.write\b"),
    "js": re.compile(
        r"\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|"
        r"rename|renameSync|copyFile|copyFileSync|cp|cpSync|unlink|unlinkSync|rm|"
        r"rmSync|rmdir|rmdirSync|truncate|truncateSync|ftruncate|ftruncateSync|"
        r"symlink|symlinkSync|link|linkSync|chmod|chmodSync|lchmod|lchmodSync|"
        r"chown|chownSync|lchown|lchownSync|utimes|utimesSync|lutimes|"
        r"lutimesSync|futimes|futimesSync)\s*\("
        r"|\bDeno\.(?:writeTextFile|writeTextFileSync|writeFile|writeFileSync|"
        r"remove|removeSync|rename|renameSync|copyFile|copyFileSync|truncate|"
        r"truncateSync|symlink|symlinkSync|link|linkSync|chmod|chmodSync|chown|"
        r"chownSync|create|createSync|open|openSync|utime|utimeSync)\b"
        r"|\bBun\.write\b"),
    "php": re.compile(
        r"\b(?:file_put_contents|rename|unlink|copy|touch|chmod|chown|chgrp|"
        r"symlink|link|rmdir|ftruncate|tempnam|move_uploaded_file)\s*\("
        r"|\bSplFileObject\b"),
}

_AMBIGUOUS = {
    "perl": re.compile(
        _W + r"(?:system|exec|qx|eval|do|syscall|fork|pipe)\b|`"
        r"|\brequire\s*[$\"']|&\s*[${]|->\s*\$|\*\{"),
    "ruby": re.compile(
        r"\b(?:system|exec|spawn|eval|instance_eval|class_eval|module_eval|send|"
        r"public_send|__send__|method|define_method|syscall|fork|load|binding|"
        r"const_get|Open3|Kernel|ObjectSpace)\b|\bIO\.popen\b|`|%x"
        r"|\brequire\s*\(?\s*[^'\"\s(]"),
    "js": re.compile(
        r"\b(?:child_process|execSync|execFileSync|exec|execFile|spawn|spawnSync|"
        r"fork|eval|Function|vm|dlopen|binding|Reflect|globalThis|Proxy|"
        r"WebAssembly)\b|\bimport\s*\(|\brequire\s*\(\s*[^'\"\s)]"
        r"|\bDeno\.(?:run|Command)\b|\bBun\.(?:spawn|spawnSync|\$)"
        # A computed member access whose key is not one plain literal.
        r"|[\w$)\]]\s*\[(?!\s*(?:\d+|'[^'\\]*'|\"[^\"\\]*\")\s*\])"),
    "php": re.compile(
        r"\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec|eval|"
        r"assert|create_function|call_user_func|call_user_func_array|include|"
        r"require|include_once|require_once|ReflectionFunction)\b|`"
        r"|\$\w+\s*\("),
}

_OPENERS = {
    "perl": re.compile(_W + r"open\b"),
    "ruby": re.compile(r"\b(?:File\.open|File\.new|IO\.open|IO\.new|open)\b"),
    "js": re.compile(r"\bopen(?:Sync)?\s*(?=\()"),
    "php": re.compile(r"\bfopen\s*(?=\()"),
}

_LITERAL = re.compile(r"""^\s*(?:'([^'\\]*)'|"([^"\\]*)")\s*$""")


def writes(language, text):
    """True when the program contains a write, an `open` this cannot read as
    a read, or anything that decides at run time what it runs."""
    if language not in _WRITES:
        return True
    if _AMBIGUOUS[language].search(text) or _WRITES[language].search(text):
        return True
    for m in _OPENERS[language].finditer(text):
        if not _open_reads(language, _call_args(text, m.end())):
            return True
    return False


def _literal(arg):
    m = _LITERAL.match(arg)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def _open_reads(language, args):
    if language == "perl":
        if len(args) >= 3:
            mode = _literal(args[1])
            return mode is not None and mode.strip().startswith("<") and "+" not in mode
        if len(args) == 2:
            spec = _literal(args[1])
            if spec is None:
                return False
            spec = spec.strip()
            return not (spec.startswith((">", "+", "|", "-")) or spec.endswith("|"))
        return False
    if language == "ruby" and args:
        first = _literal(args[0])
        if first is None and args[0].strip().startswith("|"):
            return False
        if first is not None and first.startswith("|"):
            return False
    if not args:
        return True
    if len(args) < 2:
        return True
    mode = _literal(args[1])
    if mode is None:
        return False
    return not any(c in mode for c in "wax+c")


def _call_args(text, start):
    """The top-level arguments of the call whose name ends at `start`: inside
    the parentheses when there are any, else up to the end of the statement."""
    i = start
    n = len(text)
    while i < n and text[i] in " \t":
        i += 1
    paren = i < n and text[i] == "("
    if paren:
        i += 1
    args = []
    current = []
    depth = 0
    quote = None
    while i < n:
        c = text[i]
        if quote:
            current.append(c)
            if c == "\\" and i + 1 < n:
                current.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"', "`"):
            quote = c
            current.append(c)
        elif c in "([{":
            depth += 1
            current.append(c)
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
            current.append(c)
        elif c == "," and depth == 0:
            args.append("".join(current))
            current = []
        elif not paren and depth == 0 and (c in ";\n" or text.startswith(" or ", i)
                                           or text.startswith("||", i)):
            break
        else:
            current.append(c)
        i += 1
    tail = "".join(current)
    if tail.strip():
        args.append(tail)
    return [a.strip() for a in args]
