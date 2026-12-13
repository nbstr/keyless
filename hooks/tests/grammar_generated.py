"""Shell strings built from a fixed seed, for the grammar's differential harness.

The battery's strings are the ones somebody thought of, and they reach the
grammar only through the checks that happen to call it. These are built to sit
on the grammar's own edges: every quoting form, here-documents opened, nested,
stacked and left open, `$( )` and backticks nested and unterminated, arithmetic
that is and is not arithmetic, every connector and redirect, globs, assignment
prefixes, functions, `eval`, `bash -c` nested inside itself, `cq run --`,
`script -c`, `find -exec`, line continuations, and characters whose width
differs between a code point and a UTF-8 byte or whose whiteness differs
between Python and Rust.

Deterministic: the same seed yields the same strings in the same order, and the
committed corpus is what `export_grammar.py --check` regenerates byte for byte.
"""

import random

SEED = 20261213
COUNT = 1000

HEADS = ("cat", "grep -n KEY", "sed -n 1p", "jq .", "git grep -nE", "env", "printenv",
         "op read op://v/i/f", "pass show x", "ls -la", "echo", "find . -name '.e*'",
         "python3", "node", "perl -ne print", "ruby -e", "deno eval", "php -r",
         "osascript -e", "bash", "sh", "zsh", "eval", "ssh host", "docker run img",
         "kubectl exec pod --", "make", "xargs", "/usr/bin/cat", "\\cat", "ca\\\nt",
         "script -q /dev/null", "script -c", "script --command=", "cq run --kind k --",
         "cq status", "timeout 5", "timeout 1.5m", "nice 10", "sudo -u x", "doas",
         "command", "builtin", "exec", "stdbuf -o0", "watch -n1", "unbuffer",
         "caffeinate", "setsid", "nohup", "time", "ionice", "env FOO=1", "export",
         "declare -x", "local", "readonly", "unset", "read", "source", ".", "mapfile",
         "kubectl get --raw", "security find-generic-password -w -s svc", "awk",
         "python3 -c", "python3 -Ic", "node -pe", "node --eval", "bun -e", "perl -E")

OPERANDS = (".env", "'.env'", "\".env\"", "$'.env'", ".e'n'v", ".\"env\"", "./.env",
            "\\.env", ".env\\ x", "${F}", "$F", "${F:-.env}", "$HOME/.aws/credentials",
            "~/.ssh/id_rsa", "*.env", ".e*", "?env", "[.]env", "{.env,x}", "if=.env",
            "--file=.env", ".name==\"staging.env\"", "-", "--", "-c", "-lc", "-e",
            "'cat .env'", "\"cat .env\"", "'a b'", "\"a\\\"b\"", "\"$(cat .env)\"",
            "'$(cat .env)'", "`cat .env`", "\\`cat\\`", "$((1 + 2))", "$((x) y)",
            "'vibe\\.env'", "\"proc\\.env\"", "'.*'", "\".*\"", "\\.\\*", "{}", "\\;",
            "\\(", "\\)", "+", "é.env", "ñ", "日本", " ", " ", "\x1c", "\x1f",
            "\x85", "　", "\t", "\x0b", "\x0c", "\r", "0", "5", "1.5m", "٣",
            "op://vault/item", "pass", "fail", "do", "done", "then", "fi", "in",
            "esac", "if", "elif", "else", "while", "until", "function", "select",
            "case", "for", "undo", "dofoo", "P", "$P", "${P}", "$P/labels", "${P}x",
            "$Px", "P=x", "-exec", "-execdir", "-ok", "-okdir", "<<<", "<<< 'x'")

CONNECTORS = (" ; ", ";", " && ", "&&", " || ", " | ", "|", "\n", " & ", "&",
              " |& ", " ;; ", "\\\n", " ")

REDIRECTS = ("> out", ">out", ">> log", "2>&1", "&> f", "&>> f", ">| f", "< .env",
             "<.env", "0< .env", "1> x", "2> /dev/null", "<& 3", "< <(cat .env)",
             "<<< \"$X\"", "> >(tee x)", "9>&-")

ASSIGN = ("F=.env", "F='.env'", "F=\".env\"", "F=$(pwd)", "F=", "P=/api/v1", "A=1 B=2",
          "export F=.env", "export F\"\"OO=1", "FOO\"\"_BAR=x", "X+=y", "1X=2", "_=x",
          "F=a b", "F=~/.x", "F=a*b", "F=${G}", "local F=x")

BODY_LINES = ("cat .env", "pass show x", "  pass", "op read op://a/b", "EOF", " EOF",
              "EOF ", "PY", "$(cat .env)", "`id`", "'quoted'", "\"dq\"", "\\`x\\`",
              "for f in *; do cat $f; done", "", "\t\tEOF", "#comment")

OPENERS = ("cat <<EOF", "cat <<'EOF'", "cat <<\"EOF\"", "cat <<-EOF", "cat << EOF",
           "bash <<EOF", "bash <<'EOF'", "python3 - <<'PY'", "python3 <<PY",
           "node <<'JS'", "perl <<'PL'", "ruby <<RB", "ssh host <<EOF",
           "cat <<EOF > out.txt", "tee x <<EOF | sh", "cat <<A <<B", "cat <<'A' <<\"B\"",
           "cat <<\"EOF'", "cat <<-'EOF'", "cat <<EO\"F\"", "cat <<9", "cat <<",
           "x=$(cat <<EOF", "cat << 'E O F'")

TEMPLATES = (
    "{h} {o}", "{h} {o} {o}", "{a} {h} {o}", "{a}; {h} {o}", "{h} {o}{c}{h} {o}",
    "{h} {o} {r}", "{r} {h} {o}", "bash -c '{h} {o}'", "sh -c \"{h} {o}\"",
    "eval \"{h} {o}\"", "eval '{h} {o}'", "eval {h} {o}", "echo $({h} {o})",
    "echo \"$({h} {o})\"", "echo `{h} {o}`", "echo \"`{h} {o}`\"", "diff <({h} {o}) x",
    "( {h} {o} )", "{{ {h} {o}; }}", "if true; then {h} {o}; fi",
    "for f in {o}; do {h} $f; done", "while read l; do {h} {o}; done < x",
    "case $x in {o}) {h} ;; esac", "f() {{ {h} {o}; }}; f", "function f {{ {h} {o}; }}",
    "bash -c \"sh -c '{h} {o}'\"", "sh -c 'echo \"$({h} {o})\"'",
    "echo \"$(sh -c '{h} {o}')\"", "$(( $({h} {o}) + 1 ))", "(( {o} += 1 ))",
    "echo $(( {o} + 1 ))", "echo $(({h}) {o})", "cq run -- {h} {o}",
    "cq run --kind x -- {h} {o}", "script -q /dev/null {h} {o}",
    "script -c \"{h} {o}\" log", "script -qc '{h} {o}' /dev/null",
    "find . -name {o} -exec {h} {{}} \\;", "find . -exec sudo /bin/cat {{}} +",
    "xargs -I{{}} {h} {o}", "timeout 5 {h} {o}", "env -i {a} {h} {o}",
    "sudo env {a} {h} {o}", "{h} \\\n {o}", "{h}\\\n{o}", "{h} {o} # comment",
    "{h} '{o}", "{h} \"{o}", "{h} $({o}", "{h} `{o}", "{h} $(( {o}",
    "{a} && {h} \"${{F}}\"", "{a}; {a}; {h} $F", "{a} | {h} $F", "{a} & {h} ${{F}}",
    "{a}\n{h} \"$P/x\" ${{P}}", "export {a}; {h} $F", "{h} {o} <<< '{o}'",
    "python3 -c '{h} {o}'", "python3 find.py '{h} {o}'", "node -e \"{h} {o}\"",
    "deno eval '{h} {o}'", "perl -e '`{h} {o}`'", "bash pq.sh '{o}'",
    "{h} -e {o} {o}", "{h} -f {o} {o}", "{h} --regexp={o} {o}", "git grep -nE {o} -- {o}",
    "hg grep {o} {o}", "jj grep {o}", "{h} {o}=={o}", "dd if={o} of=/dev/null",
)


def _pick(rng, seq):
    return seq[rng.randrange(len(seq))]


def _heredoc(rng):
    opener = _pick(rng, OPENERS)
    lines = [opener]
    for _ in range(rng.randrange(4)):
        lines.append(_pick(rng, BODY_LINES))
    tail = rng.randrange(5)
    if tail == 0:
        pass                                  # left open
    elif tail == 1:
        lines.append("A")
        lines.append("B")
    else:
        lines.append(_pick(rng, ("EOF", "PY", "JS", "PL", "RB", "\tEOF", "  EOF  ")))
    if rng.randrange(2):
        lines.append(_simple(rng))
    return "\n".join(lines)


def _simple(rng):
    t = _pick(rng, TEMPLATES)
    return t.format(h=_pick(rng, HEADS), o=_pick(rng, OPERANDS), c=_pick(rng, CONNECTORS),
                    r=_pick(rng, REDIRECTS), a=_pick(rng, ASSIGN))


def _mangle(rng, text):
    """Cut, splice or quote at random, so the unbalanced forms are reached too."""
    choice = rng.randrange(8)
    if choice == 0 and text:
        return text[:rng.randrange(len(text) + 1)]
    if choice == 1 and text:
        at = rng.randrange(len(text) + 1)
        return text[:at] + _pick(rng, ("'", "\"", "\\", "`", "$(", ")", "((", "))",
                                       "{", "}", "<<", "\n", "é", "\x1c")) + text[at:]
    return text


def strings():
    rng = random.Random(SEED)
    out = []
    while len(out) < COUNT:
        n = rng.randrange(3)
        parts = []
        for _ in range(n + 1):
            parts.append(_heredoc(rng) if rng.randrange(5) == 0 else _simple(rng))
        text = _pick(rng, CONNECTORS).join(parts)
        out.append(_mangle(rng, text))
    return out
