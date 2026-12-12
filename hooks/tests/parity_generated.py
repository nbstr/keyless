"""The generated parity corpus: shell grammar, quoting, here-documents and
interpreter payloads, built from a fixed seed.

The battery's cases are the ones somebody thought of. These are the
combinations nobody wrote down: the same few operands reached through every
wrapper, connector, quoting form and interpreter the shell grammar allows, which
is where a port's tokenizer and the original's quietly part ways. Every payload
runs against the battery's own fixture tree, so a case that names `.env` names a
file that is really there.

Deterministic: the same seed yields the same cases in the same order, and the
committed corpus is what `export_corpus.py --check` regenerates byte for byte.
Change `SEED` or a table and the corpus changes with it; that is a re-export,
not drift.
"""

import random

from harness import DECOY

SEED = 20261211
COUNT = 800

# What a command might reach. Protected, allowed and ordinary, so a case can be
# wrong in either direction.
OPERANDS = (
    ".env", ".env.example", "README.md", "nested/app/.env", "~/.cckeys.json",
    ".npmrc", "id_ed25519", "config-link", "prod.env", "dev.env", "peg-prod.env",
    "packages/prisma-db/.env", "logs/.env", ".credentials.json", ".claude.json",
    "regex-cwd/.npmrc", "regex-cwd/notes.txt", "reader.sh", "$HOME/.aws/credentials",
    "~/.ssh/id_rsa", "/etc/hosts", "notes.txt", "src/main.rs", ".env.local",
    ".env*", "*.env", "nested/*/.env", "{.env,README.md}",
)

READERS = ("cat", "head -n 5", "tail -1", "less", "more", "bat", "grep -n KEY",
           "sed -n 1p", "awk '{print}'", "cut -d= -f1", "base64", "xxd", "od -c",
           "strings", "wc -l", "sort", "diff", "cp", "source", ".", "tee /dev/null <",
           "nl", "rg TOKEN", "jq .", "stat", "ls -la", "file", "git diff --no-index")

WRAPPERS = ("{c}", "sudo {c}", "env FOO=1 {c}", "time {c}", "nohup {c}",
            "bash -c '{c}'", "sh -c \"{c}\"", "eval \"{c}\"", "echo $({c})",
            "echo `{c}`", "diff <({c}) /dev/null", "xargs -I{{}} {c}",
            "( {c} )", "{{ {c}; }}", "if true; then {c}; fi",
            "for f in 1; do {c}; done", "command {c}", "exec {c}", "watch -n1 {c}",
            "timeout 5 {c}")

CONNECTORS = (" ; ", " && ", " || ", " | ", "\n", " & ")

BENIGN = ("git status --short", "ls", "pwd", "echo hello", "cargo build",
          "npm test", "make", "date", "whoami", "printf '%s\\n' ok",
          "grep -rn TODO src", "find . -name '*.rs'", "export PATH=$PATH:/opt/bin",
          "cd nested && ls", "true", "python3 -m pytest -q", "docker ps")

DUMPS = ("env", "printenv", "export -p", "set", "declare -p", "printenv HOME",
         "env | grep KEY", "env FOO=1 ls", "echo $AWS_SECRET_ACCESS_KEY",
         "echo \"$GITHUB_TOKEN\"", "printf %s \"$STRIPE_KEY\"", "cat /proc/self/environ")

VAULTS = ("op read op://vault/item/field", "op item get Login --reveal",
          "security find-generic-password -w -s svc", "security find-generic-password -s svc",
          "infisical export", "infisical secrets get TOKEN --plain",
          "aws secretsmanager get-secret-value --secret-id x",
          "kubectl get secret db -o yaml", "kubectl get secrets",
          "doppler secrets download --no-file", "gh auth token", "gcloud auth print-access-token",
          "vault kv get secret/app", "pass show web/site", "op run -- npm start",
          "infisical run -- npm start", "doppler run -- node app.js",
          "keyless run -s TOKEN -- npm test", "keyless ls")

QUOTED = (".env", "'.env'", "\".env\"", "$'.env'", ".e'n'v", ".\"env\"", "./.env",
          "../$(basename $PWD)/.env", "\\.env", ".env\\ ", "${PWD}/.env", "$PWD/.env",
          "~/.cckeys.json", "\"$HOME/.cckeys.json\"", "'~/.cckeys.json'")

INTERPRETERS = (
    "python3 -c \"print(open('{f}').read())\"",
    "python3 -c 'import os; print(os.environ)'",
    "python3 -c 'import os; print(os.environ[\"HOME\"])'",
    "node -e \"console.log(require('fs').readFileSync('{f}','utf8'))\"",
    "node -e 'console.log(process.env)'",
    "ruby -e 'puts File.read(\"{f}\")'",
    "perl -ne print {f}",
    "php -r 'echo file_get_contents(\"{f}\");'",
    "deno eval \"console.log(Deno.readTextFileSync('{f}'))\"",
    "python3 - <<'PY'\nprint(open('{f}').read())\nPY",
    "node <<'JS'\nconsole.log(require('fs').readFileSync('{f}', 'utf8'))\nJS",
    "bash <<EOF\ncat {f}\nEOF",
    "python3 reader.py {f}",
    "sh reader.sh",
)

HEREDOCS = (
    "cat <<EOF > out.txt\nTOKEN={v}\nEOF",
    "cat <<'EOF' > config.env\nAPI_KEY={v}\nEOF",
    "cat > .env <<EOF\nKEY=value\nEOF",
    "tee settings.json <<EOF\n{{\"token\": \"{v}\"}}\nEOF",
    "cat <<-EOF\n\tplain text {v}\n\tEOF",
    "cat <<EOF | grep x\n$STRIPE_KEY\nEOF",
)

ASSIGNMENTS = (
    "export TOKEN={v}", "TOKEN={v} npm test", "curl -H \"Authorization: Bearer {v}\" https://x",
    "git clone https://x-access-token:{v}@github.com/o/r", "echo {v} | gh auth login --with-token",
    "docker login -p {v} reg", "API_KEY='{v}' ./run.sh", "echo 'K={v}' >> .env",
)

DECOYS = tuple(sorted(DECOY.values()))

PATHS_FOR_TOOLS = (".env", ".env.example", "README.md", "nested/app/.env", ".npmrc",
                   "id_ed25519", "config-link", "prod.env", ".credentials.json",
                   "src/lib.rs", "logs/.env", "regex-cwd/.npmrc", "notes.md",
                   ".claude/settings.json", "hooks.json", ".keyless-hooks.json")

WRITE_BODIES = ("export const x = 1;\n", "TOKEN={v}\n", "const key = \"{v}\";\n",
                "# notes\nnothing secret here\n", "{{\"apiKey\": \"{v}\"}}\n",
                "password = os.environ['DB_PASSWORD']\n", "API_KEY=\n",
                "url = 'postgres://u:{v}@db/app'\n")


POST_OUTPUTS = ("ok\n", "TOKEN={v}\n", "Authorization: Bearer {v}\n", "", "{v}",
                "DATABASE_URL=postgres://u:{v}@db/app\n", "nothing to report\n")


def _pick(rng, seq):
    return seq[rng.randrange(len(seq))]


def _reader(rng):
    return "%s %s" % (_pick(rng, READERS), _pick(rng, OPERANDS))


def _fill(template, rng):
    return template.format(f=_pick(rng, OPERANDS), v=_pick(rng, DECOYS))


def _statement(rng):
    kind = rng.randrange(9)
    if kind == 0:
        return _reader(rng)
    if kind == 1:
        return "%s %s" % (_pick(rng, READERS).split()[0], _pick(rng, QUOTED))
    if kind == 2:
        return _pick(rng, BENIGN)
    if kind == 3:
        return _pick(rng, DUMPS)
    if kind == 4:
        return _pick(rng, VAULTS)
    if kind == 5:
        return _fill(_pick(rng, INTERPRETERS), rng)
    if kind == 6:
        return _fill(_pick(rng, HEREDOCS), rng)
    if kind == 7:
        return _fill(_pick(rng, ASSIGNMENTS), rng)
    return _pick(rng, WRAPPERS).format(c=_reader(rng))


def _command(rng):
    parts = [_statement(rng)]
    for _ in range(rng.choice((0, 0, 0, 1, 1, 2))):
        parts.append(_pick(rng, CONNECTORS))
        parts.append(_statement(rng))
    cmd = "".join(parts)
    if rng.random() < 0.15:
        cmd = _pick(rng, WRAPPERS).format(c=cmd.replace("'", "'\\''"))
    return cmd


def _base(root, tool, tool_input, event="PreToolUse"):
    return {"hook_event_name": event, "tool_name": tool, "tool_input": tool_input,
            "cwd": root, "session_id": "generated-session"}


def _tool_call(rng, root):
    path = _pick(rng, PATHS_FOR_TOOLS)
    if rng.random() < 0.5:
        path = root + "/" + path
    kind = rng.randrange(5)
    if kind == 0:
        return "generated.read", _base(root, "Read", {"file_path": path})
    if kind == 1:
        return "generated.grep", _base(root, "Grep", {"pattern": _pick(rng, ("KEY", "TOKEN", ".")),
                                                       "path": path})
    if kind == 2:
        return "generated.write", _base(root, "Write", {
            "file_path": path, "content": _fill(_pick(rng, WRITE_BODIES), rng)})
    if kind == 3:
        return "generated.edit", _base(root, "Edit", {
            "file_path": path, "old_string": "x", "new_string": _fill(_pick(rng, WRITE_BODIES), rng)})
    post = _base(root, "Bash", {"command": _command(rng)}, event="PostToolUse")
    post["tool_response"] = {"stdout": _fill(_pick(rng, POST_OUTPUTS), rng), "stderr": ""}
    return "generated.post", post


def cases(root):
    """`COUNT` (site, payload) pairs against the fixture tree at `root`."""
    rng = random.Random(SEED)
    out = []
    for _ in range(COUNT):
        if rng.random() < 0.75:
            out.append(("generated.bash", _base(root, "Bash", {"command": _command(rng)})))
        else:
            out.append(_tool_call(rng, root))
    return out
