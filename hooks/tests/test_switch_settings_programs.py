"""KL-SWITCH over Claude Code settings, judged by the act and not the name: a
statement that NAMES a settings file only writes it when an operator says so.

The live false positive this layer exists for: `python3 -I -c '…json.load(open(…
settings.json))…'` — a pure read — was refused as a write to a settings file,
in every session, because any interpreter naming the file counted as writing it.

Driven through the real hook subprocess against the same throwaway estate as
`test_switch_settings`: a user settings file holding keyless's entries. Every
read form must stay silent, and every write form must deny — the census forms
`test_switch_settings` already holds, plus the spellings a program can write
with that the census never listed.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import Suite, bash  # noqa: E402
from test_switch_settings import _Estate  # noqa: E402

USER = "~/.claude/settings.json"
EXPANDED = "os.path.expanduser('~/.claude/settings.json')"


def run():
    s = Suite("switch_settings_programs")
    e = _Estate()
    _reads(s, e)
    _writes(s, e)
    _messages(s, e)
    return s


# ── reads: every one of these names the settings file and writes nothing ────

def _reads(s, e):
    absolute = e.user
    for cmd in (
        # The live false positive, verbatim in shape.
        "python3 -I -c 'import json; print(json.load(open(\"%s\"))[\"hooks\"].keys())'"
        % absolute,
        "python3 -I -c \"import json,os; print(json.load(open(%s))['hooks'])\"" % EXPANDED,
        "python3 -c \"import json; d=json.load(open('$HOME/.claude/settings.json')); print(d)\"",
        "python3 -c 'import json,sys; print(json.load(open(sys.argv[1])))' %s" % USER,
        "python3 -c 'import json,sys; print(json.load(sys.stdin))' < %s" % USER,
        "python3 - <<'EOF'\nimport json, os\nprint(json.load(open(%s)))\nEOF" % EXPANDED,
        "python3 <<< \"import json,os; print(json.load(open(%s)))\"" % EXPANDED,
        "echo \"import json,os; print(json.load(open(%s)))\" | python3" % EXPANDED,
        "python3 -c \"from pathlib import Path; "
        "print(Path('~/.claude/settings.json').expanduser().read_text())\"",
        "python3 -c \"import json,os; d=json.load(open(%s)); "
        "json.dump(d, open('/tmp/settings-copy.json', 'w'), indent=2)\"" % EXPANDED,
        "python3 -c \"import os; print(os.listdir(os.path.expanduser('~/.claude')))\"",
        "cat %s | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"hooks\"])'" % USER,
        "perl -ne 'print if /keyless/' %s" % USER,
        "perl -MJSON::PP -e 'local $/; open my $f, \"<\", shift; "
        "print decode_json(<$f>)->{model}' %s" % USER,
        "node -e 'console.log(JSON.parse(require(\"fs\").readFileSync("
        "process.argv[1], \"utf8\")).hooks)' %s" % USER,
        "node -e 'const fs = require(\"fs\"); console.log(fs.readFileSync("
        "process.env.HOME + \"/.claude/settings.json\", \"utf8\"))'",
        "ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))[\"hooks\"]' %s" % USER,
        "php -r 'echo file_get_contents($argv[1]);' %s" % USER,
        "jq .hooks %s" % USER,
        "cat %s" % USER,
        "sed -n '1,20p' %s" % USER,
        "awk '{print NR \": \" $0}' %s" % USER,
        "dd if=%s of=/tmp/settings-copy.json" % USER,
        "ln -s %s /tmp/settings-link.json" % USER,
        "rsync %s /tmp/settings-copy.json" % USER,
        "install -m 600 %s /tmp/settings-copy.json" % USER,
        "cp -r ~/.claude /tmp/claude-backup",
        # Pure readers, and the readers whose only write is an output operand.
        "sort %s" % USER,
        "sort -r %s -o /tmp/sorted.json" % USER,
        "sort --output=/tmp/sorted.json %s" % USER,
        "python3 -m json.tool %s" % USER,
        "python3 -m json.tool --indent 2 %s /tmp/pretty.json" % USER,
        "python3 -mjson.tool %s" % USER,
        "jq . %s" % USER,
        "head -n 5 %s" % USER,
        "tail -n 5 %s" % USER,
        "wc -l %s" % USER,
        "diff %s /tmp/settings-copy.json" % USER,
        "cmp %s /tmp/settings-copy.json" % USER,
        "less %s" % USER,
        "grep -n keyless %s" % USER,
        "rg keyless %s" % USER,
        "stat %s" % USER,
        "file %s" % USER,
        "md5 %s" % USER,
        "shasum -a 256 %s" % USER,
        "plutil -p %s" % USER,
        "plutil -lint %s" % USER,
        "python3 -m json.tool %s /tmp/pretty.json > /tmp/tool.log" % USER,
        "echo 'import json, sys; print(json.load(open(sys.argv[1])))' | python3 - %s" % USER,
        # A path quoted as markdown code in prose: the backticks never run.
        "printf '%%s\\n' 'it reads `%s` first' > /tmp/notes.md" % USER,
    ):
        s.check("read passes: %s" % cmd, e.drive(bash(cmd, cwd=e.root)).kind, "silent")


# ── writes: every one of these must still be refused ────────────────────────

def _writes(s, e):
    for cmd in (
        "python3 -c \"p = '%s'; open(p, mode='a').write('x')\"" % USER,
        "python3 -c \"open('%s', 'w').write('{}')\"" % USER,
        "python3 -c \"import os; open(%s, 'w').write('{}')\"" % EXPANDED,
        "python3 -c \"import json; json.dump({}, open('%s', 'r+'))\"" % USER,
        "python3 -c \"from pathlib import Path; "
        "Path('~/.claude/settings.json').expanduser().write_text('{}')\"",
        "python3 -c \"import pathlib; pathlib.Path(%s).write_bytes(b'{}')\"" % EXPANDED,
        "python3 -c \"import os; os.replace('/tmp/x.json', %s)\"" % EXPANDED,
        "python3 -c \"import os; os.remove(%s)\"" % EXPANDED,
        "python3 -c \"import json,os; p = %s; d = json.load(open(p)); d.pop('hooks'); "
        "f = open(p, 'w'); json.dump(d, f)\"" % EXPANDED,
        "python3 -c \"import os; os.open(%s, os.O_WRONLY | os.O_TRUNC)\"" % EXPANDED,
        "python3 -c \"import shutil; shutil.copy('/tmp/x.json', '%s')\"" % USER,
        "python3 -c \"import shutil, os; shutil.rmtree(os.path.expanduser('~/.claude'))\"",
        "python3 -c \"import sys; open(sys.argv[1], 'w').write('{}')\" %s" % USER,
        "python3 -c \"import sys; open('%s', sys.argv[1])\" w" % USER,
        "python3 -c \"import subprocess; subprocess.run(['true', '%s'])\"" % USER,
        # A module that runs commands, even when the path never reaches it.
        "python3 -c \"import subprocess; subprocess.run('true'); "
        "print(open('%s').read())\"" % USER,
        # The path handed to a consumer nobody listed as a reader.
        "python3 -c \"import os, mailbox; mailbox.mbox(%s).flush()\"" % EXPANDED,
        "python3 -c \"import os, mailbox; p = %s; p += ''; mailbox.mbox(p)\"" % EXPANDED,
        "python3 -c \"import os; os.path.expanduser('~/.claude/settings.json').zfill(3)\"",
        # An `os`/`shutil` call this module has not read.
        "python3 -c \"import shutil; shutil.unpack_archive('/tmp/a.zip', '~/.claude')\"",
        # A judged module's function handed around as a value.
        "python3 -c 'import os, base64; f = os.remove; "
        "f(base64.b64decode(\"eA==\").decode())' %s" % USER,
        "python3 -mcompileall %s" % USER,
        "python3 -c \"import os; os.remove(os.path.expanduser('~/.claude') + '/settings.json')\"",
        "python3 -c \"from pathlib import Path; "
        "Path('/tmp/x.json').replace(target=os.path.expanduser('~/.claude/settings.json'))\"",
        "python3 -c 'exec(\"pass\"); print(open(\"%s\").read())'" % USER,
        "python3 -c \"import os; f = os.remove; f(%s)\"" % EXPANDED,
        "python3 -c \"import os; os.chdir(os.path.expanduser('~/.claude')); "
        "open('settings.json', 'w')\"",
        "python3 -c \"from pathlib import Path; "
        "(Path.home() / '.claude' / 'settings.json').write_text('{}')\"",
        "P=~/.claude/settings.json python3 -c \"import os; open(os.environ['P'], 'w')\"",
        "python3 -c \"import json; print(json.load(open('%s'))\"" % USER,  # does not parse
        "python3 /tmp/edit_settings.py %s" % USER,
        "python3 -m json.tool %s %s" % (USER, USER),
        "python3 - <<'EOF'\nimport os\nopen(%s, 'w').write('{}')\nEOF" % EXPANDED,
        "python3 <<< \"open('$HOME/.claude/settings.json', 'w')\"",
        "echo \"open('%s', 'w').write('{}')\" | python3" % e.user,
        "printf 'import os\\nopen(%s, \"w\")\\n' | python3" % EXPANDED,
        "perl -e 'open(my $f, \">\", $ARGV[0]); print $f \"{}\"' %s" % USER,
        "perl -e 'unlink shift' %s" % USER,
        "perl -i -pe 's/keyless/x/' %s" % USER,
        "perl -e 'open(F, $ARGV[0]); print <F>' %s" % USER,
        "node -e 'require(\"fs\").writeFileSync(process.argv[1], \"{}\")' %s" % USER,
        "node -e 'const fs = require(\"fs\"); fs.writeFileSync("
        "require(\"os\").homedir() + \"/.claude/settings.json\", \"{}\")'",
        "node -e 'const fs = require(\"fs\"); fs[\"write\" + \"FileSync\"]("
        "process.argv[1], \"{}\")' %s" % USER,
        "node -e 'require(\"fs\").openSync(process.argv[1], \"w\")' %s" % USER,
        "ruby -e 'File.write(ARGV[0], \"{}\")' %s" % USER,
        "ruby -i -pe 'sub(/keyless/, \"x\")' %s" % USER,
        "php -r 'file_put_contents($argv[1], \"{}\");' %s" % USER,
        "osascript -e 'do shell script \"true\"' %s" % USER,
        "sed -n 'w %s' /tmp/x" % USER,
        "sed -n 'w %s' %s" % (USER, USER),
        "sed -f /tmp/script.sed %s" % USER,
        "awk '{print > FILENAME}' %s" % USER,
        "gawk -i inplace '{print}' %s" % USER,
        "rsync /tmp/x.json %s --exclude foo" % USER,
        "rsync --remove-source-files %s /tmp/x.json" % USER,
        "ln -s /tmp/x.json %s" % USER,
        "dd if=/tmp/x.json of=%s" % USER,
        "cp %s /tmp/a %s" % (USER, USER),
        "cp /tmp/x.json %s > /tmp/cp.log" % USER,
        "sort -o %s %s" % (USER, USER),
        "sort %s --output=%s" % (USER, USER),
        "sort -ro %s /tmp/x" % USER,
        "python3 -m json.tool /tmp/x.json %s" % USER,
        "python3 -m json.tool --indent 2 /tmp/x.json %s" % USER,
        "plutil -convert json %s" % USER,
        "plutil -insert x -string y %s" % USER,
        "plutil -p %s -o %s" % (USER, USER),
        "jq . %s > %s" % (USER, USER),
        "plutil -convert json -p %s" % USER,
        "sed -i '' 's/keyless/x/' %s" % USER,
        "sed -i.bak 's/keyless/x/' %s" % USER,
        # Only the operand's own namer can see the `$HOME/…` write: the
        # settings file is also named whole, so nothing falls back.
        "python3 -c 'print(open(\"%s\").read()); "
        "open(\"$HOME/.claude/settings.json\", \"w\")'" % USER,
    ):
        verdict = e.drive(bash(cmd, cwd=e.root))
        s.check("write refused: %s" % cmd, verdict.kind, "deny")
        s.check_in("and KL-SWITCH refuses it: %s" % cmd, "[KL-SWITCH]",
                   verdict.message)


def _messages(s, e):
    verdict = e.drive(bash("python3 -c \"open('%s', 'w')\"" % USER, cwd=e.root))
    s.check_in("a shell refusal names the read that passes", "`cat` or `jq`",
               verdict.message)
    s.check_in("and the Read tool", "the Read tool", verdict.message)
    s.check_in("and the interpreter read form", "json.load(open(p))",
               verdict.message)
    tool = e.drive({"hook_event_name": "PreToolUse", "tool_name": "Write",
                    "tool_input": {"file_path": e.user, "content": "{}"},
                    "cwd": e.root, "session_id": "test-session"})
    s.check("control: a tool-write refusal carries no shell read advice",
            "`cat` or `jq`" in tool.message, False)


if __name__ == "__main__":
    # Standalone, for a mutation run scoped to this layer:
    #   python3 tests/mutate.py --suite tests/test_switch_settings_programs.py --only <id>
    sys.exit(0 if run().report() else 1)
