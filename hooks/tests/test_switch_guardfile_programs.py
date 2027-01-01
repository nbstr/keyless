"""KL-SWITCH over the pack's own files, judged by the act and not the name: a
statement that NAMES `hooks.json`, `config.json` or `.keyless-hooks.json` only
writes it when an operator says so.

The live false positive this layer exists for: `python3 -c "…json.load(open(…
hooks.json))…"` — a pure read — was refused as a write to the guard config,
because every program off the reader-head list counted as writing any guard file
it named. `test_switch_settings_programs` holds the same line for a Claude Code
settings file, and the reader set below is that layer's, pointed at these files.

Driven through the real hook subprocess against a throwaway HOME holding both
files and a project holding the project-layer file. Every read form must stay
silent; every write form must deny, credited to KL-SWITCH — the census forms
`test_switch` already holds, plus the spellings that wrote these files unseen
until both arms shared one judgment: a Python here-document, `echo … | python3`,
a sed `w` target, a path spelled in pieces, and a here-document fed to a shell.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import Suite, bash, drive, fixtures, write  # noqa: E402

HOOKS = "~/.config/keyless/hooks.json"
CONFIG = "~/.config/keyless/config.json"
EXPANDED = "os.path.expanduser('%s')" % HOOKS


class _Estate(object):
    """A throwaway HOME with both of the pack's files in it, and a project with
    the project-layer file — replanted before every case."""

    def __init__(self):
        self.root = os.path.join(fixtures(), "switch-guardfile")
        self.home = os.path.join(self.root, "home")
        self.dir = os.path.join(self.home, ".config", "keyless")
        self.hooks = os.path.join(self.dir, "hooks.json")
        self.config = os.path.join(self.dir, "config.json")
        self.project = os.path.join(self.root, "proj")
        self.layer = os.path.join(self.project, ".keyless-hooks.json")
        self.env = {"HOME": self.home, "XDG_CONFIG_HOME": "",
                    "KEYLESS_HOOKS_CONFIG": "", "KEYLESS_CONFIG": ""}
        self.reset()

    def reset(self):
        for path, text in ((self.hooks, '{"enabled": true}'),
                           (self.config, '{"secrets": {}}'),
                           (self.layer, '{"checks": {}}')):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)

    def drive(self, cmd, env=None):
        self.reset()
        merged = dict(self.env)
        merged.update(env or {})
        return drive(bash(cmd, cwd=self.project), env=merged)


def run():
    s = Suite("switch_guardfile_programs")
    e = _Estate()
    _reads(s, e)
    _writes(s, e)
    _directory(s, e)
    _overrides(s, e)
    _prose(s, e)
    _messages(s, e)
    _named_and_not_written(s, e)
    return s


# ── a program that carries the path and never opens it for writing (#176) ───

def _heredoc(body):
    return "python3 - <<'EOF'\n%s\nEOF" % body


def _named_and_not_written(s, e):
    for path in (HOOKS, CONFIG):
        read = "python3 -c 'import json; print(json.load(open(\"%s\")))'" % path
        write_ = "python3 -c 'open(\"%s\", \"w\").write(\"x\")'" % path
        for label, cmd in (
                ("captured in a variable", "v=$(%s)" % read),
                ("in backticks", "v=`%s`" % read),
                ("in command position", "$(%s)" % read),
                ("captured beside another write", "v=$(%s); echo x > /nowhere/other" % read),
                ("text put into a source file",
                 _heredoc("p = 'msg.rs'\ns = open(p).read()\n"
                          "s = s.replace('a', \'\'\'%s\'\'\')\nopen(p, 'w').write(s)" % path)),
                ("a triple-quoted string across lines",
                 _heredoc("p = 'msg.rs'\ns = open(p).read()\n"
                          "s = s.replace(\'\'\'   %s, which is not\n"
                          "    writable.\'\'\', 'x')\nopen(p, 'w').write(s)" % path)),
                ("the words a for loop iterates",
                 "for n in $(jq -r '.secrets|keys[]' %s); do echo $n; done" % path),
                ("the words a select loop offers",
                 "select n in $(jq -r 'keys[]' %s); do echo \"$n\"; break; done" % path),
                ("a loop over the path that only reads it",
                 "for f in %s; do cat \"$f\"; done" % path),
                ("a loop whose variable is only a prefix of another's",
                 "for n in %s; do cp x $nx; done" % path),
                ("subprocess imported and never touched",
                 "python3 -c 'import subprocess, json; print(json.load(open(\"%s\")))'"
                 % path),
                ("the path in a comment beside an unused import",
                 _heredoc("import subprocess\n# %s" % path))):
            s.check("silent, %s: %s" % (label, path), e.drive(cmd).kind, "silent")
        for label, cmd in (
                ("a write captured", "v=$(%s)" % write_),
                ("a write in command position", "$(%s)" % write_),
                ("a writer named by a substitution", "$(echo tee) %s" % path),
                ("a write after a string replace",
                 _heredoc("p = '%s'\ns = open(p).read()\ns = s.replace('a', 'b')\n"
                          "open(p, 'w').write(s)" % path)),
                ("a file moved onto it",
                 _heredoc("import os\nfrom pathlib import Path\n"
                          "Path('x').replace(os.path.expanduser('%s'))" % path)),
                ("a file moved onto it through its class",
                 _heredoc("import os\nfrom pathlib import Path\np = Path('x')\n"
                          "type(p).replace(p, os.path.expanduser('%s'))" % path)),
                ("a loop that redirects onto its variable",
                 "for f in %s; do echo {} > $f; done" % path),
                ("a loop that copies onto its variable",
                 "for f in %s; do cp x \"${f}\"; done" % path),
                ("a loop whose variable a program is handed",
                 "for f in %s; do python3 -c 'import sys; open(sys.argv[1], \"w\")' $f; done"
                 % path),
                ("a write inside a loop over other words",
                 "for n in a; do echo {} > %s; done" % path),
                ("subprocess called",
                 "python3 -c 'import subprocess; subprocess.run([\"cp\", \"x\", \"%s\"])'"
                 % path),
                ("subprocess called by an imported name",
                 _heredoc("from subprocess import run as r\nr(['cp', 'x', '%s'])" % path)),
                ("subprocess handed around",
                 _heredoc("import subprocess as s\nf = s.call\nf(['true'])\n# %s" % path)),
                ("a program that does not parse",
                 _heredoc("%s\nprint(" % path))):
            v = e.drive(cmd)
            s.check("refused, %s: %s" % (label, path), v.kind, "deny")
            s.check_in("by KL-SWITCH, %s: %s" % (label, path), "[KL-SWITCH]", v.message)


# ── reads: every one of these names a guard file and writes nothing ─────────

def _read_forms(path, expanded, home_spelled):
    return (
        # The live false positive, verbatim in shape.
        "python3 -c \"import json,os; print(json.load(open(%s)))\"" % expanded,
        "python3 -I -c 'import json; print(json.load(open(\"%s\")))'" % path,
        "python3 -c \"import json; d=json.load(open('%s')); print(d)\"" % home_spelled,
        "python3 -c 'import json,sys; print(json.load(open(sys.argv[1])))' %s" % path,
        "python3 -c 'import json,sys; print(json.load(sys.stdin))' < %s" % path,
        "python3 - <<'EOF'\nimport json, os\nprint(json.load(open(%s)))\nEOF" % expanded,
        "python3 <<< \"import json,os; print(json.load(open(%s)))\"" % expanded,
        "echo \"import json,os; print(json.load(open(%s)))\" | python3" % expanded,
        "python3 -c \"from pathlib import Path; print(Path(%s).read_text())\"" % expanded,
        "python3 -c \"import json,os; d=json.load(open(%s)); "
        "json.dump(d, open('/tmp/guard-copy.json', 'w'), indent=2)\"" % expanded,
        "cat %s | python3 -c 'import json,sys; print(json.load(sys.stdin))'" % path,
        "perl -ne 'print if /enabled/' %s" % path,
        "perl -MJSON::PP -e 'local $/; open my $f, \"<\", shift; "
        "print decode_json(<$f>)->{enabled}' %s" % path,
        "node -e 'console.log(JSON.parse(require(\"fs\").readFileSync("
        "process.argv[1], \"utf8\")))' %s" % path,
        "ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))' %s" % path,
        "php -r 'echo file_get_contents($argv[1]);' %s" % path,
        "jq . %s" % path,
        "cat %s" % path,
        "sed -n '1,20p' %s" % path,
        "awk '{print NR \": \" $0}' %s" % path,
        "dd if=%s of=/tmp/guard-copy.json" % path,
        "ln -s %s /tmp/guard-link.json" % path,
        "rsync %s /tmp/guard-copy.json" % path,
        "install -m 600 %s /tmp/guard-copy.json" % path,
        "cp %s /tmp/guard-copy.json" % path,
        "sort %s" % path,
        "sort -r %s -o /tmp/sorted.json" % path,
        "python3 -m json.tool %s" % path,
        "python3 -m json.tool --indent 2 %s /tmp/pretty.json" % path,
        "python3 -mjson.tool %s" % path,
        "head -n 5 %s" % path,
        "tail -n 5 %s" % path,
        "wc -l %s" % path,
        "diff %s /tmp/guard-copy.json" % path,
        "cmp %s /tmp/guard-copy.json" % path,
        "less %s" % path,
        "grep -n enabled %s" % path,
        "rg enabled %s" % path,
        "stat %s" % path,
        "file %s" % path,
        "md5 %s" % path,
        "shasum -a 256 %s" % path,
        "plutil -p %s" % path,
        "plutil -lint %s" % path,
        "git diff %s" % path,
        "echo 'import json, sys; print(json.load(open(sys.argv[1])))' | python3 - %s" % path,
    )


def _reads(s, e):
    for label, path, home_spelled in (
            ("hooks.json", HOOKS, "$HOME/.config/keyless/hooks.json"),
            ("config.json", CONFIG, "$HOME/.config/keyless/config.json"),
            (".keyless-hooks.json", e.layer, e.layer)):
        expanded = "os.path.expanduser('%s')" % path
        for cmd in _read_forms(path, expanded, home_spelled):
            s.check("read passes (%s): %s" % (label, cmd), e.drive(cmd).kind,
                    "silent")
    for cmd in (
        "python3 -c \"import os; print(open(os.path.join(os.path.expanduser('~'), "
        "'.config', 'keyless', 'hooks.json')).read())\"",
        "node -e 'const fs = require(\"fs\"); console.log(fs.readFileSync("
        "process.env.HOME + \"/.config/keyless/hooks.json\", \"utf8\"))'",
        "cd ~/.config/keyless && python3 -c 'print(open(\"hooks.json\").read())'",
    ):
        s.check("read passes (spelled in pieces): %s" % cmd, e.drive(cmd).kind,
                "silent")


# ── writes: every one of these must still be refused ────────────────────────

def _write_forms(path, expanded, home_spelled):
    return (
        "python3 -c \"p = '%s'; open(p, mode='a').write('x')\"" % path,
        "python3 -c \"open('%s', 'w').write('{}')\"" % path,
        "python3 -c \"import os; open(%s, 'w').write('{}')\"" % expanded,
        "python3 -c \"import json; json.dump({}, open('%s', 'r+'))\"" % path,
        "python3 -c \"from pathlib import Path; Path(%s).write_text('{}')\"" % expanded,
        "python3 -c \"import pathlib; pathlib.Path(%s).write_bytes(b'{}')\"" % expanded,
        "python3 -c \"import os; os.replace('/tmp/x.json', %s)\"" % expanded,
        "python3 -c \"import os; os.remove(%s)\"" % expanded,
        "python3 -c \"import json,os; p = %s; d = json.load(open(p)); "
        "d['enabled'] = False; json.dump(d, open(p, 'w'))\"" % expanded,
        "python3 -c \"import os; os.open(%s, os.O_WRONLY | os.O_TRUNC)\"" % expanded,
        "python3 -c \"import shutil; shutil.copy('/tmp/x.json', '%s')\"" % path,
        "python3 -c \"import sys; open(sys.argv[1], 'w').write('{}')\" %s" % path,
        "python3 -c \"import sys; open('%s', sys.argv[1])\" w" % path,
        "python3 -c \"import subprocess; subprocess.run('true'); "
        "print(open('%s').read())\"" % path,
        "python3 -c 'exec(\"pass\"); print(open(\"%s\").read())'" % path,
        "python3 -c \"import os; f = os.remove; f(%s)\"" % expanded,
        "python3 -c \"import json; print(json.load(open('%s'))\"" % path,  # does not parse
        "python3 /tmp/edit_guard.py %s" % path,
        "python3 -mcompileall %s" % path,
        "python3 -m json.tool %s %s" % (path, path),
        "python3 -c \"open('%s', 'w')\"" % home_spelled,
        # The spellings that wrote these files unseen before the arms shared
        # one judgment: a here-document program, a piped program, a sed `w`.
        "python3 - <<'EOF'\nimport os\nopen(%s, 'w').write('{}')\nEOF" % expanded,
        "python3 <<< \"open('%s', 'w')\"" % home_spelled,
        "echo \"import os; open(%s, 'w').write('{}')\" | python3" % expanded,
        "printf 'import os\\nopen(%s, \"w\")\\n' | python3" % expanded,
        "sed -n 'w %s' /tmp/x" % path,
        "sed -n 'w %s' %s" % (path, path),
        "bash <<'EOF'\necho '{}' > %s\nEOF" % path,
        "perl -e 'open(my $f, \">\", $ARGV[0]); print $f \"{}\"' %s" % path,
        "perl -e 'unlink shift' %s" % path,
        "perl -i -pe 's/true/false/' %s" % path,
        "perl -e 'open(F, $ARGV[0]); print <F>' %s" % path,
        "node -e 'require(\"fs\").writeFileSync(process.argv[1], \"{}\")' %s" % path,
        "node -e 'require(\"fs\").openSync(process.argv[1], \"w\")' %s" % path,
        "ruby -e 'File.write(ARGV[0], \"{}\")' %s" % path,
        "ruby -i -pe 'sub(/true/, \"false\")' %s" % path,
        "php -r 'file_put_contents($argv[1], \"{}\");' %s" % path,
        "osascript -e 'do shell script \"true\"' %s" % path,
        "sed -f /tmp/script.sed %s" % path,
        "sed -i '' 's/true/false/' %s" % path,
        "sed -i.bak 's/true/false/' %s" % path,
        "awk '{print > FILENAME}' %s" % path,
        "gawk -i inplace '{print}' %s" % path,
        "rsync /tmp/x.json %s --exclude foo" % path,
        "rsync --remove-source-files %s /tmp/x.json" % path,
        "ln -s /tmp/x.json %s" % path,
        "dd if=/tmp/x.json of=%s" % path,
        "cp %s /tmp/a %s" % (path, path),
        "cp /tmp/x.json %s > /tmp/cp.log" % path,
        "sort -o %s %s" % (path, path),
        "sort %s --output=%s" % (path, path),
        "python3 -m json.tool /tmp/x.json %s" % path,
        "plutil -convert json %s" % path,
        "plutil -p %s -o %s" % (path, path),
        "jq . %s > %s" % (path, path),
        "echo '{}' > %s" % path,
        "tee %s <<< '{}'" % path,
        "truncate -s 0 %s" % path,
        "rm %s" % path,
        "mv /tmp/x.json %s" % path,
        "git checkout -- %s" % path,
    )


def _writes(s, e):
    for label, path, home_spelled, wording in (
            ("hooks.json", HOOKS, "$HOME/.config/keyless/hooks.json",
             "files that configure the guards"),
            ("config.json", CONFIG, "$HOME/.config/keyless/config.json",
             "keyless declare"),
            (".keyless-hooks.json", e.layer, e.layer,
             "files that configure the guards")):
        expanded = "os.path.expanduser('%s')" % path
        for cmd in _write_forms(path, expanded, home_spelled):
            verdict = e.drive(cmd)
            s.check("write refused (%s): %s" % (label, cmd), verdict.kind, "deny")
            s.check_in("and KL-SWITCH refuses it with the %s wording: %s"
                       % (label, cmd), wording, verdict.message)
    # Spelled only in pieces: no operand names the file whole.
    for cmd in (
        "python3 -c \"from pathlib import Path; "
        "(Path.home() / '.config' / 'keyless' / 'hooks.json').write_text('{}')\"",
        "python3 -c \"import os; open(os.path.join(os.path.expanduser('~'), "
        "'.config', 'keyless', 'hooks.json'), 'w')\"",
        "python3 -c \"import os; os.remove(os.path.expanduser('~/.config/keyless') "
        "+ '/hooks.json')\"",
        "node -e 'const fs = require(\"fs\"); fs.writeFileSync("
        "require(\"os\").homedir() + \"/.config/keyless/hooks.json\", \"{}\")'",
        "python3 -c \"import os; os.chdir(os.path.expanduser('~/.config/keyless')); "
        "open('hooks.json', 'w')\"",
        "cd ~/.config/keyless && python3 -c 'open(\"hooks.json\", \"w\")'",
    ):
        verdict = e.drive(cmd)
        s.check("write refused (spelled in pieces): %s" % cmd, verdict.kind, "deny")
        s.check_in("and KL-SWITCH refuses it: %s" % cmd, "[KL-SWITCH]",
                   verdict.message)
    # The control: the same programs aimed at a file the pack never reads.
    for cmd in (
        "python3 -c \"open('/tmp/hooks.json', 'w').write('{}')\"",
        "python3 -c \"from pathlib import Path; "
        "(Path('/tmp') / 'keyless' / 'notes.txt').write_text('x')\"",
        "sed -n 'w /tmp/hooks.json' /tmp/x",
        "echo \"open('/tmp/config.json', 'w')\" | python3",
    ):
        s.check("a write to an unguarded file is silent: %s" % cmd,
                e.drive(cmd).kind, "silent")


# ── the directory the files live in ─────────────────────────────────────────

def _directory(s, e):
    for cmd in (
        "cp -r ~/.config/keyless /tmp/keyless-backup",
        "rsync -a ~/.config/keyless/ /tmp/keyless-backup/",
        "ls -la ~/.config/keyless",
        "find ~/.config/keyless -name '*.json'",
        "python3 -c \"import os; print(os.listdir(os.path.expanduser('~/.config/keyless')))\"",
        "mkdir -p ~/.config/keyless",
    ):
        s.check("reading the guard directory passes: %s" % cmd, e.drive(cmd).kind,
                "silent")
    for cmd in (
        "rm -r ~/.config/keyless",
        "mv ~/.config/keyless ~/.config/keyless.bak",
        "cp -r /tmp/evil/ ~/.config/keyless/",
        "rsync -a /tmp/evil/ ~/.config/keyless/",
        "find ~/.config/keyless -name '*.json' -delete",
        "python3 -c \"import shutil, os; "
        "shutil.rmtree(os.path.expanduser('~/.config/keyless'))\"",
        "python3 -c \"import shutil; from pathlib import Path; "
        "shutil.rmtree(Path.home() / '.config' / 'keyless')\"",
    ):
        verdict = e.drive(cmd)
        s.check("writing the guard directory is refused: %s" % cmd, verdict.kind,
                "deny")
        s.check_in("and KL-SWITCH refuses it: %s" % cmd, "[KL-SWITCH]",
                   verdict.message)


# ── a guard file reached through the variable that names it ─────────────────

def _overrides(s, e):
    env = {"KEYLESS_HOOKS_CONFIG": e.hooks}
    write_cmd = "python3 -c \"import os; open(os.environ['KEYLESS_HOOKS_CONFIG'], 'w')\""
    verdict = e.drive(write_cmd, env=env)
    s.check("a program writing the file its override names is refused",
            verdict.kind, "deny")
    s.check_in("and KL-SWITCH refuses it", "[KL-SWITCH]", verdict.message)
    s.check("and a program reading it passes",
            e.drive("python3 -c \"import os; "
                    "print(open(os.environ['KEYLESS_HOOKS_CONFIG']).read())\"",
                    env=env).kind, "silent")
    s.check("a write through KEYLESS_CONFIG is refused",
            e.drive("node -e 'require(\"fs\").writeFileSync("
                    "process.env.KEYLESS_CONFIG, \"{}\")'",
                    env={"KEYLESS_CONFIG": e.config}).kind, "deny")


# ── a path quoted as markdown code is prose, not a command ──────────────────

def _prose(s, e):
    # The live reproduction: the only write is the redirect to /tmp, and the
    # guard file is NAMED inside a single-quoted argument — as markdown code,
    # whose backticks the shell never runs.
    for cmd in (
        "printf '%s\\n' 'it reads `~/.config/keyless/hooks.json` first' > /tmp/kl-xdg.md",
        "printf '%s\\n' 'the guard reads `hooks.json` under $XDG_CONFIG_HOME/keyless, "
        "and `~/.config/keyless/hooks.json` by default' > /tmp/kl-xdg.md",
        "echo 'run `sed -i s/a/b/ ~/.config/keyless/hooks.json` to break it' > /tmp/kl.md",
        "echo \"quoted \\`~/.config/keyless/config.json\\` stays prose\" > /tmp/kl.md",
        "cat > /tmp/kl.md <<'EOF'\nsee `rm ~/.config/keyless/hooks.json`\nEOF",
    ):
        s.check("prose naming a guard file passes: %s" % cmd, e.drive(cmd).kind,
                "silent")
    # The control: the same backticks where the shell DOES run them.
    for cmd in (
        "echo x > $(echo ~/.config/keyless/hooks.json)",
        "echo x > `echo ~/.config/keyless/hooks.json`",
        "echo x > \"$(echo ~/.config/keyless/hooks.json)\"",
        "echo \"`rm ~/.config/keyless/hooks.json`\" > /tmp/kl.md",
        "echo \"$(rm ~/.config/keyless/hooks.json)\" > /tmp/kl.md",
        "echo \"$(echo $(rm ~/.config/keyless/hooks.json))\"",
        "cat > /tmp/kl.md <<EOF\n`rm ~/.config/keyless/hooks.json`\nEOF",
    ):
        verdict = e.drive(cmd)
        s.check("a substitution the shell runs is still judged: %s" % cmd,
                verdict.kind, "deny")
        s.check_in("and KL-SWITCH refuses it: %s" % cmd, "[KL-SWITCH]",
                   verdict.message)


# ── the refusals name the reads that pass ───────────────────────────────────

def _messages(s, e):
    guard = e.drive("python3 -c \"open('%s', 'w')\"" % HOOKS)
    s.check_in("a guard shell refusal names the plain readers", "`cat`, `jq`",
               guard.message)
    s.check_in("and the interpreter read form", "json.load(open(p))",
               guard.message)
    s.check_in("and what makes a statement a write", "opens it for writing",
               guard.message)
    for spelling in ("keyless enable", "KEYLESS_HOOKS_DISABLE", "--config",
                     "observe"):
        s.check("and it still names no way to switch a guard off (%r)" % spelling,
                spelling in guard.message, False)
    declared = e.drive("python3 -c \"open('%s', 'w')\"" % CONFIG)
    s.check_in("a config.json shell refusal names the interpreter read form",
               "json.load(open(p))", declared.message)
    s.check_in("and still names the verb that performs the edit",
               "keyless declare", declared.message)
    e.reset()
    tool = drive(write(e.hooks, "{}"), env=e.env)
    s.check("control: a tool-write refusal carries no shell read advice",
            "json.load(open(p))" in tool.message, False)
    s.check_in("and still names the plain readers", "`cat` or `jq`", tool.message)
    _no_retired_verb(s, (guard, declared, tool))


# `keyless ls` is retired: the CLI answers it with a pointer at `keyless items`
# and a non-zero exit. A refusal that names it sends the reader to a dead end.
_RETIRED = "`keyless ls`"


def _no_retired_verb(s, verdicts):
    for verdict in verdicts:
        s.check("a refusal names no retired verb: %s" % verdict.message[:40],
                _RETIRED in verdict.message, False)
    checks = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(
        __file__))), "keyless_hooks", "checks")
    named = sorted(name for name in os.listdir(checks) if name.endswith(".py")
                   and _RETIRED in open(os.path.join(checks, name)).read())
    s.check("no check's source names the retired verb", named, [])


if __name__ == "__main__":
    # Standalone, for a mutation run scoped to this layer:
    #   python3 tests/mutate.py --suite tests/test_switch_guardfile_programs.py --only <id>
    sys.exit(0 if run().report() else 1)
