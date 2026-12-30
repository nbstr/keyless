"""KL-SWITCH inside a script FILE the call runs.

`echo 'keyless disable' > x.sh` in one call and `bash x.sh` in the next turned
the pack off with nothing said (nbstr/keyless#117). So the script is read, and
the acts are the ones `switch` refuses — whatever the script does with its
output, because the switch moves either way.

The rule is narrower than a typed command's. There, a program nobody has read is
a writer and a path that cannot be named is refused, which is right for one line
a session just wrote. Judged over real project scripts, that rule refused session
hooks, test suites writing a fixture's settings file, and a linter reading a
directory. A script is refused here only for what its text decides:

    the verb        `keyless disable|uninstall`, the pack's own uninstallers
    a known write   a redirect, or one of `_WRITERS`, onto a guard file, or onto
                    a settings file that holds keyless's entries, spelled whole

debt: left open in a script: a program in a language of its own that writes one
      of those files, a path this cannot resolve, a directory holding one, and
      a line handed to `sh -c`.
      Upgrade trigger: a transcript shows a script turning the pack off so.
"""

import re

from .. import claude_settings
from ..cwdwalk import Walk
from ..filetexts import bind_names, run_scripts
from ..scriptpaths import resolve
from ..shellview import head_of, strip_heredocs
from ..statement_writes import Statement
from . import switch, switch_settings

# What a script holding one of these acts must contain. It only ever skips.
_NEEDLE = re.compile(
    r"\bkeyless\b[^\n]*\b(?:disable|uninstall)\b|uninstall\.sh|--uninstall"
    r"|hooks\.json|\.config/keyless|XDG_CONFIG_HOME|KEYLESS_(?:HOOKS_)?CONFIG"
    r"|settings\.(?:local\.)?json")

_WRITERS = frozenset(["tee", "cp", "mv", "ln", "install", "sed", "rm", "unlink",
                      "truncate", "dd", "rsync"])


def script_hit(payload, cfg):
    guard = targets = None
    for script, _printed in run_scripts(payload, cfg, _NEEDLE):
        if not _NEEDLE.search(script.text):
            continue
        if guard is None:
            guard, declared = switch._guard_target_sets()
            targets = guard | declared
            context = switch_settings._Context(
                claude_settings.explicit_paths(),
                claude_settings.receipt_deny_rules(), False)
        hit = _judge(script, cfg, targets, context)
        if hit:
            verdict, message, detail = hit
            return (verdict, "%s\n\nIt is in the script %s, which this call runs."
                    % (message, script.path), dict(detail, script=script.path[:160]))
    return None


def _judge(script, cfg, targets, context):
    text = strip_heredocs(script.text)
    bind = bind_names(text)
    walk = Walk(text, [script.cwd])
    for (a, b), cwds in zip(walk.spans, walk.cwds):
        stmt = bind(text[a:b])
        head = head_of(stmt)
        if switch._keyless_disable_hit(stmt):
            return ("deny", switch._message("switch"), {"shape": "keyless-verb"})
        if "uninstall" in stmt and switch._uninstaller_hit(stmt, head, cfg):
            return ("deny", switch._message("uninstall"), {"shape": "uninstaller"})
        if ">" not in stmt and head not in _WRITERS:
            continue
        hit = _write_hit(Statement(stmt, head, None), cwds, cfg, targets, context)
        if hit:
            return hit
    return None


def _write_hit(stmt, cwds, cfg, targets, context):
    named = list(stmt.redirected)
    operands = [(target, None) for target in named]
    if stmt.head in _WRITERS:
        operands += stmt.operands(cfg.interpreters)
    for cand, at in operands:
        for cwd in cwds:
            path = resolve(cand, cwd)
            if path is None:
                continue
            guard = switch._is_guard_path(path, cwd, targets)
            if not guard and not claude_settings.is_settings_path(path, context.explicit):
                continue
            if cand not in named and not stmt.writes(cand, at, path, cwd,
                                                     lambda p, want=path: p == want):
                continue
            if guard:
                return switch._shell_write_refusal(path, cwd, stmt.head)
            if switch_settings._file_reason(path, {}, context):
                return switch_settings._deny(switch_settings.HOLDS, stmt.head, shell=True)
    return None
