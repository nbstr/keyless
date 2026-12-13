"""Contract for KL-HEREDOC: the KL-WRITE act, spelled as a command.

One of the modules `test_contract.py` was split into; that file's docstring
carries the four case classes every one of them keeps to.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import harness
from harness import DECOY, Suite, bash, drive, fixtures


def run():
    s = Suite("contract-heredoc")
    root = fixtures()
    _the_write_act_spelled_as_a_command(s, root)
    _reading_the_destination_off_the_opener(s, root)
    return s


def _the_write_act_spelled_as_a_command(s, root):
    # ── KL-HEREDOC: the KL-WRITE act, spelled as a command ──────────────────
    #
    # Every destination here is deliberately NOT a protected name. `cat > x.env
    # <<EOF` is refused by KL-FILE — which reads `cat` plus a `.env` operand as a
    # credential read — so a row written that way is green whatever this check
    # does. Each row asserts the CHECK ID in the message for the same reason: a
    # verdict alone cannot say which gate produced it.
    for cmd, kind, why in (
            ("cat > app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "redirect before the opener"),
            ("cat <<'EOF' > app.conf\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "redirect after the opener"),
            ("cat >> app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "an append redirect"),
            ("cat <<-EOF > app.conf\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "the tab-stripping opener"),
            ("cat <<EOF > app.conf\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "an unquoted delimiter"),
            ("cat > deploy.sh <<'EOF'\nexport STRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "deny", "a shell script destination"),
            ("cat > app.ts <<'EOF'\nconst k = \"%s\";\nEOF" % DECOY["aws_key"],
             "deny", "a vendor shape into source"),
            ("cat > app.ts <<'EOF'\nconst password = \"%s\";\nEOF" % DECOY["generic"],
             "warn", "a name-keyed match into source"),
            ("node <<'EOF'\nconst k = \"%s\";\nEOF" % DECOY["aws_key"],
             "warn", "no redirect, so the destination is stdin"),
            ("cat > notes.md <<'EOF'\nSTRIPE_KEY=%s\nEOF" % DECOY["stripe"],
             "warn", "an allowed destination downgrades the refusal"),
            ("cat > app.conf <<'EOF'\nSTRIPE_KEY=${STRIPE_KEY}\nEOF",
             "silent", "a reference is not a literal"),
            ("cat > app.conf <<'EOF'\nDEBUG=true\nEOF",
             "silent", "nothing credential-shaped"),
            ("cat > runbook.txt <<'EOF'\nRun the deploy on the box.\nEOF",
             "silent", "prose is not a credential")):
        v = drive(bash(cmd, cwd=root))
        s.check("KL-HEREDOC %s (%s)" % (kind, why), v.kind, kind)
        if kind != "silent":
            s.check_in("KL-HEREDOC owns that verdict (%s)" % why,
                       "[KL-HEREDOC]", v.message)

    # The stdin remedy prescribes `sh -c`; it must also keep the value out of the
    # inner command's argv, or it teaches the leak it was written to prevent.
    v = drive(bash("node <<'EOF'\nconst k = \"%s\";\nEOF" % DECOY["aws_key"], cwd=root))
    s.check_in("KL-HEREDOC stdin remedy keeps the value out of argv",
               "--variable %NAME --expand-header", v.message)

    # A heredoc body must reach the check WHOLE. Truncating it at the first line
    # would keep every row above green while missing a literal further down.
    v = drive(bash("cat > app.conf <<'EOF'\nA=1\nB=2\nC=3\nSTRIPE_KEY=%s\nEOF"
                   % DECOY["stripe"], cwd=root))
    s.check("KL-HEREDOC reads past the first body line", v.kind, "deny")

    # An UNTERMINATED heredoc still carries its body into the tool call.
    v = drive(bash("cat > app.conf <<'EOF'\nSTRIPE_KEY=%s" % DECOY["stripe"], cwd=root))
    s.check("KL-HEREDOC reads an unterminated body", v.kind, "deny")


def _reading_the_destination_off_the_opener(s, root):
    # ── reading the DESTINATION off the opener ──────────────────────────────
    #
    # Every row is the same body into the same kind of file, spelled differently.
    # A destination read wrongly is silent in both directions: the wrong file's
    # reader class picks the wrong tier, and no failure says so.
    from keyless_hooks.checks.heredoc_write import _destination
    for opener, want, why in (
            ("cat > app.conf <<'EOF'", "app.conf", "operator and operand apart"),
            ("cat >app.conf <<'EOF'", "app.conf", "operand glued to the operator"),
            ("cat >> app.conf <<'EOF'", "app.conf", "an append"),
            ("cat 1> app.conf <<'EOF'", "app.conf", "an explicit stdout descriptor"),
            ("cat <<'EOF' > app.conf", "app.conf", "the redirect after the opener"),
            ("cat > 'my file.conf' <<'EOF'", "my file.conf", "a quoted path with a space"),
            ("cat 2> err.log > app.conf <<'EOF'", "app.conf",
             "stderr first — it names where ERRORS go, not the body"),
            ("cat <<'EOF' >&2", "", "a descriptor duplication names no file"),
            ("cat <<'EOF' &> all.log", "",
             "and neither does the both-streams form"),
            ("cat <<'EOF' >>&1", "", "nor a malformed one, by backtracking"),
            ("node <<'EOF'", "", "no redirect at all"),
            ("cat <<'EOF' | tee app.conf", "",
             "a destination named by a program is not a redirect")):
        s.check("KL-HEREDOC destination: %s" % why, _destination(opener), want)

    # And the tier really follows what that read returned: stderr going to a
    # `.log` must not decide the verdict for a body landing in a `.conf`.
    v = drive(bash("cat 2> err.log > app.conf <<'EOF'\nSTRIPE_KEY=%s\nEOF"
                   % DECOY["stripe"], cwd=root))
    s.check("KL-HEREDOC judges the stdout destination, not the stderr one",
            v.kind, "deny")

    # The BODY is what is judged, not the command line around it. The same
    # literal outside a heredoc is KL-ASSIGN's, and the same command with the
    # literal removed is nobody's — so a row that passed because the text merely
    # appeared somewhere would fail one of these two.
    v = drive(bash("cat > app.conf <<'EOF'\nnothing here\nEOF\n# %s" % DECOY["stripe"],
                   cwd=root))
    s.check("KL-HEREDOC judges the body, not the surrounding text", v.kind, "silent")

    # The two views of a heredoc must stay the same set. `strip_heredocs` blanks
    # exactly the spans `heredocs()` reports, so a body can never become visible
    # to an act-detection trigger by accident.
    from keyless_hooks import shellview as _sv
    _cmd = "cat > x <<'EOF'\ncat .env\nEOF\necho done"
    _blanked = _sv.strip_heredocs(_cmd)
    s.check("strip_heredocs preserves length", len(_blanked), len(_cmd))
    s.check("strip_heredocs blanks exactly what heredocs() reports",
            [_blanked[a:b].strip() for doc in _sv.heredocs(_cmd) for a, b in doc.spans],
            [""])
    s.check("heredocs() reports the body it blanked",
            [doc.body for doc in _sv.heredocs(_cmd)], ["cat .env"])


if __name__ == "__main__":
    ok = run().report()
    harness.cleanup()
    raise SystemExit(0 if ok else 1)
