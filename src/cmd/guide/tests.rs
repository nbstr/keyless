//! What the guide says, and the bytes `keyless guide` writes.

use serde_json::Value;

use super::{BUDGET_CHARS, Request, TEXT, main};

fn answer(request: &Request<'_>) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = main(request, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn the_text_request_prints_the_guide_byte_for_byte() {
    let (code, out, err) = answer(&Request::Text);
    assert_eq!((code, out.as_str(), err.as_str()), (0, TEXT, ""));
}

#[test]
fn claude_code_gets_one_session_start_object_carrying_the_guide_and_nothing_else() {
    // https://code.claude.com/docs/en/hooks, "SessionStart decision control":
    // `hookSpecificOutput` requires `hookEventName` set to the event name, and
    // `additionalContext` is the string added before the first prompt.
    let (code, out, err) = answer(&Request::SessionStart {
        agent: "claude-code",
    });
    assert_eq!((code, err.as_str()), (0, ""));
    assert!(
        out.ends_with("}\n"),
        "one JSON object and a newline: {out:?}"
    );
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": TEXT,
            }
        }),
        "no other field: a `permissionDecision` or a `sessionTitle` here would \
         act on the session instead of informing it"
    );
}

#[test]
fn an_agent_with_no_adapter_gets_nothing_and_the_session_still_starts() {
    let (code, out, err) = answer(&Request::SessionStart { agent: "no-such" });
    assert_eq!(code, 0, "a non-zero exit is a hook error the person sees");
    assert_eq!(out, "", "bytes the agent cannot read are worse than none");
    assert!(err.contains("`no-such`"), "{err}");
    assert!(
        err.contains("`claude-code`"),
        "names the agents it knows: {err}"
    );
}

#[test]
fn the_guide_fits_what_an_agent_keeps_of_one_hook_string() {
    // Past the cap Claude Code keeps a 2,000-character preview and a path it
    // does not ask the agent to read, so the guide would arrive cut short.
    let chars = TEXT.chars().count();
    assert!(
        chars <= BUDGET_CHARS,
        "the guide is {chars} characters; the cap is {BUDGET_CHARS}"
    );
    assert_eq!(BUDGET_CHARS, 10_000);
}

#[test]
fn the_guide_carries_no_tag_the_harness_would_rewrite() {
    // Claude Code replaces the `<` of a `<system-reminder>` tag in
    // `additionalContext` with `&lt;`, so such a tag would arrive mangled.
    assert!(!TEXT.contains("system-reminder"), "{TEXT}");
}

#[test]
fn the_guide_closes_on_the_verb_that_prints_it_and_names_no_skill_file() {
    assert!(
        TEXT.trim_end()
            .lines()
            .last()
            .is_some_and(|line| line.contains("`keyless guide`")),
        "{TEXT}"
    );
    for retired in ["SKILL.md", "Installed by", "uninstall"] {
        assert!(!TEXT.contains(retired), "the guide names {retired:?}");
    }
}

#[test]
fn the_guide_teaches_items_then_fields_then_one_address() {
    let items = TEXT.find("keyless items").expect("the guide names `items`");
    let fields = TEXT
        .find("keyless fields")
        .expect("the guide names `fields`");
    let run = TEXT
        .find("keyless run -s TOKEN=")
        .expect("the guide binds one address");
    assert!(items < fields && fields < run, "{TEXT}");
    assert!(
        !TEXT.contains("keyless ls"),
        "the guide still teaches a retired verb"
    );
}

#[test]
fn the_guide_carries_no_value_and_no_off_switch() {
    // Two properties at once. The guards' off switch must not appear in text an
    // AGENT loads, because an agent that is being blocked will reach for it —
    // and neither may the words somebody would try in order to print a value,
    // because naming them is teaching them.
    for forbidden in ["disable", "--reveal", "KEYLESS_HOOKS_DISABLE"] {
        assert!(
            !TEXT.contains(forbidden),
            "the guide hands an agent `{forbidden}`"
        );
    }
}

#[test]
fn the_guide_teaches_require_as_a_refusal_for_identity_bearing_commands() {
    // ADR-0004: a degraded run of `gh` acts as whatever login gh holds, and
    // nothing at run time can tell the caller that their command is one of
    // those. The guide is the only place an agent learns the flag, and the only
    // place it learns that the refusal is not a DEGRADED one.
    assert!(
        TEXT.contains("keyless run --require -s "),
        "the guide shows no `--require` run"
    );
    let require = TEXT
        .find("**`--require` turns every DEGRADED into REFUSED.**")
        .expect("the guide says what `--require` turns DEGRADED into");
    let section = &TEXT[require..];
    for taught in [
        "another\naccount or on another target",
        "fails cleanly by itself",
        "`REFUSED`, exit 64, never `DEGRADED`",
    ] {
        assert!(
            section.contains(taught),
            "the `--require` paragraph lacks {taught:?}"
        );
    }
}

#[test]
fn the_guide_never_expands_a_value_into_an_argument() {
    // A child shell that expands `$TOKEN` into a program's arguments puts the
    // value in that program's argv, where `ps` lists it for every process on
    // the machine. The only expansion the guide may SHOW is into `printf`, a
    // shell builtin whose arguments are no process's argv.
    let expansion = "\"$TOKEN\"";
    let mut rest = TEXT;
    let mut shown = 0;
    while let Some(at) = rest.find(expansion) {
        assert!(
            rest[..at].ends_with("printf \"%s\" "),
            "the guide expands a value into an argument: {:?}",
            &rest[rest[..at].rfind('\n').map_or(0, |line| line + 1)..at + expansion.len()]
        );
        shown += 1;
        rest = &rest[at + expansion.len()..];
    }
    assert!(shown > 0, "the guide shows no stdin form at all");
    assert!(
        !TEXT.contains("Bearer $TOKEN"),
        "the guide puts a bearer token in argv"
    );
}

#[test]
fn the_guide_teaches_the_forms_that_keep_the_value_in_the_environment() {
    let section = &TEXT[TEXT
        .find("## Keep the value out of argv")
        .expect("the guide has no argv section")..];
    for taught in [
        "--variable %TOKEN --expand-header",
        "{{TOKEN}}",
        "bind the password field to `PGPASSWORD`",
        "shell builtin",
    ] {
        assert!(
            section.contains(taught),
            "the argv section lacks {taught:?}"
        );
    }
}

#[test]
fn the_guide_lists_processes_without_their_arguments() {
    // Another run's child may carry a value in its argv, so the listing an
    // agent reaches for to debug a stuck command must not print argv.
    let section = &TEXT[TEXT
        .find("## Keep the value out of argv")
        .expect("the guide has no argv section")..];
    for taught in [
        "`ps -o pid,stat,etime,comm`",
        "`pgrep -l`",
        "never `ps aux`",
        "`pgrep -fl`",
    ] {
        assert!(
            section.contains(taught),
            "the listing rule lacks {taught:?}"
        );
    }
}
