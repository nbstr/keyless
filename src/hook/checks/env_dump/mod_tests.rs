//! KL-ENV on shell dumps: which statement is a dump, and what is done with it.
//! Expected answers are Python's `env_dump.run` on the same command.

use serde_json::{Value, json};

use super::{CHECK, MASK, decide};
use crate::hook::call::{Call, ToolKind};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::Host;
use crate::hook::verdict::Opinion;

/// A pre-tool-use Bash call running `cmd`.
pub(super) fn bash(cmd: &str) -> Call {
    Call {
        event: Event::PreToolUse,
        tool: "Bash".into(),
        kind: ToolKind::Shell,
        input: json!({ "command": cmd }).as_object().unwrap().clone(),
        command: cmd.into(),
        file_path: String::new(),
        content: String::new(),
        cwd: String::new(),
        session_id: String::new(),
        permission_mode: String::new(),
        response: Value::Null,
    }
}

/// KL-ENV's decision, in this process's directory.
fn run(call: &Call, cfg: &Config) -> Option<Opinion> {
    decide(call, cfg, &Host::from_process()).unwrap()
}

fn kl_env(cmd: &str) -> Option<Opinion> {
    run(&bash(cmd), &Config::default())
}

fn rewritten(cmd: &str) -> String {
    match kl_env(cmd) {
        Some(Opinion::Rewrite { fields, .. }) => fields["command"].as_str().unwrap().to_owned(),
        other => panic!("{cmd:?}: expected a rewrite, got {other:?}"),
    }
}

fn denied(cmd: &str) -> (String, Value) {
    match kl_env(cmd) {
        Some(Opinion::Deny { message, detail }) => (message, Value::Object(detail)),
        other => panic!("{cmd:?}: expected a deny, got {other:?}"),
    }
}

fn masked(before: &str, after: &str) -> String {
    format!("{before} | {MASK}{after}")
}

#[test]
fn a_bare_dump_is_rewritten_and_the_pipeline_after_it_is_kept() {
    assert_eq!(rewritten("env"), masked("env", ""));
    assert_eq!(
        rewritten("env | grep -i token"),
        masked("env", " | grep -i token")
    );
    assert_eq!(rewritten("env ; ls"), masked("env", " ; ls"));
}

// The trailing whitespace stays outside the dump statement because
// `statement_spans` never ends a span on whitespace. The rewrite's own trim is
// Python's, kept for parity, and no input reaches it: its mutant is equivalent.
#[test]
fn the_rewrite_trims_only_the_dump_statement_s_trailing_space() {
    assert_eq!(rewritten("ls && env   "), masked("ls && env", "   "));
}

#[test]
fn a_wrapped_dump_verb_is_the_verb_the_wrappers_run() {
    assert_eq!(
        rewritten("sudo env printenv"),
        masked("sudo env printenv", "")
    );
}

#[test]
fn each_verb_keeps_its_own_no_argument_flags() {
    for cmd in [
        "set",
        "export -p",
        "declare -x -p",
        "typeset -p",
        "printenv -0",
    ] {
        assert_eq!(rewritten(cmd), masked(cmd, ""), "{cmd}");
    }
}

#[test]
fn a_dump_verb_with_an_argument_is_not_a_dump() {
    for cmd in ["set -e", "env FOO=1 cmd", "export -0", "printenv HOME"] {
        assert_eq!(kl_env(cmd), None, "{cmd}");
    }
}

#[test]
fn a_redirected_dump_is_denied_as_capture() {
    // The statement is the grammar's: `&` ends one, so `env 2>&1` quotes `env 2>`.
    for (cmd, stmt) in [
        ("env > /tmp/e", "env > /tmp/e"),
        ("env >/tmp/e", "env >/tmp/e"),
        ("env > x", "env > x"),
        ("env 2>&1", "env 2>"),
    ] {
        let (message, detail) = denied(cmd);
        assert_eq!(detail, json!({"verb": "env", "shape": "redirect"}), "{cmd}");
        assert!(message.starts_with(&format!("[{CHECK}] `env` here redirects")));
        assert!(message.contains(&format!("Matched: `{stmt}`")), "{message}");
    }
}

#[test]
fn only_a_two_token_redirect_skips_the_word_after_it() {
    // `>x` holds its own target, so `-e` is an argument and `set` is not bare.
    // (`env >x y` would not do: the head walk reads `y` as the command.)
    assert_eq!(kl_env("set >x -e"), None);
}

#[test]
fn the_capture_message_quotes_at_most_100_characters() {
    let long = format!("env > /tmp/{}", "a".repeat(200));
    let (message, _) = denied(&long);
    let quoted: String = long.chars().take(100).collect();
    assert!(
        message.contains(&format!("Matched: `{quoted}`")),
        "{message}"
    );
}

#[test]
fn only_a_pre_tool_use_shell_call_is_read() {
    let cfg = Config::default();
    let mut post = bash("env");
    post.event = Event::PostToolUse;
    assert_eq!(run(&post, &cfg), None);
    let mut read = bash("env");
    read.kind = ToolKind::FileRead;
    assert_eq!(run(&read, &cfg), None);
    assert_eq!(kl_env("   "), None);
    assert_eq!(kl_env(""), None);
}

#[test]
fn an_interpreter_dump_wins_over_a_shell_dump_in_the_same_command() {
    let (_, detail) = denied("env; python3 -c 'import os; print(os.environ)'");
    assert_eq!(detail, json!({"verb": "python3", "expr": "os.environ"}));
}

// Python's `_classify` on each, through the wrapper walk's `option_values` and
// `_env_keeps_dumping` (#150, nbstr/keyless#145).
#[test]
fn an_env_option_that_keeps_the_dump_is_not_an_argument() {
    for cmd in [
        "env -u NAME",
        "env --frobnicate NAME",
        "env -uNAME",
        "env -C /tmp",
        "env -0v",
        "env -P /bin",
        "env -uSHELL",
        "env -uiX",
    ] {
        assert_eq!(rewritten(cmd), masked(cmd, ""), "{cmd}");
    }
}

#[test]
fn an_env_option_that_empties_the_environment_or_runs_a_command_is_no_dump() {
    for cmd in [
        "env -iu NAME",
        "env -vi",
        "env -S 'ls'",
        "env --ignore-environment",
        "env --=x",
        "env - NAME",
        "env -- NAME",
        "env -u NAME FOO=1 ls",
        "printenv -u NAME",
    ] {
        assert_eq!(kl_env(cmd), None, "{cmd}");
    }
}

#[test]
fn a_dump_find_runs_is_refused_never_rewritten() {
    for cmd in [
        r"find . -exec env \;",
        r"find . -exec ls {} \; -exec env \;",
        r"find . -okdir printenv ';'",
        r"sudo find . -type f -exec env \;",
    ] {
        let (message, detail) = denied(cmd);
        assert!(message.starts_with("[KL-ENV] `"), "{cmd}: {message}");
        assert!(message.contains("inside this command"), "{cmd}: {message}");
        assert_eq!(detail["shape"], "delegated", "{cmd}");
    }
    assert_eq!(
        rewritten("env"),
        format!("env | {MASK}"),
        "the plain control"
    );
}
