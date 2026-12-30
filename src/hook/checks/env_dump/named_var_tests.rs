//! KL-ENVVAR: which printed names are credential-shaped. Expected answers are
//! Python's `env_dump.run_named_var` on the same command.

use serde_json::{Value, json};

use super::{CHECK, decide as run};
use crate::hook::checks::env_dump::tests::bash;
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn warned(cmd: &str) -> Option<Value> {
    match run(&bash(cmd), &Config::default()) {
        Some(Opinion::Warn { detail, .. }) => detail.get("var").cloned(),
        None => None,
        other => panic!("{cmd:?}: expected a warning or nothing, got {other:?}"),
    }
}

#[test]
fn a_printed_credential_name_is_warned_on_in_both_spellings() {
    assert_eq!(warned("echo $GITHUB_TOKEN"), Some(json!("GITHUB_TOKEN")));
    assert_eq!(warned("echo ${GITHUB_TOKEN}"), Some(json!("GITHUB_TOKEN")));
}

#[test]
fn only_an_upper_case_name_is_a_credential_name() {
    assert_eq!(warned("echo $pat"), None);
    assert_eq!(warned("echo $Github_Token"), None);
}

#[test]
fn a_pair_of_segments_marks_a_name_in_either_order() {
    assert_eq!(warned("echo $API_KEY"), Some(json!("API_KEY")));
    assert_eq!(warned("echo $KEY_API"), Some(json!("KEY_API")));
    assert_eq!(warned("echo $SSH_KEY_PATH"), None);
}

#[test]
fn empty_segments_between_separators_are_dropped() {
    // `MY--SECRET` is not a `$NAME` reference past `MY`, so nothing is read.
    assert_eq!(warned("echo $MY--SECRET"), None);
    assert_eq!(warned("printenv MY--SECRET"), Some(json!("MY--SECRET")));
}

#[test]
fn printenv_reads_a_bare_name_past_its_flags_and_quotes() {
    assert_eq!(warned("printenv GITHUB_TOKEN"), Some(json!("GITHUB_TOKEN")));
    assert_eq!(warned("printenv -0 'API_KEY'"), Some(json!("API_KEY")));
    assert_eq!(warned("printenv -SECRET"), None);
}

#[test]
fn only_a_printer_head_is_read_and_wrappers_are_walked() {
    assert_eq!(warned("ls $GITHUB_TOKEN"), None);
    assert_eq!(warned("sudo echo $AUTH"), Some(json!("AUTH")));
    assert_eq!(warned("echo $HOME"), None);
}

#[test]
fn the_list_of_segments_is_the_configured_one() {
    let cfg = Config {
        secret_segments: vec![json!("home")],
        ..Config::default()
    };
    let opinion = run(&bash("echo $HOME"), &cfg);
    assert!(matches!(opinion, Some(Opinion::Warn { .. })), "{opinion:?}");
}

#[test]
fn the_warning_names_the_printer_and_the_variable() {
    let Some(Opinion::Warn { message, .. }) = run(&bash("cat $AUTH"), &Config::default()) else {
        panic!("no warning");
    };
    assert!(
        message.starts_with(&format!(
            "[{CHECK}] `cat` is printing $AUTH, whose name marks it as a credential."
        )),
        "{message}"
    );
    assert!(message.contains("`keyless run -s AUTH -- <your command>`"));
}

#[test]
fn only_a_pre_tool_use_call_is_read() {
    let mut post = bash("echo $AUTH");
    post.event = Event::PostToolUse;
    assert_eq!(run(&post, &Config::default()), None);
}
