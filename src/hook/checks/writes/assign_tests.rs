//! KL-ASSIGN's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case; these name each rule so a mutant that
//! breaks one fails here first. Decoys are assembled at run time.

use serde_json::json;

use super::{assignments, credential_findings, literal_part, run};
use crate::hook::checks::test_support::{call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn decoy() -> String {
    format!("{}{}", "gh", "p_") + &"a1B2c3D4e5F6".repeat(3)
}

fn bash(command: &str) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, "Bash", &json!({"command": command}), "/"),
        &Config::default(),
    )
    .unwrap()
}

#[test]
fn a_literal_credential_in_an_export_is_refused_by_name() {
    let (message, detail) = denied(bash(&format!("export GH_TOKEN={}", decoy())));
    assert!(message.starts_with(
        "[KL-ASSIGN] A credential-shaped literal is being assigned to a shell variable \
         (GH_TOKEN). Shape(s) matched: github_pat. Refused.\n\n"
    ));
    assert!(message.contains("keyless run -s GH_TOKEN -- sh -c"));
    assert!(message.contains("fewer than 8 distinct characters"));
    assert!(
        !message.contains(&decoy()),
        "a refusal never carries the value"
    );
    assert_eq!(detail["vars"], json!(["GH_TOKEN"]));
    assert_eq!(detail["shapes"], json!(["github_pat"]));
}

#[test]
fn a_prefix_assignment_and_an_env_wrapper_are_assignments() {
    assert!(bash(&format!("X={} ./deploy.sh", decoy())).is_some());
    assert!(bash(&format!("env X={} gh release create", decoy())).is_some());
}

#[test]
fn a_word_past_the_head_is_an_argument() {
    assert!(bash(&format!("make X={}", decoy())).is_none());
    assert!(bash(&format!("echo done; ls X={}", decoy())).is_none());
}

#[test]
fn every_word_after_a_declaration_verb_is_one() {
    let pairs = assignments("export A=1 B=2");
    assert_eq!(pairs, [("A".to_owned(), "1"), ("B".to_owned(), "2")]);
}

#[test]
fn a_redirect_and_its_operand_are_stepped_over() {
    assert_eq!(
        assignments("A=1 > X=9 B=2 cmd"),
        [("A".to_owned(), "1"), ("B".to_owned(), "2")]
    );
    assert_eq!(
        assignments("A=1 >X=9 B=2 cmd"),
        [("A".to_owned(), "1"), ("B".to_owned(), "2")]
    );
}

#[test]
fn an_expanded_value_is_not_a_literal() {
    assert!(bash("export GH_TOKEN=\"$GH_TOKEN\"").is_none());
    assert!(bash("export GH_TOKEN=$(vault-get gh)").is_none());
    assert_eq!(literal_part("a$(b)c${d}`e`$f"), "a c   ");
}

#[test]
fn quotes_and_backslashes_inside_a_value_are_collapsed() {
    let d = decoy();
    let split = format!("export X=gh\"\"{}", &d[2..]);
    assert!(bash(&split).is_some());
    let escaped = format!("export X=gh\\{}", &d[2..]);
    assert!(bash(&escaped).is_some());
}

#[test]
fn a_name_keyed_match_inside_prose_is_withheld() {
    assert!(credential_findings("TOKEN", "'a1B2c3D4e5F6g7H8 more'").is_empty());
    assert_eq!(credential_findings("TOKEN", "a1B2c3D4e5F6g7H8").len(), 1);
}

#[test]
fn a_value_opening_on_a_character_outside_the_bare_class_is_re_delimited() {
    assert_eq!(credential_findings("TOKEN", "[a1B2c3D4e5F6g7H8").len(), 1);
}

#[test]
fn a_heredoc_body_is_not_read_and_an_interpreter_payload_is() {
    assert!(bash(&format!("cat <<EOF\nexport X={}\nEOF", decoy())).is_none());
    // After a declaration verb every word counts, so only the blanking keeps
    // the body out.
    assert!(bash(&format!("export <<EOF\nX={}\nEOF", decoy())).is_none());
    assert!(bash(&format!("bash -c 'export X={}'", decoy())).is_some());
}

#[test]
fn a_command_with_no_equals_sign_or_another_tool_is_silent() {
    assert!(bash("ls -la").is_none());
    let write = call(
        Event::PreToolUse,
        "Write",
        &json!({"command": format!("X={}", decoy())}),
        "/",
    );
    assert!(run(&write, &Config::default()).unwrap().is_none());
}
