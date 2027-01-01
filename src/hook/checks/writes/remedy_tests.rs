//! Every KL-HEREDOC and KL-WRITE message that offers the allow-list names
//! `allowed_add`, the key that EXTENDS the defaults, and never the bare key,
//! which replaces them.

use super::{heredoc_text, literal_text};
use crate::hook::secretpaths::ALLOW_LIST_REMEDY;

fn offers_the_extending_key(message: &str) {
    assert!(message.contains(ALLOW_LIST_REMEDY), "{message}");
    assert!(
        message.contains("`allowed_add` in ~/.config/keyless/hooks.json"),
        "{message}"
    );
    assert!(!message.contains("to `allowed` in"), "{message}");
}

#[test]
fn the_heredoc_refusal_names_allowed_add() {
    offers_the_extending_key(&heredoc_text::deny_message("x.sh", &["GitHub token"]));
}

#[test]
fn every_literal_write_message_that_offers_the_list_names_allowed_add() {
    let shapes = vec!["GitHub token".to_owned()];
    let fields = vec!["TOKEN".to_owned()];
    offers_the_extending_key(&literal_text::rewrite_message(
        ".env",
        1,
        &shapes,
        &fields,
        &[],
        &[],
    ));
    offers_the_extending_key(&literal_text::unsound_message(".env", &fields));
    offers_the_extending_key(&literal_text::deny_message("a.json", 1, &shapes));
}

#[test]
fn the_remedy_names_the_extending_key_and_warns_off_the_replacing_one() {
    assert!(ALLOW_LIST_REMEDY.starts_with("`allowed_add` in "));
    assert!(ALLOW_LIST_REMEDY.contains("the bare `allowed` key REPLACES the defaults"));
}
