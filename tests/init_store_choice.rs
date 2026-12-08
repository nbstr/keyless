//! `keyless init` — the one question, `--yes` and `--store`: which backend gets written.

mod init_support;
mod support;

use keyless::cmd::init::EXIT_NEEDS_AN_ANSWER;

use init_support::{Backing, Machine, drive, flat, request, state_of};

// ---------------------------------------------------------------------------
// the one question
// ---------------------------------------------------------------------------

#[test]
fn the_question_offers_exactly_the_backends_that_proved() {
    // The prompt had never been driven with a byte of real stdin. Every mutant
    // below stayed green: offering all three backends whether or not they
    // proved, offering the ones that FAILED, and taking an answer other than
    // the one typed.
    let machine = Machine::fresh("question-offers");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();

    let (code, out, err) = drive(&request(&paths, true), "proton\n");

    assert_eq!(code, 0, "{err}");
    assert_eq!(state_of(&out, "keychain"), "proven", "{out}");
    assert_eq!(state_of(&out, "infisical"), "absent", "{out}");
    assert_eq!(state_of(&out, "proton"), "proven", "{out}");

    // The offer is the list of what proved, in the detection order, and nothing
    // else. `infisical` failed, so naming it here would send somebody to a
    // store that cannot answer.
    assert!(
        flat(&out).contains("[keychain / proton] >"),
        "the question did not offer exactly the two backends that proved:\n{out}"
    );

    // And the answer that was typed is the one that was written.
    let written = machine.config_text();
    assert!(
        written.contains("\"default\": \"proton\""),
        "answering `proton` wrote something else:\n{written}"
    );
    assert!(
        written.contains("\"proton\": { \"enabled\": true }"),
        "the chosen backend was not the one enabled:\n{written}"
    );
}

#[test]
fn an_empty_answer_takes_the_first_offer_rather_than_asking_again() {
    // The documented default, and the one branch a reader is most likely to
    // exercise by pressing return. Without this, an implementation that treated
    // an empty line as an unknown answer — or as end of input — passes.
    let machine = Machine::fresh("question-empty");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();

    let (code, _out, err) = drive(&request(&paths, true), "\n");

    assert_eq!(code, 0, "{err}");
    let written = machine.config_text();
    assert!(
        written.contains("\"default\": \"keychain\""),
        "an empty answer did not take the first offer:\n{written}"
    );
}

#[test]
fn an_answer_that_names_no_offer_writes_nothing() {
    // A typo must not resolve to whichever backend happens to be first. The
    // config on disk is the fixture's, so "nothing was written" is checked
    // against the bytes rather than against the absence of a file.
    let machine = Machine::fresh("question-wrong");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();

    let (code, _out, err) = drive(&request(&paths, true), "keychian\n");

    assert_eq!(code, EXIT_NEEDS_AN_ANSWER, "{err}");
    assert!(
        flat(&err).contains("`keychian` is not one of keychain, proton. Nothing was written."),
        "the refusal did not name the answer and the offers:\n{err}"
    );
    assert!(
        machine.config_text().contains("proj-init"),
        "a rejected answer still rewrote the config"
    );
}

#[test]
fn a_pipeline_with_a_choice_to_make_names_the_flags_and_stops() {
    // The never-block invariant, driven through `init` rather than through
    // `choose` alone: with two usable backends and no terminal, the count, the
    // list and the backend `--yes` would take all have to be in the message,
    // because that message is the entire remedy.
    let machine = Machine::fresh("question-piped");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();

    let (code, _out, err) = drive(&request(&paths, false), "");

    assert_eq!(code, EXIT_NEEDS_AN_ANSWER, "{err}");
    assert!(
        flat(&err).contains(
            "2 backends are usable (keychain, proton) and there is no terminal to ask on."
        ),
        "the refusal did not count or list the usable backends:\n{err}"
    );
    assert!(
        flat(&err).contains("or `--yes` to take `keychain`."),
        "the refusal did not name what `--yes` would take:\n{err}"
    );
    assert!(
        machine.config_text().contains("proj-init"),
        "a run that refused to choose still wrote a config"
    );
}

#[test]
fn yes_takes_the_first_offer_and_asks_nothing() {
    // The control for the case above. Without it, both pass on an `init` that
    // refuses to decide anything at all.
    let machine = Machine::fresh("question-yes");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.assume_yes = true;

    let (code, out, err) = drive(&asked, "");

    assert_eq!(code, 0, "{err}");
    assert!(
        !out.contains("ONE QUESTION"),
        "`--yes` asked the question anyway:\n{out}"
    );
    assert!(
        machine.config_text().contains("\"default\": \"keychain\""),
        "`--yes` did not take the first offer:\n{}",
        machine.config_text()
    );
}

#[test]
fn nothing_usable_is_a_refusal_and_not_a_config() {
    // The far end of the same filter: with no backend proven there is no honest
    // default to write, so the verb stops. `is_usable` replaced by a constant
    // `true` makes this case write a config against a store that cannot answer.
    let machine = Machine::fresh("question-none");
    machine.write_config(
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
    );
    let paths = machine.paths();

    let (code, out, _err) = drive(&request(&paths, true), "keychain\n");

    assert_eq!(code, 1, "{out}");
    assert!(out.contains("NOTHING TO WRITE"), "{out}");
    assert!(
        !out.contains("ONE QUESTION"),
        "a question was asked with nothing to offer:\n{out}"
    );
    assert!(
        machine.config_text().contains("proj-init"),
        "a config was written with no store that answers"
    );
}

#[test]
fn store_names_a_backend_this_build_has_or_it_names_none() {
    // `--store` is checked against the build's own list. With the comparison
    // inverted the lookup returns the FIRST backend whose name differs, so a
    // typo silently writes `keychain` and reports success.
    let machine = Machine::fresh("store-unknown");
    machine.write_config(
        Backing::Answers,
        Backing::Missing,
        Backing::Missing,
        Backing::Answers,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.only = Some("keyvault");

    let (code, _out, err) = drive(&asked, "");

    assert_eq!(code, EXIT_NEEDS_AN_ANSWER, "{err}");
    assert!(
        flat(&err).contains(
            "`--store keyvault` names no backend. This build has: keychain, infisical, \
             onepassword, proton"
        ),
        "the refusal did not list the backends this build has:\n{err}"
    );
    assert!(
        machine.config_text().contains("proj-init"),
        "an unknown `--store` still wrote a config"
    );
}

#[test]
fn store_writes_a_backend_that_has_not_proved_yet() {
    // Deliberate: somebody about to log in asks for the store they are about to
    // have. Refusing would send them to a text editor. The row above still says
    // it has not proved, which is what keeps this from being a false green.
    let machine = Machine::fresh("store-unproven");
    machine.write_config(
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
        Backing::Missing,
    );
    let paths = machine.paths();
    let mut asked = request(&paths, false);
    asked.only = Some("proton");

    let (code, out, err) = drive(&asked, "");

    assert_eq!(code, 0, "{err}");
    assert_eq!(state_of(&out, "proton"), "absent", "{out}");
    assert!(
        machine.config_text().contains("\"default\": \"proton\""),
        "`--store proton` did not write proton:\n{}",
        machine.config_text()
    );
}
