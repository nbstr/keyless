//! `keyless guide`, as an agent's session-start hook runs it: the text it
//! prints, the shape it prints it in, and that every command it teaches is one
//! this binary answers.

mod cli_support;
mod support;

use std::collections::{BTreeMap, BTreeSet};

use cli_support::{keyless, keyless_env, stderr_of, stdout_of};
use support::scratch;

/// The guide's source, read here rather than through the binary.
const GUIDE_FILE: &str = include_str!("../src/cmd/guide/text.md");

fn guide() -> String {
    let output = keyless(&["guide"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    stdout_of(&output)
}

/// The verbs `keyless --help` lists. Hidden verbs are not here, and a hidden
/// verb is not one the guide may teach.
fn listed_verbs() -> BTreeSet<String> {
    let help = stdout_of(&keyless(&["--help"]));
    let commands = help
        .split_once("Commands:")
        .expect("help must list commands")
        .1;
    commands
        .lines()
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// Every flag spelling `keyless <verb> --help` lists, short and long.
fn flags_of(verb: &str) -> BTreeSet<String> {
    let output = keyless(&[verb, "--help"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    stdout_of(&output)
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with('-'))
        .flat_map(|line| {
            line.split("  ")
                .next()
                .unwrap_or_default()
                .split([' ', ','])
                .filter(|word| word.starts_with('-'))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Each `keyless <verb> …` the guide writes, as the verb and the flags it
/// passes. An invocation ends at a closing backtick, at `--` (what follows is
/// the child's command), at a run of spaces (a code block's comment column) or
/// at the end of the line. `...` stands for the rest of an invocation above it.
fn invocations(text: &str) -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(at) = rest.find("keyless ") {
            let after = &rest[at + "keyless ".len()..];
            let end = ["`", " -- ", "  "]
                .iter()
                .filter_map(|stop| after.find(stop))
                .min()
                .unwrap_or(after.len());
            let mut words = after[..end].split_whitespace();
            if let Some(verb) = words
                .next()
                .filter(|verb| verb.chars().all(|c| c.is_ascii_lowercase()) && !verb.is_empty())
            {
                let flags = words
                    .filter(|word| word.starts_with('-') && *word != "--")
                    .map(|word| word.split('=').next().unwrap_or(word).to_owned())
                    .collect();
                found.push((verb.to_owned(), flags));
            }
            rest = &after[end..];
        }
    }
    found
}

/// Each flag the guide names on its own in backticks, such as `` `--json` ``.
fn named_flags(text: &str) -> BTreeSet<String> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| {
            span.starts_with("--")
                && span.len() > 2
                && span[2..]
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-')
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_command_the_guide_teaches_is_one_this_binary_lists_with_those_flags() {
    let text = guide();
    let verbs = listed_verbs();
    let found = invocations(&text);

    let mut taught: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (verb, flags) in &found {
        taught
            .entry(verb.clone())
            .or_default()
            .extend(flags.iter().cloned());
    }
    // Pinned, so a parser that matches nothing cannot pass: a verb the guide
    // starts or stops teaching is a line here as well.
    assert_eq!(
        taught.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "declare",
            "doctor",
            "fields",
            "guide",
            "items",
            "run",
            "undeclare"
        ],
        "{found:?}"
    );
    for (verb, flags) in &taught {
        assert!(
            verbs.contains(verb),
            "the guide teaches `keyless {verb}`, which `keyless --help` does not list: {verbs:?}"
        );
        let known = flags_of(verb);
        for flag in flags {
            assert!(
                known.contains(flag),
                "the guide passes `{flag}` to `keyless {verb}`, whose help lists {known:?}"
            );
        }
    }
    assert!(
        taught["run"].contains("--require") && taught["declare"].contains("--retarget"),
        "the flags a judgement turns on are read: {taught:?}"
    );

    let every_flag: BTreeSet<String> = taught.keys().flat_map(|verb| flags_of(verb)).collect();
    let named = named_flags(&text);
    assert!(named.contains("--json"), "{named:?}");
    for flag in &named {
        assert!(
            every_flag.contains(flag),
            "the guide names `{flag}`, which no verb it teaches takes"
        );
    }
}

#[test]
fn the_session_start_answer_carries_exactly_what_the_guide_prints() {
    let output = keyless(&["guide", "--session-start", "--agent", "claude-code"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    // The file itself, not the binary's other answer: both answers come from
    // one constant, so comparing them would move with any change to it.
    assert_eq!(
        parsed["hookSpecificOutput"]["additionalContext"].as_str(),
        Some(GUIDE_FILE)
    );
    assert_eq!(
        guide(),
        GUIDE_FILE,
        "`keyless guide` prints the file itself"
    );
}

#[test]
fn an_unknown_agent_leaves_the_session_starting() {
    let output = keyless(&["guide", "--session-start", "--agent", "no-such-agent"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty(), "{}", stdout_of(&output));
    assert!(
        stderr_of(&output).contains("`no-such-agent`"),
        "{}",
        stderr_of(&output)
    );
}

#[test]
fn session_start_and_agent_come_together_or_not_at_all() {
    // clap's exit 2 is a usage error; only a pointer setup wrote by hand
    // wrongly reaches it, and Claude Code shows a SessionStart exit 2 to the
    // person and starts the session anyway.
    for args in [
        &["guide", "--session-start"][..],
        &["guide", "--agent", "claude-code"][..],
    ] {
        let output = keyless(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr_of(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn nothing_in_a_config_changes_or_breaks_the_guide() {
    // A config that does not parse is where every other verb degrades; the
    // guide is a constant, so a session still gets all of it, and nothing else.
    let dir = scratch("guide-no-config");
    let config = dir.join("config.json");
    std::fs::write(&config, "{ not json").unwrap();
    let home = dir.to_str().unwrap();
    for args in [
        &["guide"][..],
        &["guide", "--session-start", "--agent", "claude-code"][..],
    ] {
        let clean = keyless(args);
        let output = keyless_env(
            &[
                ("KEYLESS_CONFIG", config.to_str().unwrap()),
                ("HOME", home),
                ("XDG_CONFIG_HOME", home),
            ],
            args,
        );
        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert_eq!(output.stdout, clean.stdout, "{args:?}");
        assert_eq!(stderr_of(&output), "", "{args:?}");
    }
}
