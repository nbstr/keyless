use std::path::Path;

use super::{Handler, Pointer, classify};

#[test]
fn the_pointers_are_adr_0006s_table() {
    let bin = Path::new("/opt/homebrew/bin/keyless");
    assert_eq!(
        Pointer::PreToolUse.command(bin, 60),
        "/opt/homebrew/bin/keyless hook pre-tool-use --agent claude-code --registered-timeout 60"
    );
    assert_eq!(
        Pointer::PostToolUse.command(bin, 60),
        "/opt/homebrew/bin/keyless hook post-tool-use --agent claude-code --registered-timeout 60"
    );
    assert_eq!(
        Pointer::Guide.command(bin, 10),
        "/opt/homebrew/bin/keyless guide --session-start --agent claude-code"
    );
    assert_eq!(Pointer::PreToolUse.seconds(), 60);
    assert_eq!(Pointer::PostToolUse.seconds(), 60);
    assert_eq!(Pointer::Guide.seconds(), 10);
}

#[test]
fn a_binary_path_with_a_space_is_quoted_and_still_recognised() {
    let bin = Path::new("/Users/a b/.cargo/bin/keyless");
    let command = Pointer::PreToolUse.command(bin, 60);
    assert_eq!(
        command,
        "'/Users/a b/.cargo/bin/keyless' hook pre-tool-use --agent claude-code --registered-timeout 60"
    );
    assert_eq!(
        classify(&command),
        Handler::Ours {
            pointer: Pointer::PreToolUse,
            bin: "/Users/a b/.cargo/bin/keyless".into(),
            seconds: Some("60".into()),
        }
    );
}

#[test]
fn every_pointer_classifies_as_itself() {
    let bin = Path::new("/usr/local/bin/keyless");
    for pointer in Pointer::ALL {
        let command = pointer.command(bin, pointer.seconds());
        match classify(&command) {
            Handler::Ours { pointer: found, .. } => assert_eq!(found, pointer, "{command}"),
            other => panic!("{command} classified as {other:?}"),
        }
    }
}

#[test]
fn an_older_pointer_with_no_limit_or_another_limit_is_still_ours() {
    assert_eq!(
        classify("/k/keyless hook pre-tool-use --agent claude-code"),
        Handler::Ours {
            pointer: Pointer::PreToolUse,
            bin: "/k/keyless".into(),
            seconds: None,
        }
    );
    assert_eq!(
        classify("/k/keyless hook post-tool-use --agent claude-code --registered-timeout=90"),
        Handler::Ours {
            pointer: Pointer::PostToolUse,
            bin: "/k/keyless".into(),
            seconds: Some("90".into()),
        }
    );
}

#[test]
fn the_python_pack_in_any_shape_is_python() {
    for command in [
        "python3 /src/keyless/hooks/keyless_hook.py",
        "python3 /src/keyless/hooks/keyless_hook.py --registered-timeout 60",
        "python3 \"$HOME/k/hooks/keyless_hook.py\"",
        "/usr/local/bin/warmhook python3 /src/keyless/hooks/keyless_hook.py",
        "w=/x; [ -x \"$w\" ] || w=python3; exec \"$w\" /k/keyless_hook.py",
    ] {
        assert_eq!(classify(command), Handler::Python, "{command}");
    }
}

#[test]
fn a_command_that_runs_keyless_otherwise_is_left_to_whoever_wrote_it() {
    for command in [
        "/k/keyless hook pre-tool-use --agent codex --registered-timeout 60",
        "/k/keyless hook pre-tool-use --agent claude-code --registered-timeout 60 --extra",
        "nice /k/keyless hook pre-tool-use --agent claude-code",
        "/k/keyless doctor",
    ] {
        assert_eq!(classify(command), Handler::OtherKeyless, "{command}");
    }
    assert_eq!(classify("/usr/bin/true"), Handler::Foreign);
    assert_eq!(classify(""), Handler::Foreign);
    // A binary merely named like the tool, as a suffix, is not it.
    assert_eq!(
        classify("/x/notkeyless hook pre-tool-use"),
        Handler::Foreign
    );
}
