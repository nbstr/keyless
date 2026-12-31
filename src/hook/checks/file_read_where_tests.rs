//! KL-FILE's #193 rules, by name: the directory a statement runs in, the texts
//! a local shell runs, a property read, an option's role, and the script files
//! a call runs. Expected verdicts and views are Python's `file_read.run` on the
//! same command in the same tree.

use serde_json::json;

use super::super::run;
use crate::hook::checks::test_support::{PROSE, Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::verdict::Opinion;

fn bash(cmd: &str, cwd: &str) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, "Bash", &json!({"command": cmd}), cwd),
        &Config::default(),
    )
    .unwrap()
}

/// The view a deny names.
fn view(cmd: &str, cwd: &str) -> String {
    let (_, detail) = denied(bash(cmd, cwd));
    detail["view"].as_str().unwrap().to_owned()
}

fn tree(files: &[(&str, &str)]) -> Scratch {
    let dir = Scratch::new();
    for (name, text) in files {
        if let Some((folder, _)) = name.rsplit_once('/') {
            std::fs::create_dir_all(dir.0.join(folder)).unwrap();
        }
        dir.file(name, text);
    }
    dir
}

#[test]
fn an_operand_is_judged_in_the_directory_a_cd_moved_the_statement_to() {
    let dir = tree(&[("sub/.env", PROSE)]);
    let (message, _) = denied(bash("cd sub && cat .env", &dir.path()));
    // Resolved where the `cd` led, the file is there and holds no names.
    assert!(
        message.contains("(none readable: not key/value shaped)"),
        "{message}"
    );
    let (_, detail) = denied(bash("cd sub && cat .e*", &dir.path()));
    assert_eq!(detail["operand"], ".e*");
    assert_eq!(bash("cat .e*", &dir.path()), None);
    // A `cd` that may fail leaves both directories, and each is judged.
    let (_, detail) = denied(bash("cd sub; cat .e*", &dir.path()));
    assert_eq!(detail["operand"], ".e*");
}

#[test]
fn of_several_directories_the_one_holding_the_file_is_reported() {
    let dir = tree(&[("sub/x", PROSE), (".env", PROSE)]);
    let (message, _) = denied(bash("cd sub; cat .env", &dir.path()));
    assert!(
        message.contains("(none readable: not key/value shaped)"),
        "{message}"
    );
}

#[test]
fn a_property_read_in_inline_code_is_no_path_and_a_string_still_is() {
    let dir = Scratch::new();
    assert_eq!(bash("node -e 'use(s.env)'", &dir.path()), None);
    let (_, detail) = denied(bash("node -e 'readFileSync(\"prod.env\")'", &dir.path()));
    assert_eq!(detail["operand"], "prod.env");
}

#[test]
fn a_message_is_no_path_and_a_pattern_option_loses_only_its_expansion() {
    let dir = tree(&[(".npmrc", PROSE)]);
    for cmd in [
        "git commit -m 'read .env'",
        "git commit -m .env",
        "git commit -am .env",
        "gh issue create --title .env",
        "gh pr create --body=.npmrc",
    ] {
        assert_eq!(bash(cmd, &dir.path()), None, "{cmd}");
    }
    assert_eq!(bash("grep --exclude=.* -r x .", &dir.path()), None);
    let (_, detail) = denied(bash("grep --regexp=.npmrc x", &dir.path()));
    assert_eq!(detail["operand"], ".npmrc");
}

#[test]
fn only_a_substitution_or_a_here_document_a_local_shell_runs_is_a_command() {
    let dir = Scratch::new();
    assert_eq!(bash("echo 'the $(cat .env) idiom'", &dir.path()), None);
    assert_eq!(
        view("echo \"$(cat .env)\"", &dir.path()),
        "the body of a `$( … )` command substitution"
    );
    assert_eq!(
        view("bash <<EOF\ncat .env\nEOF", &dir.path()),
        "the here-document fed to a shell"
    );
}

#[test]
fn a_script_the_call_runs_is_refused_only_where_it_prints_the_file() {
    for script in ["cat .env\n", "F=.env\ncat $F\n", "f() { cat .env; }\nf\n"] {
        let dir = tree(&[("run.sh", script), (".env", PROSE)]);
        let expected = format!(
            "the script {}/run.sh, which this call runs and which prints it",
            dir.path()
        );
        assert_eq!(view("bash run.sh", &dir.path()), expected, "{script:?}");
    }
    for script in [
        "source .env\n",
        "T=$(cat .env)\n",
        "cat .env > /tmp/x\n",
        "f() { cat .env; }\necho hi\n",
        "grep -q X .env\n",
    ] {
        let dir = tree(&[("run.sh", script), (".env", PROSE)]);
        assert_eq!(bash("bash run.sh", &dir.path()), None, "{script:?}");
    }
}

#[test]
fn a_long_quoted_word_is_asked_whether_it_keeps_its_glob_once_not_once_per_candidate() {
    use super::super::statements::GLOB_READS;
    let dir = Scratch::new();
    let program = "$a.b ".repeat(400);
    GLOB_READS.with(|n| n.set(0));
    assert_eq!(bash(&format!("perl -e '{program}'"), &dir.path()), None);
    // One word holding hundreds of candidates, read through the three views of
    // the call: once per view at most, never once per candidate.
    let reads = GLOB_READS.with(std::cell::Cell::get);
    assert!((1..=3).contains(&reads), "{reads} reads");
}
