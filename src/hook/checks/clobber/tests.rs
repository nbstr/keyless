//! KL-CLOBBER's rules by name. `tests/hook_parity.rs` holds the port to the
//! Python check on every corpus case.

use serde_json::{Value, json};

use super::ln::{ln_args, ln_pairs};
use super::run;
use crate::hook::checks::test_support::{PROSE, Scratch, call, denied};
use crate::hook::config::Config;
use crate::hook::event::Event;
use crate::hook::pyos::Host;
use crate::hook::verdict::Opinion;

fn bash(cmd: &str, cwd: &str) -> Option<Opinion> {
    run(
        &call(Event::PreToolUse, "Bash", &json!({"command": cmd}), cwd),
        &Config::default(),
    )
    .unwrap()
}

fn detail(opinion: Option<Opinion>) -> (String, Value) {
    let (message, detail) = denied(opinion);
    (message, Value::Object(detail))
}

#[test]
fn a_forced_link_onto_a_real_credential_file_is_refused() {
    let dir = Scratch::new();
    let env = dir.file(".env", PROSE);
    for cmd in [
        "ln -sf /elsewhere/.env .env",
        "ln -f /elsewhere/x .env",
        "ln --force -s /x .env",
    ] {
        let (message, d) = detail(bash(cmd, &dir.path()));
        assert!(message.starts_with(&format!("[KL-CLOBBER] `ln -f` would replace {env}, which matched the protected pattern `.env`")), "{cmd}: {message}");
        assert_eq!(d["verb"], "ln");
        assert_eq!(d["path"], env.as_str());
    }
    assert_eq!(
        bash("ln -sft . /elsewhere/.env", &dir.path()),
        None,
        "`.` resolves to no directory"
    );
}

#[test]
fn a_link_where_nothing_exists_or_onto_a_link_passes() {
    let dir = Scratch::new();
    assert_eq!(bash("ln -s /elsewhere/.env .env", &dir.path()), None);
    std::os::unix::fs::symlink("/elsewhere/.env", dir.0.join(".env")).unwrap();
    assert_eq!(bash("ln -sf /other/.env .env", &dir.path()), None);
    dir.file("plain.txt", PROSE);
    assert_eq!(
        bash("ln -sf /x plain.txt", &dir.path()),
        None,
        "not protected"
    );
    let env = dir.file(".env.local", PROSE);
    let _ = env;
    assert_eq!(bash("ln -s /x .env.local", &dir.path()), None, "not forced");
}

#[test]
fn a_link_onto_its_own_path_is_refused_whatever_the_flags() {
    let dir = Scratch::new();
    let me = format!("{}/x.txt", dir.path());
    for cmd in [format!("ln -s {me} x.txt"), format!("ln -sf {me} {me}")] {
        let (message, d) = detail(bash(&cmd, &dir.path()));
        assert!(
            message.contains("This link would point at its own path"),
            "{cmd}"
        );
        assert_eq!(d["self"], true);
    }
}

#[test]
fn a_removal_of_a_real_credential_file_is_refused() {
    let dir = Scratch::new();
    let env = dir.file(".env", PROSE);
    for (cmd, verb) in [
        ("rm .env", "rm"),
        ("rm -f -- .env", "rm"),
        ("unlink .env", "unlink"),
        ("shred -u .env", "shred"),
        ("rm .e*", "rm"),
    ] {
        let (message, d) = detail(bash(cmd, &dir.path()));
        assert!(
            message.starts_with(&format!("[KL-CLOBBER] `{verb}` would destroy {env}")),
            "{cmd}: {message}"
        );
        assert_eq!(d["verb"], verb);
    }
    assert_eq!(bash("rm missing.env.nothing", &dir.path()), None);
    assert_eq!(bash("cat .env", &dir.path()), None, "a reader is KL-FILE's");
}

#[test]
fn a_removal_of_a_link_passes_except_shred() {
    let dir = Scratch::new();
    let real = dir.file("real.env", PROSE);
    std::os::unix::fs::symlink(&real, dir.0.join(".env")).unwrap();
    assert_eq!(bash("rm .env", &dir.path()), None);
    assert!(bash("shred .env", &dir.path()).is_some());
}

#[test]
fn a_failed_cd_is_followed_too() {
    let dir = Scratch::new();
    dir.file(".env", PROSE);
    assert!(bash("cd /no/such/dir; rm .env", &dir.path()).is_some());
    assert_eq!(bash("cd /no/such/dir && rm .env", &dir.path()), None);
}

#[test]
fn ln_reads_its_three_shapes() {
    let host = Host {
        home_var: Some("/h".into()),
        cwd: Some("/w".into()),
    };
    let pairs = |rest: &str| ln_pairs(&ln_args(rest), "/w", &host).unwrap();
    assert_eq!(
        pairs("-s /a/b"),
        vec![("/a/b".to_owned(), "/w/b".to_owned())]
    );
    assert_eq!(
        pairs("-s /a/b c"),
        vec![("/a/b".to_owned(), "/w/c".to_owned())]
    );
    assert_eq!(
        pairs("/a/x /a/y /d"),
        vec![
            ("/a/x".to_owned(), "/d/x".to_owned()),
            ("/a/y".to_owned(), "/d/y".to_owned())
        ]
    );
    assert_eq!(
        pairs("-t /d /a/x"),
        vec![("/a/x".to_owned(), "/d/x".to_owned())]
    );
    assert_eq!(
        pairs("--target-directory=/d /a/x/"),
        vec![("/a/x/".to_owned(), "/d/x".to_owned())]
    );
    assert_eq!(
        pairs("-S .bak /a/x y"),
        vec![("/a/x".to_owned(), "/w/y".to_owned())]
    );
    assert_eq!(pairs("-- -s y"), vec![("-s".to_owned(), "/w/y".to_owned())]);
    let args = ln_args("-sfn a b");
    assert!(args.force && args.symbolic && args.no_deref);
}

#[test]
fn both_refusals_offer_allowed_add_and_never_the_replacing_key() {
    use super::message::{remove_message, replace_message};
    use crate::hook::secretpaths::ALLOW_LIST_REMEDY;
    for message in [
        replace_message("ln", "/p/.env", ".env"),
        remove_message("rm", "/p/.env", ".env"),
    ] {
        assert!(
            message.ends_with(&format!(
                "add it to {ALLOW_LIST_REMEDY}, and this refusal stops for it."
            )),
            "{message}"
        );
        assert!(!message.contains("to `allowed` in"), "{message}");
    }
}
