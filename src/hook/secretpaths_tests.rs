//! The rules of `secretpaths` by name. `tests/hook_paths.rs` holds the port to
//! the Python module on every recorded and generated call.

use serde_json::{Value, json};

use super::{Judge, Origin, is_allowed, is_protected, resolve};
use crate::hook::config::Config;
use crate::hook::pyos::Host;

fn host() -> Host {
    Host {
        home_var: Some("/h".to_owned()),
        cwd: Some("/w".to_owned()),
    }
}

fn protected(candidate: &str) -> Option<(String, Origin)> {
    let cfg = Config::default();
    is_protected(candidate, "/p", &cfg.protected, &cfg.allowed, true, &host())
        .unwrap()
        .map(|p| (p.pattern, p.origin))
}

#[test]
fn the_allow_list_wins_and_the_origin_is_named() {
    assert_eq!(
        protected(".env"),
        Some((".env".to_owned(), Origin::Literal))
    );
    assert_eq!(protected(".env.example"), None);
    assert_eq!(protected("process.env"), None);
    assert_eq!(
        protected("~/.aws/credentials").map(|p| p.1),
        Some(Origin::Home)
    );
    assert_eq!(protected("$HOME/.npmrc").map(|p| p.1), Some(Origin::Home));
    assert_eq!(
        protected("'.env'"),
        Some((".env".to_owned(), Origin::Literal))
    );
    assert_eq!(protected(".env/"), None);
    assert_eq!(protected("a==.env"), None);
}

#[test]
fn a_list_in_a_pattern_list_raises_as_python_does() {
    let allowed: Vec<Value> = vec![json!(["x"])];
    assert!(is_allowed(".env", "/p", &allowed, true, &host()).is_err());
    let empty: Vec<Value> = vec![json!([])];
    assert_eq!(
        is_allowed(".env", "/p", &empty, true, &host()).unwrap(),
        None
    );
}

#[test]
fn resolve_refuses_what_it_cannot_name() {
    let r = |c: &str| resolve(c, "/p", &host()).unwrap();
    assert_eq!(r("~/.env"), Some("/h/.env".to_owned()));
    assert_eq!(r("~other/.env"), None);
    assert_eq!(r("$HOME/.env"), None);
    assert_eq!(r("a/../b"), Some("/p/b".to_owned()));
    assert_eq!(
        resolve("b", "rel", &host()).unwrap(),
        Some("/w/b".to_owned())
    );
    let gone = Host {
        home_var: None,
        cwd: None,
    };
    assert!(resolve("b", "", &gone).is_err());
}

fn home(at: &str) -> Host {
    Host {
        home_var: Some(at.to_owned()),
        cwd: Some("/w".to_owned()),
    }
}

/// A pattern's `~` is worked out per `HOME`: a process that judges under two
/// `HOME`s gets each one's answer, in either order, however often it asks.
#[test]
fn two_homes_in_one_process_expand_a_pattern_their_own_way() {
    let protected = vec![json!("~/.aws/credentials")];
    let mine = |cand: &str, h: &Host| {
        is_protected(cand, "/p", &protected, &[], true, h)
            .unwrap()
            .is_some()
    };
    let (one, two) = (home("/h1"), home("/h2"));
    for _ in 0..2 {
        assert!(mine("/h1/.aws/credentials", &one));
        assert!(!mine("/h1/.aws/credentials", &two));
        assert!(mine("/h2/.aws/credentials", &two));
        assert!(!mine("/h2/.aws/credentials", &one));
    }
}

/// A pattern whose expansion raises raises every time it is asked.
#[test]
fn a_pattern_that_cannot_expand_raises_every_time() {
    let protected = vec![json!("~a\0b/x")];
    for _ in 0..2 {
        assert!(is_protected("/x", "/p", &protected, &[], true, &host()).is_err());
    }
}

/// A directory of its own under the system temporary directory, removed on
/// drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("kl-judge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(std::fs::canonicalize(&dir).unwrap())
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A judge gives each candidate its answer, for both glob settings, on a
/// first ask and on every ask after it, in any order.
#[test]
fn a_judge_answers_each_candidate_on_every_ask() {
    let dir = Scratch::new("same");
    std::fs::write(dir.0.join("app.env"), "A=1\n").unwrap();
    let cfg = Config::default();
    let h = host();
    let mut judge = Judge::new(&cfg.protected, &cfg.allowed, &h);
    let literal = Some((".env", Origin::Literal));
    let home = Some(("~/.aws/credentials", Origin::Home));
    // (candidate, with glob expansion, without it)
    let expected = [
        (".env", literal, literal),
        ("a*", Some(("*.env", Origin::Glob)), None),
        ("src/main.rs", None, None),
        ("~/.aws/credentials", home, home),
        (".env.example", None, None),
    ];
    for _ in 0..2 {
        for (cand, with_globs, without) in expected {
            for (globs, want) in [(true, with_globs), (false, without), (true, with_globs)] {
                let got = judge.is_protected(cand, dir.path(), globs).unwrap();
                let got = got.as_ref().map(|p| (p.pattern.as_str(), p.origin));
                assert_eq!(got, want, "{cand} {globs}");
            }
        }
    }
}

/// Glob expansion is part of the question: the same candidate asked with and
/// without it gets each answer, in either order.
#[test]
fn a_judge_keeps_the_glob_setting_apart() {
    let dir = Scratch::new("glob");
    std::fs::write(dir.0.join("app.env"), "A=1\n").unwrap();
    let cfg = Config::default();
    let h = host();
    let mut judge = Judge::new(&cfg.protected, &cfg.allowed, &h);
    assert_eq!(judge.is_protected("a*", dir.path(), false).unwrap(), None);
    assert_eq!(
        judge
            .is_protected("a*", dir.path(), true)
            .unwrap()
            .map(|p| p.origin),
        Some(Origin::Glob)
    );
    assert_eq!(judge.is_protected("a*", dir.path(), false).unwrap(), None);
}

/// A judge is one call's: a later call, in the same process, judges the
/// filesystem as it is then, and its own lists, never what an earlier judge
/// saw.
#[test]
fn a_judge_keeps_nothing_for_the_next_call() {
    let dir = Scratch::new("next");
    let cfg = Config::default();
    let h = host();
    {
        let mut first = Judge::new(&cfg.protected, &cfg.allowed, &h);
        assert_eq!(
            first.is_protected("notes.txt", dir.path(), true).unwrap(),
            None
        );
    }
    std::fs::write(dir.0.join("real.env"), "A=1\n").unwrap();
    std::os::unix::fs::symlink(dir.0.join("real.env"), dir.0.join("notes.txt")).unwrap();
    let mut second = Judge::new(&cfg.protected, &cfg.allowed, &h);
    assert_eq!(
        second
            .is_protected("notes.txt", dir.path(), true)
            .unwrap()
            .map(|p| p.origin),
        Some(Origin::Symlink)
    );
    let pem_only = vec![json!("*.pem")];
    let mut third = Judge::new(&pem_only, &cfg.allowed, &h);
    assert_eq!(
        third.is_protected("notes.txt", dir.path(), true).unwrap(),
        None
    );
}

/// A process handed more `~` patterns than the expansion cache keeps does not
/// grow without bound, and still expands each one under its own `HOME`.
#[test]
fn a_full_expansion_cache_starts_again_and_still_answers() {
    let h = host();
    for i in 0..super::HOMED_KEPT + 5 {
        let protected = vec![json!(format!("~/.config/kl-p{i}"))];
        let hit = |cand: &str| {
            is_protected(cand, "/p", &protected, &[], true, &h)
                .unwrap()
                .is_some()
        };
        assert!(hit(&format!("/h/.config/kl-p{i}")));
        assert!(!hit("/h/.config/kl-q"));
    }
    let kept = super::HOMED.with(|cell| cell.borrow().len());
    assert!(kept <= super::HOMED_KEPT, "{kept} expansions kept");
}

/// The directory is part of the question: one candidate asked from two
/// directories gets each one's answer, in either order.
#[test]
fn a_judge_keeps_directories_apart() {
    let holds = Scratch::new("holds");
    let empty = Scratch::new("empty");
    std::fs::write(holds.0.join("real.env"), "A=1\n").unwrap();
    std::os::unix::fs::symlink(holds.0.join("real.env"), holds.0.join("notes.txt")).unwrap();
    let cfg = Config::default();
    let h = host();
    let mut judge = Judge::new(&cfg.protected, &cfg.allowed, &h);
    for _ in 0..2 {
        assert_eq!(
            judge
                .is_protected("notes.txt", holds.path(), true)
                .unwrap()
                .map(|p| p.origin),
            Some(Origin::Symlink)
        );
        assert_eq!(
            judge.is_protected("notes.txt", empty.path(), true).unwrap(),
            None
        );
    }
}
