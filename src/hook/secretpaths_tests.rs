//! The rules of `secretpaths` by name. `tests/hook_paths.rs` holds the port to
//! the Python module on every recorded and generated call.

use serde_json::{Value, json};

use super::{Origin, is_allowed, is_protected, resolve};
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
