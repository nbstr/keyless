use std::ffi::OsString;
use std::path::PathBuf;

use super::moved;
use crate::hook::env::Env;
use crate::hook::pyos::Host;
use crate::hook::secretpaths::is_protected;
use crate::paths::Resolution;

fn resolved(pairs: &[(&str, &str)]) -> Resolution {
    let env: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    Resolution::from_lookup(
        |name| {
            env.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| OsString::from(v))
        },
        || Some(PathBuf::from("/pw")),
        None,
    )
}

#[test]
fn a_home_at_its_default_adds_nothing() {
    assert!(moved(&resolved(&[("HOME", "/h")])).is_empty());
}

#[test]
fn an_empty_variable_adds_nothing() {
    let got = moved(&resolved(&[
        ("HOME", "/h"),
        ("CODEX_HOME", ""),
        ("GEMINI_CLI_HOME", ""),
        ("COPILOT_HOME", ""),
        ("GROK_HOME", ""),
    ]));
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn each_variable_moves_its_own_agents_files() {
    let got = moved(&resolved(&[
        ("HOME", "/h"),
        ("CODEX_HOME", "/cx/"),
        ("GEMINI_CLI_HOME", "/gm"),
        ("COPILOT_HOME", "/cp"),
        ("GROK_HOME", "/gk"),
    ]));
    assert_eq!(
        got,
        [
            "/cx/auth.json",
            "/gm/.gemini/oauth_creds.json",
            "/gm/.gemini/gemini-credentials.json",
            "/gm/.gemini/mcp-oauth-tokens.json",
            "/gm/.gemini/a2a-oauth-tokens.json",
            "/cp/config.json",
            "/cp/providers.json",
            "/cp/mcp-oauth-config/*",
            "/cp/mcp-secrets/*",
            "/gk/auth.json",
            "/gk/mcp_credentials.json",
        ]
    );
}

#[test]
fn every_glob_character_in_a_moved_home_is_escaped() {
    let got = moved(&resolved(&[("HOME", "/h"), ("CODEX_HOME", "/a/c[x]*?/")]));
    assert_eq!(got, ["/a/c[[]x][*][?]/auth.json"]);
}

fn protected_under(env: &[(&str, &str)], path: &str) -> bool {
    let owned: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let env = Env::from_lookup(|name| {
        owned
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| OsString::from(v))
    });
    let config = crate::hook::config::load("", &env);
    let host = Host {
        home_var: Some("/h".to_owned()),
        cwd: Some("/".to_owned()),
    };
    is_protected(path, "/", &config.protected, &config.allowed, false, &host)
        .unwrap()
        .is_some()
}

#[test]
fn the_loaded_config_protects_the_moved_store_and_the_default_one() {
    let on = [
        ("HOME", "/h"),
        ("KEYLESS_HOOKS_CONFIG", "/nonexistent/hooks.json"),
        ("CODEX_HOME", "/cx"),
    ];
    assert!(protected_under(&on, "/cx/auth.json"));
    assert!(protected_under(&on, "/h/.codex/auth.json"));
    assert!(!protected_under(&on, "/cx/config.toml"));
    let off = [
        ("HOME", "/h"),
        ("KEYLESS_HOOKS_CONFIG", "/nonexistent/hooks.json"),
    ];
    assert!(!protected_under(&off, "/cx/auth.json"));
}

#[test]
fn a_store_basename_elsewhere_is_not_protected() {
    let env = [
        ("HOME", "/h"),
        ("KEYLESS_HOOKS_CONFIG", "/nonexistent/hooks.json"),
    ];
    for path in [
        "/work/project/auth.json",
        "/work/project/config.json",
        "/h/.config/keyless/config.json",
        "/h/.copilot/settings.json",
        "/h/.grok/config.toml",
    ] {
        assert!(!protected_under(&env, path), "{path}");
    }
    for path in [
        "/h/.codex/auth.json",
        "/h/.copilot/config.json",
        "/h/.copilot/mcp-oauth-config/s.json",
        "/h/.grok/auth.json",
    ] {
        assert!(protected_under(&env, path), "{path}");
    }
}

#[test]
fn a_moved_home_named_like_a_glob_protects_itself_and_no_other() {
    let on = [
        ("HOME", "/h"),
        ("KEYLESS_HOOKS_CONFIG", "/nonexistent/hooks.json"),
        ("CODEX_HOME", "/a/c[x]*"),
    ];
    assert!(protected_under(&on, "/a/c[x]*/auth.json"));
    assert!(!protected_under(&on, "/a/cx1/auth.json"));
}
