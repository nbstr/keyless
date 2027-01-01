//! The merge rules of `super`, one rule a test.
use std::path::Path;

use serde_json::{Value, json};

use super::{Config, PROJECT_FILE, load};
use crate::hook::env::Env;

struct Fixture {
    root: std::path::PathBuf,
    env: Env,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("keyless-hook-config-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("project")).unwrap();
        let home = root.join("home");
        let env = Env::from_lookup(|name| match name {
            "HOME" => Some(home.clone().into_os_string()),
            _ => None,
        });
        Fixture { root, env }
    }
    fn user(&self, body: &str) {
        let path = self.env.config_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    fn project(&self, body: &str) {
        std::fs::write(self.root.join("project").join(PROJECT_FILE), body).unwrap();
    }
    fn load(&self) -> Config {
        load(self.root.join("project").to_str().unwrap(), &self.env)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn s(list: &[Value]) -> Vec<&str> {
    list.iter().filter_map(Value::as_str).collect()
}

#[test]
fn with_no_files_the_defaults_stand_and_nothing_is_an_error() {
    let f = Fixture::new("none");
    let cfg = f.load();
    assert_eq!(cfg, Config::default());
    assert!(cfg.enabled && !cfg.observe && cfg.errors.is_empty());
}

#[test]
fn a_key_replaces_and_an_add_key_extends() {
    let f = Fixture::new("merge");
    f.user(r#"{"non_readers": ["ls", 7, ["x"]], "non_readers_add": ["cat"], "allowed_add": ["*.txt"]}"#);
    let cfg = f.load();
    assert_eq!(
        cfg.non_readers,
        vec![json!("ls"), json!(["x"]), json!("cat")]
    );
    assert_eq!(s(&cfg.allowed).last(), Some(&"*.txt"));
    assert_eq!(cfg.allowed.len(), Config::default().allowed.len() + 1);
}

#[test]
fn a_project_key_replaces_the_persons_key_of_the_same_name() {
    let f = Fixture::new("project");
    f.user(r#"{"protected_add": ["mine.txt"], "allowed_add": ["kept.txt"]}"#);
    f.project(r#"{"protected_add": ["theirs.txt"]}"#);
    let cfg = f.load();
    let protected = s(&cfg.protected);
    assert!(protected.contains(&"theirs.txt"));
    assert!(!protected.contains(&"mine.txt"));
    assert!(s(&cfg.allowed).contains(&"kept.txt"));
}

#[test]
fn the_project_file_cannot_set_either_switch() {
    let f = Fixture::new("switches");
    f.project(r#"{"enabled": false, "observe": true}"#);
    let cfg = f.load();
    assert!(cfg.enabled);
    assert!(!cfg.observe);
}

#[test]
fn the_persons_file_sets_the_switches_only_with_literal_booleans() {
    let f = Fixture::new("literal");
    f.user(r#"{"enabled": false, "observe": true}"#);
    let cfg = f.load();
    assert!(!cfg.enabled && cfg.observe);
    f.user(r#"{"enabled": 0, "observe": 1}"#);
    let cfg = f.load();
    assert!(cfg.enabled && !cfg.observe);
}

#[test]
fn a_file_that_does_not_parse_leaves_the_defaults_and_is_recorded() {
    let f = Fixture::new("broken");
    f.user(r#"{"enabled": false, "protected": ["#);
    let cfg = f.load();
    assert!(cfg.enabled);
    assert_eq!(cfg.protected, Config::default().protected);
    assert_eq!(cfg.errors.len(), 1);
    f.user("[1, 2]");
    let cfg = f.load();
    assert!(cfg.errors.is_empty());
    assert_eq!(cfg, Config::default());
}

#[test]
fn no_project_file_is_read_without_a_directory_to_read_it_from() {
    let f = Fixture::new("nocwd");
    f.project(r#"{"protected": []}"#);
    let cfg = load("", &f.env);
    assert_eq!(cfg.protected, Config::default().protected);
    let missing = f.root.join("absent");
    assert!(!Path::new(&missing).exists());
    let cfg = load(missing.to_str().unwrap(), &f.env);
    assert_eq!(cfg.protected, Config::default().protected);
}

/// The premise of `secretpaths::ALLOW_LIST_REMEDY`: the bare key drops every
/// default exemption, `allowed_add` keeps them all — from either file.
#[test]
fn the_bare_allowed_key_drops_the_defaults_and_allowed_add_keeps_them() {
    let defaults = Config::default().allowed;
    assert!(s(&defaults).contains(&".env.example"));

    let f = Fixture::new("allowed-bare");
    f.user(r#"{"allowed": ["fixtures/.env"]}"#);
    assert_eq!(s(&f.load().allowed), vec!["fixtures/.env"]);

    let f = Fixture::new("allowed-add");
    f.user(r#"{"allowed_add": ["fixtures/.env"]}"#);
    let mut expected = s(&defaults);
    expected.push("fixtures/.env");
    assert_eq!(s(&f.load().allowed), expected);

    let f = Fixture::new("allowed-add-project");
    f.project(r#"{"allowed_add": ["fixtures/.env"]}"#);
    assert_eq!(s(&f.load().allowed), expected);
}
