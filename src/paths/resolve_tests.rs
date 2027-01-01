use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{Resolution, VARIABLES};

/// The table both languages are held to. Python reads the same file in
/// `hooks/tests/test_paths.py`.
const TABLE: &str = include_str!("../../hooks/tests/paths_resolver.json");

fn resolve(env: &HashMap<String, String>, passwd: Option<&str>, flag: Option<&str>) -> Resolution {
    Resolution::from_lookup(
        |name| env.get(name).map(OsString::from),
        || passwd.map(PathBuf::from),
        flag.map(Path::new),
    )
}

#[test]
fn resolver_table() {
    let table: Value = serde_json::from_str(TABLE).expect("the table parses");
    let cases = table["cases"].as_array().expect("a list of cases");
    let mut compared = 0;
    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let env: HashMap<String, String> = case["env"]
            .as_object()
            .expect("an env object")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().expect("a string value").to_owned()))
            .collect();
        for key in env.keys() {
            assert!(
                VARIABLES.contains(&key.as_str()),
                "{name}: `{key}` is not a variable the rule reads"
            );
        }
        let got = resolve(
            &env,
            case["passwd"].as_str(),
            case["claude_dir_flag"].as_str(),
        );
        let expect = case["expect"].as_object().expect("an expect object");
        assert_eq!(
            expect.len(),
            got.named().len(),
            "{name}: every path is expected"
        );
        for (key, located) in got.named() {
            let want = &expect[key];
            assert_eq!(
                (
                    located.path.to_str().expect("utf-8"),
                    located.source.as_str()
                ),
                (
                    want[0].as_str().expect("a path"),
                    want[1].as_str().expect("a source")
                ),
                "{name}: {key}"
            );
            compared += 1;
        }
    }
    // Every case names all thirteen paths; a table that shrank is a table that
    // stopped saying something.
    assert!(cases.len() >= 18, "the table holds {} cases", cases.len());
    assert_eq!(compared, cases.len() * 13);
}

#[test]
fn the_process_environment_resolves_without_panicking() {
    let got = Resolution::discover(None);
    assert!(got.hooks_config.path.ends_with("hooks.json"));
    assert!(got.config.path.ends_with("config.json"));
}
