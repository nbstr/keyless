use super::*;

#[test]
fn the_unions_are_pythons() {
    assert!(
        joining_call(Some("pathlib.PurePath")),
        "PATH_TYPES join JOINING_CALLS"
    );
    assert!(joining_call(Some("os.path.normpath")));
    assert!(!joining_call(Some("os.path.dirname")));
    assert!(transparent_call(Some("os.path.dirname")));
    assert!(transparent_call(Some("glob.iglob")));
    assert!(transparent_call(Some("pathlib.Path")));
    assert!(!transparent_call(None));
}

#[test]
fn a_missing_name_is_in_no_table() {
    assert!(!has(SAFE_CALLS, None));
    assert!(!starts(SAFE_PREFIXES, None));
    assert!(starts(SAFE_PREFIXES, Some("os.path.exists")));
    assert!(!starts(SAFE_PREFIXES, Some("os.pathx")));
}

/// Every table, as a set, against `python_tables.py` exported to
/// `tables.json`; the unions against Python's own unions.
#[test]
fn every_table_is_pythons() {
    let python: serde_json::Value = serde_json::from_str(include_str!("tables.json")).unwrap();
    let tables: [(&str, &[&str]); 24] = [
        ("OPENERS", OPENERS),
        ("PATH_TYPES", PATH_TYPES),
        ("ONE_TARGET", ONE_TARGET),
        ("BOTH_TARGETS", BOTH_TARGETS),
        ("SECOND_TARGET", SECOND_TARGET),
        ("RECEIVER_WRITES", RECEIVER_WRITES),
        ("OS_WRITE_FLAGS", OS_WRITE_FLAGS),
        ("OS_READ_FLAGS", OS_READ_FLAGS),
        ("AMBIGUOUS_CALLS", AMBIGUOUS_CALLS),
        ("AMBIGUOUS_PREFIXES", AMBIGUOUS_PREFIXES),
        ("AMBIGUOUS_MODULES", AMBIGUOUS_MODULES),
        ("CHDIR", CHDIR),
        ("JUDGED_MODULES", JUDGED_MODULES),
        ("OS_VALUES", OS_VALUES),
        ("SAFE_CALLS", SAFE_CALLS),
        ("SAFE_PREFIXES", SAFE_PREFIXES),
        ("SAFE_METHODS", SAFE_METHODS),
        ("TRANSPARENT_METHODS", TRANSPARENT_METHODS),
        ("SAME_VALUE_METHODS", SAME_VALUE_METHODS),
        ("DUNDERS_ALLOWED", DUNDERS_ALLOWED),
        ("HOME_CALLS", HOME_CALLS),
        ("CWD_CALLS", CWD_CALLS),
        ("EXTERNAL_NAMES", EXTERNAL_NAMES),
        ("EXTERNAL_CALLS", EXTERNAL_CALLS),
    ];
    let set = |name: &str| -> Vec<String> {
        let mut v: Vec<String> = python[name]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect();
        v.sort();
        v
    };
    for (name, table) in tables {
        let mut ours: Vec<String> = table.iter().map(|s| (*s).to_owned()).collect();
        ours.sort();
        ours.dedup();
        assert_eq!(ours.len(), table.len(), "{name} repeats an entry");
        assert_eq!(ours, set(name), "{name}");
    }
    for name in set("JOINING_CALLS") {
        assert!(joining_call(Some(&name)), "{name}");
    }
    for name in set("TRANSPARENT_CALLS") {
        assert!(transparent_call(Some(&name)), "{name}");
    }
    let all: Vec<&str> = tables.iter().flat_map(|(_, t)| t.iter().copied()).collect();
    for probe in all {
        let joining = set("JOINING_CALLS").contains(&probe.to_owned());
        let transparent = set("TRANSPARENT_CALLS").contains(&probe.to_owned());
        assert_eq!(joining_call(Some(probe)), joining, "{probe}");
        assert_eq!(transparent_call(Some(probe)), transparent, "{probe}");
    }
    assert_eq!(
        python.as_object().unwrap().len(),
        26,
        "a table was added in Python"
    );
}
