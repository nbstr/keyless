use super::*;

#[test]
fn every_wrapper_is_named_once() {
    let mut names: Vec<&str> = GRAMMAR.iter().map(|g| g.wrapper).collect();
    let before = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), before);
    assert!(is_wrapper("sudo") && is_wrapper("runuser") && is_wrapper("flock"));
    assert!(!is_wrapper("cat") && !is_wrapper(""));
}

#[test]
fn a_short_option_is_read_by_its_kind_and_an_unknown_one_says_so() {
    let sudo = grammar("sudo").unwrap();
    assert_eq!(sudo.short_kind('u'), Kind::Value);
    assert_eq!(sudo.short_kind('E'), Kind::Flag);
    assert_eq!(sudo.short_kind('h'), Kind::Ambiguous);
    assert_eq!(sudo.short_kind('z'), Kind::Unknown);
    assert_eq!(grammar("su").unwrap().short_kind('c'), Kind::Str);
    assert_eq!(grammar("xargs").unwrap().short_kind('i'), Kind::Optional);
}

#[test]
fn a_long_option_is_read_by_its_kind() {
    let env = grammar("env").unwrap();
    assert_eq!(env.long_kind("unset"), Kind::Value);
    assert_eq!(env.long_kind("split-string"), Kind::Str);
    assert_eq!(env.long_kind("block-signal"), Kind::Optional);
    assert_eq!(env.long_kind("help"), Kind::Flag);
    assert_eq!(env.long_kind("frobnicate"), Kind::Unknown);
}

#[test]
fn a_letter_named_twice_takes_its_last_kind_as_pythons_dict_does() {
    let g = Grammar {
        short: Short {
            flags: "x",
            ambiguous: "x",
            ..Short::NONE
        },
        long: Long {
            flags: &["y"],
            strings: &["y"],
            ..Long::NONE
        },
        ..Grammar::NONE
    };
    assert_eq!(g.short_kind('x'), Kind::Ambiguous);
    assert_eq!(g.long_kind("y"), Kind::Str);
}

#[test]
fn only_timeout_has_a_shape_and_it_is_pythons() {
    let timeout = grammar("timeout").unwrap();
    for ok in ["5", "1.5m", ".5", "5.", "inf", "infinity", "10d\n", "٣"] {
        assert!(timeout.fits_shape(ok), "{ok:?}");
    }
    for bad in ["KILL", "5x", "5\n\n", "", "-5"] {
        assert!(!timeout.fits_shape(bad), "{bad:?}");
    }
    assert!(grammar("chroot").unwrap().fits_shape("anything"));
}

#[test]
fn kinds_carry_pythons_names() {
    assert_eq!(Kind::Str.python(), "string");
    assert_eq!(Kind::Unknown.python(), "unknown");
}
