//! Each function against answers CPython gave for the same input. The
//! differential harness (`tests/hook_paths.rs`) compares far more inputs
//! against a live interpreter; these pin the corners by name.

use std::os::unix::fs::symlink;

use super::{Host, expanduser, fnmatch, is_space, normpath, realpath, split, splitext, strip};

#[test]
fn normpath_is_cpythons() {
    for (input, want) in [
        ("", "."),
        ("/", "/"),
        ("//", "//"),
        ("///", "/"),
        ("//a//b/", "//a/b"),
        ("a/../..", ".."),
        ("/../a", "/a"),
        ("./.", "."),
        ("a/./b/../c", "a/c"),
        ("../../x", "../../x"),
        ("//..", "//"),
    ] {
        assert_eq!(normpath(input), want, "{input:?}");
    }
}

#[test]
fn split_and_splitext_are_cpythons() {
    for (input, head, tail) in [
        ("a/b", "a", "b"),
        ("/a", "/", "a"),
        ("a/", "a", ""),
        ("//a//b", "//a", "b"),
        ("///x", "///", "x"),
        ("x", "", "x"),
    ] {
        assert_eq!(
            split(input),
            (head.to_owned(), tail.to_owned()),
            "{input:?}"
        );
    }
    for (input, root, ext) in [
        (".cfg", ".cfg", ""),
        ("a.b.c", "a.b", ".c"),
        ("..x", "..x", ""),
        (".a.b", ".a", ".b"),
        ("a/.b", "a/.b", ""),
        ("a.d/x", "a.d/x", ""),
        ("x.", "x", "."),
    ] {
        assert_eq!(splitext(input), (root, ext), "{input:?}");
    }
}

#[test]
fn fnmatch_keeps_every_quirk_of_translate() {
    for (name, pattern, want) in [
        ("a", "[!]", false),
        ("!", "[!]", false),
        ("a]", "[!]]", false),
        ("b", "[]-a]", false),
        ("-", "[a-]", true),
        ("[", "[", true),
        ("ab", "a*b", true),
        ("a/b", "a?b", true),
        ("x", "[z-a]", false),
        ("\\", "[\\]", true),
        ("é", "[é-ê]", true),
        ("-", "[--0]", true),
        (".", "[--0]", true),
        ("c", "[a-c]", true),
        ("d", "[a-c]", false),
        ("a\nb", "a*b", true),
        ("aXbYb", "a*b*b", true),
        ("aXbY", "a*b*b", false),
    ] {
        assert_eq!(fnmatch(name, pattern), want, "{name:?} {pattern:?}");
    }
}

#[test]
fn strip_counts_what_isspace_counts() {
    assert!(is_space('\u{1c}') && is_space('\u{a0}') && is_space('\u{3000}'));
    assert!(!is_space('\u{200b}') && !is_space('\u{feff}'));
    assert_eq!(strip("\u{1f} a \u{85}"), "a");
}

#[test]
fn expanduser_reads_home_as_python_does() {
    let host = |home: Option<&str>| Host {
        home_var: home.map(str::to_owned),
        cwd: Some("/".to_owned()),
    };
    assert_eq!(expanduser("~", &host(Some("/h/"))).unwrap(), "/h");
    assert_eq!(expanduser("~/foo", &host(Some(""))).unwrap(), "/foo");
    assert_eq!(expanduser("~", &host(Some(""))).unwrap(), "/");
    assert_eq!(
        expanduser("~no-such-user-here/x", &host(Some("/h"))).unwrap(),
        "~no-such-user-here/x"
    );
    assert!(expanduser("~a\0b/x", &host(Some("/h"))).is_err());
    // Unset HOME asks the password database, as Python does.
    let passwd = nix::unistd::User::from_uid(nix::unistd::getuid())
        .unwrap()
        .unwrap()
        .dir;
    assert_eq!(
        expanduser("~/foo", &host(None)).unwrap(),
        format!("{}/foo", passwd.to_string_lossy().trim_end_matches('/'))
    );
}

#[test]
fn realpath_follows_links_and_stops_at_a_loop() {
    let dir = std::env::temp_dir().join(format!("kl-realpath-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("real")).unwrap();
    let dir = dir.canonicalize().unwrap();
    symlink(dir.join("real"), dir.join("link")).unwrap();
    symlink("b", dir.join("a")).unwrap();
    symlink("a", dir.join("b")).unwrap();
    let host = Host {
        home_var: None,
        cwd: Some("/".to_owned()),
    };
    let root = dir.to_string_lossy();
    assert_eq!(
        realpath(&format!("{root}/link/x/../y"), &host),
        format!("{root}/real/y")
    );
    assert_eq!(realpath(&format!("{root}/a"), &host), format!("{root}/a"));
    let _ = std::fs::remove_dir_all(&dir);
}
