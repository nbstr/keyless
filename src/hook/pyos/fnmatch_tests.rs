use super::*;

/// Every quirk the module header names, and the shapes the protected and
/// allowed lists use.
const CASES: &[(&str, &str)] = &[
    (".env", ".env"),
    ("app.env", "*.env"),
    ("app.env", "*.pem"),
    ("key.pem", "*.pem"),
    (".env.local", ".env.*"),
    ("id_rsa.pub", "id_rsa*"),
    ("a/b", "a?b"),
    ("x", "[!]"),
    ("!", "[!]"),
    ("]", "[]]"),
    ("b", "[c-a]"),
    ("[", "["),
    ("ab", "a*b"),
    ("a\nb", "a*b"),
    ("abc", "[a-c][a-c][a-c]"),
    ("abd", "[!d]*d"),
];

/// The cache answers what a compile done afresh answers, on a first ask and
/// on every ask after it, in any order.
#[test]
fn the_cache_answers_what_a_fresh_compile_answers() {
    for _ in 0..3 {
        for &(name, pattern) in CASES {
            let fresh = matches(&compile(pattern), &name.chars().collect::<Vec<_>>());
            assert_eq!(
                fnmatch(name, pattern),
                fresh,
                "{name:?} against {pattern:?}"
            );
        }
    }
}

/// Two patterns asked in one process keep their own tokens: an answer for one
/// is never served for the other. `*.env` and `*.pem` are the same length, so
/// a cache keyed by anything coarser than the pattern answers one with the
/// other's tokens.
#[test]
fn two_patterns_in_one_process_keep_their_own_tokens() {
    assert!(fnmatch("app.env", "*.env"));
    assert!(!fnmatch("app.env", "*.pem"));
    assert!(fnmatch("key.pem", "*.pem"));
    assert!(!fnmatch("key.pem", "*.env"));
    assert_eq!(
        filter(vec!["a.env".into(), "b.pem".into()], "*.pem"),
        vec!["b.pem".to_owned()]
    );
    assert_eq!(
        filter(vec!["a.env".into(), "b.pem".into()], "*.env"),
        vec!["a.env".to_owned()]
    );
}

/// A process handed more patterns than the cache keeps does not grow without
/// bound, and still answers every pattern correctly after starting again.
#[test]
fn a_full_cache_starts_again_and_still_answers() {
    for i in 0..KEPT + 5 {
        let pattern = format!("p{i}*");
        assert!(fnmatch(&format!("p{i}x"), &pattern));
        assert!(!fnmatch("q", &pattern));
    }
    let kept = COMPILED.with(|cell| cell.borrow().len());
    assert!(kept <= KEPT, "the cache holds {kept} patterns, past {KEPT}");
    assert!(fnmatch("app.env", "*.env"));
    assert!(!fnmatch("app.env", "*.pem"));
}
