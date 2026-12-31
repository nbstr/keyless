//! `fingerprint`'s rules by name. `tests/hook_fingerprint.rs` holds `scan` to
//! Python's on generated text; these name each rule so a mutant that breaks
//! one fails here first. Every credential-shaped value is a decoy assembled at
//! run time, so no source line holds one.

use super::{Finding, MIN_DISTINCT, NAME_KEYED, apply, is_vendor, may_substitute, scan};

/// `n` characters of a varied alphanumeric run.
fn body(n: usize) -> String {
    "a1B2c3D4e5F6g7H8i9J0".chars().cycle().take(n).collect()
}

fn kinds(text: &str) -> Vec<&'static str> {
    scan(text, 64).into_iter().map(|f| f.kind).collect()
}

fn aws() -> String {
    format!("{}{}", "AK", "IA") + "QWERTYUIOP234567"
}

#[test]
fn a_vendor_prefix_is_proof_on_its_own() {
    assert_eq!(kinds(&format!("x = {}\n", aws())), ["aws_access_key"]);
    let pat = format!("{}{}", "gh", "p_") + &body(36);
    assert_eq!(kinds(&pat), ["github_pat"]);
    let key = format!("{}{}", "sk", "_live_") + &body(16);
    assert_eq!(kinds(&key), ["stripe_key"]);
    let block = format!("{} RSA PRIVATE KEY-----", "-----BEGIN");
    assert_eq!(kinds(&block), ["private_key_block"]);
}

#[test]
fn a_vendor_match_needs_a_word_boundary_on_both_sides() {
    assert!(kinds(&format!("x{}", aws())).is_empty());
    assert!(kinds(&format!("{}Z", aws())).is_empty());
    // One char too many for a fixed-length body leaves a word character after.
    assert!(
        kinds(
            &format!("{}{}", "npm", "_")
                .chars()
                .chain(body(37).chars())
                .collect::<String>()
        )
        .is_empty()
    );
    let npm: String = format!("{}{}", "npm", "_") + &body(36);
    assert_eq!(kinds(&npm), ["npm_token"]);
}

#[test]
fn a_run_is_given_back_until_a_boundary_holds() {
    // `-` is in the class and not a word character: the trailing `-` is given
    // back so the match ends on a boundary.
    let slack = format!("{}{}", "xo", "xb-") + &body(12) + "- tail";
    let found = scan(&slack, 64);
    assert_eq!(found.len(), 1);
    assert_eq!(&slack[found[0].start..found[0].end], &slack[..17]);
}

#[test]
fn a_bounded_run_past_its_bound_is_no_match() {
    let pat = format!("{}{}", "gh", "p_") + &body(252);
    assert!(kinds(&pat).is_empty());
}

#[test]
fn the_openai_shape_tries_each_infix_in_order() {
    let plain = format!("{}{}", "sk", "-") + &body(20);
    assert_eq!(kinds(&plain), ["openai_key"]);
    let project = format!("{}{}", "sk", "-proj-") + &body(20);
    assert_eq!(kinds(&project), ["openai_key"]);
    // A Unicode decimal digit is `\d`.
    let anthropic = format!("{}{}", "sk", "-ant-api\u{661}\u{662}-") + &body(20);
    assert_eq!(scan(&anthropic, 64)[0].end, anthropic.len());
}

#[test]
fn a_url_password_is_positional_and_has_a_floor_of_eight() {
    let url = format!("postgres://user:{}@db/x", body(10));
    assert_eq!(kinds(&url), ["url_password"]);
    assert!(kinds("postgres://user:hunter2@db/x").is_empty());
    // The scheme is a letter and one to fifteen more characters.
    let long = format!("{}://user:{}@db", "a".repeat(17), body(10));
    assert_eq!(
        kinds(&long),
        ["url_password"],
        "a later start still matches"
    );
    assert!(kinds(&format!("9a://user:{}@db", body(10))).is_empty());
}

#[test]
fn a_bearer_header_and_a_credential_flag_are_positional() {
    let header = format!("Authorization: Bearer {}", body(20));
    assert_eq!(kinds(&header), ["bearer_token"]);
    let flag = format!("cli --api-key {}", body(20));
    assert_eq!(kinds(&flag), ["credential_flag"]);
    // Python folds the Kelvin sign onto `k` under IGNORECASE.
    let kelvin = format!("cli --to\u{212A}en {}", body(20));
    assert_eq!(kinds(&kelvin), ["credential_flag"]);
}

#[test]
fn a_credential_named_key_with_an_opaque_value_is_name_keyed() {
    let line = format!("API_TOKEN={}", body(16));
    let found = scan(&line, 64);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, NAME_KEYED);
    assert_eq!(found[0].name, "API_TOKEN");
    assert!(!may_substitute(NAME_KEYED));
    assert!(!is_vendor(NAME_KEYED));
}

#[test]
fn the_keyword_must_not_be_glued_to_a_word_before_it() {
    assert!(kinds(&format!("nextPageToken={}", body(16))).is_empty());
    assert_eq!(kinds(&format!("next_token={}", body(16))), [NAME_KEYED]);
}

#[test]
fn a_quoted_value_runs_to_its_quote_and_no_further_than_256() {
    assert_eq!(kinds(&format!("password: \"{}\"", body(20))), [NAME_KEYED]);
    assert!(kinds(&format!("password: \"{}\"", body(257))).is_empty());
    assert!(kinds(&format!("password: \"{}", body(20))).is_empty());
}

#[test]
fn a_value_under_the_floors_is_no_credential() {
    assert!(kinds("token=short").is_empty());
    assert!(
        kinds(&format!("token={}", "ab".repeat(8))).is_empty(),
        "too plain"
    );
    assert_eq!(MIN_DISTINCT, 8);
}

#[test]
fn a_placeholder_is_no_credential() {
    for value in [
        "your-api-token-here",
        "example_token_value",
        "${API_TOKEN_VALUE}",
        "<the-api-token>",
        "[YOUR-PASSWORD]",
        "/usr/local/token",
        "123456789012",
    ] {
        assert!(kinds(&format!("token=\"{value}\"")).is_empty(), "{value}");
    }
}

#[test]
fn a_reference_is_no_credential() {
    assert!(kinds("token: STAGING_API_KEY_NAME").is_empty());
    assert!(kinds("token = getAuthTokenFor(user)").is_empty());
    assert!(kinds("token: config.auth.value").is_empty());
    assert!(kinds("token: \"secrets.GITHUB_TOKEN\"").is_empty());
    assert_eq!(kinds("token: \"abcdefgh.ijklmnop.qrstuvwx\""), [NAME_KEYED]);
    assert!(kinds("token=\"$(cat ~/.tok)ab\"").is_empty());
}

#[test]
fn a_finding_lives_on_one_line() {
    assert!(kinds(&format!("GITHUB_TOKEN:\n  NODE_VERSION: {}", body(16))).is_empty());
}

#[test]
fn overlaps_keep_the_earliest_longest_then_named_match() {
    let line = format!(
        "STRIPE_SECRET_KEY={}",
        format!("{}{}", "sk", "_live_") + &body(16)
    );
    let found = scan(&line, 64);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "STRIPE_SECRET_KEY");
    assert_eq!(found[0].kind, "stripe_key");
    let bare = format!("{}{}", "sk", "_live_") + &body(16);
    assert_eq!(scan(&bare, 64)[0].name, "STRIPE_KEY");
}

#[test]
fn the_limit_counts_matches_before_overlaps_resolve() {
    let many: String = (0..5).map(|_| format!("{} ", aws())).collect();
    assert_eq!(scan(&many, 3).len(), 3);
}

#[test]
fn apply_substitutes_exactly_the_findings_given_and_numbers_repeats() {
    let text = format!("A={} B={}", aws(), aws());
    let found = scan(&text, 64);
    let refs: Vec<&Finding> = found.iter().collect();
    assert_eq!(apply(&text, &refs), "A=${A} B=${B}");
    let unnamed: Vec<Finding> = found
        .iter()
        .map(|f| Finding {
            name: "X".into(),
            ..f.clone()
        })
        .collect();
    let refs: Vec<&Finding> = unnamed.iter().collect();
    assert_eq!(apply(&text, &refs), "A=${X} B=${X_2}");
    assert_eq!(apply(&text, &[]), text);
}
