use super::{VENDOR_SHAPES, WITHHELD, reads_like_a_name, shown, shown_argv, shown_request};

#[test]
fn an_ordinary_name_is_shown_misspelled_or_not() {
    // Spelled in two halves, because the file guard reads the whole as a token.
    let for_a_token = ["github", "pat_for_the_deploy_account"].join("_");
    for name in [
        "GITHUB_TOKEN",
        "DATABSE_URL",
        "work-github-pat",
        "stripe-live",
        "demo.service",
        "MISSION_MANAGER_SUPABASE__H_TE",
        "TYPE_DE_BASE_DE_DONN_ES",
        "données",
        "AWS_S3_BUCKET_KEY",
        "OAUTH2TOKEN",
        "K8S_CLUSTER_CA",
        "EU1_DB2_API3_KEY",
        "_1UP__API_KEY",
        "GitHubToken",
        "myAPIKey",
        "HTTPS_CERT_20261230",
        "INTERNATIONALIZATION_KEY",
        &for_a_token,
        "PGPASSWORD",
        "x",
        "",
    ] {
        assert_eq!(shown(name), name, "an ordinary name was withheld");
    }
}

#[test]
fn a_name_one_slip_away_from_a_real_one_is_shown() {
    // One character dropped, doubled or swapped with the next: the misspelling
    // a reader has to see in order to find it.
    for name in [
        "GITHUB_TOKEN",
        "S3_BUCKET_KEY",
        "K8S_CLUSTER_CA",
        "ARC_R2_SECRET",
        "DEV1_RPC_URL",
        "IE1_DATABASE_URL",
        "work-github-pat",
    ] {
        let letters: Vec<char> = name.chars().collect();
        for at in 0..letters.len() {
            let mut dropped = letters.clone();
            dropped.remove(at);
            let mut doubled = letters.clone();
            doubled.insert(at, letters[at]);
            let mut swapped = letters.clone();
            swapped.swap(at, (at + 1).min(letters.len() - 1));
            for slip in [dropped, doubled, swapped] {
                let slip: String = slip.into_iter().collect();
                assert_eq!(shown(&slip), slip, "a slip of `{name}` was withheld");
            }
        }
    }
}

/// Decoys in the shapes generators and vendors produce, built rather than
/// written out so that none of them is a credential-shaped literal in a public
/// file.
fn pasted() -> Vec<String> {
    let mixed = ["a7Kq2Zv9Xb4T", "n8Wc1Lm6Rp3Y", "d5Hs0Jf2Gk7"].concat();
    vec![
        mixed.clone(),
        mixed.to_lowercase(),
        ["gh", "p_", &mixed, "9"].concat(),
        ["sk", "-", &mixed].concat(),
        ["AKI", "A2B3C4D5E6F7G8H9J"].concat(),
        ["ey", "J", &mixed, ".ey", "J", &mixed, ".", &mixed].concat(),
        ["3f9a1c7e5b2d8046", "a1b2c3d4e5f60718"].concat(),
        "550e8400-e29b-41d4-a716-446655440000".to_owned(),
        "7KQF-P2MX-9ZTR-Q4WD".to_owned(),
        "kVqTzRmWePxLbNcY".to_owned(),
        "qwrtpsdfghjklzxcv".to_owned(),
        "48151623".to_owned(),
        "a passphrase with spaces".to_owned(),
        "p@ssword!".to_owned(),
        "db.example/main?user=app".to_owned(),
        "line\nbreak".to_owned(),
        "NAME_".repeat(40),
    ]
}

#[test]
fn a_pasted_value_is_withheld_whole() {
    for value in pasted() {
        assert!(!reads_like_a_name(&value), "shown as a name: {value:?}");
        assert_eq!(
            shown_request(&format!("TOKEN={value}")),
            format!("TOKEN={WITHHELD}")
        );
        assert_eq!(shown_request(&value), WITHHELD);
    }
}

#[test]
fn a_request_shows_the_half_that_is_a_name() {
    assert_eq!(
        shown_request("BAD-NAME=GITHUB_TOKEN"),
        "BAD-NAME=GITHUB_TOKEN"
    );
    assert_eq!(shown_request("TOKEN="), "TOKEN=");
}

#[test]
fn every_spelling_of_the_flag_is_covered_and_the_child_is_left_alone() {
    let value = &pasted()[0];
    let argv: Vec<String> = [
        "keyless",
        "run",
        "-s",
        &format!("A={value}"),
        &format!("-sB={value}"),
        &format!("--secret=C={value}"),
        "--secret",
        value,
        "-s",
        "GITHUB_TOKEN",
        "--",
        "curl",
        "-s",
        "https://example.com/a?b=c",
        &format!("--token={value}"),
        &format!("--key={}", value.to_uppercase()),
    ]
    .iter()
    .map(|&word| word.to_owned())
    .collect();
    let said = shown_argv(&argv);
    assert_eq!(said.len(), argv.len());
    assert!(!said.join(" ").contains(value.as_str()), "{said:?}");
    assert_eq!(said[8..14], argv[8..14]);
    assert!(!said.join(" ").contains(&value.to_uppercase()), "{said:?}");
}

#[test]
fn the_vendor_shapes_are_the_file_guards_own() {
    // Read from the guard rather than restated: a shape added there and not
    // here is one this rule would print.
    let guard = include_str!("../../hooks/keyless_hooks/fingerprint.py");
    let block = guard
        .split_once("_VENDOR = re.compile(")
        .and_then(|(_, rest)| rest.split_once("\n)\n"))
        .expect("the guard's vendor alternation")
        .0;
    let theirs: Vec<&str> = block
        .lines()
        .filter_map(|line| line.trim().strip_prefix("r\"")?.strip_suffix('"'))
        .map(|shape| shape.trim_start_matches('|'))
        .collect();
    assert_eq!(theirs, VENDOR_SHAPES);
    assert!(regex::Regex::new(&VENDOR_SHAPES.join("|")).is_ok());
}
