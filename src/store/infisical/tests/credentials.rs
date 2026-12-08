use super::store_from;
use crate::store::Store;
use crate::store::infisical::{
    ACCESS_TOKEN, IDENTITY_CLIENT_ID, IDENTITY_CLIENT_SECRET, InfisicalStore, Location,
    VendorCredentials,
};
use std::collections::BTreeMap;

/// A stand-in `infisical` that mints on `login` and dumps its environment
/// on anything else.
///
/// It exits 1 after the dump, because what is under test is what the child
/// was HANDED and not what came back — and a stub that succeeded would have
/// to imitate a listing as well.
fn recording_vendor(dir: &std::path::Path, minted: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dump = dir.join("child-environment");
    let binary = dir.join("infisical");
    std::fs::write(
        &binary,
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = login ]; then printf '{minted}\\n'; exit 0; fi\n\
             env > '{dump}'\n\
             exit 1\n",
            dump = dump.display(),
        ),
    )
    .expect("stub");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    binary
}

/// A store whose vendor is [`recording_vendor`] and whose login is a
/// two-part machine identity read out of a `0600` file beside it.
fn identity_store(dir: &std::path::Path) -> InfisicalStore {
    use std::os::unix::fs::PermissionsExt;
    let credentials = dir.join("infisical.json");
    std::fs::write(
        &credentials,
        r#"{"CLIENT_ID":"decoy-client-id-0511","CLIENT_SECRET":"decoy-client-secret-0511"}"#,
    )
    .expect("credentials");
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let names = BTreeMap::from([
        (IDENTITY_CLIENT_ID.to_owned(), "CLIENT_ID".to_owned()),
        (
            IDENTITY_CLIENT_SECRET.to_owned(),
            "CLIENT_SECRET".to_owned(),
        ),
    ]);
    store_from(&format!(
        r#"{{"stores":{{"infisical":{{"enabled":true,"binary":"{vendor}"}}}},
             "secrets":{{"DECOY":{{"env":"fixture-env"}}}}}}"#,
        vendor = recording_vendor(dir, "decoy-minted-token-0511").display(),
    ))
    .with_vendor_credentials(Some(VendorCredentials::new(
        Box::new(crate::store::file::FileStore::new(credentials)),
        names,
    )))
}

/// A stand-in `infisical` that mints on `login` and, on `run`, executes
/// whatever follows the `--`.
///
/// That is what makes a shadow observable: the trailing command is
/// `printenv <key>`, so the child answers out of the environment it was
/// handed, exactly as the real vendor's `run` would.
///
/// It also exports one key of its own, `KEYLESS_FIXTURE_KEY`, which stands
/// for an ordinary secret the store holds: a name nothing here forwards and
/// nothing here injects. That is the control every shadow assertion needs —
/// without a key this fixture can actually answer, "the shadow was refused"
/// is satisfied by a fixture that answers nothing.
fn passthrough_vendor(dir: &std::path::Path, minted: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let binary = dir.join("infisical");
    std::fs::write(
        &binary,
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = login ]; then printf '{minted}\\n'; exit 0; fi\n\
             while [ \"$1\" != \"--\" ]; do shift; done\n\
             shift\n\
             KEYLESS_FIXTURE_KEY=decoy-store-value-0703\n\
             export KEYLESS_FIXTURE_KEY\n\
             exec \"$@\"\n"
        ),
    )
    .expect("stub");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    binary
}

fn temporary(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "keyless-infisical-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

#[test]
fn a_listing_hands_the_child_a_minted_token_and_never_the_identity_itself() {
    // `VendorCredentials` promises the long-lived credential reaches
    // exactly one process — the login — and no other. The listing path
    // forwarded the identity straight to `infisical run` instead, which
    // contradicted that promise and could not have worked either: `run`
    // authenticates with `INFISICAL_TOKEN` and ignores both halves of an
    // identity, so the child would have been unauthenticated with the
    // credential in its environment for nothing.
    let dir = temporary("listing-identity");
    let store = identity_store(&dir);
    let at = Location {
        env: "fixture-env".to_owned(),
        path: "/".to_owned(),
    };

    let _ = store.names_at(&at, std::path::Path::new("/usr/bin/true"));

    let handed = std::fs::read_to_string(dir.join("child-environment"))
        .expect("the stand-in vendor recorded the child's environment");
    assert!(
        handed.contains("INFISICAL_TOKEN=decoy-minted-token-0511"),
        "the listing child was not given the minted token"
    );
    for half in [IDENTITY_CLIENT_ID, IDENTITY_CLIENT_SECRET] {
        assert!(
            !handed.contains(half),
            "the listing child was handed `{half}`, which is the long-lived \
             credential the mint exists to keep out of it"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_lookup_hands_the_child_a_minted_token_and_never_the_identity_itself() {
    // The control for the test above: the lookup path was already correct,
    // so an assertion that passes for both is asserting on the mint rather
    // than on one call site. If this one ever reds, the fault is in
    // `vendor_environment` and not in either caller.
    let dir = temporary("lookup-identity");
    let store = identity_store(&dir);

    let _ = store.resolve("DECOY");

    let handed = std::fs::read_to_string(dir.join("child-environment"))
        .expect("the stand-in vendor recorded the child's environment");
    assert!(
        handed.contains("INFISICAL_TOKEN=decoy-minted-token-0511"),
        "the lookup child was not given the minted token"
    );
    for half in [IDENTITY_CLIENT_ID, IDENTITY_CLIENT_SECRET] {
        assert!(
            !handed.contains(half),
            "the lookup child was handed `{half}`"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_secret_named_for_the_minted_token_is_a_collision_and_not_a_value() {
    // The shadow check read this process's environment, and the minted
    // access token is set on the CHILD alone — so a declared secret whose
    // key is `INFISICAL_TOKEN` came back as the daemon's own token, with no
    // collision reported. That is the one variable this file writes itself,
    // and it was the one the check could not see.
    let dir = temporary("shadowed-token");
    let vendor = passthrough_vendor(&dir, "decoy-minted-token-0703");
    let store = store_from(&format!(
        r#"{{"stores":{{"infisical":{{"enabled":true,"binary":"{vendor}"}}}},
             "secrets":{{"{key}":{{"env":"fixture-env"}}}}}}"#,
        vendor = vendor.display(),
        key = ACCESS_TOKEN,
    ))
    .with_vendor_credentials(Some(VendorCredentials::new(
        Box::new(crate::store::file::FileStore::new(write_identity_file(
            &dir,
        ))),
        BTreeMap::from([
            (IDENTITY_CLIENT_ID.to_owned(), "CLIENT_ID".to_owned()),
            (
                IDENTITY_CLIENT_SECRET.to_owned(),
                "CLIENT_SECRET".to_owned(),
            ),
        ]),
    )));

    let said = store
        .resolve(ACCESS_TOKEN)
        .expect_err("the daemon's own token is not this secret's value")
        .to_string();
    assert!(said.contains("byte-for-byte"), "{said}");
    assert!(
        !said.contains("decoy-minted-token-0703"),
        "the collision message carried the token: {said}"
    );

    // The control: the same stand-in vendor, and the one key it exports as
    // an ordinary stored secret — forwarded by nothing, injected by
    // nothing. Without it, "the shadow was refused" is satisfied by an
    // adapter that refuses everything this fixture asks for.
    let ordinary = store_from(&format!(
        r#"{{"stores":{{"infisical":{{"enabled":true,"binary":"{vendor}"}}}},
             "secrets":{{"KEYLESS_FIXTURE_KEY":{{"env":"fixture-env"}}}}}}"#,
        vendor = vendor.display(),
    ));
    assert!(
        ordinary.resolve("KEYLESS_FIXTURE_KEY").is_ok(),
        "the fixture cannot answer at all, so the refusal above proves nothing"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The two-part identity, in a `0600` file the `file` store will read.
fn write_identity_file(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("infisical.json");
    std::fs::write(
        &path,
        r#"{"CLIENT_ID":"decoy-client-id-0703","CLIENT_SECRET":"decoy-client-secret-0703"}"#,
    )
    .expect("credentials");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}
