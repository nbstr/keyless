use super::{config_from, store_from};
use crate::store::discover::Discover;
use crate::store::infisical::commands::TELEMETRY_OFF;
use crate::store::infisical::environment::is_forwarded;
use crate::store::infisical::{FORWARDED_EXACT, InfisicalStore, Location, Routing};
use std::ffi::OsStr;

/// The argv of the listing probe, rendered without running it.
fn listing_argv(store: &InfisicalStore, spec: &str) -> Vec<String> {
    let at = Location::parse(spec, "/").expect("this fixture supplies an environment");
    let command = store.names_command(&at, std::path::Path::new("/opt/keyless"), &[]);
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(OsStr::to_string_lossy)
        .map(std::borrow::Cow::into_owned)
        .collect()
}

#[test]
fn a_location_reads_an_environment_and_an_optional_path() {
    assert_eq!(
        Location::parse("staging:/backend", "/").expect("valid"),
        Location {
            env: "staging".to_owned(),
            path: "/backend".to_owned()
        }
    );
    // No path half: the config's default, which is the same one an
    // undeclared name would be looked up at.
    assert_eq!(
        Location::parse("prod", "/backend").expect("valid"),
        Location {
            env: "prod".to_owned(),
            path: "/backend".to_owned()
        }
    );
    // The vendor's paths are absolute, and a 404 saying "folder not found"
    // is a worse answer than fixing an obvious spelling.
    assert_eq!(
        Location::parse("prod:backend", "/").expect("valid").path,
        "/backend"
    );
    assert_eq!(
        Location::parse("staging:/backend", "/")
            .expect("valid")
            .describe(),
        "staging:/backend",
        "the listing must name a coordinate in the spelling `--vault` takes"
    );
}

#[test]
fn a_location_with_no_environment_is_refused_rather_than_defaulted() {
    // The same rule as a lookup, for the same reason: `prod` and `staging`
    // hold the same key names, so guessing lists the wrong side of a
    // tenancy boundary and looks exactly like listing the right one.
    for spec in [":/backend", "", "   "] {
        let said = Location::parse(spec, "/").expect_err("an environment is mandatory");
        assert!(said.contains("names no Infisical environment"), "{said}");
        assert!(said.contains("<env>:<path>"), "{said}");
    }
}

#[test]
fn the_listing_uses_run_and_no_verb_that_prints_a_value() {
    // The same assertion as the lookup path, on the newer invocation. The
    // denied verbs are denied because they print plaintext; a listing built
    // on one would be the way around that.
    let store = store_from("{}");
    let argv = listing_argv(&store, "dev");
    assert_eq!(argv.get(1).map(String::as_str), Some("run"));
    for forbidden in ["secrets", "export", "get", "read", "reveal"] {
        assert!(
            !argv.iter().any(|arg| arg == forbidden),
            "`{forbidden}` appeared in {argv:?}"
        );
    }
    assert!(argv.iter().any(|arg| arg == TELEMETRY_OFF));
    assert!(argv.iter().any(|arg| arg == "--log-destination=stderr"));
    // Shell-parameter expansion rewrites values and cannot change the key
    // set, so a names-only read switches it off.
    assert!(argv.iter().any(|arg| arg == "--expand=false"));
}

#[test]
fn the_listing_child_is_this_binary_asking_for_names() {
    let store = store_from("{}");
    let argv = listing_argv(&store, "dev");
    let separator = argv
        .iter()
        .position(|arg| arg == "--")
        .expect("the invocation must separate the child command");
    // One LITERAL for the whole child command, so nothing on the right-hand
    // side can be edited by editing the implementation. Spelling this as
    // `argv.len() == separator + 3` took both sides from the code under
    // test — the length and the offset move together — and
    // `tests/oracle_independence.rs` failed the build for it. The literal
    // also states "and no other argument" without arithmetic.
    let child: Vec<&str> = argv[separator + 1..].iter().map(String::as_str).collect();
    assert_eq!(child, ["/opt/keyless", "__names"], "{argv:?}");
}

#[test]
fn the_listing_hands_the_vendor_only_the_forwarded_variables() {
    // The subtraction that turns a child's environment into a listing is
    // exact only because this set is. Anything else this process carries
    // would show up as though the store held it.
    let store = store_from("{}");
    let at = Location::parse("dev", "/").expect("valid");
    let command = store.names_command(&at, std::path::Path::new("/opt/keyless"), &[]);
    for (name, _) in command.get_envs() {
        let name = name.to_string_lossy().into_owned();
        assert!(
            is_forwarded(&name),
            "`{name}` was handed to the vendor but is not a forwarded variable"
        );
    }
}

#[test]
fn the_forwarded_set_is_the_documented_one() {
    // A guard on the blind spot's SIZE. Every name added here is a name a
    // listing can no longer report, so growing this set silently is how the
    // verb starts lying by omission.
    assert!(is_forwarded("HOME"));
    assert!(is_forwarded("PATH"));
    assert!(is_forwarded("INFISICAL_TOKEN"));
    assert!(is_forwarded("INFISICAL_API_URL"));
    assert!(!is_forwarded("DATABASE_URL"));
    assert!(!is_forwarded("NODE_ENV"));
    // Deliberately absent: the CLI reads all three from the environment and
    // this adapter pins them on the command line, so forwarding one could
    // only make the vendor noisier on a stream this code reads.
    for quiet in ["LOG_LEVEL", "LOG_FORMAT", "LOG_DESTINATION"] {
        assert!(!is_forwarded(quiet), "`{quiet}` must not be forwarded");
    }
    assert_eq!(
        FORWARDED_EXACT.len(),
        9,
        "a variable added to the forwarded set is a name `items` can no longer report"
    );
}

#[test]
fn with_no_location_the_listing_covers_only_the_declared_coordinates() {
    // The answer to "should a listing verb enumerate a whole store?". The
    // config is an allowlist, so the default is the coordinates in it —
    // deduplicated, because two names in one folder are one listing.
    let config = config_from(
        r#"{"stores":{"infisical":{"path":"/backend"}},
            "secrets":{"A":{"env":"prod"},
                       "B":{"env":"prod"},
                       "C":{"env":"staging"},
                       "D":{"env":"prod","path":"/web"},
                       "E":{}}}"#,
    );
    let declared = Routing::from_config(&config, None).declared_locations();
    let described: Vec<String> = declared.iter().map(Location::describe).collect();
    assert_eq!(
        described,
        ["prod:/backend", "prod:/web", "staging:/backend"],
        "a coordinate nobody declared must not be listed, and one declared twice \
         must not be listed twice"
    );
}

#[test]
fn a_config_that_declares_no_environment_refuses_to_list_rather_than_guessing() {
    let store = store_from(r#"{"stores":{"infisical":{"enabled":true}},"secrets":{"A":{}}}"#);
    let said = Discover::items(&store, None)
        .expect_err("there is no coordinate to list")
        .to_string();
    assert!(
        said.contains("no Infisical coordinate is declared"),
        "{said}"
    );
    assert!(said.contains("--vault"), "{said}");
    // The reason, not just the refusal: somebody who reads only this line
    // has to learn why a default would be wrong rather than which flag to add.
    assert!(said.contains("same key names"), "{said}");
}

#[test]
fn fields_says_an_infisical_secret_has_none_and_points_at_the_key() {
    let store = store_from(r#"{"secrets":{"A":{"env":"dev"}}}"#);
    let said = Discover::fields(&store, None, "DATABASE_URL")
        .expect_err("an Infisical secret is one value")
        .to_string();
    assert!(said.contains("single value"), "{said}");
    assert!(said.contains("DATABASE_URL"), "{said}");
    // An absence that names the verb that DOES answer, rather than one that
    // leaves the reader looking for a flag.
    assert!(said.contains("items --store infisical"), "{said}");
}
