use super::{argv, config_from, store_from, store_from_with_env};
use crate::store::Store;
use crate::store::infisical::{NO_ENV, Routing};
use std::collections::BTreeMap;

#[test]
fn a_name_with_no_environment_anywhere_is_never_looked_up() {
    // The whole reason this rule exists. Before it, this same config
    // resolved DATABASE_URL against whatever `stores.infisical.env` said —
    // production, on the machine where it was measured.
    let store = store_from(
        r#"{"stores":{"infisical":{"enabled":true,
                                   "binary":"/nonexistent/keyless-test/infisical"}},
            "secrets":{"DATABASE_URL":{}}}"#,
    );
    let error = store
        .resolve("DATABASE_URL")
        .expect_err("a name with no environment must not resolve");
    let said = error.to_string();

    // `was not asked` is the Misconfigured wording. If the guard were gone
    // the adapter would spawn the (absent) binary and say `unavailable`
    // instead, so this assertion fails in exactly the regression case.
    assert!(said.contains("was not asked"), "{said}");
    assert!(said.contains("DATABASE_URL"), "{said}");
    assert!(said.contains("env"), "{said}");
    assert!(said.contains("--env"), "{said}");
}

#[test]
fn a_daemon_hosted_name_is_told_which_config_file_can_settle_it() {
    // The session's remedy is inert behind a daemon: `--env` cannot cross
    // the socket, and the `secrets` the reader is holding was dropped on
    // purpose by `store::build`. A reader who applies it changes nothing and
    // then has a config that looks correct and a run that still degrades —
    // which is the exact fault the ambiguity message already fixes, so this
    // is fixed in the same words.
    let routing = Routing::without_invocation_env(&BTreeMap::new(), "/");
    let said = routing.missing_env_detail("DATABASE_URL");
    assert!(said.contains("keylessd's own config file"), "{said}");
    assert!(said.contains("not this session's"), "{said}");
    assert!(
        !said.contains("--env"),
        "a daemon's caller cannot pass a flag, so offering one is a remedy \
         that reads as correct and does nothing: {said}"
    );

    // The negative control: a session gets both of ITS remedies, and is not
    // sent to a file it does not own. Without this the assertions above
    // would be satisfied by one sentence for everybody.
    let session = Routing::from_config(&config_from("{}"), None);
    let said = session.missing_env_detail("DATABASE_URL");
    assert!(said.contains("keyless run --env staging"), "{said}");
    assert!(!said.contains("keylessd"), "{said}");
}

#[test]
fn a_config_level_env_key_is_read_by_nothing() {
    // The negative control for the field kept in `InfisicalConfig` purely so
    // a stale config can be reported. If anything ever wires it back into a
    // lookup, this name resolves and this test goes red.
    let store = store_from(
        r#"{"stores":{"infisical":{"enabled":true,"env":"prod",
                                   "binary":"/nonexistent/keyless-test/infisical"}},
            "secrets":{"DATABASE_URL":{}}}"#,
    );
    let said = store
        .resolve("DATABASE_URL")
        .expect_err("`stores.infisical.env` must not supply an environment")
        .to_string();
    assert!(said.contains("was not asked"), "{said}");
    assert!(
        !said.contains("prod"),
        "the ignored key must not leak into the lookup: {said}"
    );
}

#[test]
fn an_undeclared_name_is_not_looked_up_either() {
    // The measured hazard was an INVENTED name — one declared in no config
    // at all — coming back with a production value.
    let store = store_from(
        r#"{"stores":{"infisical":{"enabled":true,
                                   "binary":"/nonexistent/keyless-test/infisical"}}}"#,
    );
    let said = store
        .resolve("META_APP_ID")
        .expect_err("an invented name must not resolve")
        .to_string();
    assert!(said.contains("was not asked"), "{said}");
    assert!(said.contains("META_APP_ID"), "{said}");
}

#[test]
fn the_invocation_environment_covers_a_name_that_declares_none() {
    let store = store_from_with_env(
        r#"{"stores":{"infisical":{"enabled":true}},"secrets":{"A":{}}}"#,
        "staging",
    );
    assert!(argv(&store, "A").iter().any(|arg| arg == "--env=staging"));
    // And an undeclared name too: `--env` is stated for this invocation, so
    // there is nothing invisible about which environment it names.
    assert!(
        argv(&store, "INVENTED")
            .iter()
            .any(|a| a == "--env=staging")
    );
}

#[test]
fn a_names_own_environment_outranks_the_invocation_environment() {
    // Precedence, in the direction that matters: a blanket flag aimed at the
    // names that say nothing must not repaint one that does.
    let store = store_from_with_env(
        r#"{"stores":{"infisical":{"enabled":true}},
            "secrets":{"PINNED":{"env":"prod"},"LOOSE":{}}}"#,
        "staging",
    );
    assert!(argv(&store, "PINNED").iter().any(|a| a == "--env=prod"));
    assert!(!argv(&store, "PINNED").iter().any(|a| a == "--env=staging"));
    assert!(argv(&store, "LOOSE").iter().any(|a| a == "--env=staging"));
}

#[test]
fn a_route_sets_environment_path_and_key_independently() {
    let store = store_from(
        r#"{"secrets":{"A":{"env":"staging"},
                       "B":{"env":"dev","path":"/backend"},
                       "C":{"env":"dev","key":"OTHER_NAME"}}}"#,
    );
    assert!(argv(&store, "A").iter().any(|a| a == "--env=staging"));
    // The vendor's own default path, which `keyless` did not invent.
    assert!(argv(&store, "A").iter().any(|a| a == "--path=/"));
    assert!(argv(&store, "B").iter().any(|a| a == "--path=/backend"));
    assert_eq!(
        argv(&store, "C").last().map(String::as_str),
        Some("OTHER_NAME")
    );
}

#[test]
fn the_path_stays_defaulted_and_the_default_is_the_vendors() {
    // The asymmetry with the environment, asserted rather than only argued:
    // a name that supplies an environment and no path is still looked up.
    let store = store_from(r#"{"secrets":{"A":{"env":"dev"}}}"#);
    assert!(argv(&store, "A").iter().any(|arg| arg == "--path=/"));
}

#[test]
fn a_listing_shows_the_environment_a_name_would_resolve_against() {
    let config = config_from(
        r#"{"stores":{"infisical":{"path":"/backend"}},
            "secrets":{"PINNED":{"env":"prod"},"LOOSE":{}}}"#,
    );
    let routing = Routing::from_config(&config, None);
    assert_eq!(routing.route("PINNED").describe(), "prod:/backend");
    assert_eq!(
        routing.route("LOOSE").describe(),
        format!("{NO_ENV}:/backend"),
        "a name with no environment must be visibly missing one"
    );
}
