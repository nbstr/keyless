use crate::store::onepassword::listing::{ItemRecord, Matched, match_item};

// -----------------------------------------------------------------------
// The listing: the documented shape, and the four ways a title matches.
// -----------------------------------------------------------------------

fn listing(json: &str) -> Vec<ItemRecord> {
    serde_json::from_str(json).expect("the documented shape parses")
}

#[test]
fn a_listing_record_reads_the_documented_shape_and_an_absent_state_is_live() {
    let items = listing(
        r#"[{"id":"It3mL1v3","title":"Router","version":1,
             "vault":{"id":"V1","name":"company"},"category":"LOGIN",
             "created_at":"2000-01-01T00:00:00Z"},
            {"id":"It3mDead","title":"Router","category":"PASSWORD","state":"ARCHIVED"},
            {"id":"It3mTwo","title":"decoy alpha","category":"API_CREDENTIAL",
             "state":"SOMETHING_NEW"},
            {"id":"It3mOne","title":"Router","category":null,"state":null}]"#,
    );
    assert!(items[0].is_active());
    assert!(!items[1].is_active(), "archived is not live");
    assert!(!items[2].is_active(), "an unknown state fails closed");
    assert!(items[3].is_active(), "a null state is an absent one");
    assert_eq!(items[0].state_word(), "Active");
    assert_eq!(items[1].state_word(), "ARCHIVED");
}

#[test]
fn a_title_matches_one_live_item_or_says_which_of_the_other_three_it_is() {
    let items = listing(
        r#"[{"id":"It3mL1v3","title":"Router"},
            {"id":"It3mDead","title":"Router","state":"ARCHIVED"},
            {"id":"It3mOne","title":"decoy alpha"},
            {"id":"It3mTwo","title":"decoy alpha"},
            {"id":"-Kx7Qm2Za","title":"DECOY","state":"ARCHIVED"}]"#,
    );
    assert!(matches!(match_item(&items, "Router"), Matched::One(r) if r.id == "It3mL1v3"));
    // By id as well as by title, which is the escape hatch for a shared title.
    assert!(matches!(match_item(&items, "It3mTwo"), Matched::One(r) if r.id == "It3mTwo"));
    assert!(matches!(match_item(&items, "decoy alpha"), Matched::Several(v) if v.len() == 2));
    assert!(matches!(match_item(&items, "DECOY"), Matched::OnlyArchived));
    assert!(matches!(match_item(&items, "nowhere"), Matched::None));
    // Exact: a case-insensitive match would be a second way to reach an
    // item nobody named.
    assert!(matches!(match_item(&items, "router"), Matched::None));
}
