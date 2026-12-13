use super::*;

#[test]
fn every_kind_of_name_list_answers_membership() {
    let slice: &[&str] = &["a"];
    let owned = vec!["a".to_owned()];
    let hash: HashSet<String> = owned.iter().cloned().collect();
    let tree: BTreeSet<String> = owned.iter().cloned().collect();
    let array = ["a"];
    let lists: [&dyn Names; 5] = [&slice, &array, &owned, &hash, &tree];
    for names in lists {
        assert!(names.has("a"));
        assert!(!names.has("b"));
        assert!(!names.has(""));
    }
}
