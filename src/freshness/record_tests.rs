//! A planted record, and each reason not to believe one. What cargo really
//! writes is `tests/freshness_cargo.rs`'s to show.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::freshness::{Freshness, check_at};

const BUILT: u64 = 1_000_000;

/// A tree whose `thing_tests.rs` is newer than its binary and whose record
/// names `listed`, each after `{src}` is filled in.
struct Tree {
    dir: PathBuf,
    binary: PathBuf,
}

impl Tree {
    fn new(tag: &str, listed: &str) -> Tree {
        let dir = std::env::temp_dir().join(format!("keyless-record-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).expect("create the tree");
        std::fs::create_dir_all(dir.join("target/release")).expect("create the target");
        let tree = Tree {
            binary: dir.join("target/release/keyless"),
            dir,
        };
        let src = tree.dir.join("src").display().to_string();
        tree.write("src/thing.rs", "", BUILT - 10);
        tree.write("src/thing_tests.rs", "", BUILT + 500);
        tree.write("target/release/keyless", "", BUILT);
        let listed = listed.replace("{src}", &src.replace(' ', "\\ "));
        let record = format!("{}: {listed}\n", tree.binary.display());
        tree.write("target/release/keyless.d", &record, BUILT + 1);
        tree
    }

    fn write(&self, name: &str, text: &str, secs: u64) {
        let path = self.dir.join(name);
        std::fs::write(&path, text).expect("write a file");
        std::fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)))
            .expect("set its mtime");
    }

    fn is_stale_for(&self, name: &str) {
        self.judge(&self.binary, name);
    }

    fn judge(&self, binary: &Path, name: &str) {
        let newest = self.dir.join(name);
        assert_eq!(check_at(&self.dir, binary), Freshness::Stale { newest });
    }
}

#[test]
fn a_file_the_record_leaves_out_is_not_stale_and_one_it_names_is() {
    let tree = Tree::new("a tree", "{src}/thing.rs");
    assert_eq!(check_at(&tree.dir, &tree.binary), Freshness::Current);
    tree.write("src/thing.rs", "", BUILT + 100);
    tree.is_stale_for("src/thing.rs");
}

#[test]
fn a_manifest_and_a_build_script_count_whatever_the_record_names() {
    let tree = Tree::new("build.rs", "{src}/thing.rs");
    tree.write("build.rs", "", BUILT + 100);
    tree.is_stale_for("build.rs");
    // A manifest is reported whatever the record names, as a change cargo
    // judges by content rather than as a stale build (#188).
    for name in ["Cargo.toml", "Cargo.lock"] {
        let tree = Tree::new(name, "{src}/thing.rs");
        tree.write(name, "", BUILT + 100);
        assert_eq!(
            check_at(&tree.dir, &tree.binary),
            Freshness::ManifestChanged {
                newest: tree.dir.join(name)
            }
        );
    }
}

#[test]
fn a_record_older_than_the_binary_is_not_believed() {
    let tree = Tree::new("older", "{src}/thing.rs");
    tree.write("target/release/keyless", "", BUILT + 2);
    tree.is_stale_for("src/thing_tests.rs");
}

#[test]
fn a_record_that_does_not_describe_this_tree_is_not_believed() {
    for (tag, listed) in [
        ("empty", ""),
        ("another-checkout", "/elsewhere/src/thing.rs"),
        ("relative", "{src}/thing.rs src/thing_tests.rs"),
        ("moved", "{src}/thing.rs {src}/moved_away.rs"),
    ] {
        Tree::new(tag, listed).is_stale_for("src/thing_tests.rs");
    }
}

#[test]
fn an_installed_copy_is_not_judged_by_the_trees_own_record() {
    let tree = Tree::new("installed", "{src}/thing.rs");
    tree.write("keyless", "", BUILT);
    tree.judge(&tree.dir.join("keyless"), "src/thing_tests.rs");
}

#[test]
fn a_link_to_the_binary_is_judged_by_the_record_beside_the_binary() {
    let tree = Tree::new("linked", "{src}/thing.rs");
    let link = tree.dir.join("keyless");
    std::os::unix::fs::symlink(&tree.binary, &link).expect("link the binary");
    assert_eq!(check_at(&tree.dir, &link), Freshness::Current);
}
