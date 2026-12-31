use super::{ClaudeRecord, FileRecord, Receipt, digest_of, unchanged};
use std::path::PathBuf;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "keyless-receipt-{}-{tag}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn an_absent_receipt_is_none_and_not_an_error() {
    let dir = scratch("absent");
    assert!(
        Receipt::load(&dir.join("nothing.json"))
            .expect("no error")
            .is_none()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_pack_dir_is_read_when_there_and_written_only_when_known() {
    // A receipt from before the field reads, with no directory.
    let old: Receipt = serde_json::from_str(r#"{"version": 1, "files": []}"#).expect("parses");
    assert_eq!(old.pack_dir, None);
    let text = serde_json::to_string(&old).expect("serializes");
    assert!(!text.contains("pack_dir"), "{text}");
    // The raw key another reader looks for is exactly `pack_dir`.
    let new: Receipt =
        serde_json::from_str(r#"{"version": 1, "pack_dir": "/src/keyless"}"#).expect("parses");
    assert_eq!(new.pack_dir, Some(PathBuf::from("/src/keyless")));
    assert!(
        serde_json::to_string(&new)
            .expect("serializes")
            .contains(r#""pack_dir":"/src/keyless""#)
    );
}

#[test]
fn a_corrupt_receipt_is_an_error_rather_than_an_empty_one() {
    // An unreadable receipt reported as "nothing was installed" makes an
    // uninstall a silent no-op, which is the one outcome that leaves the
    // machine changed and the user told it was clean.
    let dir = scratch("corrupt");
    let path = dir.join("setup-receipt.json");
    std::fs::write(&path, "{ not json").expect("write");
    assert!(Receipt::load(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `sha256("body")`, computed by `shasum -a 256` and written here as a
/// literal.
///
/// Deliberately not `digest_of(b"body")`. An expectation the code under
/// test computes moves with that code, so the equality would hold whatever
/// the digest function did — including returning the empty string for
/// everything, which would make every uninstall delete every file.
const BODY_DIGEST: &str = "230d8358dc8e8890b4c58deeb62912ee2f20357ae92a5cc861b98e68fe31acb5";

#[test]
fn a_receipt_round_trips_through_the_file() {
    let dir = scratch("round-trip");
    let path = dir.join("setup-receipt.json");
    let mut receipt = Receipt::default();
    receipt.record_file(FileRecord {
        path: dir.join("SKILL.md"),
        created: true,
        sha256: BODY_DIGEST.to_owned(),
        remove_on_uninstall: true,
    });
    receipt.claude = Some(ClaudeRecord {
        settings: dir.join("settings.json"),
        created: true,
        events: vec!["PreToolUse".to_owned()],
        allow: vec!["Bash(keyless ls:*)".to_owned()],
        deny: vec![],
    });
    receipt.save(&path).expect("save");

    let read = Receipt::load(&path).expect("load").expect("some");
    assert_eq!(read.version, 1);
    assert_eq!(read.files.len(), 1);
    assert_eq!(read.files[0].sha256, BODY_DIGEST);
    assert!(read.files[0].created);
    assert!(read.files[0].remove_on_uninstall);
    let claude = read.claude.expect("the installer's key survives the trip");
    assert_eq!(claude.events, ["PreToolUse"]);
    assert_eq!(claude.allow, ["Bash(keyless ls:*)"]);
    assert!(claude.deny.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_digest_is_the_real_sha256_of_what_it_is_given() {
    // The literal above is only worth anything if this is what the receipt
    // actually stores. One NIST vector plus the value the round trip uses.
    assert_eq!(
        digest_of(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(digest_of(b"body"), BODY_DIGEST);
}

#[test]
fn recording_the_same_path_twice_keeps_one_record() {
    let mut receipt = Receipt::default();
    for body in [b"one".as_slice(), b"two".as_slice()] {
        receipt.record_file(FileRecord {
            path: PathBuf::from("/tmp/x"),
            created: true,
            sha256: digest_of(body),
            remove_on_uninstall: true,
        });
    }
    assert_eq!(receipt.files.len(), 1);
    assert_eq!(
        receipt.files[0].sha256,
        "3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3"
    );
}

#[test]
fn an_edited_file_is_not_unchanged() {
    // The property uninstall rests on: a file somebody took over stays.
    let dir = scratch("edited");
    let path = dir.join("SKILL.md");
    std::fs::write(&path, "as written").expect("write");
    let recorded = "a51efc7c4bd2b4444723b58cee4847c45bafb5bdefa0362e13ba8e48fe395e89";
    assert!(unchanged(&path, recorded));
    std::fs::write(&path, "as written, plus my note").expect("write");
    assert!(!unchanged(&path, recorded));
    // And an absent file is not "unchanged" either, so a missing file is
    // never mistaken for one that matched.
    std::fs::remove_file(&path).expect("remove");
    assert!(!unchanged(&path, recorded));
    let _ = std::fs::remove_dir_all(&dir);
}
