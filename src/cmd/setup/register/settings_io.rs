//! Reading a settings file setup may merge into, and replacing it without a
//! moment in which it is half written.
//!
//! Three properties, each because the alternative loses somebody's
//! configuration:
//!
//! - **A file that does not parse is refused, not rewritten.** Merging into it
//!   would mean rebuilding it from what setup adds, and everything already in
//!   it would be gone.
//! - **The new text is re-parsed before it replaces anything.** It is written
//!   to a temporary file in the same directory, flushed and synced, read back
//!   and parsed; only then does a rename put it in place. A settings file that
//!   does not parse disables every hook its owner has.
//! - **The rename is within one directory**, so it is atomic, and the
//!   directory is synced after it, so the rename itself survives a power loss.
//!
//! No backup is written beside the file, because each property above is that
//! backup built into the write, and a copy would accumulate in a directory
//! keyless does not own.

use std::io::{self, Write};
use std::path::Path;

use super::json::{Json, parse, render};

/// A settings document as setup found it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Loaded {
    /// The document, `{}` for an absent or empty file.
    pub(crate) doc: Json,
    /// Whether the file existed.
    pub(crate) existed: bool,
}

/// Read the settings file at `path`.
///
/// # Errors
///
/// The file exists and cannot be read, is not JSON, or its top level is not
/// an object. The message names the file and why nothing was written.
pub(crate) fn load(path: &Path) -> Result<Loaded, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Loaded {
                doc: Json::object(),
                existed: false,
            });
        }
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok(Loaded {
            doc: Json::object(),
            existed: true,
        });
    }
    let doc = parse(&text).map_err(|error| {
        format!(
            "{} is not valid JSON ({error}). It is left untouched: merging into a \
             file that does not parse would mean rewriting it from scratch, and \
             everything already in it would be lost. Fix or move it first",
            path.display()
        )
    })?;
    if !matches!(doc, Json::Object(_)) {
        return Err(format!(
            "{}: its top level is not an object, so nothing can be merged into it",
            path.display()
        ));
    }
    Ok(Loaded { doc, existed: true })
}

/// Replace `path` with `doc`, through a re-parsed temporary file and a rename.
///
/// # Errors
///
/// The directory cannot be written, or the written text does not parse back,
/// in which case the original is untouched and the temporary file is gone.
pub(crate) fn write_atomically(path: &Path, doc: &Json) -> io::Result<()> {
    let text = render(doc).map_err(io::Error::other)?;
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(directory)?;
    let name = path
        .file_name()
        .map_or_else(|| "settings.json".into(), |name| name.to_string_lossy());
    let tmp = directory.join(format!(".{name}.keyless-tmp.{}", std::process::id()));
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        let back = std::fs::read_to_string(&tmp)?;
        parse(&back).map_err(|error| {
            io::Error::other(format!(
                "the merged settings did not re-parse ({error}); {} is untouched",
                path.display()
            ))
        })?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    // Best effort: a directory that cannot be opened is no reason to fail a
    // write that has already happened.
    if let Ok(dir) = std::fs::File::open(directory) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Json, load, write_atomically};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "keyless-settings-io-{}-{tag}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn an_absent_or_empty_file_is_an_empty_object_and_says_which() {
        let dir = scratch("absent");
        let path = dir.join("settings.json");
        let absent = load(&path).expect("absent is fine");
        assert_eq!((absent.doc, absent.existed), (Json::object(), false));
        std::fs::write(&path, "  \n").expect("write");
        let empty = load(&path).expect("empty is fine");
        assert_eq!((empty.doc, empty.existed), (Json::object(), true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_does_not_parse_or_is_not_an_object_is_refused() {
        let dir = scratch("refused");
        let path = dir.join("settings.json");
        std::fs::write(&path, "{ \"hooks\": ").expect("write");
        let refused = load(&path).expect_err("unparseable");
        assert!(refused.contains("not valid JSON"), "{refused}");
        std::fs::write(&path, "[1]").expect("write");
        assert!(load(&path).expect_err("array").contains("not an object"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_write_replaces_the_file_and_leaves_no_temporary_beside_it() {
        let dir = scratch("write");
        let path = dir.join("settings.json");
        std::fs::write(&path, "{\"old\": true}").expect("write");
        let mut doc = Json::object();
        doc.set("new", Json::Bool(true));
        write_atomically(&path, &doc).expect("written");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "{\n  \"new\": true\n}\n"
        );
        let names: Vec<_> = std::fs::read_dir(&dir)
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["settings.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
