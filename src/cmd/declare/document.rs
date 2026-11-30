//! The config file as a JSON document, edited in exactly one place.
//!
//! # Why not through [`Config`]
//!
//! [`Config`] ignores every key it does not know — deliberately, so an older
//! binary degrades rather than refusing a newer file. Round-tripping through it
//! would therefore DELETE those keys: a `stores` section a later build added, a
//! field on a name this build has never heard of. So the edit is made on the
//! document itself, under `secrets.<NAME>` and nowhere else, and [`Config`] is
//! used only to prove the result still loads.
//!
//! Key order is not preserved: `serde_json` keeps an object's keys sorted. The
//! document means the same thing either way, and keeping the original order
//! would mean a second JSON map type in the dependency tree for cosmetics.

use serde_json::{Map, Value};

use crate::config::Config;

/// Why the file on disk cannot be edited.
#[derive(Debug, PartialEq, Eq)]
pub enum DocumentError {
    /// Not JSON, or not an object at the top level.
    Unparseable(String),
    /// `secrets` is present and is not an object.
    SecretsNotAMap,
    /// JSON, but the loader refuses it — so today every name in it is already
    /// unreadable, and writing it back would only hide that.
    DoesNotLoad(String),
}

impl std::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DocumentError::Unparseable(detail) => {
                write!(f, "the config is not a JSON object ({detail})")
            }
            DocumentError::SecretsNotAMap => {
                f.write_str("the config's `secrets` is not a map of name to declaration")
            }
            DocumentError::DoesNotLoad(detail) => write!(
                f,
                "the config does not load as it stands ({detail}), so every name in it is \
                 unreadable already. Fix the file first; this verb only writes a file the loader \
                 accepts"
            ),
        }
    }
}

/// A parsed config document.
#[derive(Debug, Clone)]
pub struct Document {
    root: Map<String, Value>,
}

impl Document {
    /// Parse the file's text; `None` is a file that does not exist yet.
    ///
    /// # Errors
    ///
    /// [`DocumentError`] when the text is not something this verb may rewrite.
    pub fn parse(raw: Option<&str>) -> Result<Self, DocumentError> {
        let Some(raw) = raw else {
            return Ok(Document { root: Map::new() });
        };
        // The loader's verdict first: a file it refuses is a file whose names
        // are ALREADY gone, and the one thing this verb must not do is write a
        // "fixed" copy that buries the reason.
        serde_json::from_str::<Config>(raw)
            .map_err(|error| DocumentError::DoesNotLoad(error.to_string()))?;
        let root = match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(root)) => root,
            Ok(_) => return Err(DocumentError::Unparseable("not an object".to_owned())),
            Err(error) => return Err(DocumentError::Unparseable(error.to_string())),
        };
        match root.get("secrets") {
            None | Some(Value::Object(_)) => Ok(Document { root }),
            Some(_) => Err(DocumentError::SecretsNotAMap),
        }
    }

    /// The declaration of `name`, exactly as written.
    #[must_use]
    pub fn entry(&self, name: &str) -> Option<&Value> {
        self.root.get("secrets")?.as_object()?.get(name)
    }

    /// Every declared name, for the nearest-name hint when one is missing.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.root
            .get("secrets")
            .and_then(Value::as_object)
            .map(|secrets| secrets.keys().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// Replace `name`'s declaration with `entry`, creating `secrets` if needed.
    pub fn set(&mut self, name: &str, entry: Map<String, Value>) {
        let secrets = self
            .root
            .entry("secrets")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(secrets) = secrets {
            secrets.insert(name.to_owned(), Value::Object(entry));
        }
    }

    /// Take `name`'s declaration out, returning what it was.
    pub fn remove(&mut self, name: &str) -> Option<Value> {
        self.root.get_mut("secrets")?.as_object_mut()?.remove(name)
    }

    /// The document as the loader will read it.
    ///
    /// # Errors
    ///
    /// [`DocumentError::DoesNotLoad`] when the edited document would not load —
    /// which would make every declared name unreadable, not just this one.
    pub fn config(&self) -> Result<Config, DocumentError> {
        serde_json::from_value(Value::Object(self.root.clone()))
            .map_err(|error| DocumentError::DoesNotLoad(error.to_string()))
    }

    /// The bytes to write: pretty-printed, newline-terminated.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = serde_json::to_string_pretty(&Value::Object(self.root.clone()))
            .unwrap_or_else(|_| "{}".to_owned());
        text.push('\n');
        text
    }
}
