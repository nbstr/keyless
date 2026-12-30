//! What keyless will actually SERVE a name, read the way `keyless items` reads
//! it.
//!
//! The port of `hooks/keyless_hooks/served.py`. A remedy that says
//! `keyless run -s NAME` is true only for a name keyless can serve, so for each
//! name a protected file declares the answer is servable, not servable, or —
//! because a daemon in play did not answer in time — unknown, which is never
//! reported as "not servable".
//!
//! Two sources, the same two `keyless items` reads: this machine's config's
//! `secrets` map, and, where `stores.daemon.enabled` is truthy, what
//! `keylessd` answers to `Op::Names` over the crate's own client
//! ([`crate::ipc::client`]). The guard's deadline is [`GUARD_DEADLINE`] for
//! the whole exchange, far below the client's configured one, because a
//! listing needs no vendor call and a guard runs on every protected access.
//!
//! debt: the config is parsed by `serde_json`, which refuses what Python's
//!       `json` accepts beyond the standard — `NaN`, `Infinity`, a number past
//!       the range of `f64`, an unpaired surrogate escape — so such a config
//!       reads as empty here where Python reads its names. The CLI parses the
//!       same file with `serde_json` and refuses it too, so it is not a config
//!       any keyless command works with.
//!       Upgrade trigger: a config `keyless doctor` accepts that this reads as
//!       empty.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::Value;

use super::pyos::{self, Host, Raised};
use crate::ipc::client::Client;
use crate::ipc::protocol::{Op, PROTOCOL_VERSION, Reply, Request};

/// How long the guard waits for `keylessd` to answer, start to finish.
pub const GUARD_DEADLINE: Duration = Duration::from_millis(200);

/// The daemon's socket when nothing names another.
pub const DEFAULT_SOCKET: &str = "/usr/local/var/run/keyless/keylessd.sock";

/// What one call learned. `complete` is false only when a daemon in play did
/// not answer, the one case where an absent name is "not yet known".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    pub names: BTreeSet<String>,
    pub complete: bool,
}

/// A name's standing against one [`Served`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Servable,
    NotServable,
    Unknown,
}

impl Standing {
    /// Python's spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Standing::Servable => "servable",
            Standing::NotServable => "not_servable",
            Standing::Unknown => "unknown",
        }
    }
}

/// Python's truthiness of a JSON value.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `(declared names, daemon settings)`; the settings are `None` when no daemon
/// is in play. Anything unreadable is an empty config.
fn load_config(path: &Path) -> (BTreeSet<String>, Option<serde_json::Map<String, Value>>) {
    let parsed = std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let Some(Value::Object(data)) = parsed else {
        return (BTreeSet::new(), None);
    };
    let declared = match data.get("secrets") {
        Some(Value::Object(secrets)) => secrets.keys().cloned().collect(),
        _ => BTreeSet::new(),
    };
    let daemon = match data.get("stores") {
        Some(Value::Object(stores)) => match stores.get("daemon") {
            Some(Value::Object(daemon)) if daemon.get("enabled").is_some_and(truthy) => {
                Some(daemon.clone())
            }
            _ => None,
        },
        _ => None,
    };
    (declared, daemon)
}

/// `KEYLESS_SOCKET`, else the config's `socket` with a leading `~` expanded,
/// else the default.
fn socket_path(
    daemon: &serde_json::Map<String, Value>,
    socket_var: Option<&str>,
    host: &Host,
) -> Result<String, Raised> {
    if let Some(socket) = socket_var.filter(|s| !s.is_empty()) {
        return Ok(socket.to_owned());
    }
    match daemon.get("socket") {
        Some(Value::String(configured)) if !configured.is_empty() => {
            if configured.starts_with('~') {
                pyos::expanduser(configured, host)
            } else {
                Ok(configured.clone())
            }
        }
        _ => Ok(DEFAULT_SOCKET.to_owned()),
    }
}

/// The names `Op::Names` answers with, or `None` on any failure — an absent
/// socket, a refused connection, no answer inside [`GUARD_DEADLINE`], or a
/// reply that is not `info`.
#[must_use]
pub fn ask_daemon(socket: &str) -> Option<BTreeSet<String>> {
    let path = pyos::to_path(socket)?;
    let request = Request {
        v: PROTOCOL_VERSION,
        op: Op::Names,
        name: String::new(),
        cwd: String::new(),
        argv: Vec::new(),
        progress: false,
    };
    // The client bounds each silence, not the whole exchange; the guard's
    // deadline is on the whole, so the exchange runs where it can be given up
    // on.
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name(format!("{}-served", crate::NAME))
        .spawn(move || {
            let client = Client::new(path, GUARD_DEADLINE);
            let _ = sender.send(client.request(&request));
        })
        .ok()?;
    match receiver.recv_timeout(GUARD_DEADLINE) {
        Ok(Ok(Reply::Info { names })) => Some(names.into_iter().collect()),
        _ => None,
    }
}

/// Ask what keyless will serve, reading the config at `config` and the
/// `KEYLESS_SOCKET` override `socket_var`.
///
/// # Errors
///
/// Where Python's raises: a configured socket `~name` holding NUL.
pub fn served(config: &Path, socket_var: Option<&str>, host: &Host) -> Result<Served, Raised> {
    let (declared, daemon) = load_config(config);
    let Some(daemon) = daemon else {
        return Ok(Served {
            names: declared,
            complete: true,
        });
    };
    let Some(answered) = ask_daemon(&socket_path(&daemon, socket_var, host)?) else {
        return Ok(Served {
            names: declared,
            complete: false,
        });
    };
    Ok(Served {
        names: declared.union(&answered).cloned().collect(),
        complete: true,
    })
}

/// One name's standing.
#[must_use]
pub fn classify(name: &str, served: &Served) -> Standing {
    if served.names.contains(name) {
        Standing::Servable
    } else if served.complete {
        Standing::NotServable
    } else {
        Standing::Unknown
    }
}

/// One line of remedy per name, each true on its own terms.
#[must_use]
pub fn advice_lines(names: &[String], served: &Served) -> Vec<String> {
    names
        .iter()
        .map(|name| match classify(name, served) {
            Standing::Servable => format!("keyless run -s {name} -- <the command that needs it>"),
            Standing::NotServable => format!(
                "{name} — keyless does not serve this name: it is declared nowhere and minted \
                 by no enumerated vault item. If it is a credential, declare it under \
                 `secrets` or add it to the vault so keyless can serve it. If it is not a \
                 developer-tooling credential at all — a port, a URL, a value your deployed \
                 application reads at runtime — keyless is the wrong tool for it."
            ),
            Standing::Unknown => format!(
                "{name} — the daemon did not answer in time, so keyless cannot say whether \
                 this name is servable. `keyless run -s {name}` will say so directly; this \
                 refusal does not."
            ),
        })
        .collect()
}
