//! The arguments of `declare` and `undeclare`.

use clap::Args;

/// `declare` writes a POINTER into the config, never a value.
///
/// Every flag is a coordinate or a label, and there is no flag a value fits in
/// — the same structural rule as `put`. The value at the address is read once,
/// to prove it exists and is not empty, and neither it nor its length is ever
/// printed.
#[derive(Args)]
pub(crate) struct DeclareArgs {
    /// The name to declare, as `keyless run -s NAME` will ask for it.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,

    /// Which store the value lives in: keychain, infisical, proton or
    /// onepassword.
    #[arg(long, value_name = "STORE")]
    pub(crate) store: String,

    /// Proton or 1Password vault name.
    #[arg(long, value_name = "VAULT")]
    pub(crate) vault: Option<String>,

    /// Proton or 1Password item title, exactly.
    #[arg(long, value_name = "TITLE")]
    pub(crate) item: Option<String>,

    /// The field on that item, as `keyless fields` names it.
    #[arg(long, value_name = "FIELD")]
    pub(crate) field: Option<String>,

    /// 1Password section the field sits in, when it is not top-level.
    #[arg(long, value_name = "SECTION")]
    pub(crate) section: Option<String>,

    /// Keychain service. Defaults to the store's own.
    #[arg(long, value_name = "SERVICE")]
    pub(crate) service: Option<String>,

    /// Keychain account. Defaults to the name itself.
    #[arg(long, value_name = "ACCOUNT")]
    pub(crate) account: Option<String>,

    /// Infisical environment slug. Required for Infisical; never defaulted.
    #[arg(long, value_name = "SLUG")]
    pub(crate) env: Option<String>,

    /// Infisical folder path.
    #[arg(long, value_name = "PATH")]
    pub(crate) path: Option<String>,

    /// Infisical secret key. Defaults to the name itself.
    #[arg(long, value_name = "KEY")]
    pub(crate) key: Option<String>,

    /// Another environment variable the value is injected as. An empty
    /// string removes it; leaving the flag off keeps what was there.
    #[arg(long, value_name = "VARIABLE")]
    pub(crate) var: Option<String>,

    /// A sentence kept beside the declaration. Never a value. An empty string removes
    /// it; leaving the flag off keeps what was there.
    #[arg(long, value_name = "TEXT")]
    pub(crate) note: Option<String>,

    /// Allow moving a name that is already declared to a different address.
    ///
    /// Without it, a declaration that would change where an existing name's
    /// value is read from is refused, and both addresses are printed. Changing
    /// only `--note` or `--var` never needs it.
    #[arg(long)]
    pub(crate) retarget: bool,
}

impl DeclareArgs {
    /// Every coordinate flag as `(key, value)`, absent ones included, so the
    /// library can refuse one the store does not read.
    pub(crate) fn coordinates(&self) -> [(&'static str, Option<&str>); 9] {
        [
            ("vault", self.vault.as_deref()),
            ("item", self.item.as_deref()),
            ("field", self.field.as_deref()),
            ("section", self.section.as_deref()),
            ("service", self.service.as_deref()),
            ("account", self.account.as_deref()),
            ("env", self.env.as_deref()),
            ("path", self.path.as_deref()),
            ("key", self.key.as_deref()),
        ]
    }

    /// `--note` and `--var` as `(key, value)`.
    pub(crate) fn labels(&self) -> [(&'static str, Option<&str>); 2] {
        [("note", self.note.as_deref()), ("var", self.var.as_deref())]
    }
}

#[derive(Args)]
pub(crate) struct UndeclareArgs {
    /// The declared name to remove.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
}
