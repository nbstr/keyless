use std::process::Command;

#[cfg(doc)]
use super::environment::FORWARDED_EXACT;
use super::environment::{PROBE_VAR, forwarded_vars};
#[cfg(doc)]
use super::item_view::ItemView;
use super::store::OnePasswordStore;
use crate::secret::Secret;
use crate::store::proton::flag_value;

impl OnePasswordStore {
    /// The invocation every verb here starts from.
    ///
    /// The environment is cleared down to [`FORWARDED_EXACT`] and `OP_*`, with
    /// a configured credential set AFTER the forwarded set so the config wins
    /// over whatever this process happened to carry. Then the two global
    /// flags, each as one `--flag=value` argument — see
    /// [`crate::store::proton::flag_value`] for why the `=` form and no other.
    pub(super) fn base_command(&self, credentials: &[(String, Secret)]) -> Command {
        let mut command = Command::new(&self.binary);
        command.env_clear();
        command.envs(forwarded_vars());
        for (variable, secret) in credentials {
            command.env(variable, secret.expose());
        }
        if let Some(account) = &self.account {
            flag_value(&mut command, "--account", account);
        }
        if let Some(dir) = &self.config_dir {
            flag_value(&mut command, "--config", dir);
        }
        command
    }

    /// Build one `op run --no-masking -- printenv KEYLESS_PROBE` invocation.
    ///
    /// The reference travels in the ENVIRONMENT, never in argv: an argument is
    /// readable from the process table, and while a reference is a coordinate
    /// rather than a value, the vendor's own documentation puts it in the
    /// environment and this adapter has no reason to be looser.
    pub(super) fn probe_command(
        &self,
        reference: &str,
        credentials: &[(String, Secret)],
    ) -> Command {
        let mut command = self.base_command(credentials);
        command.env(PROBE_VAR, reference);
        command.arg("run");
        // Required: the vendor's masking would otherwise replace the value in
        // the probe's own output, and this adapter would inject the mask.
        command.arg("--no-masking");
        command.arg("--");
        command.arg(&self.probe_binary);
        command.arg(PROBE_VAR);
        command
    }

    /// Build one `op item list --vault=… --format=json --include-archive`.
    ///
    /// No value can come back from this verb: it prints ids, titles,
    /// categories and timestamps. `--include-archive` so an archived item is
    /// VISIBLE, with its state, to somebody hunting a name that stopped
    /// resolving — the resolver refuses it either way.
    pub(super) fn list_command(&self, vault: &str, credentials: &[(String, Secret)]) -> Command {
        let mut command = self.base_command(credentials);
        command.arg("item");
        command.arg("list");
        flag_value(&mut command, "--vault", vault);
        command.arg("--format=json");
        command.arg("--include-archive");
        command
    }

    /// Build one `op item get <id> --vault=… --format=json`, for `fields`.
    ///
    /// Addressed by id, out of a listing this adapter just read, so `fields`
    /// and `run` inspect the same item even when two share a title. Its stdout
    /// carries the item's values and is never quoted; see [`ItemView`].
    pub(super) fn view_command(
        &self,
        vault: &str,
        id: &str,
        credentials: &[(String, Secret)],
    ) -> Command {
        let mut command = self.base_command(credentials);
        command.arg("item");
        command.arg("get");
        command.arg(id);
        flag_value(&mut command, "--vault", vault);
        command.arg("--format=json");
        command
    }
}
