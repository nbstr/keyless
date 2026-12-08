use std::process::Command;

use crate::secret::Secret;

use super::environment::forwarded_vars;
use super::listing::{Location, NAMES_VERB};
use super::routing::Coordinates;
use super::store::InfisicalStore;

/// Disables the vendor CLI's telemetry, which defaults to on.
///
/// A single constant so the string is greppable and so the CLI test that
/// forbids telemetry strings in the built binary can allow this one exactly.
pub(super) const TELEMETRY_OFF: &str = "--telemetry=false";

impl InfisicalStore {
    /// Build the one `infisical login` invocation this adapter makes.
    ///
    /// `--plain` so stdout is the token and nothing else, `--silent` so the tip
    /// lines that would otherwise share that stream are suppressed, and the
    /// identity arrives in the child's ENVIRONMENT — never in argv, which is
    /// readable from the process table for as long as the process lives.
    ///
    /// Measured against 0.43.124 with an unwritable `HOME` and no keyring
    /// reachable: this exits 0, writes the access token and one newline to
    /// stdout, writes nothing to stderr, and stores nothing anywhere. That is
    /// what makes it usable by a daemon uid, which has neither.
    pub(super) fn login_command(&self, credentials: &[(String, Secret)]) -> Command {
        let mut command = Command::new(&self.binary);
        command.env_clear();
        command.envs(forwarded_vars());
        for (variable, secret) in credentials {
            command.env(variable, secret.expose());
        }
        command.arg("login");
        command.arg("--method=universal-auth");
        command.arg("--plain");
        command.arg("--silent");
        command.arg("--log-destination=stderr");
        command.arg(TELEMETRY_OFF);
        if let Some(domain) = &self.domain {
            command.arg(format!("--domain={domain}"));
        }
        command
    }

    /// Build one `infisical run … -- printenv KEY` invocation.
    ///
    /// Every flag here is either a coordinate or a defence:
    ///
    /// - `--silent` and `--log-level=error` keep tip and info lines out of the way.
    /// - `--log-destination=stderr` is passed **explicitly** because the CLI also
    ///   reads it from `LOG_DESTINATION`, and a value of `stdout` there would
    ///   interleave log lines with the value this adapter is about to read.
    /// - `--telemetry=false` keeps this tool's no-network promise intact.
    ///
    /// The key reaches `printenv` as an argument, never as text interpolated
    /// into a shell command, so a name cannot become a command.
    ///
    /// **The environment is cleared**, down to [`FORWARDED_EXACT`](super::FORWARDED_EXACT) and
    /// `INFISICAL_*`, exactly as [`names_command`](Self::names_command) does.
    /// `printenv` reads a variable, not a store, so without the clearing it
    /// answers from whatever this process happened to carry and the adapter
    /// reports the caller's own environment as a credential read back from
    /// Infisical. The module docs carry the measurement.
    ///
    /// `--expand=false` is deliberately NOT passed here, unlike in the listing:
    /// expansion rewrites values, a value is precisely what this path is for,
    /// and a secret that references another is the vendor's own feature.
    pub(super) fn probe_command(
        &self,
        at: &Coordinates,
        credentials: &[(String, Secret)],
    ) -> Command {
        let mut command = Command::new(&self.binary);
        command.env_clear();
        command.envs(forwarded_vars());
        // After the forwarded set, so a configured credential wins over one
        // this process happens to carry. Which of two logins answered must be
        // decided by the config, not by what launchd left in the environment.
        for (variable, secret) in credentials {
            command.env(variable, secret.expose());
        }
        command.arg("run");
        command.arg(format!("--env={}", at.env));
        command.arg(format!("--path={}", at.path));
        command.arg("--silent");
        command.arg("--log-level=error");
        command.arg("--log-destination=stderr");
        command.arg(TELEMETRY_OFF);
        if let Some(domain) = &self.domain {
            command.arg(format!("--domain={domain}"));
        }
        if let Some(project) = &self.project_id {
            command.arg(format!("--projectId={project}"));
        }
        if let Some(dir) = &self.config_dir {
            command.arg("--project-config-dir");
            command.arg(dir);
        }
        command.arg("--");
        command.arg(&self.probe_binary);
        command.arg(&at.key);
        command
    }

    /// Build one `infisical run … -- keyless __names` invocation.
    ///
    /// The same flags as [`probe_command`](Self::probe_command), plus two
    /// differences that are the whole of this path's safety:
    ///
    /// - **The environment is cleared** down to [`FORWARDED_EXACT`](super::FORWARDED_EXACT) and
    ///   `INFISICAL_*`. What is left is exactly the baseline the caller
    ///   subtracts, so nothing this process carries can appear in a listing.
    /// - **`--expand=false`.** That switches off the CLI's own shell-parameter
    ///   expansion, which rewrites VALUES and can neither add nor remove a key —
    ///   so a names-only read loses nothing, and one thing that interpolates
    ///   value text near a stream this code reads stops running. It is not the
    ///   whole of expansion: the request the CLI sends still carries
    ///   `expandSecretReferences=true`, which is the server's own, observed in
    ///   the URL a 404 quotes back. One interpolation removed, not all.
    ///
    /// `probe` is the `keyless` binary itself. It is passed in rather than
    /// resolved here so a test can point it somewhere it can observe.
    pub(super) fn names_command(
        &self,
        at: &Location,
        probe: &std::path::Path,
        credentials: &[(String, Secret)],
    ) -> Command {
        let mut command = Command::new(&self.binary);
        command.env_clear();
        command.envs(forwarded_vars());
        for (variable, secret) in credentials {
            command.env(variable, secret.expose());
        }
        command.arg("run");
        command.arg(format!("--env={}", at.env));
        command.arg(format!("--path={}", at.path));
        command.arg("--silent");
        command.arg("--log-level=error");
        command.arg("--log-destination=stderr");
        command.arg("--expand=false");
        command.arg(TELEMETRY_OFF);
        if let Some(domain) = &self.domain {
            command.arg(format!("--domain={domain}"));
        }
        if let Some(project) = &self.project_id {
            command.arg(format!("--projectId={project}"));
        }
        if let Some(dir) = &self.config_dir {
            command.arg("--project-config-dir");
            command.arg(dir);
        }
        command.arg("--");
        command.arg(probe);
        command.arg(NAMES_VERB);
        command
    }
}
