//! Which kubectl flags take an operand, read from `kubectl options` and each
//! verb's `--help` (kubectl v1.3x). A `--flag=value` or a clustered short flag
//! (`-nprod`, `-oyaml`) is one word and needs no entry.

/// kubectl flags that take a SEPARATE operand.
const VALUED: &[&str] = &[
    "-n",
    "--namespace",
    "--context",
    "--cluster",
    "--user",
    "-s",
    "--server",
    "--kubeconfig",
    "--token",
    "--as",
    "--as-group",
    "--as-uid",
    "--request-timeout",
    "--cache-dir",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--tls-server-name",
    "--password",
    "--username",
    "-v",
    "--v",
    "--vmodule",
    "--log-file",
    "--log-dir",
    "--log-file-max-size",
    "--profile",
    "--profile-output",
    "-o",
    "--output",
    "-l",
    "--selector",
    "--field-selector",
    "-L",
    "--label-columns",
    "--sort-by",
    "--template",
    "-f",
    "--filename",
    "-k",
    "--kustomize",
    "--chunk-size",
    "--raw",
    "--subresource",
    "--field-manager",
];

/// Boolean flags common enough before a type that guessing about them would
/// cost a real command.
const BOOLEAN: &[&str] = &[
    "-A",
    "--all-namespaces",
    "-w",
    "--watch",
    "--watch-only",
    "--show-kind",
    "--show-labels",
    "--no-headers",
    "--ignore-not-found",
    "--server-print",
    "--show-managed-fields",
    "-R",
    "--recursive",
    "--all",
    "--insecure-skip-tls-verify",
    "--match-server-version",
    "--warnings-as-errors",
    "--output-watch-events",
    "--save-config",
    "--validate",
    "--allow-missing-template-keys",
    "--disable-compression",
    "--output-patch",
    "--windows-line-endings",
];

/// Porter's own flags on `porter kubectl`.
pub(super) const PORTER_VALUED: &[&str] = &["--cluster", "--project", "--host", "--token"];

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FlagKind {
    Valued,
    SelfContained,
    Boolean,
    Unknown,
}

/// `_flag_kind`, for a word starting with `-`.
pub(super) fn flag_kind(tok: &str) -> FlagKind {
    if VALUED.contains(&tok) {
        return FlagKind::Valued;
    }
    let clustered = tok.chars().count() > 2 && tok.chars().nth(1) != Some('-');
    if tok.contains('=') || clustered {
        // `--flag=value`, or a clustered short flag (`-nprod`, `-oyaml`).
        return FlagKind::SelfContained;
    }
    if BOOLEAN.contains(&tok) {
        return FlagKind::Boolean;
    }
    FlagKind::Unknown
}
