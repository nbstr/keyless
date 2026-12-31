//! The default rule lists, compiled in.
//!
//! Each is the Python engine's `DEFAULT_*` list in `hooks/keyless_hooks/config.py`,
//! entry for entry and byte for byte, and `tests/hook_defaults.rs` holds the two
//! equal for as long as that file exists. The comments that justify each entry
//! live beside the Python list; they move here with the check family that reads
//! the list, so each lands next to the code that depends on it.
//!
//! The regular expressions in [`VAULT_VERBS`] and [`VENDOR_RUNNERS`] are in
//! Python's dialect, lookahead included, and are compiled by the family that
//! reads them.

/// One row of the vault-verb table: a binary, the verb path that prints a
/// value, the verb that does the adjacent job without printing one (or `""`),
/// and an optional second condition on the raw arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultVerb {
    pub binary: &'static str,
    pub verb: &'static str,
    pub instead: &'static str,
    pub flags: Option<&'static str>,
}

/// One row of the vendor-runner table: a binary and the verb path that spawns a
/// child with the store's values in its environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorRunner {
    pub binary: &'static str,
    pub verb: &'static str,
}

pub const PROTECTED: &[&str] = &[
    ".env",
    ".env.*",
    "*.env",
    ".npmrc",
    ".netrc",
    ".pgpass",
    ".cckeys.json",
    ".claude.json",
    ".credentials.json",
    "~/.aws/credentials",
    "~/.infisical/.token",
    "~/.config/gh/hosts.yml",
    "~/.docker/config.json",
    "~/.kube/config",
    "~/.ssh/id_*",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    "*.pem",
    "~/.gnupg/*.key",
    "~/.config/op/*.sqlite",
    "~/.codex/auth.json",
    "~/.gemini/oauth_creds.json",
    "~/.gemini/gemini-credentials.json",
    "~/.gemini/mcp-oauth-tokens.json",
    "~/.gemini/a2a-oauth-tokens.json",
    "~/.copilot/config.json",
    "~/.copilot/providers.json",
    "~/.copilot/mcp-oauth-config/*",
    "~/.copilot/mcp-secrets/*",
    "~/.grok/auth.json",
    "~/.grok/mcp_credentials.json",
];

pub const ALLOWED: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.schema",
    ".env.test.example",
    "*.pub",
    "*.md",
    "*.lock",
    "process.env",
    "import.meta.env",
    "...process.env",
    "...import.meta.env",
];

pub const NON_READERS: &[&str] = &[
    "ls", "stat", "test", "[", "[[", "touch", "mkdir", "rm", "rmdir", "chmod", "chown", "chgrp",
    "file", "find", "du", "df", "basename", "dirname", "shred", "unlink", "ln", "echo", "printf",
    "print", "true", "false", ":", "cd", "pwd", "which", "type", "man", "keyless",
];

pub const PATTERN_TOOLS: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "jq", "yq", "python", "python2",
    "python3", "perl", "ruby", "node",
];

pub const PATTERN_SUBCOMMANDS: &[&str] = &["git grep", "hg grep", "jj grep"];

pub const INTERPRETERS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "eval",
    "python",
    "python2",
    "python3",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "osascript",
    "ssh",
    "docker",
    "kubectl",
    "make",
    "just",
];

pub const SECRET_SEGMENTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "apikey",
    "credential",
    "credentials",
    "pat",
    "auth",
    "privatekey",
    "accesskey",
    "seckey",
];

pub const VAULT_VERBS: &[VaultVerb] = &[
    VaultVerb {
        binary: "infisical",
        verb: "^secrets$",
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^secrets\s+get\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^secrets\s+delete\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^secrets\s+generate-example-env\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^export\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: "^dynamic-secrets$",
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^dynamic-secrets\s+lease\s+create\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^ssh\s+issue-credentials\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^token\s+renew\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "infisical",
        verb: r#"^service-token\s+create\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "op",
        verb: r#"^(read|inject)\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "op",
        verb: r#"^item\s+get\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "op",
        verb: r#"^document\s+get\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "op",
        verb: r#"^item\s+(create|edit)\b"#,
        instead: "op item create --vault <V> -",
        flags: Some(r#"(?:^|\s)--reveal(?=\s|$)"#),
    },
    VaultVerb {
        binary: "op",
        verb: r#"^service-account\s+create\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "op",
        verb: r#"^connect\s+token\s+create\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "pass-cli",
        verb: r#"^item\s+view\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "pass-cli",
        verb: r#"^item\s+totp\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "pass-cli",
        verb: r#"^totp\s+generate\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "pass-cli",
        verb: "^inject$",
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "pass-cli",
        verb: r#"^personal-access-token\s+(create|renew)\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "claude",
        verb: r#"^mcp\s+get\b"#,
        instead: "claude mcp list",
        flags: None,
    },
    VaultVerb {
        binary: "pass",
        verb: r#"^(?!(?:insert|generate|git|init|ls|list|find|search|rm|edit|cp|mv|grep|help|version|--)\b)\S"#,
        instead: "pass ls",
        flags: None,
    },
    VaultVerb {
        binary: "gopass",
        verb: r#"^(?!(?:insert|generate|git|init|ls|list|find|search|rm|edit|cp|mv|grep|help|version|sync|--)\b)\S"#,
        instead: "gopass ls",
        flags: None,
    },
    VaultVerb {
        binary: "vault",
        verb: r#"^(read|kv\s+get)\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "vault",
        verb: r#"^print\s+token\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "doppler",
        verb: "^secrets$",
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "doppler",
        verb: r#"^secrets\s+(get|download|substitute)\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "aws",
        verb: r#"^secretsmanager\s+(batch-)?get-secret-value\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "aws",
        verb: r#"^ssm\s+get-parameters?\b"#,
        instead: "",
        flags: Some("--with-decryption"),
    },
    VaultVerb {
        binary: "gcloud",
        verb: r#"^secrets\s+versions\s+access\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "az",
        verb: r#"^keyvault\s+secret\s+show\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "security",
        verb: r#"^find-(generic|internet)-password\b"#,
        instead: "",
        flags: Some(r#"(?:^|\s)-[A-Za-z]*[wg][A-Za-z]*(?=\s|$)"#),
    },
    VaultVerb {
        binary: "security",
        verb: r#"^dump-keychain\b"#,
        instead: "",
        flags: Some(r#"(?:^|\s)-[A-Za-z]*d[A-Za-z]*(?=\s|$)"#),
    },
    VaultVerb {
        binary: "bw",
        verb: r#"^(get|list\s+items)\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "keyring",
        verb: r#"^get\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "heroku",
        verb: "^config$",
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "heroku",
        verb: r#"^config:get\b"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "kubectl",
        verb: r#"^get\s+secret"#,
        instead: "",
        flags: Some(
            r#"(?:^|\s)(?:(?:--output|-o)(?:[= ]\s*|(?=[a-z]))(?!name\b)|--raw(?:[= ]|$)|--template(?:[= ]|$))"#,
        ),
    },
    VaultVerb {
        binary: "kubectl",
        verb: r#"^edit\s+secret"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "kubectl",
        verb: r#"^apply\s+view-last-applied\s+secret"#,
        instead: "",
        flags: None,
    },
    VaultVerb {
        binary: "railway",
        verb: "^variables$",
        instead: "",
        flags: None,
    },
];

pub const VENDOR_RUNNERS: &[VendorRunner] = &[
    VendorRunner {
        binary: "infisical",
        verb: r#"^run\b"#,
    },
    VendorRunner {
        binary: "op",
        verb: r#"^run\b"#,
    },
    VendorRunner {
        binary: "pass-cli",
        verb: r#"^run\b"#,
    },
    VendorRunner {
        binary: "doppler",
        verb: r#"^run\b"#,
    },
    VendorRunner {
        binary: "railway",
        verb: r#"^run\b"#,
    },
];

pub const SECRET_SEGMENT_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("access", "key"),
    ("secret", "key"),
    ("private", "key"),
    ("auth", "token"),
    ("session", "key"),
    ("signing", "key"),
    ("client", "secret"),
];
