//! KL-CONFIG's refusal, byte for byte `run_config.py`'s `_message`.

use super::{CHECK, Reason};

pub(super) fn message(reason: Reason, shown: &str) -> String {
    let why = match reason {
        Reason::SetsProgram => format!(
            "{shown} sets a store's `binary`, the program `keyless run` executes to read a \
             credential."
        ),
        Reason::Unreadable => format!(
            "{shown} cannot be read here (missing, unparseable, or named by a variable), so \
             nothing says which program it hands `keyless run` to read a credential with."
        ),
        Reason::Written => format!(
            "This command also writes {shown}, so what it will tell `keyless run` about the \
             program that reads a credential is not known yet."
        ),
    };
    format!(
        "[{CHECK}] This `keyless run` takes its config from the command itself. {why} \
         That program holds the value before keyless masks anything. Refused.\n\n\
         What works:\n\
         \x20 * run without `--config`, `KEYLESS_CONFIG` or `XDG_CONFIG_HOME`, and \
         the config the person set up decides:\n\
         \x20       keyless run -s <NAME> -- <your command>\n\
         \x20 * a named config is fine when it exists before the command and sets no \
         `binary` or `probe_binary` under `stores`; write it in one call and use \
         it in the next.\n\
         \x20 * a name that is not declared yet: `keyless declare <NAME> …` adds it \
         to the default config.\n\n\
         Which program reads a store is the decision of the person running this \
         session, made in keyless's own config at a terminal."
    )
}
