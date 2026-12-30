//! The text `keyless setup` installs as the agent skill: the frontmatter a
//! harness needs to list a skill, followed by the guide, byte for byte.
//!
//! The guide is [`crate::cmd::guide::TEXT`], and why it says what it says is
//! written there. This file adds only the two fields a harness reads to decide
//! when to load it.

/// The frontmatter, as a literal both constants below are built from.
/// `concat!` takes only literals, so a macro is how one spelling feeds two.
macro_rules! frontmatter {
    () => {
        concat!(
            "---\n",
            "name: keyless\n",
            "description: >-\n",
            "  Use a credential without ever reading one. Load when a command needs an API key,\n",
            "  a token, a database URL or any other secret; when a `.env` or credential file read\n",
            "  is refused; when `keyless run` exits 64 with REFUSED; when a vault CLI verb or a\n",
            "  store's runner is refused but it is the only way to set a value (railway, fly,\n",
            "  vercel, gh secret); or when a command fails to authenticate and the value came\n",
            "  from a secret store.\n",
            "---\n",
            "\n",
        )
    };
}

/// The skill frontmatter.
#[cfg(test)]
const FRONTMATTER: &str = frontmatter!();

/// The skill file: the frontmatter, then the guide's own file.
pub(super) const SKILL: &str = concat!(frontmatter!(), include_str!("../../guide/text.md"));

#[cfg(test)]
mod tests {
    use super::{FRONTMATTER, SKILL};
    use crate::cmd::guide::TEXT;

    #[test]
    fn the_skill_declares_the_two_fields_a_harness_needs() {
        assert!(SKILL.starts_with("---\nname: keyless\n"), "{SKILL}");
        assert!(SKILL.contains("\ndescription:"), "{SKILL}");
        assert!(SKILL.matches("---\n").count() >= 2, "{SKILL}");
    }

    #[test]
    fn the_skill_is_its_frontmatter_and_then_the_guide_byte_for_byte() {
        // One source: the skill setup writes must carry exactly what
        // `keyless guide` prints, so a session that loads the file and one
        // that runs the hook are told the same thing.
        assert_eq!(SKILL.strip_prefix(FRONTMATTER), Some(TEXT));
    }
}
