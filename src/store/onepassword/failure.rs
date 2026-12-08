use crate::store::exec::first_line;

/// The vendor's message, without the log prefix it wraps every error in.
///
/// Measured: `[ERROR] 2026/08/31 15:51:38 multiple accounts found. …`. The
/// prefix is the vendor's log format, not the diagnosis, and quoting a
/// wall-clock instant into a message somebody pastes into a bug report is
/// noise at best. Built from stderr only, as everywhere in this crate.
pub(super) fn vendor_said(stderr: &[u8]) -> String {
    let line = first_line(stderr);
    let Some(rest) = line.strip_prefix("[ERROR] ") else {
        return line;
    };
    // `<date> <time> <message>`: two space-separated words, then the rest.
    let mut words = rest.splitn(3, ' ');
    match (words.next(), words.next(), words.next()) {
        (Some(date), Some(time), Some(message))
            if date.contains('/') && time.contains(':') && !message.is_empty() =>
        {
            message.to_owned()
        }
        _ => rest.to_owned(),
    }
}

/// Whether a vendor failure was about the LOGIN rather than about a name.
///
/// The measured spellings, and the documented ones beside them: no sign-in,
/// no account chosen, a service-account token the vendor could not decode, and
/// an HTTP refusal. A message that matches none of these is quoted as it is —
/// less specific, never wrong.
#[must_use]
pub(super) fn refused_login(message: &str) -> bool {
    [
        "not signed in",
        "multiple accounts found",
        "DecodeSACredentials",
        "requires authentication",
        "Unauthorized",
        "(401)",
        "401:",
    ]
    .iter()
    .any(|marker| message.contains(marker))
}
