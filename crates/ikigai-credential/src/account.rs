//! A learner's public AT Protocol account as a credential's subject: a `did:plc` or a
//! hostname-level `did:web`, named only when the learner chose it at issue.
//!
//! The form is checked here, with no network: a `did:plc` is `did:plc:` and 24 characters of
//! lowercase base32 (`a`-`z`, `2`-`7`), as the did:plc method specifies; a `did:web` is
//! `did:web:` and a lowercase hostname of at least two labels, with no port and no path, which
//! is the only `did:web` form the AT Protocol accepts. Whether the reader controls the account is
//! not checked here.

/// The one warning a learner is shown before they choose their account as the subject.
///
/// ```
/// assert!(ikigai_credential::ACCOUNT_WARNING.starts_with("Anyone can connect"));
/// ```
pub const ACCOUNT_WARNING: &str =
    "Anyone can connect this credential to the account, and a copy may remain after you delete it.";

/// The longest account DID accepted, in characters: `did:web:` and a 253-character hostname.
pub const LONGEST_ACCOUNT: usize = 8 + 253;

const PLC_PREFIX: &str = "did:plc:";
const WEB_PREFIX: &str = "did:web:";

/// Check that `did` is a `did:plc` or hostname-level `did:web` account DID; a sentence if not.
///
/// ```
/// use ikigai_credential::check_account;
/// assert!(check_account("did:plc:ewvi7nxzyoun6zhxrhs64oiz").is_ok());
/// assert!(check_account("did:web:example.org").is_ok());
/// assert!(check_account("did:key:z6Mk").is_err());
/// ```
pub fn check_account(did: &str) -> Result<(), String> {
    const EXPECTED: &str = "an account is a did:plc such as did:plc:ewvi7nxzyoun6zhxrhs64oiz, or a did:web such as did:web:example.org";
    if did.chars().count() > LONGEST_ACCOUNT {
        return Err(format!(
            "The account is longer than {LONGEST_ACCOUNT} characters; {EXPECTED}."
        ));
    }
    if let Some(id) = did.strip_prefix(PLC_PREFIX) {
        if id.len() == 24
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            return Ok(());
        }
        return Err(format!(
            "The account {} is not a did:plc: after did:plc: come 24 characters of a to z and 2 to 7; {EXPECTED}.",
            crate::quoted(did)
        ));
    }
    if let Some(host) = did.strip_prefix(WEB_PREFIX) {
        if is_hostname(host) {
            return Ok(());
        }
        return Err(format!(
            "The account {} is not a did:web the AT Protocol accepts: after did:web: comes a lowercase hostname, with no port and no path; {EXPECTED}.",
            crate::quoted(did)
        ));
    }
    Err(format!(
        "The account {} is neither a did:plc nor a did:web; {EXPECTED}.",
        crate::quoted(did)
    ))
}

/// A lowercase DNS hostname of at least two labels, each 1 to 63 of `a`-`z`, `0`-`9` and `-`,
/// not starting or ending with `-`, whose last label is not all digits (so not an IP address).
fn is_hostname(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
}
