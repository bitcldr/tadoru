//! The change of the key that signs a zone, which the server makes on its own: when it is due, and what
//! stops a step of it.

use signer::KeyFile;
use state::ServedSigned;
use tadoru_core::UnixSeconds;

pub(in crate::command) mod seen;

const DAY: i64 = 24 * 60 * 60;

/// Whether the key that signs the zone of `file` is as old as `days` allows at `now`. `served` is what
/// the witness says of the zone, and 0 days say that the key stays for good.
///
/// The age is known only where the witness keeps it for this key of this key file. Else the key is not
/// due, because the time in the row can be that of the key before, and a new key would go at once.
pub(super) fn is_due(
    file: &KeyFile,
    served: &ServedSigned,
    days: Option<u16>,
    now: UnixSeconds,
) -> bool {
    let Some(days) = days.filter(|days| *days > 0) else {
        return false;
    };
    let active = signer::active_zsk(file);
    let seen = served.zsk.filter(|seen| active == Some(seen.key));
    let is_of_file = served.key == Some(*file.identity().octets());
    seen.filter(|_| is_of_file).is_some_and(|seen| {
        let age = now.value().checked_sub(seen.since.value());
        age.is_some_and(|age| age >= i64::from(days) * DAY)
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
