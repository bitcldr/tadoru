//! The new key of a rollover that a person brings, and what the row and a refusal say of it. The key comes in
//! its own type, which gives its private octets to the key file alone.

use dns_proto::Dnskey;
use signer::{Import, ImportError, KeyRole, SigningAlgorithm};
use zone::ZoneId;

use super::start::words;
use crate::command::signing::import::{FirstWrite, own_part, says_public};
use crate::command::signing::show::word_of;

/// A private key for the start of a rollover. The zone gives its algorithm and the request its role. It has
/// no `Debug`, because it has the key.
pub struct RolloverKey {
    pub key: Import,
    /// The leave for the first write, where a request waits for this start.
    pub first_write: Option<FirstWrite>,
}

/// The words of the row of a start with the key `public` of a person. A start with no such key has other
/// words, so neither one answers a repeat of the other.
pub(super) fn says_with(role: KeyRole, algorithm: SigningAlgorithm, public: &Dnskey<'_>) -> String {
    let (start, named) = (words(role), word_of(algorithm));
    format!(
        "{start} with an imported key: algorithm {named}, {}",
        says_public(public)
    )
}

/// The words of a refusal of a key for the zone `zone`, whose keys are of `algorithm`.
pub(super) fn says_no_key(
    zone: &ZoneId,
    algorithm: SigningAlgorithm,
    fault: &ImportError,
) -> String {
    format!(
        "this is no key of {} ({fault}), and a rollover of the zone {zone} keeps that algorithm{}",
        word_of(algorithm),
        own_part(algorithm)
    )
}
