//! The words of a command of an ACME DNS-01 record that `config` and `acme` both speak: how the
//! command ended, and the id that names it (ADR-082).
//!
//! The record itself, its zone and its owner stay with the command applier of `config`, which alone
//! makes and reads one. The ACME task only sends a command and reads how it ended.

use crate::CommandId;

/// How a command of the record of a challenge ended (ADR-082). No DNS response code stands for
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeOutcome {
    /// The change is one transaction of the journal of the zone, or was before with this id.
    Applied,
    /// A removal found no such record, and wrote nothing.
    Gone,
    /// No answer settled the change, or the ledger could not be read. An add can come again with
    /// the same id, and a removal with a new one.
    Unsettled(String),
    /// The zone is frozen, stopped or turned off, or the server cannot apply the change now. It
    /// wrote nothing, and a removal can come again later.
    RefusedRetry(String),
    /// The change can never apply: the zone is not held, the owner is not placed there, the add
    /// does not prove the removal, or the TXT set refuses the record. It wrote nothing.
    RefusedFinal(String),
}

/// A new id of a command of a challenge record: `acme:` and 128 random bits in hex.
pub fn acme_id() -> CommandId {
    let random: [u8; 16] = rand::random();
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    CommandId::new(format!("acme:{hex}")).unwrap_or_else(|| {
        // Thirty-seven characters, never empty and under the limit, so this cannot run. It is here
        // because the workspace lints deny `expect` outside tests.
        unreachable!("the id of an ACME record is 37 characters")
    })
}

/// Whether `id` is one that [`acme_id`] makes.
pub fn is_acme_id(id: &CommandId) -> bool {
    id.as_str().strip_prefix("acme:").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|octet| octet.is_ascii_digit() || (b'a'..=b'f').contains(&octet))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Each call of `acme_id` gives another id of the form that `submit_acme_record` takes: 128
    /// random bits, so two commands never share the digest of their journal transaction
    /// (`10-dynamic-updates-later.md`).
    #[test]
    fn each_acme_id_is_another() {
        let ids: std::collections::BTreeSet<CommandId> = (0..64).map(|_| acme_id()).collect();
        assert_eq!(ids.len(), 64);
        assert!(ids.iter().all(is_acme_id));
    }
}
