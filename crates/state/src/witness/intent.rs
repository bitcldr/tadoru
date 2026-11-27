//! What an audited command of the serial witness intends, and its fingerprint.
//!
//! An intent is the kind of the command and each apex with its row before and after, by what
//! the row says. The command reads it from the store before step 1 ([`SerialWitness::intent_of`]),
//! writes it into its audit row, and step 2 computes it again from the rows that it writes, in its
//! own transaction. A fingerprint that differs refuses step 2, so the rows that land are the rows
//! that the audit row names.
//!
//! Version 2 of an intent also holds, for each apex, the EXPIRE that the command states and the
//! quarantine row that it writes, before and after. Its fingerprint covers both. An audit
//! row of version 1 keeps its own form, so it still settles by its own fingerprint.
//!
//! Version 3 also holds the arc of old serials of each quarantine row, before and after, and the
//! arc that a `raise` states. An audit row of version 1 or 2 keeps its form the same way.

use super::{OldSerials, SerialWitness, WitnessRow, WitnessState};
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// The context from which BLAKE3 derives the key of a fingerprint of version 1. It names the
/// version of the canonical form of an intent.
const FINGERPRINT: &str = "tadoru 2026-10-28 serial witness command fingerprint version 1";

/// The context of a fingerprint of version 2, which covers the stated EXPIRE and the quarantine
/// row of each apex too.
const FINGERPRINT_2: &str = "tadoru 2026-11-01 serial witness command fingerprint version 2";

/// The context of a fingerprint of version 3, which covers the arcs of old serials too.
const FINGERPRINT_3: &str = "tadoru 2026-11-03 serial witness command fingerprint version 3";

/// The canonical form of an intent: what it holds, and what its fingerprint covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentVersion {
    /// The kind, and each apex with its old and new row. This build reads it, and writes none.
    One,
    /// Version 1, with the stated EXPIRE and the quarantine row of each apex. This build reads it,
    /// and writes none.
    Two,
    /// Version 2, with the arc of old serials of each quarantine row and the stated arc. This
    /// build writes it.
    Three,
}

impl IntentVersion {
    /// The number that the audit row stores.
    pub(crate) fn number(self) -> i64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
        }
    }

    pub(crate) fn from_number(number: i64) -> Option<Self> {
        match number {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            _ => None,
        }
    }
}

/// Which audited command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessCommandKind {
    Accept,
    Raise,
    Reset,
}

impl WitnessCommandKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Raise => "raise",
            Self::Reset => "reset",
        }
    }

    pub(crate) fn from_label(label: &str) -> Option<Self> {
        match label {
            "accept" => Some(Self::Accept),
            "raise" => Some(Self::Raise),
            "reset" => Some(Self::Reset),
            _ => None,
        }
    }
}

/// What a row of the witness says: F, W, the digest, its version and the state. The zone and the
/// time of a row are for a person, and no intent holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessContent {
    pub first: Serial,
    pub serial: Serial,
    pub digest: Option<[u8; 32]>,
    pub digest_version: u16,
    pub state: WitnessState,
}

impl WitnessRow {
    /// What the row says.
    pub fn content(&self) -> WitnessContent {
        WitnessContent {
            first: self.first,
            serial: self.serial,
            digest: self.digest,
            digest_version: self.digest_version,
            state: self.state,
        }
    }
}

/// The row of one apex before a command and after it. `None` is no row: a new row has no old
/// one, and a reset of an apex with no zone leaves none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntendedRow {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub old: Option<WitnessContent>,
    pub new: Option<WitnessContent>,
    /// The EXPIRE that the write states for the deadline, as `--max-expire` or its default gives
    /// it. `None` for a reset, and in an intent of version 1.
    pub stated: Option<u32>,
    /// The quarantine row that the command writes for the apex, or `None` where it writes none,
    /// because the row did not change, and in an intent of version 1.
    pub quarantine: Option<IntendedQuarantine>,
    /// The arc of old serials that the write states, as `raise --old-serials` gives it. `None`
    /// where it states none, and in an intent of version 1 or 2.
    pub stated_old: Option<OldSerials>,
}

/// What a quarantine row says: its deadline, the EXPIRE that it counts and its arc of old serials.
/// The id of the command in the row is left out, because the entry of `applied` binds the id
/// already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineContent {
    /// Seconds since 1970.
    pub until: UnixSeconds,
    pub max_expire: Option<u32>,
    /// The arc of old serials of the row, or `None` in an intent of version 1 or 2.
    pub old: Option<OldSerials>,
}

/// The quarantine row of one apex before a command and after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntendedQuarantine {
    /// `None` where the apex had no quarantine row.
    pub old: Option<QuarantineContent>,
    pub new: QuarantineContent,
}

/// What an audited command intends: its kind, and each apex with its old and new row, in the
/// order of its writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessIntent {
    pub kind: WitnessCommandKind,
    pub rows: Vec<IntendedRow>,
    /// The canonical form, which the fingerprint follows.
    pub version: IntentVersion,
}

impl WitnessIntent {
    /// The fingerprint of the intent: BLAKE3, under a key derived from a context that names the
    /// version, of the kind and of each apex with its old and new row, in order. Each side is a
    /// mark of absence, or F, W, the mark of a digest and its octets, the version and the state.
    /// Version 2 follows each apex with the stated EXPIRE and the quarantine row, before and
    /// after, each behind a mark of absence. Version 3 follows the stated EXPIRE with the stated
    /// arc, and the EXPIRE of each side of the quarantine row with its arc, each behind a mark of
    /// absence, as its first and its last serial.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(match self.version {
            IntentVersion::One => FINGERPRINT,
            IntentVersion::Two => FINGERPRINT_2,
            IntentVersion::Three => FINGERPRINT_3,
        });
        let arcs = self.version == IntentVersion::Three;
        hasher.update(self.kind.label().as_bytes());
        hasher.update(&(self.rows.len() as u64).to_be_bytes());
        for row in &self.rows {
            hasher.update(&(row.apex.len() as u64).to_be_bytes());
            hasher.update(&row.apex);
            for side in [&row.old, &row.new] {
                let Some(side) = side else {
                    hasher.update(&[0]);
                    continue;
                };
                hasher.update(&[1]);
                hasher.update(&side.first.value().to_be_bytes());
                hasher.update(&side.serial.value().to_be_bytes());
                match side.digest {
                    None => hasher.update(&[0]),
                    Some(digest) => hasher.update(&[1]).update(&digest),
                };
                hasher.update(&side.digest_version.to_be_bytes());
                hasher.update(side.state.label().as_bytes());
            }
            if self.version == IntentVersion::One {
                continue;
            }
            let expire = |hasher: &mut blake3::Hasher, expire: Option<u32>| match expire {
                None => {
                    hasher.update(&[0]);
                }
                Some(expire) => {
                    hasher.update(&[1]).update(&expire.to_be_bytes());
                }
            };
            let arc = |hasher: &mut blake3::Hasher, arc: Option<OldSerials>| {
                if !arcs {
                    return;
                }
                match arc {
                    None => {
                        hasher.update(&[0]);
                    }
                    Some(arc) => {
                        hasher
                            .update(&[1])
                            .update(&arc.first().value().to_be_bytes())
                            .update(&arc.last().value().to_be_bytes());
                    }
                }
            };
            expire(&mut hasher, row.stated);
            arc(&mut hasher, row.stated_old);
            let quarantine = |hasher: &mut blake3::Hasher, side: &QuarantineContent| {
                hasher.update(&side.until.value().to_be_bytes());
                expire(hasher, side.max_expire);
                arc(hasher, side.old);
            };
            match &row.quarantine {
                None => {
                    hasher.update(&[0]);
                }
                Some(written) => {
                    hasher.update(&[1]);
                    match &written.old {
                        None => {
                            hasher.update(&[0]);
                        }
                        Some(old) => {
                            hasher.update(&[1]);
                            quarantine(&mut hasher, old);
                        }
                    }
                    quarantine(&mut hasher, &written.new);
                }
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// A fresh id of an audited command: 128 random bits from the generator of the operating system, as
/// a command of the ledger draws its own. An older `control.sqlite` that a restore brings back
/// cannot make an id that `applied` holds.
pub fn new_command_id() -> [u8; 16] {
    rand::random()
}

impl SerialWitness {
    /// The intent of the audited command of kind `kind` that writes `writes` at `now`, read from
    /// the store as it stands: the batch runs in a transaction that is rolled back, with the prune
    /// of the passed quarantine rows and the quarantine rows that step 2 writes. So the command
    /// checks its writes and learns its rows before step 1, and step 2 meets the same rows unless
    /// another writer came between.
    ///
    /// # Errors
    ///
    /// The refusals of [`SerialWitness::record_command`] for these writes, other than those of
    /// `applied`.
    pub fn intent_of(
        &self,
        kind: WitnessCommandKind,
        writes: &[super::WitnessWrite],
        now: UnixSeconds,
    ) -> Result<WitnessIntent, super::StoreError> {
        self.intend(kind, writes, now)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
