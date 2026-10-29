//! What an audited command of the serial witness intends, and its fingerprint (ADR-194
//! Decision 2, SWD-003).
//!
//! An intent is the kind of the command and each apex with its row before and after, by what
//! the row says. The command reads it from the store before step 1 ([`SerialWitness::intent_of`]),
//! writes it into its audit row, and step 2 computes it again from the rows that it writes, in its
//! own transaction. A fingerprint that differs refuses step 2, so the rows that land are the rows
//! that the audit row names.

use super::{SerialWitness, WitnessRow, WitnessState};

/// The context from which BLAKE3 derives the key of a fingerprint. It names the version of the
/// canonical form of an intent.
const FINGERPRINT: &str = "tadoru 2026-10-28 serial witness command fingerprint version 1";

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
    pub first: u32,
    pub serial: u32,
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
}

/// What an audited command intends: its kind, and each apex with its old and new row, in the
/// order of its writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessIntent {
    pub kind: WitnessCommandKind,
    pub rows: Vec<IntendedRow>,
}

impl WitnessIntent {
    /// The fingerprint of the intent: BLAKE3, under a key derived from a context that names the
    /// version, of the kind and of each apex with its old and new row, in order. Each side is a
    /// mark of absence, or F, W, the mark of a digest and its octets, the version and the state.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(FINGERPRINT);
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
                hasher.update(&side.first.to_be_bytes());
                hasher.update(&side.serial.to_be_bytes());
                match side.digest {
                    None => hasher.update(&[0]),
                    Some(digest) => hasher.update(&[1]).update(&digest),
                };
                hasher.update(&side.digest_version.to_be_bytes());
                hasher.update(side.state.label().as_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }
}

/// A fresh id of an audited command: 128 random bits from the generator of the operating system,
/// as a command of ADR-157 draws its own. An older `control.sqlite` that a restore brings back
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
        now: i64,
    ) -> Result<WitnessIntent, super::StoreError> {
        self.intend(kind, writes, now)
    }
}
