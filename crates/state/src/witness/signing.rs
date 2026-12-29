//! What the signing of the zones keeps in the part `serials`: the decisions with their targets, the
//! apexes that are served signed, the holds of the restores, and the waits.
//!
//! A decision is the durable fact that the server decided to make an exact version of a set of
//! zones true. Each zone of it has a target. A target is `done` only where its stored state says
//! so, and that state changes in the transaction that moves the row of the witness, sets or ends
//! "served signed", and ends the hold. A row of the witness that has the value of the target proves
//! nothing: for a zone that goes, and for a zone that is held, it has that value from the start.
//!
//! The caller of [`SerialWitness::settle`] names the apexes alone. This store builds each row from
//! the record and writes it by the rule of a serve, so no call can move a row and leave its target.
//!
//! A decision is open while a target is `owed` or a cleanup is `left`. Then it is ended, with its
//! result, and stays as a receipt until the ledger or the audit row holds that result. A restore
//! ends every open decision, so a decision with the id of an older restore never runs.
//!
//! From each state that this store takes, at least one call ends the decision. So each write names
//! what its caller read ([`SigningBasis`]), a write out of its phase is refused, no other write
//! moves a row that is owed, and one generation at a time owes a target.
//!
//! [`SerialWitness::settle`]: super::SerialWitness::settle

use tadoru_core::{CommandId, UnixSeconds};

use super::MAX_WITNESS_ROWS;

mod decide;
mod ends;
mod holds;
mod in_use;
mod lists;
mod looks;
mod read;
mod release;
mod restore;
mod rests_on;
mod rollovers;
mod serve;

pub use decide::{NewSource, Settled};
pub(super) use decide::{not_owed, owes, reserved_rows, still_settles};
pub(super) use ends::MIGRATION_10;
pub use holds::{HoldCause, NewHold};
pub(super) use in_use::MIGRATION_11;
pub use in_use::{ActiveZsk, KeyBrought};
pub(super) use lists::MIGRATION_14;
pub use lists::StatedList;
pub(super) use looks::MIGRATION_9;
pub use looks::{
    ApexSeen, DsTtlSeen, LookWrite, ParentLook, RunningWait, SigningParent, SigningServer,
};
pub(super) use read::{check, read};
pub use release::{ServedKey, SigningRelease};
pub(super) use restore::restored;
pub use restore::settle_restored_overrides;
pub use restore::{
    DecisionSide, EndedDecision, RanBefore, RanPointer, RestoreSigning, RestoredSigning,
};
pub use rests_on::{RestsOn, StepRests};
pub use rollovers::{GoalChoice, SaidFact, SaidStep, SigningFact, SigningRollover};
pub(super) use rollovers::{MIGRATION_12, MIGRATION_13};
pub use serve::SignedServe;

/// How many apexes "served signed" holds, and how many holds stand: one for each row that the
/// witness can hold.
pub const MAX_SIGNED_ROWS: usize = MAX_WITNESS_ROWS;
/// How many waits stand: one of each kind for each zone that the witness can hold.
pub const MAX_WAITS: usize = 4 * MAX_WITNESS_ROWS;
/// How many addresses of the parent of one apex are kept, and of all of them together.
pub const MAX_SERVERS_OF_APEX: usize = 64;
pub const MAX_SERVER_ROWS: usize = MAX_WITNESS_ROWS;
/// How many facts that a person stated are kept, of all apexes together.
pub const MAX_FACTS: usize = MAX_WITNESS_ROWS;
/// How many decisions stand, the ended ones that wait for their receipt included.
pub const MAX_DECISIONS: usize = 1_000;
/// How many targets all the decisions hold together: a generation can touch every zone.
pub const MAX_TARGETS: usize = MAX_WITNESS_ROWS;
/// The octets of the frames of one target.
pub const MAX_FRAMES: usize = 16 * 1024;
/// The octets of the frames of all the targets together.
pub const MAX_ALL_FRAMES: usize = 64 * 1024 * 1024;
/// The octets of the evidence of a permission.
pub const MAX_EVIDENCE: usize = 4 * 1024;
/// The octets of the text of a problem. A longer one is cut.
pub const MAX_PROBLEM: usize = 1024;
/// The octets of the reason why a key file stays. A longer one is cut.
pub const MAX_KEY_NOTE: usize = 1024;
/// [`SigningTarget::key_note`] of a key file whose cleanup a restore cancelled. The file is at its place
/// or has its retired name already.
pub const CLEANUP_CANCELLED: &str = "a restore cancelled its cleanup";
/// The octets of the name of a retired key file.
pub const MAX_RETIRED_NAME: usize = 128;
/// The octets of the id of the zone of a target.
pub const MAX_ZONE_ID: usize = 255;

/// The eighth migration of the part `serials`: the tables of the signing, empty, and two columns of
/// the store row. It changes no row of the witness. A CHECK names every word of a closed set, so a
/// new word needs a new version: an older build of the same version would read it as damage.
pub(super) const MIGRATION_8: &str = "
    -- The id of the last restore, or NULL for a store that no restore wrote. A decision and a wait
    -- with another id have no effect.
    ALTER TABLE store ADD COLUMN last_restore BLOB
        CHECK (last_restore IS NULL OR length(last_restore) = 16);
    -- Seconds since 1970 when the facts of the signing were lost, or NULL while they are known. A
    -- salvage sets it, and a restore of an archive with no copy that reads. Only the write of the
    -- holds of a start clears it.
    ALTER TABLE store ADD COLUMN signing_lost INTEGER;

    -- Each apex that this node, or an archive that it restored, served signed.
    CREATE TABLE served_signed (
        -- The apex in lowercased wire form.
        apex  BLOB    PRIMARY KEY,
        -- The apex as text, for a person.
        name  TEXT    NOT NULL,
        since INTEGER NOT NULL,
        -- The identity of the key file with which this node last committed a signed version. NULL
        -- for a row that an archive brought: this node never signed the zone with a key.
        key   BLOB    CHECK (key IS NULL OR length(key) = 32)
    ) STRICT;

    -- Each apex that is held: it answers SERVFAIL until a person or a proof ends the hold.
    CREATE TABLE signing_holds (
        apex       BLOB    PRIMARY KEY,
        name       TEXT    NOT NULL,
        -- Whose key file the zone has: that of this node, that of an archive, or none.
        word       TEXT    NOT NULL CHECK (word IN ('node', 'archive', 'none')),
        -- The id of the restore that held it, or NULL for a hold of a start.
        restore_id BLOB    CHECK (restore_id IS NULL OR length(restore_id) = 16),
        since      INTEGER NOT NULL
    ) STRICT;

    -- Each wait of a change of keys or of an end of signing. It counts only time inside one boot.
    CREATE TABLE signing_waits (
        apex         BLOB    NOT NULL,
        name         TEXT    NOT NULL,
        kind         TEXT    NOT NULL CHECK (kind IN ('ds', 'signature', 'dnskey', 'unsigned')),
        restore_id   BLOB    CHECK (restore_id IS NULL OR length(restore_id) = 16),
        -- What the wait is for, so the wait of an earlier step never counts.
        key_identity BLOB    CHECK (key_identity IS NULL OR length(key_identity) = 32),
        serial       INTEGER CHECK (serial IS NULL OR serial BETWEEN 0 AND 4294967295),
        needed_ms    INTEGER NOT NULL CHECK (needed_ms >= 0),
        proved_ms    INTEGER NOT NULL CHECK (proved_ms >= 0),
        boot_id      BLOB    NOT NULL CHECK (length(boot_id) = 16),
        boot_ms      INTEGER NOT NULL CHECK (boot_ms >= 0),
        PRIMARY KEY (apex, kind)
    ) STRICT;

    -- One decision, open while a target is owed or a cleanup is left, and then its receipt.
    CREATE TABLE signing_decisions (
        command         TEXT    PRIMARY KEY CHECK (length(command) BETWEEN 1 AND 128),
        kind            TEXT    NOT NULL CHECK (kind IN ('generation', 'keys', 'leave', 'release')),
        restore_id      BLOB    CHECK (restore_id IS NULL OR length(restore_id) = 16),
        revision        INTEGER CHECK (revision IS NULL OR revision >= 0),
        revision_before INTEGER CHECK (revision_before IS NULL OR revision_before >= 0),
        decided_at      INTEGER NOT NULL,
        result          TEXT    CHECK (result IS NULL OR result IN ('applied', 'failed', 'void')),
        problem         TEXT    CHECK (problem IS NULL OR length(problem) <= 1024),
        ended_at        INTEGER,
        CHECK ((kind = 'generation') = (revision IS NOT NULL)),
        CHECK (revision IS NOT NULL OR revision_before IS NULL),
        CHECK ((result IS NULL) = (ended_at IS NULL)),
        CHECK (result IS NOT NULL OR problem IS NULL)
    ) STRICT;

    -- One zone of a decision, with all that a start needs to finish it.
    CREATE TABLE signing_targets (
        command        TEXT    NOT NULL REFERENCES signing_decisions (command) ON DELETE CASCADE,
        apex           BLOB    NOT NULL,
        name           TEXT    NOT NULL,
        zone_id        TEXT    NOT NULL CHECK (length(zone_id) BETWEEN 1 AND 255),
        -- The row of the witness that the target replaces. All NULL for no row.
        base_serial    INTEGER CHECK (base_serial IS NULL OR base_serial BETWEEN 0 AND 4294967295),
        base_digest    BLOB    CHECK (base_digest IS NULL OR length(base_digest) = 32),
        base_version   INTEGER CHECK (base_version IS NULL OR base_version BETWEEN 0 AND 65535),
        -- The row after it: of a signed version, of an unsigned one, or the row stays.
        row            TEXT    NOT NULL CHECK (row IN ('signed', 'unsigned', 'stays')),
        serial         INTEGER CHECK (serial IS NULL OR serial BETWEEN 0 AND 4294967295),
        digest         BLOB    CHECK (digest IS NULL OR length(digest) = 32),
        digest_version INTEGER CHECK (digest_version IS NULL OR digest_version BETWEEN 0 AND 65535),
        max_expire     INTEGER CHECK (max_expire IS NULL OR max_expire BETWEEN 0 AND 4294967295),
        -- What happens to `served_signed`.
        fact           TEXT    NOT NULL CHECK (fact IN ('keep', 'set', 'end')),
        -- Whether the target ends the hold of the apex, and the restore of that hold.
        ends_hold      INTEGER NOT NULL CHECK (ends_hold IN (0, 1)),
        hold_restore   BLOB    CHECK (hold_restore IS NULL OR length(hold_restore) = 16),
        -- The digest of the source after the change, and the identities of the key file.
        source         BLOB    CHECK (source IS NULL OR length(source) = 32),
        key_before     BLOB    CHECK (key_before IS NULL OR length(key_before) = 32),
        key_after      BLOB    CHECK (key_after IS NULL OR length(key_after) = 32),
        -- The frames that the source needs: their octets, or for a thaw their checksum.
        journal        BLOB    CHECK (journal IS NULL OR length(journal) = 16),
        first_sequence INTEGER CHECK (first_sequence IS NULL OR first_sequence >= 0),
        frames         BLOB    CHECK (frames IS NULL OR length(frames) BETWEEN 1 AND 16384),
        frame_checksum BLOB    CHECK (frame_checksum IS NULL OR length(frame_checksum) = 32),
        -- The permission: what the parent showed and when, or the audit row of an override.
        evidence       TEXT    CHECK (evidence IS NULL OR length(evidence) <= 4096),
        evidence_at    INTEGER,
        audit          BLOB    CHECK (audit IS NULL OR length(audit) = 16),
        -- The name of the key file after its retirement, or NULL for no key file. The cleanup of an
        -- end of signing takes the signed file away and retires that key file.
        retired_name   TEXT    CHECK (retired_name IS NULL OR length(retired_name) BETWEEN 1 AND 128),
        cleanup        TEXT    NOT NULL CHECK (cleanup IN ('none', 'left', 'done', 'missing')),
        state          TEXT    NOT NULL CHECK (state IN ('owed', 'done', 'failed')),
        problem        TEXT    CHECK (problem IS NULL OR length(problem) <= 1024),
        PRIMARY KEY (command, apex),
        CHECK ((base_serial IS NULL) = (base_version IS NULL)),
        CHECK (base_serial IS NOT NULL OR base_digest IS NULL),
        CHECK ((row = 'stays') = (serial IS NULL)),
        CHECK ((serial IS NULL) = (digest IS NULL)),
        CHECK ((serial IS NULL) = (digest_version IS NULL)),
        CHECK ((serial IS NULL) = (max_expire IS NULL)),
        CHECK (row <> 'signed' OR (fact = 'set' AND key_after IS NOT NULL)),
        CHECK (row = 'signed' OR fact <> 'set'),
        CHECK (ends_hold = 1 OR hold_restore IS NULL),
        CHECK ((journal IS NULL) = (first_sequence IS NULL)),
        CHECK ((frames IS NOT NULL) + (frame_checksum IS NOT NULL) = (journal IS NOT NULL)),
        CHECK ((evidence IS NULL) = (evidence_at IS NULL)),
        CHECK (evidence IS NULL OR audit IS NULL),
        CHECK (retired_name IS NULL OR key_before IS NOT NULL),
        CHECK (cleanup = 'none' OR fact = 'end'),
        -- What a start needs to prove a target, and the reason of an end that the guard asks for.
        CHECK (state <> 'owed' OR row <> 'signed' OR source IS NOT NULL),
        CHECK (state <> 'owed' OR ends_hold = 0 OR evidence IS NOT NULL OR audit IS NOT NULL)
    ) STRICT;

    -- No apex is owed by two decisions.
    CREATE UNIQUE INDEX signing_targets_owed ON signing_targets (apex)
        WHERE state = 'owed' OR cleanup = 'left';
";

/// The tables of the signing with their columns, for the check of the schema at a start.
pub(super) const SCHEMA: [(&str, &str); 11] = [
    (
        "store",
        "last_restore, signing_lost, wait_revision, rollover_goal",
    ),
    ("served_signed", read::SERVED),
    ("signing_holds", read::HOLDS),
    ("signing_waits", read::WAITS),
    ("signing_parent", read::PARENTS),
    ("signing_servers", read::SERVERS),
    ("signing_rollovers", read::ROLLOVERS),
    ("signing_facts", read::FACTS),
    ("signing_lists", read::LISTS),
    ("signing_decisions", read::DECISIONS),
    ("signing_targets", read::TARGETS),
];

/// A closed set of words of a column, with the two ways between a word and its value.
macro_rules! words {
    ($(#[$about:meta])* $name:ident { $($(#[$of:meta])* $value:ident = $word:literal,)+ }) => {
        $(#[$about])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $name {
            $($(#[$of])* $value,)+
        }

        impl $name {
            /// The word of the column.
            pub fn word(self) -> &'static str {
                match self {
                    $(Self::$value => $word,)+
                }
            }

            /// The value of a word, or `None` for a word that no build of this version writes.
            pub(super) fn of_word(word: &str) -> Option<Self> {
                match word {
                    $($word => Some(Self::$value),)+
                    _ => None,
                }
            }
        }
    };
}

words! {
    /// Which key file a held zone gets.
    HoldWord {
        /// The key file of this node.
        Node = "node",
        /// The key file of the archive. A later restore keeps this word, because the key file on
        /// the disk stays the one that an archive brought.
        Archive = "archive",
        /// No key file that reads.
        None = "none",
    }
}

words! {
    /// What a wait waits for.
    WaitKind {
        /// The DS of the parent leaves every cache.
        Ds = "ds",
        /// The signatures of an old key leave every cache.
        Signature = "signature",
        /// The DNSKEY set leaves every cache.
        Dnskey = "dnskey",
        /// The parent has no DS, before the zone goes unsigned.
        Unsigned = "unsigned",
    }
}

words! {
    /// What happens to the fact "served signed" with a target.
    SignedFact {
        Keep = "keep",
        Set = "set",
        End = "end",
    }
}

words! {
    /// The stored state of a target.
    TargetState {
        Owed = "owed",
        Done = "done",
        Failed = "failed",
    }
}

words! {
    /// What is left of the key file and the signed file after an end of signing.
    Cleanup {
        /// The target ends no signing or has no key file, and a restore or a failure took its cleanup away.
        None = "none",
        Left = "left",
        Done = "done",
        /// The record names a key file, and neither of its two names was there.
        Missing = "missing",
        /// The key file stays at its place, for the reason in [`SigningTarget::key_note`].
        Stays = "stays",
    }
}

words! {
    /// How a decision ended.
    DecisionResult {
        /// Every target is settled. A target can still say that it failed.
        Applied = "applied",
        /// The whole decision failed.
        Failed = "failed",
        /// A restore ended it, and nothing of it runs after that.
        Void = "void",
    }
}

/// The id of a restore: 16 random octets, which the caller makes once for each restore. A second
/// run of an unfinished restore keeps its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreId([u8; 16]);

impl RestoreId {
    /// A new id, from the generator of the operating system.
    pub fn random() -> Self {
        Self(rand::random())
    }

    pub const fn new(octets: [u8; 16]) -> Self {
        Self(octets)
    }

    pub const fn octets(self) -> [u8; 16] {
        self.0
    }
}

/// What the caller of a write of the signing read before it, under the lock of the command applier.
/// The transaction of the write compares it, so a plan from before a restore, a loss or a move of
/// the pointer writes nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigningBasis {
    /// [`SigningRows::last_restore`].
    pub restore: Option<RestoreId>,
    /// [`SigningRows::lost`].
    pub lost: Option<UnixSeconds>,
    /// The revision that the pointer names, or `None` before the first one.
    pub active: Option<u64>,
}

/// An apex that is served signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedSigned {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub since: UnixSeconds,
    /// The identity of the key file with which this node last committed a signed version, or `None`
    /// for an apex that only an archive says was served signed.
    pub key: Option<[u8; 32]>,
    /// The key with which the first DS wait ended, and when.
    pub ds_ready: Option<DsReady>,
    /// The first version that this node committed with `key`, or `None` where nothing says it: after a
    /// restore, for a row of an earlier build, and for a key file that no version of the zone has yet.
    pub brought: Option<KeyBrought>,
    /// The ZSK that the last look saw as the active one, or `None` while no look saw one. It can be of
    /// an earlier key file, so a reader compares it first ([`ActiveZsk`]). A key file with one key for
    /// all has none.
    pub zsk: Option<ActiveZsk>,
    /// The identity of the key file with which this node started a rollover of the ZSK, while `key` is
    /// that file. It says that the new ZSK signed nothing yet.
    pub started: Option<[u8; 32]>,
}

/// That the first DS wait of an apex ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsReady {
    /// The SHA-256 digest of the DNSKEY data of the key.
    pub key: [u8; 32],
    pub at: UnixSeconds,
}

/// A hold of an apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningHold {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub word: HoldWord,
    /// The restore that held it, or `None` for a hold of a start.
    pub restore: Option<RestoreId>,
    pub since: UnixSeconds,
}

/// A wait of an apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningWait {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub kind: WaitKind,
    /// The last restore when the wait began. A wait with another id has no effect.
    pub restore: Option<RestoreId>,
    /// The key file and the served serial that the wait is about.
    pub key_identity: Option<[u8; 32]>,
    pub serial: Option<u32>,
    /// How long it must be, and how much of that is proved, in milliseconds.
    pub needed_ms: u64,
    pub proved_ms: u64,
    /// The boot of the last proof, and the monotonic time in it.
    pub boot_id: [u8; 16],
    pub boot_ms: u64,
    /// The number of what the wait is for, which its maker counts from 1. 0 means no goal.
    pub goal: u64,
    /// The number of the write of the row, which the store gives. It gives no number twice.
    pub revision: u64,
}

/// What a decision is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    /// A generation that touches a signed zone. Its pointer moves to `revision`.
    Generation {
        revision: u64,
        /// The revision that ran before it, or `None` for the first one.
        before: Option<u64>,
    },
    /// A change of keys, which moves no pointer.
    Keys,
    /// The end of signing of an apex that is unsigned or gone already.
    Leave,
    /// The end of a hold with the zone still signed. It is written ended, as a receipt.
    Release,
    /// What a person chose or stated for a rollover. It is written ended, as a receipt.
    Said,
}

impl DecisionKind {
    fn word(self) -> &'static str {
        match self {
            Self::Generation { .. } => "generation",
            Self::Keys => "keys",
            Self::Leave => "leave",
            Self::Release => "release",
            Self::Said => "said",
        }
    }
}

/// The value of a row of the witness that a target replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseRow {
    pub serial: dns_proto::Serial,
    /// `None` for a row that `raise` wrote.
    pub digest: Option<[u8; 32]>,
    pub digest_version: u16,
}

/// The value of a row of the witness that a target brings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewRow {
    pub serial: dns_proto::Serial,
    pub digest: [u8; 32],
    pub digest_version: u16,
    /// The EXPIRE of the SOA of the version, which a serve needs.
    pub expire: u32,
}

/// What a target does to the row of its apex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetRow {
    /// The row moves to a signed version.
    Signed(NewRow),
    /// The row moves to an unsigned version.
    Unsigned(NewRow),
    /// The row stays: a zone that goes, or a zone that is held.
    Stays,
}

impl TargetRow {
    fn word(self) -> &'static str {
        match self {
            Self::Signed(_) => "signed",
            Self::Unsigned(_) => "unsigned",
            Self::Stays => "stays",
        }
    }

    fn new_row(self) -> Option<NewRow> {
        match self {
            Self::Signed(row) | Self::Unsigned(row) => Some(row),
            Self::Stays => None,
        }
    }
}

/// The last frame of a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalEnd {
    /// The id of the journal.
    pub journal: [u8; 16],
    pub sequence: u64,
    pub checksum: [u8; 32],
}

/// The frames that the source of a target needs, bound to a place in one journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frames {
    /// The id of the journal.
    pub journal: [u8; 16],
    /// The sequence of the first frame.
    pub first_sequence: u64,
    pub what: FramesOf,
}

/// The frames, or what proves them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramesOf {
    /// The octets of the frames.
    Octets(Vec<u8>),
    /// The checksum of the one frame of a thaw, whose record is in the revision.
    Checksum([u8; 32]),
}

/// What the parent showed, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEvidence {
    pub text: String,
    pub at: UnixSeconds,
}

/// Why the change of a target is allowed, where the guard asks for a reason: the evidence, the audit
/// row of an override, or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    evidence: Option<PermissionEvidence>,
    audit: Option<[u8; 16]>,
}

impl Permission {
    /// The permission of `evidence` alone.
    pub const fn shown(evidence: PermissionEvidence) -> Self {
        Self {
            evidence: Some(evidence),
            audit: None,
        }
    }

    /// The permission of the override with the audit row `audit`.
    pub const fn asked(audit: [u8; 16]) -> Self {
        Self {
            evidence: None,
            audit: Some(audit),
        }
    }

    /// This permission, of the override with the audit row `audit` too.
    #[must_use]
    pub fn and_asked(self, audit: [u8; 16]) -> Self {
        Self {
            audit: Some(audit),
            ..self
        }
    }

    /// The permission of what is there, or `None` for neither.
    fn of(evidence: Option<PermissionEvidence>, audit: Option<[u8; 16]>) -> Option<Self> {
        (evidence.is_some() || audit.is_some()).then_some(Self { evidence, audit })
    }

    pub const fn evidence(&self) -> Option<&PermissionEvidence> {
        self.evidence.as_ref()
    }

    /// The id of the audit row of the override.
    pub const fn audit(&self) -> Option<[u8; 16]> {
        self.audit
    }
}

/// One zone of a decision, as the decision records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningTarget {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    /// The id of the zone. The files of the zone are under it, and the zone can be gone. `None` for a
    /// [`DecisionKind::Leave`] of an apex with no zone and no files here.
    pub zone_id: Option<String>,
    /// The row that the target replaces, or `None` for no row.
    pub base: Option<BaseRow>,
    pub row: TargetRow,
    pub fact: SignedFact,
    /// The hold that ends with the target: `Some` holds the restore of that hold.
    pub ends_hold: Option<Option<RestoreId>>,
    /// The digest of the source after the change, or `None` for a zone that goes.
    pub source: Option<[u8; 32]>,
    /// The identity of the key file before the change, where it changes or goes.
    pub key_before: Option<[u8; 32]>,
    /// The identity of the key file after the change.
    pub key_after: Option<[u8; 32]>,
    pub frames: Option<Frames>,
    /// What the journal of the zone ends in once the source is there, also with no new frame. `None`
    /// for a zone with no journal, and for a decision that does not record it.
    pub end: Option<JournalEnd>,
    pub permission: Option<Permission>,
    /// The name of the key file `key_before` after its retirement, or `None` for no key file to
    /// retire. An end of signing retires it as its cleanup. A target with another `key_after` moves
    /// it before that file goes into its place, and has no cleanup.
    pub retired_name: Option<String>,
    /// Why an end of signing leaves the key file where it is, or `None`.
    pub key_note: Option<String>,
    /// The step of a rollover that the change is, or `None` for each other change.
    pub rollover: Option<TargetRollover>,
}

/// What a change of a key file does to the rollover of its apex, once the new file is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetRollover {
    /// It starts the rollover of the key that the parent names, with the goal to finish it.
    Start,
    /// It starts the rollover of a ZSK. That one goes on with no goal until a person chooses one.
    StartZsk,
    /// It ends the rollover of a ZSK with the ZSK of before, because a person cancelled it. The time of
    /// that ZSK starts again. The decision rests on [`RestsOn::Step`], and on no wait for a DS.
    CancelZsk,
    /// It ends the rollover of the key that the parent names, and the decision rests on
    /// [`RestsOn::Step`]. The rollover of a ZSK that finishes ends with a change that is no step here.
    End {
        /// The key that the parent names from now on, by the SHA-256 digest of its DNSKEY data. Its first
        /// DS wait is over with this step. `None` leaves what the store says.
        ready: Option<[u8; 32]>,
    },
}

impl TargetRollover {
    fn word(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::StartZsk => "start-zsk",
            Self::CancelZsk => "cancel-zsk",
            Self::End { .. } => "end",
        }
    }

    fn ready(self) -> Option<[u8; 32]> {
        match self {
            Self::End { ready } => ready,
            Self::Start | Self::StartZsk | Self::CancelZsk => None,
        }
    }

    /// The step of these two columns, or `None` where they do not hold together.
    fn of(word: &str, ready: Option<[u8; 32]>) -> Option<Self> {
        match (word, ready) {
            ("start", None) => Some(Self::Start),
            ("start-zsk", None) => Some(Self::StartZsk),
            ("cancel-zsk", None) => Some(Self::CancelZsk),
            ("end", ready) => Some(Self::End { ready }),
            _ => None,
        }
    }
}

impl SigningTarget {
    /// The id of the zone, or an empty text for no zone. No zone has an empty id.
    pub fn zone_or_empty(&self) -> &str {
        self.zone_id.as_deref().unwrap_or_default()
    }

    /// Whether the target brings the zone a key file and nothing else: its name is neither signed nor
    /// held, so the zone answers and takes changes as before. Such a target names no source, and each
    /// other change of a key file does.
    pub fn is_key_alone(&self) -> bool {
        (self.row, self.fact) == (TargetRow::Stays, SignedFact::Keep)
            && self.source.is_none()
            && self.key_after.is_some()
            && self.key_after != self.key_before
    }

    /// Whether the target can fail alone after the pointer moved. A signed one can. So can one whose
    /// row and fact stay and whose key file changes: its hold and its files stay as they are. Any
    /// other one stays owed.
    pub fn can_fail_alone(&self) -> bool {
        match self.row {
            TargetRow::Signed(_) => true,
            TargetRow::Stays => {
                self.fact == SignedFact::Keep
                    && self.key_after.is_some()
                    && self.key_after != self.key_before
            }
            TargetRow::Unsigned(_) => false,
        }
    }
}

/// The key file that is in place where the change of a zone fails. The caller read it and synced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStood {
    /// The one of after the change.
    After,
    /// Another one, or none.
    NotAfter,
}

/// A target as it stands in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTarget {
    pub target: SigningTarget,
    pub state: TargetState,
    /// With [`Cleanup::Stays`], [`SigningTarget::key_note`] of the target has the reason.
    pub cleanup: Cleanup,
    /// Why the target failed.
    pub problem: Option<String>,
}

/// A decision to record. The store adds the id of the last restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDecision {
    pub command: CommandId,
    pub kind: DecisionKind,
    pub targets: Vec<SigningTarget>,
}

/// The end of a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionEnd {
    pub result: DecisionResult,
    pub at: UnixSeconds,
    pub problem: Option<String>,
    /// Whether the change was made, for a decision that a restore ended: `None` where nothing says it,
    /// and for each other end.
    pub made: Option<bool>,
}

/// A target without its frames and its evidence, for a look at what is under way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetLine {
    pub command: CommandId,
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub zone_id: Option<String>,
    pub state: TargetState,
    pub cleanup: Cleanup,
    /// Whether it is one of [`SigningTarget::is_key_alone`].
    pub is_key_alone: bool,
}

impl TargetLine {
    /// Whether the target is owed or its cleanup is left.
    pub fn is_open(&self) -> bool {
        self.state == TargetState::Owed || self.cleanup == Cleanup::Left
    }
}

/// A name whose signing or whose hold a decision ended, or that the receipt of a `release` or of the words
/// of a person names. A decision of which nothing else reads still says this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedLine {
    pub command: CommandId,
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    /// Whether it ended the signing.
    pub is_of_signing: bool,
}

/// How the cleanup of an end of signing ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebtEnd {
    /// The key file of the record, with this identity, has its retired name.
    Retired([u8; 32]),
    /// The record names no key file, and none was there.
    NoFile,
    /// The record names a key file, and it has neither of its two names.
    Missing,
    /// The key file stays, for this reason. A reason in the record stands before it.
    Stays(String),
}

/// A decision without its targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionHead {
    pub command: CommandId,
    pub kind: DecisionKind,
    /// The last restore when the decision went in.
    pub restore: Option<RestoreId>,
    pub decided_at: UnixSeconds,
    /// `None` while the decision is open.
    pub end: Option<DecisionEnd>,
}

/// A decision with its targets, in the order of the apex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningDecision {
    pub head: DecisionHead,
    pub targets: Vec<StoredTarget>,
}

/// What an ordinary read of the witness gives of the signing. It holds no frames and no evidence:
/// [`SerialWitness::decision`](super::SerialWitness::decision) reads them for one decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigningRows {
    /// The id of the last restore.
    pub last_restore: Option<RestoreId>,
    /// When the facts of the signing were lost, or `None` while they are known.
    pub lost: Option<UnixSeconds>,
    /// Each apex that is served signed, in order.
    pub served_signed: Vec<ServedSigned>,
    /// Each hold, in the order of the apex.
    pub holds: Vec<SigningHold>,
    /// Each wait, in the order of the apex.
    pub waits: Vec<SigningWait>,
    /// What the parent of each apex showed, in the order of the apex.
    pub parents: Vec<SigningParent>,
    /// Each address that a parent named, in the order of the apex, the address and the port.
    pub servers: Vec<SigningServer>,
    /// The goal of each rollover that has one, in the order of the apex.
    pub rollovers: Vec<SigningRollover>,
    /// What a person stated for the step of a rollover, in the order of the apex, the fact, the address
    /// and the port.
    pub facts: Vec<SigningFact>,
    /// The servers of each apex that a person stated, the void ones too, in the order of the apex.
    pub lists: Vec<StatedList>,
    /// Each decision, open or ended, in the order of its command.
    pub decisions: Vec<DecisionHead>,
    /// Each target that is owed or whose cleanup is left, of which an apex has one at most, and the
    /// target of each ended change of keys. In the order of the apex, and then of the command.
    pub targets: Vec<TargetLine>,
    /// Each target that is done and ended a signing or a hold, and each one of a `release` or of the words
    /// of a person. In the order of the command and the apex.
    pub ended: Vec<EndedLine>,
}

impl SigningRows {
    /// The apex of each target that is owed or whose cleanup is left, in order and each once.
    pub fn open(&self) -> impl Iterator<Item = &Vec<u8>> {
        let open = self.targets.iter().filter(|line| line.is_open());
        open.map(|line| &line.apex)
    }
}

/// `problem` cut to [`MAX_PROBLEM`] octets, at the end of a character.
fn cut(problem: &str) -> &str {
    cut_to(problem, MAX_PROBLEM)
}

/// `text` cut to `most` octets, at the end of a character.
fn cut_to(text: &str, most: usize) -> &str {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
