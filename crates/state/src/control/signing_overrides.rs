//! The audit rows of the overrides of the signing, in the ledger: a person ends the hold of a zone,
//! or ends its signing, with no proof of the parent. A person can also state that the DS records of
//! an ended signing are gone, before the zone is signed again, choose where a rollover of a key
//! goes, or state what a step of it cannot see.
//!
//! The row goes in at `received` before any other write of the override, and it gets its end after
//! them, by the receipt that the part `serials` holds. It is no row of `commands`: a start fails
//! each one at `received` there, and the prune deletes the old ones. Nothing prunes a row here,
//! because each is one act of a person, or an end of a hold that the server takes by what the parent
//! shows. After such an end that failed, the server waits one day before its next try. A restart
//! forgets that wait, so each restart can add one row for each such name.
//!
//! The local state and the words that the person saw are written once. The result has a column of
//! its own, so a later look at the parent never stands for what the person decided on.

use std::num::NonZeroU32;

use rusqlite::{Connection, OptionalExtension as _, Row, Transaction, params};
use tadoru_core::{Acting, CommandId, UnixSeconds};

use super::{ControlStore, Facts, Given, Length, MAX_TEXT, truncated};
use crate::error::StoreError;
use crate::witness::{AuditState, apex_text};

/// Migration 25 of the ledger.
pub(super) const MIGRATION_25: &str = "
    -- One row per override of the signing. `shown` is the local state and `said` the words, as the
    -- person saw them. `result` is the answer of an applied one, and the problem of a failed one.
    -- `proofs` counts the writes of the end, so each of them changes a page and syncs the row.
    CREATE TABLE signing_overrides (
        audit       BLOB    PRIMARY KEY CHECK (length(audit) = 16),
        command     TEXT    NOT NULL UNIQUE CHECK (length(command) BETWEEN 1 AND 128),
        -- The apex in lowercased wire form.
        apex        BLOB    NOT NULL CHECK (length(apex) BETWEEN 1 AND 255),
        asked       TEXT    NOT NULL CHECK (asked IN ('serve', 'leave', 'delete')),
        actor       TEXT    NOT NULL CHECK (length(CAST(actor AS BLOB)) BETWEEN 1 AND 4096),
        shown       TEXT    NOT NULL CHECK (length(CAST(shown AS BLOB)) <= 4096),
        said        TEXT    NOT NULL CHECK (length(CAST(said AS BLOB)) <= 4096),
        state       TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        result      TEXT    CHECK (result IS NULL OR length(CAST(result AS BLOB)) <= 4096),
        received_at INTEGER NOT NULL,
        settled_at  INTEGER,
        proofs      INTEGER NOT NULL DEFAULT 0 CHECK (proofs >= 0),
        CHECK ((state = 'received') = (settled_at IS NULL)),
        CHECK ((state IN ('applied', 'failed')) = (result IS NOT NULL))
    ) STRICT;
    -- One override at a time for each apex, and the rows that a start settles.
    CREATE UNIQUE INDEX signing_overrides_received ON signing_overrides (apex)
        WHERE state = 'received';
";

/// Migration 26 of the ledger. SQLite changes no `CHECK` in place, so the table of the overrides is
/// built again, and each row moves across.
pub(super) const MIGRATION_26: &str = "
    CREATE TABLE signing_overrides_new (
        audit       BLOB    PRIMARY KEY CHECK (length(audit) = 16),
        command     TEXT    NOT NULL UNIQUE CHECK (length(command) BETWEEN 1 AND 128),
        -- The apex in lowercased wire form.
        apex        BLOB    NOT NULL CHECK (length(apex) BETWEEN 1 AND 255),
        asked       TEXT    NOT NULL CHECK (asked IN ('serve', 'leave', 'delete', 'resume')),
        actor       TEXT    NOT NULL CHECK (length(CAST(actor AS BLOB)) BETWEEN 1 AND 4096),
        shown       TEXT    NOT NULL CHECK (length(CAST(shown AS BLOB)) <= 4096),
        said        TEXT    NOT NULL CHECK (length(CAST(said AS BLOB)) <= 4096),
        state       TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        result      TEXT    CHECK (result IS NULL OR length(CAST(result AS BLOB)) <= 4096),
        received_at INTEGER NOT NULL,
        settled_at  INTEGER,
        proofs      INTEGER NOT NULL DEFAULT 0 CHECK (proofs >= 0),
        CHECK ((state = 'received') = (settled_at IS NULL)),
        CHECK ((state IN ('applied', 'failed')) = (result IS NOT NULL))
    ) STRICT;
    INSERT INTO signing_overrides_new
        (audit, command, apex, asked, actor, shown, said, state, result, received_at, settled_at,
         proofs)
      SELECT audit, command, apex, asked, actor, shown, said, state, result, received_at,
             settled_at, proofs
      FROM signing_overrides;
    DROP TABLE signing_overrides;
    ALTER TABLE signing_overrides_new RENAME TO signing_overrides;
    CREATE UNIQUE INDEX signing_overrides_received ON signing_overrides (apex)
        WHERE state = 'received';
    CREATE INDEX signing_overrides_by_time ON signing_overrides (received_at, audit);
    CREATE INDEX signing_overrides_by_apex ON signing_overrides (apex, received_at, audit);
    -- Which ends of the signing a `resume` clears, by the ids of their rows. A time of a row never
    -- says it, because the clock can go back.
    CREATE TABLE signing_cleared (
        resume  BLOB NOT NULL REFERENCES signing_overrides (audit),
        cleared BLOB NOT NULL REFERENCES signing_overrides (audit),
        PRIMARY KEY (resume, cleared),
        CHECK (resume <> cleared)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX signing_cleared_by_end ON signing_cleared (cleared, resume);
    -- What a command without a revision did to the keys of a signed zone, and at which apex, as the
    -- text of the name in lower case. Both are empty for each other command.
    ALTER TABLE commands ADD COLUMN signing_act TEXT
        CHECK (signing_act IS NULL OR signing_act IN ('import', 'new-key'));
    ALTER TABLE commands ADD COLUMN signing_apex TEXT
        CHECK ((signing_act IS NULL) = (signing_apex IS NULL) AND signing_apex <> '');
    CREATE INDEX commands_signing_acts ON commands (received_at, id)
        WHERE signing_act IS NOT NULL;
    CREATE INDEX commands_signing_acts_by_apex ON commands (signing_apex, received_at, id)
        WHERE signing_act IS NOT NULL;
";

/// Migration 31 of the ledger. A row from before it has none of them. No `CHECK` lists the words of
/// `how`, so a word that a later build adds needs no new table.
pub(super) const MIGRATION_31: &str = "
    ALTER TABLE signing_overrides ADD COLUMN actor_id TEXT;
    ALTER TABLE signing_overrides ADD COLUMN how TEXT;
    ALTER TABLE signing_overrides ADD COLUMN credential TEXT;
    ALTER TABLE signing_overrides ADD COLUMN client TEXT;
    ALTER TABLE signing_overrides ADD COLUMN actor_name TEXT;
";

/// Migration 33 of the ledger. SQLite changes no `CHECK` in place, so the table of the overrides is
/// built again, with the words of a rollover of a key. Each row keeps its `rowid`, because the pages
/// of the audit go by it. `signing_cleared` names this table by its name, so it stays as it is.
/// No build of version 33 writes or reads `state-list`: [`MIGRATION_34`] brings that word.
///
/// The copy runs with `ignore_check_constraints` on. A row that damage or a hand edit made against a
/// `CHECK` then comes across as it is, and it does not stop the start of a server that ran with it.
/// The pragma goes off at once. A failure between the two ends the open.
pub(super) const MIGRATION_33: &str = "
    CREATE TABLE signing_overrides_new (
        audit       BLOB    PRIMARY KEY CHECK (length(audit) = 16),
        command     TEXT    NOT NULL UNIQUE CHECK (length(command) BETWEEN 1 AND 128),
        -- The apex in lowercased wire form.
        apex        BLOB    NOT NULL CHECK (length(apex) BETWEEN 1 AND 255),
        asked       TEXT    NOT NULL
            CHECK (asked IN ('serve', 'leave', 'delete', 'resume', 'finish', 'cancel-rollover',
                             'state-server', 'state-parent', 'state-list')),
        actor       TEXT    NOT NULL CHECK (length(CAST(actor AS BLOB)) BETWEEN 1 AND 4096),
        shown       TEXT    NOT NULL CHECK (length(CAST(shown AS BLOB)) <= 4096),
        said        TEXT    NOT NULL CHECK (length(CAST(said AS BLOB)) <= 4096),
        state       TEXT    NOT NULL
            CHECK (state IN ('received', 'applied', 'failed', 'unknown')),
        result      TEXT    CHECK (result IS NULL OR length(CAST(result AS BLOB)) <= 4096),
        received_at INTEGER NOT NULL,
        settled_at  INTEGER,
        proofs      INTEGER NOT NULL DEFAULT 0 CHECK (proofs >= 0),
        -- Who asked. A row from before these columns has none of them.
        actor_id    TEXT,
        how         TEXT,
        credential  TEXT,
        client      TEXT,
        actor_name  TEXT,
        CHECK ((state = 'received') = (settled_at IS NULL)),
        CHECK ((state IN ('applied', 'failed')) = (result IS NOT NULL))
    ) STRICT;
    PRAGMA ignore_check_constraints = ON;
    INSERT INTO signing_overrides_new
        (rowid, audit, command, apex, asked, actor, shown, said, state, result, received_at,
         settled_at, proofs, actor_id, how, credential, client, actor_name)
      SELECT rowid, audit, command, apex, asked, actor, shown, said, state, result, received_at,
             settled_at, proofs, actor_id, how, credential, client, actor_name
      FROM signing_overrides;
    PRAGMA ignore_check_constraints = OFF;
    DROP TABLE signing_overrides;
    ALTER TABLE signing_overrides_new RENAME TO signing_overrides;
    -- One override at a time for each apex, and the rows that a start settles.
    CREATE UNIQUE INDEX signing_overrides_received ON signing_overrides (apex)
        WHERE state = 'received';
    CREATE INDEX signing_overrides_by_time ON signing_overrides (received_at, audit);
    CREATE INDEX signing_overrides_by_apex ON signing_overrides (apex, received_at, audit);
";

/// Migration 34 of the ledger. It changes no table. It says that a row can ask for
/// [`OverrideWay::StateList`], a word that an older build does not read, so that build refuses the ledger.
pub(super) const MIGRATION_34: &str = "
    -- An override can be `state-list`.
";

/// The ends of the signing of the apex `?1` that no applied `resume` of it clears, in the order of
/// their ids. An end at `unknown` counts, because nothing proves that the DS record of the parent is
/// gone. A name that a damaged ledger gives to another row clears nothing.
const OPEN_ENDS: &str = "
    FROM signing_overrides AS ended
     WHERE ended.apex = ?1 AND ended.state IN ('applied', 'unknown')
       AND ended.asked IN ('leave', 'delete')
       AND NOT EXISTS (
           SELECT 1 FROM signing_cleared AS link
             JOIN signing_overrides AS resumed ON resumed.audit = link.resume
            WHERE link.cleared = ended.audit AND resumed.state = 'applied'
              AND resumed.asked = 'resume' AND resumed.apex = ended.apex)
     ORDER BY ended.audit";

/// When the row came in that has to leave the time before one more row has a place. The words about a hold or
/// the end of a signing are of one kind (`?6` is 1), and those about a rollover are of another one.
const OLDEST_OF_THE_MOST: &str = "SELECT received_at FROM signing_overrides
     WHERE apex = ?1 AND received_at > ?2 AND received_at <= ?3 AND actor = ?4
         AND (asked IN ('serve', 'leave', 'delete', 'resume')) = ?6
     ORDER BY received_at DESC LIMIT 1 OFFSET ?5";

const COLUMNS: &str =
    "audit, command, apex, asked, actor, shown, said, state, result, received_at, settled_at";

/// What a person asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideWay {
    /// Serve the zone signed, and end its hold.
    Serve,
    /// End the signing of the apex.
    Leave,
    /// Delete the zone, whose source does not read, and end its signing.
    Delete,
    /// Sign the zone again, because the DS records of its ended signing are gone.
    Resume,
    /// Bring a rollover to its end with the new key.
    Finish,
    /// Take the new key of a rollover away again, and keep the old one.
    CancelRollover,
    /// State that a server which gives no proof has the version that a step waits for.
    StateServer,
    /// State that the parent names the staying key alone, where nothing proves it.
    StateParent,
    /// State which servers have a zone that no parent delegates. Its first ledger is the one of version 34.
    StateList,
}

impl OverrideWay {
    /// The word of the column.
    pub fn word(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Leave => "leave",
            Self::Delete => "delete",
            Self::Resume => "resume",
            Self::Finish => "finish",
            Self::CancelRollover => "cancel-rollover",
            Self::StateServer => "state-server",
            Self::StateParent => "state-parent",
            Self::StateList => "state-list",
        }
    }

    /// Whether it is about a hold or the end of a signing. The others are about a rollover.
    fn is_of_an_end(self) -> bool {
        matches!(
            self,
            Self::Serve | Self::Leave | Self::Delete | Self::Resume
        )
    }

    fn of_word(word: &str) -> Option<Self> {
        match word {
            "serve" => Some(Self::Serve),
            "leave" => Some(Self::Leave),
            "delete" => Some(Self::Delete),
            "resume" => Some(Self::Resume),
            "finish" => Some(Self::Finish),
            "cancel-rollover" => Some(Self::CancelRollover),
            "state-server" => Some(Self::StateServer),
            "state-parent" => Some(Self::StateParent),
            "state-list" => Some(Self::StateList),
            _ => None,
        }
    }
}

/// An override to record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewOverride<'a> {
    /// The id of the row, which the receipt of the part `serials` names.
    pub audit: [u8; 16],
    pub command: &'a CommandId,
    /// The apex in lowercased wire form.
    pub apex: &'a [u8],
    pub asked: OverrideWay,
    pub actor: &'a str,
    /// Who the same person is, and how they came in. Nothing decides by it.
    pub by: &'a Acting,
    /// The local state and the words as the person saw them, of [`MAX_TEXT`] octets each at most.
    pub shown: &'a str,
    pub said: &'a str,
}

/// How an override ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideEnd<'a> {
    /// It was carried out, with the answer to a repeat of the command.
    Applied(&'a str),
    /// It was not carried out, for this problem.
    Failed(&'a str),
    /// Nothing proves what it did.
    Unknown,
}

impl<'a> OverrideEnd<'a> {
    fn parts(self) -> (AuditState, Option<&'a str>) {
        match self {
            Self::Applied(answer) => (AuditState::Applied, Some(answer)),
            Self::Failed(problem) => (AuditState::Failed, Some(problem)),
            Self::Unknown => (AuditState::Unknown, None),
        }
    }
}

/// An override as the ledger holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideRow {
    pub audit: [u8; 16],
    pub command: CommandId,
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub asked: OverrideWay,
    pub actor: String,
    pub shown: String,
    pub said: String,
    pub state: AuditState,
    /// The answer of an applied one, or the problem of a failed one.
    pub result: Option<String>,
    pub received_at: UnixSeconds,
    /// `None` while the state is `received`.
    pub settled_at: Option<UnixSeconds>,
}

/// What tells one override from another.
#[derive(Debug, Clone, Copy)]
struct Own<'a> {
    audit: [u8; 16],
    command: &'a CommandId,
    apex: &'a [u8],
    asked: OverrideWay,
}

impl<'a> From<&NewOverride<'a>> for Own<'a> {
    fn from(new: &NewOverride<'a>) -> Self {
        Self {
            audit: new.audit,
            command: new.command,
            apex: new.apex,
            asked: new.asked,
        }
    }
}

impl<'a> From<&'a OverrideRow> for Own<'a> {
    fn from(row: &'a OverrideRow) -> Self {
        Self {
            audit: row.audit,
            command: &row.command,
            apex: &row.apex,
            asked: row.asked,
        }
    }
}

/// The mark of a set of ends: a digest of the apex and of the id of each row. It tells two sets
/// apart, and it does not prove that two are equal. A person who was shown the set gives the mark
/// back, so an end that came in between gives another mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndsMark([u8; 16]);

impl EndsMark {
    /// The mark that `text` writes, as 32 hex digits in lower case.
    pub fn from_text(text: &str) -> Option<Self> {
        let digit = |digit: u8| match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        };
        let digits: &[u8; 32] = text.as_bytes().try_into().ok()?;
        let mut mark = [0; 16];
        for (octet, [high, low]) in mark.iter_mut().zip(digits.as_chunks().0) {
            *octet = digit(*high)? << 4 | digit(*low)?;
        }
        Some(Self(mark))
    }

    /// The mark of the rows `ends` of `apex`, which are in the order of their ids. The length of the
    /// apex goes first and each id has 16 octets, so no two sets give the digest the same octets.
    fn of<'a>(apex: &[u8], ends: impl Iterator<Item = &'a [u8; 16]>) -> Self {
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest.update(&(apex.len() as u64).to_be_bytes());
        digest.update(apex);
        for audit in ends {
            digest.update(audit);
        }
        let digest = digest.finish();
        let mut mark = [0; 16];
        mark.copy_from_slice(&digest.as_ref()[..16]);
        Self(mark)
    }
}

impl std::fmt::Display for EndsMark {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0
            .iter()
            .try_for_each(|octet| write!(formatter, "{octet:02x}"))
    }
}

/// The ends of the signing of one apex that nobody cleared: the parent zone can still have a DS
/// record of each one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenEnds {
    /// One row at least, each a `leave` or a `delete` that was applied or whose end is not known, in
    /// the order of the ids.
    pub rows: Vec<OverrideRow>,
    pub mark: EndsMark,
}

impl ControlStore {
    /// The ends of the signing of `apex`, in lowercased wire form, that no applied
    /// [`OverrideWay::Resume`] clears, or `None` where there is none.
    ///
    /// # Errors
    ///
    /// As [`ControlStore::signing_override`].
    pub fn open_ends(&self, apex: &[u8]) -> Result<Option<OpenEnds>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!("SELECT {COLUMNS} {OPEN_ENDS}"))
            .map_err(|error| failed(&error))?;
        let mut rows = statement.query([apex]).map_err(|error| failed(&error))?;
        let mut found = Vec::new();
        while let Some(row) = rows.next().map_err(|error| failed(&error))? {
            found.push(read(row)?);
        }
        let mark = EndsMark::of(apex, found.iter().map(|row| &row.audit));
        Ok((!found.is_empty()).then_some(OpenEnds { rows: found, mark }))
    }

    /// The mark of the ends that `resume`, a row of [`OverrideWay::Resume`], names. A row that names none
    /// gives the mark of no end, which no person ever saw.
    pub fn mark_of_resume(&self, resume: &OverrideRow) -> Result<EndsMark, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare("SELECT cleared FROM signing_cleared WHERE resume = ?1 ORDER BY cleared")
            .map_err(|error| failed(&error))?;
        let ends = statement
            .query_map([resume.audit], |row| row.get(0))
            .and_then(Iterator::collect::<Result<Vec<[u8; 16]>, _>>)
            .map_err(|error| failed(&error))?;
        Ok(EndsMark::of(&resume.apex, ends.iter()))
    }

    /// Record `new`, a [`OverrideWay::Resume`], at `received`, at `now`, with each end of its apex
    /// that is open. One transaction holds the look at them, the row and the names. The ends are
    /// cleared once the row is applied, and only then.
    ///
    /// # Errors
    ///
    /// [`StoreError::EndsChanged`] where `seen` is not the mark of the ends that are open now, also
    /// where none is, and each error of [`ControlStore::record_override`]. Each writes nothing.
    pub fn record_resume(
        &self,
        new: &NewOverride<'_>,
        seen: EndsMark,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if new.asked != OverrideWay::Resume {
            return Err(StoreError::refused(
                &"only a resume clears an end of the signing",
            ));
        }
        whole(new)?;
        self.queued(Length::Short, |transaction| {
            not_taken(transaction, new)?;
            none_received(transaction, new.apex)?;
            let mut statement = transaction
                .prepare(&format!("SELECT ended.audit {OPEN_ENDS}"))
                .map_err(|error| failed(&error))?;
            let ends = statement
                .query_map([new.apex], |row| row.get(0))
                .and_then(Iterator::collect::<Result<Vec<[u8; 16]>, _>>)
                .map_err(|error| failed(&error))?;
            if ends.is_empty() || EndsMark::of(new.apex, ends.iter()) != seen {
                return Err(StoreError::EndsChanged {
                    apex: apex_text(new.apex).unwrap_or_default(),
                });
            }
            insert(transaction, new, now, None)?;
            for cleared in &ends {
                transaction
                    .execute(
                        "INSERT INTO signing_cleared (resume, cleared) VALUES (?1, ?2)",
                        params![new.audit, cleared],
                    )
                    .map_err(|error| failed(&error))?;
            }
            Ok(())
        })
    }

    /// Record `new` at `received`, at `now`. The store syncs it before it answers.
    ///
    /// # Errors
    ///
    /// [`StoreError::OverrideTaken`] for a command or an audit id that the ledger holds,
    /// [`StoreError::OverrideOpen`] while another override of the apex is at `received`, and
    /// [`StoreError::Refused`] for an apex that is no name, a text past [`MAX_TEXT`], and a
    /// [`OverrideWay::Resume`], which goes in with the ends that it clears
    /// ([`ControlStore::record_resume`]).
    pub fn record_override(
        &self,
        new: &NewOverride<'_>,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        whole(new)?;
        not_a_resume(new)?;
        self.queued(Length::Short, |transaction| {
            not_taken(transaction, new)?;
            none_received(transaction, new.apex)?;
            insert(transaction, new, now, None)
        })
    }

    /// [`ControlStore::record_override`], where the person has fewer than `most` rows of the apex in the last
    /// `seconds`. The words about a rollover count apart from those about a hold or the end of a signing. The
    /// count and the row are one write. No prune takes these rows, so this is the bound of what one person adds.
    /// Else it writes nothing and gives the time from which the next one has a place. A row from later than `now`
    /// does not count, or else a clock that went back keeps a person out.
    ///
    /// # Errors
    ///
    /// As [`ControlStore::record_override`].
    pub fn record_bounded(
        &self,
        new: &NewOverride<'_>,
        now: UnixSeconds,
        bound: (NonZeroU32, u32),
    ) -> Result<Option<UnixSeconds>, StoreError> {
        whole(new)?;
        not_a_resume(new)?;
        self.queued(Length::Short, |transaction| {
            let next = next_place(transaction, (new.apex, new.actor, new.asked), now, bound)?;
            if next.is_some() {
                return Ok(next);
            }
            not_taken(transaction, new)?;
            none_received(transaction, new.apex)?;
            insert(transaction, new, now, None)?;
            Ok(None)
        })
    }

    /// The time from which `actor` can say one more word of the kind of `asked` about `apex`, or `None` where it
    /// has a place at `now`, as [`ControlStore::record_bounded`] counts. The write that follows does not ask it
    /// again, so the caller holds each other writer of these rows off until then.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub fn next_override(
        &self,
        asks: (&[u8], &str, OverrideWay),
        now: UnixSeconds,
        bound: (NonZeroU32, u32),
    ) -> Result<Option<UnixSeconds>, StoreError> {
        next_place(&self.lock(), asks, now, bound)
    }

    /// Give the row of `new` the end `end` at `now`, and give the row that stands after it. A row
    /// that has its end keeps it. Where the first write left no row, this one makes it. A
    /// [`OverrideWay::Resume`] that names no end is never applied, because it would clear nothing.
    ///
    /// It writes a page in each case, so its commit is a real one, and the sync of that commit
    /// proves the row. So a caller that deletes the receipt of the override calls this first.
    ///
    /// # Errors
    ///
    /// [`StoreError::OverrideTaken`] for a command or an audit id of another override, and
    /// [`StoreError::Refused`] as in [`ControlStore::record_override`].
    pub fn end_override(
        &self,
        new: &NewOverride<'_>,
        end: OverrideEnd<'_>,
        now: UnixSeconds,
    ) -> Result<OverrideRow, StoreError> {
        whole(new)?;
        self.queued(Length::Short, |transaction| {
            let own = Own::from(new);
            clears_an_end(transaction, own, end)?;
            if !ends(transaction, own, end, now)? {
                not_taken(transaction, new)?;
                insert(transaction, new, now, Some(end))?;
            }
            still_stored(transaction, new.command)
        })
    }

    /// [`ControlStore::end_override`] for `row`, which this ledger gave. It makes no row, because the
    /// row does not say all of who asked.
    ///
    /// # Errors
    ///
    /// As [`ControlStore::end_override`], and [`StoreError::Unreadable`] where the row is gone.
    pub fn settle_override(
        &self,
        row: &OverrideRow,
        end: OverrideEnd<'_>,
        now: UnixSeconds,
    ) -> Result<OverrideRow, StoreError> {
        self.queued(Length::Short, |transaction| {
            let own = Own::from(row);
            clears_an_end(transaction, own, end)?;
            ends(transaction, own, end, now)?;
            still_stored(transaction, own.command)
        })
    }

    /// Who asked for the override of `command`, or `None` where the ledger holds no row of it.
    ///
    /// A read of its own and no part of [`OverrideRow`]: the end of a row at a start and the answer to
    /// a repeat do not need it, so nothing in these columns can stop them.
    ///
    /// # Errors
    ///
    /// A read that failed.
    pub fn override_given(&self, command: &CommandId) -> Result<Option<Given>, StoreError> {
        let columns = Given::COLUMNS;
        self.lock()
            .query_row(
                &format!("SELECT {columns} FROM signing_overrides WHERE command = ?1"),
                [command.as_str()],
                Given::of,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading who asked for an override", &error))
    }

    /// The override of `command`, or `None`.
    ///
    /// # Errors
    ///
    /// A read that failed, and [`StoreError::Unreadable`] for a value that does not hold.
    pub fn signing_override(&self, command: &CommandId) -> Result<Option<OverrideRow>, StoreError> {
        stored(&self.lock(), command)
    }

    /// Each override at `received`, oldest first: what a start settles.
    ///
    /// # Errors
    ///
    /// As [`ControlStore::signing_override`].
    pub fn received_overrides(&self) -> Result<Vec<OverrideRow>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {COLUMNS} FROM signing_overrides WHERE state = 'received'
                 ORDER BY received_at, command"
            ))
            .map_err(|error| failed(&error))?;
        let mut rows = statement.query([]).map_err(|error| failed(&error))?;
        let mut found = Vec::new();
        while let Some(row) = rows.next().map_err(|error| failed(&error))? {
            found.push(read(row)?);
        }
        Ok(found)
    }
}

fn failed(error: &rusqlite::Error) -> StoreError {
    StoreError::failed("reading or writing an override of the signing", error)
}

fn taken(command: &CommandId) -> StoreError {
    StoreError::OverrideTaken {
        command: command.to_string(),
    }
}

/// [`ControlStore::next_override`] on `connection`.
fn next_place(
    connection: &rusqlite::Connection,
    (apex, actor, asked): (&[u8], &str, OverrideWay),
    now: UnixSeconds,
    (most, seconds): (NonZeroU32, u32),
) -> Result<Option<UnixSeconds>, StoreError> {
    let (now, seconds) = (now.value(), i64::from(seconds));
    let since = now.saturating_sub(seconds);
    let kind = asked.is_of_an_end();
    let ask = params![apex, since, now, actor, most.get() - 1, kind];
    let oldest: Option<i64> = connection
        .query_row(OLDEST_OF_THE_MOST, ask, |row| row.get(0))
        .optional()
        .map_err(|error| failed(&error))?;
    Ok(oldest.map(|oldest| UnixSeconds::new(oldest.saturating_add(seconds))))
}

/// Refuse to apply a `resume` that names no end.
fn clears_an_end(
    transaction: &Transaction<'_>,
    own: Own<'_>,
    end: OverrideEnd<'_>,
) -> Result<(), StoreError> {
    let applies = own.asked == OverrideWay::Resume && matches!(end, OverrideEnd::Applied(_));
    if applies && !names_an_end(transaction, own.audit)? {
        return Err(StoreError::refused(
            &"no row says which ends of the signing this resume clears",
        ));
    }
    Ok(())
}

/// Give the row of `own` the end `end`, where it has none. An end of the signing that was
/// applied takes later words of the same end, because its key file gets its retired name after it. `false`
/// where there is no row.
fn ends(
    transaction: &Transaction<'_>,
    own: Own<'_>,
    end: OverrideEnd<'_>,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let Some(row) = stored(transaction, own.command)? else {
        return Ok(false);
    };
    if (row.audit, row.apex.as_slice(), row.asked) != (own.audit, own.apex, own.asked) {
        return Err(taken(own.command));
    }
    let (state, result) = end.parts();
    // Each expression reads the row from before the statement.
    transaction
        .execute(
            "UPDATE signing_overrides SET
                 proofs = proofs + 1,
                 state = CASE state WHEN 'received' THEN ?2 ELSE state END,
                 result = CASE
                     WHEN state = 'received' THEN ?3
                     WHEN state = 'applied' AND ?2 = 'applied' AND asked = 'leave' THEN ?3
                     ELSE result END,
                 settled_at = CASE state WHEN 'received' THEN ?4 ELSE settled_at END
             WHERE command = ?1",
            params![
                own.command.as_str(),
                state.label(),
                result.map(|result| truncated(result, MAX_TEXT)),
                now.value()
            ],
        )
        .map_err(|error| failed(&error))?;
    Ok(true)
}

/// The checks of `new` that need no store.
fn whole(new: &NewOverride<'_>) -> Result<(), StoreError> {
    if apex_text(new.apex).is_none() {
        return Err(StoreError::refused(
            &"the apex of an override is no name in lowercased wire form",
        ));
    }
    if new.actor.is_empty() {
        return Err(StoreError::refused(&"an override names who asked for it"));
    }
    match [new.actor, new.shown, new.said]
        .iter()
        .any(|text| text.len() > MAX_TEXT)
    {
        true => Err(StoreError::refused(
            &"a text of an override is past its limit",
        )),
        false => Ok(()),
    }
}

/// Refuse a command or an audit id that a row has.
fn not_taken(transaction: &Transaction<'_>, new: &NewOverride<'_>) -> Result<(), StoreError> {
    let is_taken: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_overrides WHERE command = ?1 OR audit = ?2)",
            params![new.command.as_str(), new.audit],
            |row| row.get(0),
        )
        .map_err(|error| failed(&error))?;
    match is_taken {
        true => Err(taken(new.command)),
        false => Ok(()),
    }
}

/// Whether the `resume` with the row `audit` names an end that it clears.
fn names_an_end(transaction: &Transaction<'_>, audit: [u8; 16]) -> Result<bool, StoreError> {
    transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_cleared WHERE resume = ?1)",
            [audit],
            |row| row.get(0),
        )
        .map_err(|error| failed(&error))
}

/// Refuse an apex whose last override has no end.
fn none_received(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    let is_received: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM signing_overrides
                 WHERE apex = ?1 AND state = 'received')",
            [apex],
            |row| row.get(0),
        )
        .map_err(|error| failed(&error))?;
    match is_received {
        true => Err(StoreError::OverrideOpen {
            apex: apex_text(apex).unwrap_or_default(),
        }),
        false => Ok(()),
    }
}

/// A resume goes in with the ends that it clears.
fn not_a_resume(new: &NewOverride<'_>) -> Result<(), StoreError> {
    match new.asked {
        OverrideWay::Resume => Err(StoreError::refused(
            &"a resume names each end of the signing that it clears",
        )),
        _ => Ok(()),
    }
}

fn insert(
    transaction: &Transaction<'_>,
    new: &NewOverride<'_>,
    now: UnixSeconds,
    end: Option<OverrideEnd<'_>>,
) -> Result<(), StoreError> {
    let (state, result) = end.map_or((AuditState::Received, None), OverrideEnd::parts);
    let by = Facts::of(new.by)?;
    transaction
        .execute(
            &format!(
                "INSERT INTO signing_overrides ({COLUMNS}, {})
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                Given::COLUMNS
            ),
            params![
                new.audit,
                new.command.as_str(),
                new.apex,
                new.asked.word(),
                new.actor,
                new.shown,
                new.said,
                state.label(),
                result.map(|result| truncated(result, MAX_TEXT)),
                now.value(),
                end.map(|_| now.value()),
                by.id,
                by.how,
                by.credential,
                by.client,
                by.name,
            ],
        )
        .map(drop)
        .map_err(|error| failed(&error))
}

fn stored(connection: &Connection, command: &CommandId) -> Result<Option<OverrideRow>, StoreError> {
    connection
        .query_row(
            &format!("SELECT {COLUMNS} FROM signing_overrides WHERE command = ?1"),
            [command.as_str()],
            |row| Ok(read(row)),
        )
        .optional()
        .map_err(|error| failed(&error))?
        .transpose()
}

fn still_stored(connection: &Connection, command: &CommandId) -> Result<OverrideRow, StoreError> {
    stored(connection, command)?
        .ok_or_else(|| StoreError::unreadable("signing_overrides", command.as_str(), "no row"))
}

/// The row of [`COLUMNS`]. The step read it already, so an error of a value is damage.
fn read(row: &Row<'_>) -> Result<OverrideRow, StoreError> {
    let id: String = row.get(1).unwrap_or_else(|_| String::from("?"));
    let bad = |problem: &str| StoreError::unreadable("signing_overrides", id.clone(), problem);
    let text = |at: usize| {
        row.get::<_, String>(at)
            .map_err(|error| bad(&error.to_string()))
    };
    let state = AuditState::from_label(&text(7)?).ok_or_else(|| bad("an unknown state"))?;
    let result: Option<String> = row.get(8).map_err(|error| bad(&error.to_string()))?;
    let settled_at: Option<i64> = row.get(10).map_err(|error| bad(&error.to_string()))?;
    let has_result = matches!(state, AuditState::Applied | AuditState::Failed);
    if (state == AuditState::Received) == settled_at.is_some() || has_result != result.is_some() {
        return Err(bad("a state, a result and a time that do not agree"));
    }
    let apex: Vec<u8> = row.get(2).map_err(|error| bad(&error.to_string()))?;
    if apex_text(&apex).is_none() {
        return Err(bad("an apex that is no lowercased name in wire form"));
    }
    Ok(OverrideRow {
        audit: row.get(0).map_err(|_| bad("an id of another size"))?,
        command: CommandId::new(text(1)?).ok_or_else(|| bad("no id of a command"))?,
        apex,
        asked: OverrideWay::of_word(&text(3)?).ok_or_else(|| bad("an unknown word"))?,
        actor: text(4)?,
        shown: text(5)?,
        said: text(6)?,
        state,
        result,
        received_at: UnixSeconds::new(row.get(9).map_err(|error| bad(&error.to_string()))?),
        settled_at: settled_at.map(UnixSeconds::new),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod tests;
