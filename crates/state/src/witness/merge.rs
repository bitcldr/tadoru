//! The merge of the copy of the part `serials` from an archive into the witness of this node.
//!
//! A restore never replaces the witness, because the witness says what this node served. It merges
//! the copy row by row, through the kind `import` of the table of transitions alone. The merge
//! only raises a row: F stays, W never goes back, the digest stays at an equal W, and a fence stays.
//! Where two histories of an apex meet, the row is fenced, and only an audited command lifts it.
//!
//! A copy of another lineage, or of a store with a lost history, says nothing that this node
//! served. So each row that it adds or changes comes in fenced. A copy with a lost history carries
//! its mark into this witness, so every apex with no row stops too.
//!
//! The same transaction takes the union of the table `applied` by id, and settles for good each
//! open entry of the copy, so no entry waits for an audit row of a ledger that the restore
//! replaced. The audit rows of those entries are read from the ledger before the transaction, so
//! the transaction of the witness takes no mutex of the ledger. It takes the union of the
//! quarantine rows by apex too, and each row keeps the larger EXPIRE of the two, so a deadline
//! after a new history never comes in shorter than either side holds it.
//!
//! Last, it holds each zone that either side served signed, and ends every decision and every wait
//! of the signing.

use std::collections::HashMap;

use dns_proto::Serial;
use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::applied::{self, AppliedEntry, AppliedState, MAX_RESTORED_APPLIED};
use super::audit::{AuditState, SettledCommand, WitnessAudit};
use super::signing::{self, RestoreSigning, RestoredSigning};
use super::{
    MAX_WITNESS_ROWS, SerialWitness, WitnessContent, WitnessFile, WitnessRow, WitnessState,
    WitnessWrite, apex_text, apply, content, hex, inside_bound, is_inside_bound, merged_mark,
    quarantine, read_file, rolled_back, stored, uncovered,
};
use crate::ControlStore;
use crate::error::StoreError;

/// Which rule of the merge a row took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeKind {
    /// The witness had no row of the apex. The row of the copy comes in, fenced where the history
    /// of the witness is lost or the copy has another lineage.
    New,
    /// Both rows have one first serial. W becomes the one of the two that is ahead, and the digest
    /// goes with it. At an equal W, the row of the witness stays.
    OneFirst,
    /// The two rows have two first serials. The row keeps the first serial of the witness, takes
    /// the W of the copy where it is ahead and inside the bound, and comes in fenced.
    TwoFirsts,
    /// The two rows have two first serials, and the W of the copy lies at or past the bound from
    /// the first serial of the witness, ahead of the W of the witness or exactly 2^31 from it. The
    /// row keeps the first serial and W of the witness, and comes in fenced. The preview names the
    /// W of the copy, which a `raise` or a `reset` must pass. A W of the copy that is behind the W
    /// of the witness is [`MergeKind::TwoFirsts`]: the next serial passes it.
    TwoFirstsPastBound,
}

/// The merge of one apex of the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedRow {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    pub kind: MergeKind,
    /// The row of the witness before the merge, or `None`.
    pub local: Option<WitnessContent>,
    /// The row of the copy.
    pub archive: WitnessContent,
    /// The row after the merge.
    pub merged: WitnessContent,
    /// The mark of a spent history of the row after the merge, so a preview can name a zone that
    /// stays stopped until a reset.
    pub spent: Option<UnixSeconds>,
}

/// What a merge did, or what it would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessMerge {
    /// Each apex of the copy, in the order of the apex.
    pub rows: Vec<MergedRow>,
    /// The store row of the copy: its lineage and its mark of a lost history. A lineage other than
    /// the one of this witness fenced each row that the copy added or changed.
    pub copy: WitnessFile,
    /// The merge set the mark of a lost history of this witness, because the copy holds one and
    /// this witness did not.
    pub marked_lost: bool,
    /// Each open entry of the copy in `applied` that the merge settled, for its log line:
    /// `unknown` with no summary where the ledger holds no audit row of it, and else the state
    /// that the audit row proves, with its summary.
    pub settled: Vec<SettledCommand>,
    /// The holds after the merge, and the decisions of the signing that it ended.
    pub signing: RestoredSigning,
}

/// Whether a merge keeps what it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    Commit,
    Preview,
}

impl SerialWitness {
    /// Merge `copy`, the witness of an archive, into this one, in one transaction, at `now`, and
    /// give what changed. `ledger` is the ledger that the restore puts in place. The
    /// lineage of this witness stays.
    ///
    /// Before any write, it counts the union of the apexes of the two, and refuses a union past
    /// [`MAX_WITNESS_ROWS`]. Where the copy holds a mark of a lost history and this witness does
    /// not, the merge sets the mark of this witness at `now`, before the rows. Each row of the copy
    /// then merges by the rules of [`MergeKind`]. A fence comes first: a fenced row on either side,
    /// or two first serials, give a fenced row. In a witness with a lost history, and for a copy of
    /// another lineage, a row that the merge adds or changes comes in fenced, and a row that it
    /// leaves as it was keeps its state. Whichever row stays, it keeps the larger `max_expire` of
    /// the two, which changes no rule of a row and fences nothing.
    ///
    /// The union of the quarantine rows by apex, after the count of the witness rows: the later
    /// `until` and the larger `max_expire` stay. The passed local rows go first, a passed row of
    /// the copy stays out, and the union holds at most [`super::MAX_QUARANTINE_ROWS`].
    /// A row of the copy whose `until` lies past `now` plus 2^32 - 1 seconds, which no write makes,
    /// refuses the merge before the transaction.
    ///
    /// The union of `applied` by id: each entry of this witness stays, and each entry of the copy
    /// comes in. Then the prune, and the settle of each open entry of the copy for good: the
    /// state of its audit row in `ledger` where that row settled and names the same command,
    /// lineage, mark and fingerprint, and else `unknown`. Last, the count: where the merge adds
    /// entries, the table holds at most [`MAX_RESTORED_APPLIED`] after it.
    ///
    /// The facts of the signing, by `restore`: each apex that is served signed or held on either
    /// side is held with the id of the restore, and each wait and each open decision ends. The
    /// owed targets of this witness end with it, so no place is kept for a row of theirs.
    ///
    /// The restore runs [`crate::settle_witness_commands`] on its own stores before it replaces
    /// the ledger, so no entry of this witness is open, and
    /// [`crate::settle_restored_witness_commands`] on `ledger` before this.
    ///
    /// # Errors
    ///
    /// [`StoreError::WitnessFull`] for a union past the limit, [`StoreError::QuarantineUnionFull`]
    /// for a union of the quarantine rows past theirs, [`StoreError::WitnessCopyPastBound`]
    /// for a row of the copy at or past the bound, [`StoreError::QuarantineCopyPastBound`] for a
    /// quarantine row of the copy past the latest deadline, and [`StoreError::WitnessPastBound`]
    /// for a row of this witness past the bound that a row of the copy meets.
    /// [`StoreError::WitnessCommandOpen`] for an open entry of this witness, and for an audit row
    /// of `ledger` at `received`: each settle comes first. [`StoreError::WitnessCommandConflict`]
    /// for an id that both hold with two fingerprints, and [`StoreError::WitnessAppliedFull`] for
    /// entries added past [`MAX_RESTORED_APPLIED`]. [`StoreError::SigningFull`] for more holds or
    /// decisions than their limits. Each changes nothing.
    pub fn merge(
        &self,
        copy: &SerialWitness,
        ledger: &ControlStore,
        restore: &RestoreSigning<'_>,
        now: UnixSeconds,
    ) -> Result<WitnessMerge, StoreError> {
        self.merge_copy(copy, ledger, restore, now, Run::Commit)
    }

    /// What [`SerialWitness::merge`] would do, from a transaction that is rolled back, with the
    /// same refusals: the preview of a restore reads it. It writes nothing that stays, the mark of
    /// a lost history included, and spends no armed seam. It gives the answer of the merge only
    /// where neither witness changes between the two. It runs before the restore settles anything,
    /// so it does not refuse an audit row of `ledger` at `received`, and counts it as the
    /// `unknown` that its settle gives. Nor does it refuse an open entry of this witness, which
    /// the settle of the stores in place proves before the merge: it leaves that entry out.
    pub fn preview_merge(
        &self,
        copy: &SerialWitness,
        ledger: &ControlStore,
        restore: &RestoreSigning<'_>,
        now: UnixSeconds,
    ) -> Result<WitnessMerge, StoreError> {
        self.merge_copy(copy, ledger, restore, now, Run::Preview)
    }

    fn merge_copy(
        &self,
        copy: &SerialWitness,
        ledger: &ControlStore,
        restore: &RestoreSigning<'_>,
        now: UnixSeconds,
        run: Run,
    ) -> Result<WitnessMerge, StoreError> {
        if run == Run::Commit
            && let Some(audit) = ledger.received_witness_commands()?.first()
        {
            return Err(StoreError::WitnessCommandOpen {
                command: hex(&audit.command),
            });
        }
        // The copy reads whole before this witness locks, so a copy that is this witness does not
        // wait on its own lock.
        let copy_file = copy.file()?;
        let archive = copy.read_all()?;
        let entries = copy.entries()?;
        let archived_signing = copy.archived_signing(*archive.signing, ledger, restore)?;
        // The audit rows that the settle of the copy reads, before this witness locks: a
        // transaction of a part takes no mutex of another part, so a thread inside it never waits
        // for a thread that holds the ledger and waits for the write lock of the file.
        let audits = audits_of(&entries, ledger);
        if let Some(row) = archive.past_bound.first() {
            return Err(StoreError::WitnessCopyPastBound {
                apex: apex_text(&row.apex).unwrap_or_default(),
                first: row.first.value(),
                serial: row.serial.value(),
            });
        }
        quarantine::check_copy(&archive.quarantine, now)?;
        // A merge is a write, so it spends an armed seam as a batch does.
        let fail = run == Run::Commit && super::hooks::fails_next_write(&self.hooks);
        // The statements of the merge, in the transaction of one long write. A preview runs them
        // in a savepoint that rolls back, so it keeps nothing.
        let merged = |transaction: &Transaction<'_>| -> Result<WitnessMerge, StoreError> {
            let file = read_file(transaction)?
                .ok_or_else(|| StoreError::unreadable("store", "1", "no row"))?;

            // The preflight of the union of the apexes, before any write.
            let locals = archive
                .rows
                .iter()
                .map(|row| stored(transaction, &row.apex))
                .collect::<Result<Vec<_>, _>>()?;
            let held: i64 = transaction
                .query_row("SELECT COUNT(*) FROM witness", [], |row| row.get(0))
                .map_err(|error| StoreError::failed("counting the witness", &error))?;
            let union = usize::try_from(held)
                .unwrap_or(usize::MAX)
                .saturating_add(locals.iter().filter(|local| local.is_none()).count());
            if union > MAX_WITNESS_ROWS {
                return Err(StoreError::WitnessFull {
                    rows: union,
                    limit: MAX_WITNESS_ROWS,
                });
            }
            // A copy with a lost history carries its mark, before the rows, so the rules of a lost
            // history hold for each of them.
            let marked_lost = copy_file.history_lost.is_some() && file.history_lost.is_none();
            if marked_lost {
                transaction
                    .execute(
                        "UPDATE store SET history_lost = ?1 WHERE one = 1",
                        params![now.value()],
                    )
                    .map_err(|error| StoreError::failed("marking a lost history", &error))?;
            }
            let lost = marked_lost || file.history_lost.is_some();
            // What a copy of another lineage, or a lost history, brings in is fenced.
            let fence_incoming = lost || copy_file.lineage != file.lineage;
            let mut merge = WitnessMerge {
                rows: Vec::new(),
                copy: copy_file,
                marked_lost,
                settled: merge_entries(transaction, &entries, &copy_file, audits, (now, run))?,
                signing: RestoredSigning::default(),
            };
            for (archived, local) in archive.rows.into_iter().zip(locals) {
                let local = local.map(inside_bound).transpose()?;
                let (row, kind) = merge_row(local.as_ref(), &archived, fence_incoming);
                merge.rows.push(MergedRow {
                    apex: row.apex.clone(),
                    kind,
                    local: local.as_ref().map(WitnessRow::content),
                    archive: archived.content(),
                    merged: row.content(),
                    spent: row.spent_at,
                });
                apply(transaction, &WitnessWrite::Import(row), fence_incoming)?;
            }
            // The union of the quarantine rows, held to their own limit, where a row that the prune
            // deletes counts nowhere. It comes after the rows, because the prune
            // reads the witness rows of the merged store.
            quarantine::union(transaction, &archive.quarantine, now)?;
            // The marks of the copy, also where its row changes nothing here.
            uncovered::union(transaction, &archive.uncovered)?;
            merge.signing = signing::restored(transaction, restore, Some(&archived_signing), now)?;
            Ok(merge)
        };
        // A merge carries every row of a copy, up to the limit of the rows, so each is a long write.
        match run {
            Run::Preview => self.long(|transaction| rolled_back(transaction, merged)),
            Run::Commit => self.long(|transaction| {
                let merge = merged(transaction)?;
                super::hooks::commit_fails(fail)?;
                Ok(merge)
            }),
        }
    }
}

/// The read in `ledger` of the audit row of each open entry of `archived`, the entries of the
/// copy: the row, `None` where the ledger holds none, or the error of the read. An error counts
/// only where the merge settles that entry, so a row that does not read fails no merge that
/// leaves its entry alone, such as an entry that this witness already holds.
fn audits_of(archived: &[AppliedEntry], ledger: &ControlStore) -> Audits {
    archived
        .iter()
        .filter(|entry| entry.settled == AppliedState::Open)
        .map(|entry| (entry.command, ledger.witness_command(entry.command)))
        .collect()
}

/// The reads of the audit rows of the ledger by command, as [`audits_of`] reads them before the
/// transaction.
type Audits = HashMap<[u8; 16], Result<Option<WitnessAudit>, StoreError>>;

/// The union of `applied` with the entries `archived` of the copy, whose store row is
/// `copy_file`, in `transaction`, and the settle of each open entry of the copy for good against
/// `audits`, the rows of the ledger that [`audits_of`] read, at `now`. It gives each settle.
fn merge_entries(
    transaction: &Transaction<'_>,
    archived: &[AppliedEntry],
    copy_file: &WitnessFile,
    mut audits: Audits,
    (now, run): (UnixSeconds, Run),
) -> Result<Vec<SettledCommand>, StoreError> {
    // An open entry of this witness waits for its audit row in the ledger that the restore
    // replaces. The settle of the stores in place proves it there, so the merge refuses to guess.
    // The preview comes before that settle, which it cannot write, so it leaves such an entry out.
    let open: Option<Vec<u8>> = transaction
        .query_row(
            "SELECT command FROM applied WHERE settled = 'open' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading applied", &error))?;
    if run == Run::Commit
        && let Some(open) = open
    {
        return Err(StoreError::WitnessCommandOpen {
            command: hex(&open),
        });
    }
    // The preflight of the union: one id with two fingerprints fails the restore, before any
    // write.
    let mut fresh: Vec<&AppliedEntry> = Vec::new();
    for entry in archived {
        match entry_of(transaction, entry.command)? {
            Some(local) if local.fingerprint != entry.fingerprint => {
                return Err(StoreError::WitnessCommandConflict {
                    command: hex(&entry.command),
                });
            }
            Some(_) => {}
            None => fresh.push(entry),
        }
    }
    let from_copy: std::collections::HashSet<[u8; 16]> =
        fresh.iter().map(|entry| entry.command).collect();
    applied::prune(transaction, now)?;
    let before = count_entries(transaction)?;
    for entry in fresh {
        transaction
            .execute(
                "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    entry.command.as_slice(),
                    entry.lineage.as_slice(),
                    entry.fingerprint.as_slice(),
                    entry.at.value(),
                    entry.settled.label(),
                    entry.settled_at.map(UnixSeconds::value),
                ],
            )
            .map_err(|error| StoreError::failed("merging an entry of applied", &error))?;
    }
    // An entry of the copy settled 30 days ago or more goes at once, and counts as no addition.
    applied::prune(transaction, now)?;
    let after = count_entries(transaction)?;

    let open: Vec<Vec<u8>> = {
        let mut statement = transaction
            .prepare("SELECT command FROM applied WHERE settled = 'open' ORDER BY at, command")
            .map_err(|error| StoreError::failed("reading applied", &error))?;
        let open = statement
            .query_map([], |row| row.get(0))
            .map_err(|error| StoreError::failed("reading applied", &error))?;
        open.collect::<Result<_, _>>()
            .map_err(|error| StoreError::failed("reading applied", &error))?
    };
    let mut settled = Vec::new();
    for command in open {
        let command = <[u8; 16]>::try_from(command.as_slice()).map_err(|_| {
            StoreError::unreadable("applied", hex(&command), "an id of another size")
        })?;
        // Only the preview meets an open local entry, which the settle of the stores in place
        // settles before the merge.
        if !from_copy.contains(&command) {
            continue;
        }
        let entry = entry_of(transaction, command)?
            .ok_or_else(|| StoreError::failed("reading applied", &"an open entry went"))?;
        // An open entry of the copy whose row was not read is a defect of this code, never a
        // proof of `unknown`, so the merge fails and writes nothing.
        let read = audits.remove(&command).ok_or_else(|| {
            StoreError::failed(
                "settling an entry of applied",
                &"its audit row was not read before the merge",
            )
        })??;
        let (state, summary) = match read {
            None => (AuditState::Unknown, None),
            Some(audit) => (proven(&audit, &entry, copy_file), Some(audit.summary)),
        };
        let entry_state = state.entry_state().unwrap_or(AppliedState::Unknown);
        transaction
            .execute(
                "UPDATE applied SET settled = ?1, settled_at = ?2 WHERE command = ?3",
                params![entry_state.label(), now.value(), command.as_slice()],
            )
            .map_err(|error| StoreError::failed("settling an entry of applied", &error))?;
        settled.push(SettledCommand {
            command,
            state,
            summary,
        });
    }

    // The last places belong to `accept`, `raise` and `reset`. A table that holds more already,
    // through that reserve, refuses no restore that adds nothing.
    if after > before && after > MAX_RESTORED_APPLIED {
        return Err(StoreError::WitnessAppliedFull {
            entries: after,
            limit: MAX_RESTORED_APPLIED,
        });
    }
    Ok(settled)
}

/// The state that the restored audit row `audit` proves for the open entry `entry` of the copy,
/// whose store row is `copy_file`. It holds where the row settled and names the command, the
/// lineage and the fingerprint of the entry, and the lineage and the mark of a lost history of the
/// copy. Else `unknown`: a row at `received`, or one that names another intent, proves nothing.
fn proven(audit: &WitnessAudit, entry: &AppliedEntry, copy_file: &WitnessFile) -> AuditState {
    let same = audit.command == entry.command
        && audit.lineage == entry.lineage
        && audit.intent.fingerprint() == entry.fingerprint
        && entry.lineage == copy_file.lineage
        && audit.history_lost == copy_file.history_lost;
    match audit.state {
        AuditState::Received => AuditState::Unknown,
        state if same => state,
        _ => AuditState::Unknown,
    }
}

/// The entry of `command` in `transaction`, or `None`.
fn entry_of(
    transaction: &Transaction<'_>,
    command: [u8; 16],
) -> Result<Option<AppliedEntry>, StoreError> {
    transaction
        .query_row(
            &format!(
                "SELECT {} FROM applied WHERE command = ?1",
                applied::COLUMNS
            ),
            params![command.as_slice()],
            applied::read_entry,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading an entry of applied", &error))?
        .transpose()
}

/// How many entries `applied` holds in `transaction`.
fn count_entries(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    let entries: i64 = transaction
        .query_row("SELECT COUNT(*) FROM applied", [], |row| row.get(0))
        .map_err(|error| StoreError::failed("counting applied", &error))?;
    Ok(usize::try_from(entries).unwrap_or(usize::MAX))
}

/// The row that the merge of `archive` over `local` writes, and the rule that it took. `local`
/// lies inside the bound. `fence_incoming` holds for a witness with a lost history and for a copy
/// of another lineage: a row that the merge adds or changes comes in fenced.
pub(super) fn merge_row(
    local: Option<&WitnessRow>,
    archive: &WitnessRow,
    fence_incoming: bool,
) -> (WitnessRow, MergeKind) {
    let Some(local) = local else {
        let mut row = archive.clone();
        if fence_incoming {
            row.state = WitnessState::Fenced;
        }
        row.spent_at = merged_mark(None, archive.spent_at, &row);
        return (row, MergeKind::New);
    };
    // A W of the copy inside the bound from the local F, and the local W, are ordered by their
    // distances from F, and no two of them lie 2^31 apart. With one F, the W of the copy always
    // lies inside.
    let from_first = |serial: Serial| serial.distance_from(local.first);
    let inside = is_inside_bound(archive.serial, local.first);
    let ahead = inside && from_first(archive.serial) > from_first(local.serial);
    let kind = if archive.first == local.first {
        MergeKind::OneFirst
    } else if inside || local.serial.is_ahead_of(archive.serial) {
        MergeKind::TwoFirsts
    } else {
        MergeKind::TwoFirstsPastBound
    };
    let mut row = if ahead {
        WitnessRow {
            first: local.first,
            ..archive.clone()
        }
    } else {
        local.clone()
    };
    // The larger EXPIRE comes in whichever row stays, and it is no change of what the row says, so
    // it fences nothing.
    row.max_expire = local.max_expire.max(archive.max_expire);
    // The mark of a spent history: the local mark stays, and the mark of the copy comes
    // only where the merged W is the last serial from the F that the row keeps.
    row.spent_at = merged_mark(local.spent_at, archive.spent_at, &row);
    let fenced = local.state == WitnessState::Fenced
        || archive.state == WitnessState::Fenced
        || kind != MergeKind::OneFirst
        || (fence_incoming && content(&row) != content(local));
    if fenced {
        row.state = WitnessState::Fenced;
    }
    (row, kind)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
