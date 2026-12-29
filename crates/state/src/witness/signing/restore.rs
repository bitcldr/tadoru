//! What a restore does with the facts of the signing: it holds each zone that was ever served
//! signed here or in the archive, and it ends all that was under way.
//!
//! It runs in the transaction of the merge of the witness, or in one of its own where the archive
//! has no copy of the witness that reads. The restore gives its id and the verdict of the key file
//! of each apex, so a second run with the same input comes to the same end.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, Transaction, params};
use tadoru_core::{CommandId, UnixSeconds};

use super::decide::{self, drop_what_is_left, end, insert_head, insert_target};
use super::{
    Cleanup, DecisionEnd, DecisionHead, DecisionKind, DecisionResult, HoldWord, MAX_DECISIONS,
    MAX_SIGNED_ROWS, MAX_TARGETS, Permission, RestoreId, SignedFact, SigningBasis, SigningDecision,
    SigningHold, SigningRows, StoredTarget, holds, in_use, looks, read, rollovers,
};
use crate::error::StoreError;
use crate::witness::{Length, SerialWitness, rolled_back};
use crate::{ControlStore, OverrideEnd, OverrideRow, OverrideWay};

/// Why a decision that a restore ended did not go on.
const ENDED: &str = "a restore ended it";

/// The context of the id of [`own_record`].
const OWN_RECORD: &str = "tadoru 2026-12-27 record of a key file that stays after a restore";

/// Which key file the zone of an apex gets: see [`RestoreSigning::word`].
pub(super) type KeyFileWord<'a> = dyn Fn(&[u8], Option<&[u8; 32]>) -> HoldWord + 'a;

/// The revision that a pointer names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RanPointer {
    /// This one, or `None` where none ran.
    At(Option<u64>),
    /// Nothing says it, such as in a second run of a restore that an older build began.
    Unknown,
}

/// The revision that each side ran before the restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RanBefore {
    /// Of this node, from before the restore placed a file.
    pub node: RanPointer,
    /// Of the archive.
    pub archive: RanPointer,
}

/// What a restore tells the witness for the facts of the signing.
#[derive(Clone, Copy)]
pub struct RestoreSigning<'a> {
    /// The id of this restore, which every hold gets. A second run of an unfinished restore gives
    /// the same one.
    pub id: RestoreId,
    /// Whether the ledger of this node stays. A receipt goes with the ledger that has its command and
    /// its audit row. So where this one stays, no receipt of the archive comes in. Where that of the
    /// archive goes in, each receipt of the archive with a row in it does, in place of one of this node
    /// with the same command, and no other receipt of this node counts as applied.
    pub keeps_ledger: bool,
    /// Whether the change of a generation that did not end was made is read from it.
    pub ran: RanBefore,
    /// The key file that the zone of an apex, in lowercased wire form, gets. The second value is
    /// [`ServedSigned::key`] of this node there: a key file with another identity, or one beside no
    /// value, is not known to be of this node.
    ///
    /// [`ServedSigned::key`]: super::ServedSigned::key
    pub word: &'a KeyFileWord<'a>,
    /// Each apex whose key file on the disk can be one that an unfinished restore placed, with the
    /// identity of that file. Each is held, also where no fact names it, unless it is the key file
    /// with which this node last signed the zone.
    pub unproved: &'a [(Vec<u8>, [u8; 32])],
}

impl std::fmt::Debug for RestoreSigning<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RestoreSigning")
            .field("id", &self.id)
            .field("keeps_ledger", &self.keeps_ledger)
            .field("ran", &self.ran)
            .finish_non_exhaustive()
    }
}

/// Whose decision a restore ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionSide {
    Node,
    Archive,
}

/// An open decision that a restore ended. Both sides can hold one with the same command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedDecision {
    pub side: DecisionSide,
    pub command: CommandId,
}

/// What a restore did with the facts of the signing, or would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoredSigning {
    /// Every hold that stands after it, in the order of the apex.
    pub held: Vec<SigningHold>,
    /// Each open decision of this node, and then of the archive, that it ended.
    pub ended: Vec<EndedDecision>,
    /// Whether the facts of the signing are not known after it.
    pub lost: bool,
}

/// What the copy of an archive holds of the signing.
pub(in crate::witness) struct ArchivedSigning {
    pub rows: SigningRows,
    /// The commands whose decision has its row in the ledger that the restore puts in place. Empty
    /// where the ledger of this node stays.
    in_ledger: BTreeSet<String>,
    /// The targets of every decision as receipts, with the id of the decision of each: no target can
    /// run, and none has frames or evidence. Empty where the ledger of this node stays.
    pub receipts: Vec<(String, StoredTarget)>,
    /// Whether the change of each open decision was made, by its command, as [`was_made`] says. It is
    /// read before the targets become receipts. Empty where the ledger of this node stays.
    made: BTreeMap<String, Option<bool>>,
}

impl SerialWitness {
    /// [`SerialWitness::merge`] for an archive with no copy of the witness that reads: the facts of
    /// the signing alone. Each apex that this node served signed is held, all that was under way
    /// ends, and the store marks that the facts of the archive are not known.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningFull`] past a limit, which writes nothing.
    pub fn restore_signing(
        &self,
        restore: &RestoreSigning<'_>,
        now: UnixSeconds,
    ) -> Result<RestoredSigning, StoreError> {
        self.signing_write(Length::Long, |transaction| {
            restored(transaction, restore, None, now)
        })
    }

    /// What [`SerialWitness::restore_signing`] would do, from a transaction that is rolled back.
    ///
    /// # Errors
    ///
    /// As [`SerialWitness::restore_signing`].
    pub fn preview_restore_signing(
        &self,
        restore: &RestoreSigning<'_>,
        now: UnixSeconds,
    ) -> Result<RestoredSigning, StoreError> {
        self.long(|transaction| {
            rolled_back(transaction, |transaction| {
                restored(transaction, restore, None, now)
            })
        })
    }

    /// What this store, the copy of an archive, holds of the signing for `restore`, which puts
    /// `ledger` in place. `rows` is its read. It runs before the store of the node locks, because a
    /// transaction of the witness asks nothing of the ledger.
    pub(in crate::witness) fn archived_signing(
        &self,
        rows: SigningRows,
        ledger: &ControlStore,
        restore: &RestoreSigning<'_>,
    ) -> Result<ArchivedSigning, StoreError> {
        let mut archived = ArchivedSigning {
            rows,
            in_ledger: BTreeSet::new(),
            receipts: Vec::new(),
            made: BTreeMap::new(),
        };
        if restore.keeps_ledger {
            return Ok(archived);
        }
        {
            let connection = self.lock();
            for head in archived
                .rows
                .decisions
                .iter()
                .filter(|head| head.end.is_none())
            {
                let made = was_made(&connection, head, restore.ran.archive)?;
                // A backup copies the witness after its pointer, and the node can have moved on to the
                // change in between. So an older pointer of the archive does not say that it did not.
                let made = made.filter(|made| *made);
                archived.made.insert(head.command.to_string(), made);
            }
            archived.receipts = read::receipts(&connection)?;
        }
        let overrides = overrides_of(&archived.receipts);
        let mut one = BTreeMap::new();
        for head in &archived.rows.decisions {
            match waits_for(head, overrides.get(head.command.as_str()), ledger)? {
                Waits::No => continue,
                Waits::ForAll => {}
                Waits::For(apex) => {
                    one.insert(head.command.to_string(), apex);
                }
            }
            archived.in_ledger.insert(head.command.to_string());
        }
        archived
            .receipts
            .retain(|(command, stored)| match one.get(command) {
                Some(apex) => stored.target.apex == *apex,
                None => true,
            });
        Ok(archived)
    }

    /// Delete each void decision of the kinds [`DecisionKind::Release`] and [`DecisionKind::Leave`]
    /// for which `ledger` has no audit row, and say how many went. A restore that brought another
    /// ledger left them, no row waits for their result, and each one keeps a place of
    /// [`MAX_DECISIONS`]. One that says that a key file of an ended signing stays is kept: nothing else
    /// says it.
    ///
    /// `ledger` is the one that stands, durable in its place. Before that, a second run of the
    /// restore can still keep the ledger of this node, which has their rows. The ledger is read
    /// before this store locks.
    ///
    /// # Errors
    ///
    /// [`StoreError::SigningStale`] where `basis` is not what stands, and each error of a read or a
    /// write. Each deletes nothing.
    pub fn forget_voided(
        &self,
        ledger: &ControlStore,
        basis: &SigningBasis,
    ) -> Result<usize, StoreError> {
        let (heads, receipts) = {
            let connection = self.lock();
            (read::voided(&connection)?, read::receipts(&connection)?)
        };
        let overrides = overrides_of(&receipts);
        let stays: BTreeSet<&str> = (receipts.iter())
            .filter(|(_, stored)| stored.cleanup == Cleanup::Stays)
            .map(|(command, _)| command.as_str())
            .collect();
        let mut gone = Vec::new();
        for head in (heads.iter()).filter(|head| !stays.contains(head.command.as_str())) {
            let waits = waits_for(head, overrides.get(head.command.as_str()), ledger)?;
            if waits == Waits::No {
                gone.push(head.command.as_str());
            }
        }
        self.signing_write(Length::Long, |transaction| {
            decide::stands(transaction, basis)?;
            let mut count = 0;
            for command in gone {
                count += transaction
                    .execute(
                        "DELETE FROM signing_decisions WHERE command = ?1 AND result = 'void'",
                        [command],
                    )
                    .map_err(|error| StoreError::failed("deleting a void decision", &error))?;
            }
            Ok(count)
        })
    }
}

/// Each target that a decision has by an override, by its command.
type Overrides<'a> = BTreeMap<&'a str, Vec<&'a StoredTarget>>;

fn overrides_of(receipts: &[(String, StoredTarget)]) -> Overrides<'_> {
    let mut overrides = Overrides::new();
    for (command, stored) in receipts {
        if audit_of(stored).is_some() {
            overrides.entry(command).or_default().push(stored);
        }
    }
    overrides
}

/// What a ledger waits for of a decision.
#[derive(Debug, PartialEq, Eq)]
enum Waits {
    No,
    /// The decision whole.
    ForAll,
    /// Its target of this apex alone, which an audit row names.
    For(Vec<u8>),
}

/// What `ledger` waits for of the decision `head`, by the row that it has. For a
/// generation that is the command with the same revision. For a decision with an override it is an
/// audit row that one of its targets carried out, by [`carries_out`]. For the
/// rest it is a command with no revision. A backup copies the ledger before the witness, so a
/// decision that began between the two has no row there. Its receipt would wait for ever, and a new
/// change with the same command would meet it.
fn waits_for(
    head: &DecisionHead,
    overrides: Option<&Vec<&StoredTarget>>,
    ledger: &ControlStore,
) -> Result<Waits, StoreError> {
    let whole = |waits| if waits { Waits::ForAll } else { Waits::No };
    let revision =
        || -> Result<_, StoreError> { Ok(ledger.get(&head.command)?.map(|row| row.revision)) };
    if let DecisionKind::Generation { revision: own, .. } = head.kind
        && revision()?
            .flatten()
            .is_some_and(|found| found.value() == own)
    {
        return Ok(Waits::ForAll);
    }
    let Some(overrides) = overrides else {
        let is_generation = matches!(head.kind, DecisionKind::Generation { .. });
        return Ok(whole(!is_generation && revision()? == Some(None)));
    };
    let row = ledger.signing_override(&head.command)?;
    let row = row.filter(|row| {
        overrides
            .iter()
            .any(|stored| carries_out(head, stored, row))
    });
    Ok(row.map_or(Waits::No, |row| Waits::For(row.apex)))
}

/// The id of the audit row by which a target was permitted.
fn audit_of(stored: &StoredTarget) -> Option<[u8; 16]> {
    stored
        .target
        .permission
        .as_ref()
        .and_then(Permission::audit)
}

/// Whether `stored` is the target of the decision `head` that carries out `row`: the command, the apex,
/// the way and the id of the row are the same. A generation can end the signing of a name with the
/// permission of an override, and then its target says so.
fn carries_out(head: &DecisionHead, stored: &StoredTarget, row: &OverrideRow) -> bool {
    let is_way = match head.kind {
        DecisionKind::Release => row.asked == OverrideWay::Serve,
        DecisionKind::Leave => row.asked == OverrideWay::Leave,
        DecisionKind::Generation { .. } => {
            matches!(row.asked, OverrideWay::Leave | OverrideWay::Delete)
                && stored.target.fact == SignedFact::End
        }
        // The receipt does not keep which of them a person said. The id of the row does.
        DecisionKind::Said => matches!(
            row.asked,
            OverrideWay::Finish
                | OverrideWay::CancelRollover
                | OverrideWay::StateServer
                | OverrideWay::StateParent
                | OverrideWay::StateList
        ),
        DecisionKind::Keys => false,
    };
    is_way
        && head.command == row.command
        && stored.target.apex == row.apex
        && audit_of(stored) == Some(row.audit)
}

impl SigningDecision {
    /// The target of this receipt that carried out `row`. A receipt of another override of the same name
    /// says nothing.
    #[must_use]
    pub fn carried_out(&self, row: &OverrideRow) -> Option<&StoredTarget> {
        let mut targets = self.targets.iter();
        targets.find(|stored| carries_out(&self.head, stored, row))
    }
}

/// End each override at `received` in `ledger`, the ledger of an archive that a restore puts in place,
/// as unknown at `now`, where no receipt of `copy` fits it. `copy` is the witness of the same archive.
/// It says how many got that end.
///
/// The other node, or this one after the backup, can have carried such an override out, and a backup
/// copies the ledger before the witness. So nothing here proves what it did. One with a receipt stays:
/// the restore brings the receipt in, and the next start ends the row by it. A receipt of this node
/// counts for nothing, because its ledger goes.
///
/// # Errors
///
/// A read or a write that failed. A second run goes on with the rows that are left.
pub fn settle_restored_overrides(
    ledger: &ControlStore,
    copy: Option<&SerialWitness>,
    now: UnixSeconds,
) -> Result<usize, StoreError> {
    let mut count = 0;
    for row in ledger.received_overrides()? {
        let receipt = copy.map(|copy| copy.decision(&row.command)).transpose()?;
        if receipt
            .flatten()
            .is_some_and(|receipt| receipt.carried_out(&row).is_some())
        {
            continue;
        }
        ledger.settle_override(&row, OverrideEnd::Unknown, now)?;
        count += 1;
    }
    Ok(count)
}

/// Whether the change of the open decision `head` was made, where its side ran `pointer`. The caller
/// asks before it changes a target. `None` where nothing says it, and for a change of keys, which the
/// key file in place answers.
fn was_made(
    connection: &Connection,
    head: &DecisionHead,
    pointer: RanPointer,
) -> Result<Option<bool>, StoreError> {
    let revision = match head.kind {
        // One transaction writes the decision and does its change.
        DecisionKind::Leave | DecisionKind::Release | DecisionKind::Said => return Ok(Some(true)),
        DecisionKind::Keys => return Ok(None),
        DecisionKind::Generation { revision, .. } => revision,
    };
    if read::passed_the_pointer(connection, &head.command)? {
        return Ok(Some(true));
    }
    Ok(match pointer {
        RanPointer::At(ran) => Some(ran == Some(revision)),
        RanPointer::Unknown => None,
    })
}

/// The step of a restore in `transaction`, with what the copy of the archive holds, or `None` for an
/// archive with no copy that reads.
pub(in crate::witness) fn restored(
    transaction: &Transaction<'_>,
    restore: &RestoreSigning<'_>,
    archive: Option<&ArchivedSigning>,
    now: UnixSeconds,
) -> Result<RestoredSigning, StoreError> {
    let here = read::read(transaction)?;
    let failed = |error: rusqlite::Error| StoreError::failed("restoring the signing", &error);
    let unknown = archive.is_none_or(|archive| archive.rows.lost.is_some());
    transaction
        .execute(
            "UPDATE store SET last_restore = ?1,
                 signing_lost = COALESCE(signing_lost, ?2) WHERE one = 1",
            params![restore.id.octets(), unknown.then_some(now.value())],
        )
        .map_err(failed)?;
    in_use::forgotten(transaction)?;

    // What was served signed on either side stays known, and each such apex is held. The key of a row
    // of the archive stays out: it is no key that this node signed with.
    for served in archive
        .iter()
        .flat_map(|archive| &archive.rows.served_signed)
    {
        transaction
            .prepare_cached(
                "INSERT INTO served_signed (apex, name, since) VALUES (?1, ?2, ?3)
                 ON CONFLICT (apex) DO NOTHING",
            )
            .and_then(|mut statement| {
                statement.execute(params![
                    served.apex,
                    crate::witness::apex_text(&served.apex).unwrap_or_default(),
                    served.since.value()
                ])
            })
            .map_err(failed)?;
    }
    // The larger TTL, the mark of one that is not known and each address of either side stay. The waits
    // of the addresses begin again, because they are of another restore.
    for parent in archive.iter().flat_map(|archive| &archive.rows.parents) {
        looks::saw_ttl(transaction, &parent.apex, parent.ds_ttl)?;
        // The rows of this node are in the order of the apex.
        let marked_here = parent.lost.is_some()
            && here
                .parents
                .binary_search_by(|own| own.apex.cmp(&parent.apex))
                .is_ok_and(|at| here.parents[at].lost.is_some());
        if parent.lost.is_some() && !marked_here {
            looks::set_lost(transaction, &parent.apex, parent.lost)?;
        }
    }
    let mut total = looks::server_rows(transaction)?;
    for server in archive.iter().flat_map(|archive| &archive.rows.servers) {
        let apex = &server.apex;
        if !looks::sighted(transaction, apex, server.server, server.wait, &mut total)? {
            looks::set_lost(transaction, apex, Some(server.wait))?;
        }
    }
    let own = |apex: &[u8]| {
        here.served_signed
            .binary_search_by(|served| served.apex.as_slice().cmp(apex))
            .ok()
            .and_then(|at| here.served_signed[at].key.as_ref())
    };
    let unproved = restore
        .unproved
        .iter()
        .filter(|(apex, key)| own(apex) != Some(key))
        .map(|(apex, _)| apex);
    let apexes: BTreeSet<&[u8]> = [Some(&here), archive.map(|archive| &archive.rows)]
        .into_iter()
        .flatten()
        .flat_map(|rows| {
            let served = rows.served_signed.iter().map(|served| &served.apex);
            served.chain(rows.holds.iter().map(|hold| &hold.apex))
        })
        .chain(unproved)
        .map(Vec::as_slice)
        .collect();
    let of_archive: BTreeSet<&[u8]> = here
        .holds
        .iter()
        .filter(|hold| hold.word == HoldWord::Archive)
        .map(|hold| hold.apex.as_slice())
        .collect();
    let mut held = Vec::with_capacity(apexes.len());
    for apex in apexes {
        // The key file that an earlier restore placed is the one on the disk, and it is not one
        // that this node trusts.
        let word = match of_archive.contains(apex) {
            true => HoldWord::Archive,
            false => (restore.word)(apex, own(apex)),
        };
        held.push(holds::put(
            transaction,
            (apex, word),
            Some(restore.id),
            now,
        )?);
    }
    holds::held_to_limit(transaction)?;

    // Every wait begins again, a person chooses and states again, and nothing that was decided before
    // goes on. None of the archive comes in.
    rollovers::every_step_ended(transaction)?;
    transaction
        .execute("DELETE FROM signing_lists", [])
        .map_err(failed)?;
    let mut ended = Vec::new();
    for head in here.decisions.iter().filter(|head| head.end.is_none()) {
        let made = was_made(transaction, head, restore.ran.node)?;
        drop_what_is_left(transaction, &head.command)?;
        end(transaction, &head.command, &void(now, made))?;
        ended.push(EndedDecision {
            side: DecisionSide::Node,
            command: head.command.clone(),
        });
    }
    // A second run of this restore finds the receipts that the first one wrote.
    if !restore.keeps_ledger && here.last_restore != Some(restore.id) {
        transaction
            .execute(
                "UPDATE signing_decisions SET result = 'void', problem = ?1,
                     made = (result = 'applied' OR kind IN ('leave', 'release'))
                 WHERE result <> 'void'",
                [ENDED],
            )
            .map_err(failed)?;
        if let Some(archive) = archive {
            ended.extend(put_receipts(transaction, restore.id, archive, now)?);
        }
    }
    for (what, limit, count) in [
        (
            "parents",
            MAX_SIGNED_ROWS,
            "SELECT COUNT(*) FROM signing_parent",
        ),
        (
            "apexes served signed",
            MAX_SIGNED_ROWS,
            "SELECT COUNT(*) FROM served_signed",
        ),
        (
            "decisions",
            MAX_DECISIONS,
            "SELECT COUNT(*) FROM signing_decisions",
        ),
        (
            "targets",
            MAX_TARGETS,
            "SELECT COUNT(*) FROM signing_targets",
        ),
    ] {
        let count: i64 = transaction
            .query_row(count, [], |row| row.get(0))
            .map_err(failed)?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        if count > limit {
            return Err(StoreError::SigningFull { what, count, limit });
        }
    }
    Ok(RestoredSigning {
        held,
        ended,
        lost: unknown || here.lost.is_some(),
    })
}

/// The end of a decision that a restore ends at `now`, whose change was `made`.
fn void(now: UnixSeconds, made: Option<bool>) -> DecisionEnd {
    DecisionEnd {
        result: DecisionResult::Void,
        at: now,
        problem: Some(String::from(ENDED)),
        made,
    }
}

/// The id of the record of this node's own that goes on beside the receipt of `restore` for `command`:
/// a hash of both, because `command` can have the full length of an id.
fn own_record(restore: RestoreId, command: &CommandId) -> Result<CommandId, StoreError> {
    let mut hasher = blake3::Hasher::new_derive_key(OWN_RECORD);
    hasher.update(&restore.octets());
    hasher.update(command.as_str().as_bytes());
    CommandId::new(format!("kept:{}", hasher.finalize().to_hex()))
        .ok_or_else(|| StoreError::failed("naming a record that a restore keeps", &"no such id"))
}

/// Write each decision of `archive` that the ledger of the archive has as its receipt, and give the
/// open ones, which end void at `now`. A receipt of this node with the same command goes: it can be
/// about another operation. What it says of a key file of an ended signing that stays goes on in a
/// record of its own, which no row of a ledger has. That record is left out where the archive says the
/// same of the same key: the backup can be from before that end, or from another node.
fn put_receipts(
    transaction: &Transaction<'_>,
    restore: RestoreId,
    archive: &ArchivedSigning,
    now: UnixSeconds,
) -> Result<Vec<EndedDecision>, StoreError> {
    let mut open = Vec::new();
    let has_row = |command: &str| archive.in_ledger.contains(command);
    let stays: BTreeSet<_> = (archive.receipts.iter())
        .filter(|(_, stored)| stored.cleanup == Cleanup::Stays)
        .map(|(command, stored)| (command.as_str(), key_file_of(stored)))
        .collect();
    for head in &archive.rows.decisions {
        let command = head.command.as_str();
        if !has_row(command) {
            continue;
        }
        let own = read::head(transaction, &head.command)?;
        let mut kept = read::kept(transaction, &head.command)?;
        kept.retain(|stored| !stays.contains(&(command, key_file_of(stored))));
        transaction
            .execute(
                "DELETE FROM signing_decisions WHERE command = ?1",
                [command],
            )
            .map_err(|error| StoreError::failed("replacing a receipt", &error))?;
        if let Some(mut own) = own.filter(|_| !kept.is_empty()) {
            own.command = own_record(restore, &head.command)?;
            insert_head(transaction, &own, own.end.as_ref())?;
            for stored in &kept {
                insert_target(transaction, own.command.as_str(), stored)?;
            }
        }
        let end = head.end.clone().unwrap_or_else(|| {
            open.push(EndedDecision {
                side: DecisionSide::Archive,
                command: head.command.clone(),
            });
            void(now, archive.made.get(command).copied().flatten())
        });
        insert_head(transaction, head, Some(&end))?;
    }
    for (command, target) in &archive.receipts {
        if has_row(command) {
            insert_target(transaction, command, target)?;
        }
    }
    Ok(open)
}

/// What a record that a key file stays is about: the apex, the id of the zone and the key.
fn key_file_of(stored: &StoredTarget) -> (&[u8], Option<&str>, Option<[u8; 32]>) {
    let target = &stored.target;
    (&target.apex, target.zone_id.as_deref(), target.key_before)
}
