//! The bound of the audit of record changes, and the commands that a reading still needs.

use std::collections::BTreeMap;

use rusqlite::Connection;
use tadoru_core::{Revision, UnixSeconds};

use super::super::{ControlStore, JournalPlace, Length};
use super::insert::{RecordBound, RecordLimits, release};
use super::prune::{MAX_PRUNE_READ, MAX_PRUNE_ROWS};
use crate::error::StoreError;

/// What the running revision reads of one journal: its zone, and the sequences from `base` on,
/// through `through` where a cut replaced the journal at that point (a cut keeps the sequences, so
/// the next journal goes on from there). Config builds one for each journal of the chain of each
/// zone, from the floors, under the lock of the applier, through [`JournalSpan::new`], which
/// refuses a span that would pin less than it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSpan {
    /// The zone of the journal, never empty.
    pub(crate) zone: String,
    /// The base of the zone in the running revision: the sequence below which a checkpoint folded
    /// its frames. A journal that a cut replaced takes the base of its chain.
    pub(crate) base: u64,
    /// The last sequence that a reading reads of a journal that a cut replaced, its cut point, at
    /// or past `base`; `None` for the journal that the zone writes now.
    pub(crate) through: Option<u64>,
}

impl JournalSpan {
    /// The span of a journal of `zone` read from `base` on, through `through` where a cut replaced
    /// it there. `None` for an empty zone, whose places would count for no zone, and for a cut
    /// point below the base, which would pin no place: either lets the prune of the audit take a
    /// command that a reading still needs. Review found both open to a caller.
    pub fn new(zone: impl Into<String>, base: u64, through: Option<u64>) -> Option<Self> {
        let zone = zone.into();
        if zone.is_empty() || through.is_some_and(|through| through < base) {
            return None;
        }
        Some(Self {
            zone,
            base,
            through,
        })
    }
}

/// What the running revision reads of each journal, which config takes under the lock of the
/// applier and holds to the commit that reads it, so no base moves in between.
///
/// A place that a span reads is pinned: a reading of the zone still needs it. A journal that the
/// spans do not name is read by no revision that runs, as one that a remake replaced, one of a
/// deleted zone, or one of an archive after a restore, so its places pin nothing. A span that
/// reads too much pins more than it must, which is the safe error; one that reads too little
/// lets a pinned command go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalBases {
    /// The running revision that the spans are of. A start refuses spans of another revision than
    /// the one that its request read.
    pub revision: Revision,
    /// What the running revision reads of each journal, by its id.
    pub bases: BTreeMap<[u8; 16], JournalSpan>,
}

impl JournalBases {
    /// The bases of the revision `revision`, which reads no journal yet.
    ///
    /// The revision is a [`Revision`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// let _ = state::JournalBases::new(7_u64);
    /// ```
    ///
    /// The same call with a revision builds:
    ///
    /// ```
    /// let _ = state::JournalBases::new(tadoru_core::Revision::new(7));
    /// ```
    pub fn new(revision: Revision) -> Self {
        Self {
            revision,
            bases: BTreeMap::new(),
        }
    }

    /// Whether the place at `sequence` of `journal` is pinned.
    pub(super) fn pins(&self, journal: &[u8; 16], sequence: u64) -> bool {
        self.bases.get(journal).is_some_and(|span| {
            span.base <= sequence && span.through.is_none_or(|through| sequence <= through)
        })
    }
}

/// The commands of record changes that the audit holds, which the triggers of migration 12 keep.
pub(super) const AUDIT_COUNT: &str = "SELECT commands FROM record_audit WHERE id = 1";

/// The commands of record changes, the oldest first and then by id, `?1` of them at most: each
/// with the time it came, whether it can go by its own row (of origin `api`, at a state past
/// `received`, with no row in `record_changes`), and the time of settlement of its row where the
/// prune of the window will take that row once it leaves the window: of the current era (`?2`),
/// with its command past `received`. Each entry counts against the limit, whether it can go or
/// not.
pub(super) const AUDIT_WALK: &str = "SELECT c.id, c.received_at,
            coalesce(c.origin = 'api' AND c.state <> 'received'
                     AND NOT EXISTS (SELECT 1 FROM record_changes r WHERE r.command = c.id), 0),
            (SELECT r.settled_at FROM record_changes r
              WHERE r.command = c.id AND typeof(r.era) = 'integer' AND r.era = ?2
                AND c.state <> 'received')
     FROM commands c INDEXED BY commands_records_audit
     WHERE c.id GLOB 'records:*'
     ORDER BY c.received_at, c.id
     LIMIT ?1";

/// What a walk of the audit found.
#[derive(Debug, Default)]
pub(super) struct AuditWalk {
    /// The commands that can go now, the oldest first.
    pub(super) taken: Vec<String>,
    /// The time of settlement of each command in the way whose row the prune of the window will
    /// take once it leaves the window, and that has no pinned place: it can go then.
    pub(super) held: Vec<i64>,
}

/// Walk the audit, the oldest first, through [`MAX_PRUNE_READ`] reads at most, of commands and
/// of their places together, whatever they are: take each command with no row in
/// `record_changes`, no pinned place by `bases`, of origin `api` and past `received`, that came
/// more than `audit_seconds` before `now`, or that the audit has more than `audit_rows` of,
/// `beyond` past the bound. At most `cap` of them. The walk stops at the first command that is
/// neither old enough nor past the bound, and where its reads run out; a command whose places it
/// could not read through counts as pinned. It notes the commands in the way that their row holds
/// until the window, for the time of `AuditFull`.
pub(super) fn walk_audit(
    connection: &Connection,
    limits: &RecordLimits,
    bases: &JournalBases,
    (era, now): (i64, i64),
    beyond: u64,
    cap: usize,
) -> rusqlite::Result<AuditWalk> {
    let seconds = i64::try_from(limits.audit_seconds.get()).unwrap_or(i64::MAX);
    // A command that came before `cutoff` is older than the audit keeps.
    let cutoff = now.checked_sub(seconds);
    let mut budget = MAX_PRUNE_READ;
    let mut statement = connection.prepare(AUDIT_WALK)?;
    let mut rows = statement.query(rusqlite::params![MAX_PRUNE_READ, era])?;
    let mut walk = AuditWalk::default();
    while walk.taken.len() < cap && budget > 0 {
        let Some(row) = rows.next()? else { break };
        budget -= 1;
        let id: String = row.get(0)?;
        let received: i64 = row.get(1)?;
        let free: bool = row.get(2)?;
        let settled: Option<i64> = row.get(3)?;
        let old = cutoff.is_some_and(|cutoff| received < cutoff);
        if !old && u64::try_from(walk.taken.len()).unwrap_or(u64::MAX) >= beyond {
            break;
        }
        if pinned(connection, &id, bases, &mut budget)? {
            continue;
        }
        match (free, settled) {
            (true, _) => walk.taken.push(id),
            (false, Some(settled)) => walk.held.push(settled),
            (false, None) => {}
        }
    }
    Ok(walk)
}

/// Whether the command `id` has a place that `bases` pins, each place read against `budget`. A
/// place that does not read is pinned, and so is a command whose places run past the budget: the
/// audit keeps what it cannot judge.
fn pinned(
    connection: &Connection,
    id: &str,
    bases: &JournalBases,
    budget: &mut i64,
) -> rusqlite::Result<bool> {
    let mut statement = connection.prepare_cached(
        "SELECT journal, sequence FROM journal_places INDEXED BY journal_places_by_command
         WHERE command = ?1",
    )?;
    let mut rows = statement.query([id])?;
    while let Some(row) = rows.next()? {
        if *budget == 0 {
            return Ok(true);
        }
        *budget -= 1;
        let journal: Vec<u8> = row.get(0)?;
        let sequence: i64 = row.get(1)?;
        let held = match JournalPlace::from_row(&journal, sequence) {
            Ok(place) => bases.pins(&place.journal, place.sequence),
            Err(_) => true,
        };
        if held {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The places of commands of record changes in the journal `?1` from `?2` through `?3`, `?4` of
/// them at most. A command has one place, so each place counts as its command; a second place of
/// one command, which only damage writes, counts again, which is the safe error.
pub(super) const PINNED_PLACES: &str = "SELECT count(*) FROM (
     SELECT 1 FROM journal_places p
      WHERE p.journal = ?1 AND p.sequence >= ?2 AND p.sequence <= ?3
        AND p.command GLOB 'records:*'
      LIMIT ?4)";

/// The places of commands of record changes that do not read, of the zone `?1` by
/// `command_zones`, or of the server where it is NULL, each counted as its command, `?2` of them
/// at most.
pub(super) const PINNED_DAMAGED: &str = "SELECT count(*) FROM (
     SELECT 1 FROM journal_places p INDEXED BY journal_places_damaged
      WHERE (length(p.journal) <> 16 OR p.sequence < 0) AND p.command GLOB 'records:*'
        AND (?1 IS NULL
             OR EXISTS (SELECT 1 FROM command_zones z
                         WHERE z.command = p.command AND z.zone = ?1))
      LIMIT ?2)";

/// The pending rows with no place yet, of the zone `?1`, or of the server where it is NULL, `?2`
/// of them at most.
pub(super) const PINNED_PENDING: &str = "SELECT count(*) FROM (
     SELECT 1 FROM record_changes r INDEXED BY record_changes_pending
      WHERE r.result = 'pending'
        AND (?1 IS NULL
             OR EXISTS (SELECT 1 FROM command_zones z
                         WHERE z.command = r.command AND z.zone = ?1))
        AND NOT EXISTS (SELECT 1 FROM journal_places p WHERE p.command = r.command)
      LIMIT ?2)";

/// The pinned commands of record changes of the zone `zone`, or of the server, counted up to
/// `limit` and no further: a command for each place that the running revision reads, journal by
/// journal of `bases`, of the zone alone for a zone; a command for each place that does not read;
/// and each pending row with no place yet, which will write one. Each query reads `limit` rows at
/// most, less what the count has, so the count reads no more than its limit of rows, and the
/// spans of the zone, or of the server, that the running revision reads.
pub(super) fn pinned_count(
    connection: &Connection,
    zone: Option<&str>,
    bases: &JournalBases,
    limit: u64,
) -> rusqlite::Result<u64> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut count: i64 = 0;
    let mut places = connection.prepare_cached(PINNED_PLACES)?;
    let spans = bases
        .bases
        .iter()
        .filter(|(_, span)| zone.is_none_or(|zone| span.zone == zone));
    for (journal, span) in spans {
        if count >= limit {
            break;
        }
        let base = i64::try_from(span.base).unwrap_or(i64::MAX);
        let through = span.through.map_or(i64::MAX, |through| {
            i64::try_from(through).unwrap_or(i64::MAX)
        });
        count += places.query_row(
            rusqlite::params![journal.as_slice(), base, through, limit - count],
            |row| row.get::<_, i64>(0),
        )?;
    }
    for query in [PINNED_DAMAGED, PINNED_PENDING] {
        if count >= limit {
            break;
        }
        count += connection.query_row(query, rusqlite::params![zone, limit - count], |row| {
            row.get::<_, i64>(0)
        })?;
    }
    Ok(u64::try_from(count).unwrap_or(0))
}

/// Room for one more command in the audit, where it is at `audit_rows`: the oldest commands that
/// can go, pruned in the transaction of the start, so a later refusal of the start takes the
/// prune back. `None` where there is room, or where the prune made it, and
/// [`RecordBound::AuditFull`] where too few commands can go within the walk, or more than
/// [`MAX_PRUNE_ROWS`] would have to.
pub(super) fn audit_room(
    connection: &Connection,
    limits: &RecordLimits,
    bases: &JournalBases,
    (era, now): (i64, i64),
) -> rusqlite::Result<Option<RecordBound>> {
    let count: i64 = connection.query_row(AUDIT_COUNT, [], |row| row.get(0))?;
    let count = u64::try_from(count).unwrap_or(0);
    let Some(need) = (count + 1)
        .checked_sub(limits.audit_rows.get())
        .filter(|need| *need > 0)
    else {
        return Ok(None);
    };
    let Some(cap) = usize::try_from(need)
        .ok()
        .filter(|cap| *cap <= MAX_PRUNE_ROWS)
    else {
        return Ok(Some(RecordBound::AuditFull { retry_after: None }));
    };
    let walk = walk_audit(connection, limits, bases, (era, now), need, cap)?;
    if walk.taken.len() < cap {
        return Ok(Some(RecordBound::AuditFull {
            retry_after: room_after(&walk, cap, now),
        }));
    }
    for id in &walk.taken {
        connection.execute("DELETE FROM commands WHERE id = ?1", [id])?;
    }
    Ok(None)
}

/// The seconds until `need` commands of the walk can go: those that can go now, and then those in
/// the way whose rows the prune of the window takes as they leave the window. `None` where too few
/// of them are, as where pinned commands, rows of an earlier era, or rows that wait for the
/// recovery are in the way, whose time no one knows.
fn room_after(walk: &AuditWalk, need: usize, now: i64) -> Option<u64> {
    let more = need.checked_sub(walk.taken.len())?;
    let mut times: Vec<u64> = walk
        .held
        .iter()
        .filter_map(|settled| release(*settled, now))
        .collect();
    times.sort_unstable();
    more.checked_sub(1).and_then(|at| times.get(at).copied())
}

/// The current era of record changes.
pub(super) fn current_era(connection: &Connection) -> rusqlite::Result<i64> {
    connection.query_row(
        "SELECT era FROM record_change_era WHERE id = 1",
        [],
        |row| row.get(0),
    )
}

impl ControlStore {
    /// Delete at most `limit` commands of record changes from the audit, and never more than
    /// [`MAX_PRUNE_ROWS`], in one IMMEDIATE transaction, the oldest first and then by id.
    /// A command goes where it is of origin `api` and past `received`, has
    /// no row in `record_changes`, has no place that `bases` pins, and came more than
    /// `audit_seconds` of `limits` before `now`, or the audit holds more than `audit_rows`. It goes
    /// alone: the cascades take its zone and its places, and the highest sequence of each journal
    /// stays.
    ///
    /// The walk reads [`MAX_PRUNE_READ`] commands and places at most, those that stay included,
    /// so commands that stay ahead hold the rest back until they can go: a checkpoint folds a
    /// pinned place, and the prune of the window takes a row. `bases` must be what config took
    /// under the lock of the applier, held to the commit. The count comes back, so a caller calls
    /// again while a batch is full.
    pub fn prune_record_audit(
        &self,
        now: UnixSeconds,
        limits: &RecordLimits,
        bases: &JournalBases,
        limit: usize,
    ) -> Result<usize, StoreError> {
        let now = now.value();
        let failed = |error: rusqlite::Error| {
            StoreError::failed("pruning the audit of record changes", &error)
        };
        self.queued(Length::Long, |transaction| {
            let count: i64 = transaction
                .query_row(AUDIT_COUNT, [], |row| row.get(0))
                .map_err(failed)?;
            let era = current_era(transaction).map_err(failed)?;
            let beyond = u64::try_from(count)
                .unwrap_or(0)
                .saturating_sub(limits.audit_rows.get());
            let walk = walk_audit(
                transaction,
                limits,
                bases,
                (era, now),
                beyond,
                limit.min(MAX_PRUNE_ROWS),
            )
            .map_err(failed)?;
            for id in &walk.taken {
                transaction
                    .execute("DELETE FROM commands WHERE id = ?1", [id])
                    .map_err(failed)?;
            }
            Ok(walk.taken.len())
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::atomic::Ordering;
    use tadoru_core::Revision;
    use tadoru_core::UnixSeconds;

    use super::super::super::{ControlStore, JournalPlace};
    use super::super::insert::{RecordLimits, RecordRequest, RecordStart, RecordStarted};
    use super::super::kinds::{RecordKey, RecordList, RecordOutcome, RecordOutcomes, RecordPlace};
    use super::super::prune::MAX_PRUNE_ROWS;
    use super::super::settle::RecordSettlement;
    use super::{AUDIT_COUNT, AUDIT_WALK, JournalBases};
    use crate::error::StoreError;

    const DAY: i64 = 24 * 60 * 60;

    /// Ninety days, and a time well past them.
    const KEEP: i64 = 90 * DAY;
    const NOW: i64 = 1_000 * DAY;

    fn limits(rows: u64) -> RecordLimits {
        let most = NonZeroU64::MAX;
        RecordLimits {
            caller_journal: most,
            caller_quiet: most,
            zone_journal: most,
            server_journal: most,
            audit_rows: NonZeroU64::new(rows).unwrap(),
            audit_seconds: NonZeroU64::new(KEEP.unsigned_abs()).unwrap(),
            zone_pinned: most,
            server_pinned: most,
        }
    }

    /// The id of an audit command of the key of `octet`, with `tail` for its random part.
    fn id_of(octet: u8, tail: u8) -> String {
        format!(
            "records:{}:{}",
            format!("{octet:02x}").repeat(16),
            format!("{tail:02x}").repeat(16)
        )
    }

    /// An audit command, with no row in `record_changes`, that came at `received`, with its zone
    /// and, where `place` names one, its place.
    fn audit(store: &ControlStore, id: &str, received: i64, place: Option<(u8, u64)>) {
        let connection = store.lock_for_tests();
        connection
            .execute(
                "INSERT INTO commands (id, origin, actor, summary, state, problem, received_at,
                                       finished_at)
                 VALUES (?1, 'api', 'operator', 'zone records', 'failed', 'a test', ?2, ?2)",
                rusqlite::params![id, received],
            )
            .unwrap();
        connection
            .execute("INSERT INTO command_zones VALUES (?1, 'a-test')", [id])
            .unwrap();
        if let Some((journal, sequence)) = place {
            let sequence = i64::try_from(sequence).unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, [journal; 16].as_slice(), sequence],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_highest VALUES (?1, ?2)
                     ON CONFLICT (journal) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)",
                    rusqlite::params![[journal; 16].as_slice(), sequence],
                )
                .unwrap();
        }
    }

    fn ids(store: &ControlStore) -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT id FROM commands WHERE id GLOB 'records:*' ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn count(store: &ControlStore, sql: &str) -> i64 {
        store
            .lock_for_tests()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// The spans of the journal of each `(octet, base)`, of zone a-test, each read to its end.
    fn floors(entries: &[(u8, u64)]) -> JournalBases {
        let spans: Vec<(u8, u64, Option<u64>)> = entries
            .iter()
            .map(|(journal, base)| (*journal, *base, None))
            .collect();
        spans_of(&spans)
    }

    /// The spans of the journal of each `(octet, base, through)`, of zone a-test.
    fn spans_of(entries: &[(u8, u64, Option<u64>)]) -> JournalBases {
        JournalBases {
            revision: Revision::new(7),
            bases: entries
                .iter()
                .map(|(journal, base, through)| {
                    (
                        [*journal; 16],
                        super::JournalSpan {
                            zone: "a-test".into(),
                            base: *base,
                            through: *through,
                        },
                    )
                })
                .collect(),
        }
    }

    fn fresh() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        (dir, store)
    }

    /// A command older than the audit keeps goes, with its zone and its place, and the highest
    /// sequence of its journal stays. A newer one stays, and so does one with a row in
    /// `record_changes`, however old.
    #[test]
    fn an_old_command_goes_alone() {
        let (_dir, store) = fresh();
        let old = id_of(1, 1);
        audit(&store, &old, NOW - KEEP - 1, Some((9, 3)));
        let edge = id_of(2, 2);
        audit(&store, &edge, NOW - KEEP, None);
        let request = RecordRequest {
            key: RecordKey::new([3; 16]),
            caller: "alice",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: Revision::new(4),
            zone: "a-test",
            user: "operator",
            by: crate::control::tests::tester(),
            summary: "zone records",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        };
        let held = store.start_record_change(
            &request,
            &limits(u64::MAX),
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(1),
            |_| RecordStart::NotHeld {
                problem: "the zone is not held".into(),
                body: super::super::kinds::AnswerBody::new(b"{}".to_vec()).unwrap(),
            },
        );
        let Ok(RecordStarted::New(held)) = held else {
            panic!("{held:?}")
        };
        let pruned = store.prune_record_audit(
            UnixSeconds::new(NOW),
            &limits(u64::MAX),
            &floors(&[(9, 10)]),
            10,
        );
        assert_eq!(pruned.unwrap(), 1);
        assert_eq!(ids(&store), [edge, held.as_str().to_string()]);
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM command_zones WHERE command = '{old}'")
            ),
            0
        );
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM journal_places WHERE command = '{old}'")
            ),
            0
        );
        assert_eq!(count(&store, "SELECT sequence FROM journal_highest"), 3);
    }

    /// Past the bound, the oldest commands go, however young, until the audit holds the bound,
    /// and an old command goes too: the age or the bound. Ties go by id.
    #[test]
    fn the_bound_or_the_age_takes_the_oldest_first() {
        let (_dir, store) = fresh();
        let young = NOW - DAY;
        for (octet, received) in [(5, young + 3), (4, young), (2, young), (3, young + 1)] {
            audit(&store, &id_of(octet, 0), received, None);
        }
        audit(&store, &id_of(1, 0), NOW - KEEP - 1, None);
        let bound = limits(3);
        let none = floors(&[]);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &bound, &none, 1)
                .unwrap(),
            1
        );
        assert_eq!(
            ids(&store),
            [id_of(2, 0), id_of(3, 0), id_of(4, 0), id_of(5, 0)]
        );
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &bound, &none, 10)
                .unwrap(),
            1
        );
        assert_eq!(ids(&store), [id_of(3, 0), id_of(4, 0), id_of(5, 0)]);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &bound, &none, 10)
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &limits(u64::MAX), &none, 10)
                .unwrap(),
            0
        );
    }

    /// A place at or past the base of its journal pins its command. A place before the base pins
    /// nothing, and nor does a place of a journal that the bases do not name, which no revision
    /// that runs reads. A pinned command keeps no place from going past the bound: the next one
    /// goes in its place.
    #[test]
    fn a_pinned_command_stays() {
        let (_dir, store) = fresh();
        let old = NOW - KEEP - 10;
        audit(&store, &id_of(1, 0), old, Some((1, 4)));
        audit(&store, &id_of(2, 0), old + 1, Some((1, 5)));
        audit(&store, &id_of(3, 0), old + 2, Some((1, 6)));
        audit(&store, &id_of(4, 0), old + 3, Some((2, 1)));
        // Journal 1 is read from 5 on. Journal 2 is read by no revision that runs.
        let snapshot = floors(&[(1, 5)]);
        let all = limits(u64::MAX);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &all, &snapshot, 10)
                .unwrap(),
            2
        );
        assert_eq!(ids(&store), [id_of(2, 0), id_of(3, 0)]);
        let further = floors(&[(1, 6)]);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &all, &further, 10)
                .unwrap(),
            1
        );
        assert_eq!(ids(&store), [id_of(3, 0)]);

        let (_dir, store) = fresh();
        let young = NOW - DAY;
        audit(&store, &id_of(1, 0), young, Some((1, 9)));
        audit(&store, &id_of(2, 0), young + 1, None);
        audit(&store, &id_of(3, 0), young + 2, None);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &limits(2), &floors(&[(1, 5)]), 10)
                .unwrap(),
            1
        );
        assert_eq!(ids(&store), [id_of(1, 0), id_of(3, 0)]);
    }

    /// A batch takes no more than its cap, whatever its limit.
    #[test]
    fn a_batch_takes_at_most_its_cap() {
        let (_dir, store) = fresh();
        store
            .lock_for_tests()
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        for index in 0..MAX_PRUNE_ROWS + 2 {
            let id = format!("records:{}:{index:032x}", "01".repeat(16));
            audit(&store, &id, 1, None);
        }
        let all = limits(u64::MAX);
        let none = floors(&[]);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &all, &none, usize::MAX)
                .unwrap(),
            MAX_PRUNE_ROWS
        );
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &all, &none, usize::MAX)
                .unwrap(),
            2
        );
    }

    /// The walk reads the index of the audit in its order, and its limit bounds it, with no scan
    /// of a table and no sort, and the count reads its one row.
    #[test]
    fn the_audit_reads_its_index() {
        let (_dir, store) = fresh();
        let connection = store.lock_for_tests();
        let plan = |sql: &str, parameters: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            let mut statement = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            statement
                .query_map(parameters, |row| row.get::<_, String>(3))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for (details, search) in [
            (
                plan(AUDIT_WALK, &[&10, &1]),
                "SCAN c USING INDEX commands_records_audit",
            ),
            (
                plan(AUDIT_COUNT, &[]),
                "SEARCH record_audit USING INTEGER PRIMARY KEY (rowid=?)",
            ),
        ] {
            assert!(
                details.iter().any(|detail| detail.starts_with(search)),
                "{details:?}"
            );
            assert!(
                !details.iter().any(|detail| detail.contains("TEMP B-TREE")
                    || (detail.starts_with("SCAN") && !detail.contains("INDEX"))),
                "{details:?}"
            );
        }
    }

    /// An abort at the delete of a command leaves every row as it was.
    #[test]
    fn an_abort_in_the_prune_of_the_audit_writes_nothing() {
        let (_dir, store) = fresh();
        audit(&store, &id_of(1, 0), 1, Some((1, 1)));
        audit(&store, &id_of(2, 0), 2, None);
        store
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER abort_here BEFORE DELETE ON command_zones
                 BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;",
            )
            .unwrap();
        let aborted = store.prune_record_audit(
            UnixSeconds::new(NOW),
            &limits(u64::MAX),
            &floors(&[(1, 9)]),
            10,
        );
        assert!(
            matches!(aborted, Err(StoreError::Failed { .. })),
            "{aborted:?}"
        );
        assert_eq!(ids(&store), [id_of(1, 0), id_of(2, 0)]);
        assert_eq!(count(&store, "SELECT count(*) FROM journal_places"), 1);
    }

    /// A prune of the audit on one store beside a settlement of one key on another: the prune waits
    /// for the settlement in the write queue of the process, begins after it, keeps the command of
    /// the row that settles, which has its row, and takes the old command beside it. A long write
    /// waits for the long slot before its place in the queue, and a long write of another test can
    /// hold the slot while it waits behind the first write, so this runs alone, in a child process.
    #[test]
    fn a_prune_of_the_audit_beside_a_settlement() {
        if !crate::control::queue_tests::alone(
            "control::record_changes::audit::tests::a_prune_of_the_audit_beside_a_settlement",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let first = crate::state_file::testing::control(dir.path()).unwrap();
        let second = crate::state_file::testing::control(dir.path()).unwrap();
        audit(&first, &id_of(1, 0), 1, None);
        let request = RecordRequest {
            key: RecordKey::new([2; 16]),
            caller: "alice",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: Revision::new(4),
            zone: "a-test",
            user: "operator",
            by: crate::control::tests::tester(),
            summary: "zone records",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        };
        let outcomes = RecordOutcomes::new(
            vec![RecordOutcome {
                list: RecordList::Add,
                acted: true,
            }],
            dns_proto::Serial::new(1),
        )
        .unwrap();
        let started = first.start_record_change(
            &request,
            &limits(u64::MAX),
            &crate::JournalBases::new(Revision::new(4)),
            UnixSeconds::new(2),
            |_| RecordStart::Pending {
                place: RecordPlace::new(JournalPlace {
                    journal: [5; 16],
                    sequence: 1,
                })
                .unwrap(),
                outcomes,
            },
        );
        let Ok(RecordStarted::New(command)) = started else {
            panic!("{started:?}")
        };
        let (first, second, command) = (&first, &second, &command);
        let (settled, pruned) = crate::control::queue_tests::one_behind_the_other(
            crate::control::queue_tests::Release::OnceTheSecondWaits,
            move |hold| {
                first.settle_record_change(&request.key, command, UnixSeconds::new(NOW), |_| {
                    hold();
                    RecordSettlement::Unknown {
                        problem: "a test".into(),
                        body: super::super::kinds::AnswerBody::new(b"{}".to_vec()).unwrap(),
                    }
                })
            },
            move || {
                second.prune_record_audit(
                    UnixSeconds::new(NOW),
                    &limits(u64::MAX),
                    &JournalBases::default(),
                    10,
                )
            },
        )
        .in_order();
        assert!(settled.is_ok(), "{settled:?}");
        assert_eq!(pruned.unwrap(), 1);
        assert_eq!(ids(first), [command.as_str().to_string()]);
    }

    /// A place that does not read, a journal id of 15 octets, pins its command: the audit keeps
    /// what it cannot judge.
    #[test]
    fn a_place_that_does_not_read_pins_its_command() {
        let (_dir, store) = fresh();
        let id = id_of(1, 0);
        audit(&store, &id, 1, None);
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES (?1, ?2, 3)",
                    rusqlite::params![id, [1u8; 15].as_slice()],
                )
                .unwrap();
        }
        let pruned = store.prune_record_audit(
            UnixSeconds::new(NOW),
            &limits(u64::MAX),
            &floors(&[(1, 9)]),
            10,
        );
        assert_eq!(pruned.unwrap(), 0);
        assert_eq!(ids(&store), [id]);
    }

    /// The journals of a zone after a cut, a remake, the delete of the zone and a restore. A cut
    /// keeps the sequences, so the journal that it replaced is read from the base of the chain
    /// through its cut point, and the journal after it from there on: with the base at 40 and a
    /// cut at 50, a place at 45 of the old journal pins, one at 55 pins not, and one at 60 of the
    /// new journal pins. A second cut reads its middle journal from the first cut point on through
    /// the second. A journal that a remake replaced, one of a deleted zone, and one of an archive
    /// after a restore are read by no revision that runs, so config names them not, and their
    /// places pin nothing.
    #[test]
    fn a_journal_pins_what_the_running_revision_reads_of_it() {
        let (_dir, store) = fresh();
        let old = NOW - KEEP - 10;
        // Journal 1, cut at 50 into journal 2, which was cut at 70 into journal 6.
        audit(&store, &id_of(1, 0), old, Some((1, 39)));
        audit(&store, &id_of(2, 0), old, Some((1, 45)));
        audit(&store, &id_of(3, 0), old, Some((1, 55)));
        audit(&store, &id_of(7, 0), old, Some((2, 60)));
        audit(&store, &id_of(8, 0), old, Some((2, 75)));
        audit(&store, &id_of(9, 0), old, Some((6, 80)));
        // Journal 3, remade away; journal 4, of a deleted zone; journal 5, of an archive.
        audit(&store, &id_of(4, 0), old, Some((3, 1)));
        audit(&store, &id_of(5, 0), old, Some((4, 1)));
        audit(&store, &id_of(6, 0), old, Some((5, 1)));
        let chain = spans_of(&[(1, 40, Some(50)), (2, 40, Some(70)), (6, 40, None)]);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &limits(u64::MAX), &chain, 20)
                .unwrap(),
            6
        );
        assert_eq!(ids(&store), [id_of(2, 0), id_of(7, 0), id_of(9, 0)]);
    }

    /// A ledger of version 11 with a command of the prefix `records:` that is no command of a
    /// record change stops migration 12, which names it, and writes nothing: an api command with
    /// a revision at received, a command of another origin at staged, and one finished. Once an
    /// operator moves them, the migration runs.
    #[test]
    fn migration_12_stops_on_a_command_of_the_prefix_that_is_no_record_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::state_file::STATE_FILE);
        let foreign = [
            (id_of(1, 0), "api", Some(3), "received"),
            (id_of(2, 0), "filesystem", None, "staged"),
            (id_of(3, 0), "dynamic-update", None, "activated"),
        ];
        {
            let connection = super::super::super::open(
                &path,
                super::super::super::Durability::Flush,
                &super::super::super::MIGRATIONS[..11],
            )
            .unwrap();
            for (id, origin, revision, state) in &foreign {
                connection
                    .execute(
                        "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                         VALUES (?1, ?2, ?3, 'a change', ?4, 1)",
                        rusqlite::params![id, revision, origin, state],
                    )
                    .unwrap();
            }
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, received_at)
                     VALUES (?1, 'api', 'zone records', 'failed', 1)",
                    [id_of(4, 0)],
                )
                .unwrap();
        }
        let stopped = ControlStore::open(dir.path());
        let Err(error) = stopped else {
            panic!("the migration ran")
        };
        let message = error.to_string();
        for (id, ..) in &foreign {
            assert!(message.contains(id.as_str()), "{message}");
        }
        assert!(!message.contains(&id_of(4, 0)), "{message}");
        let version: i64 = rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT version FROM schema_parts WHERE part = 'control'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, 11, "nothing written");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("DELETE FROM commands WHERE id <> ?1", [id_of(4, 0)])
            .unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        assert_eq!(count(&store, AUDIT_COUNT), 1);
    }

    /// The prefix `records:` is for the commands of record changes: the writers of other
    /// commands refuse it, and migration 12 refuses a command of another origin, a revision, a
    /// replace of a command that is there, and a change of the id or the origin. A command of a
    /// record change at `received`, however old, stays in the audit.
    #[test]
    fn the_prefix_of_the_audit_is_for_record_changes() {
        let (_dir, store) = fresh();
        let id = tadoru_core::CommandId::new(id_of(1, 0)).unwrap();
        let origin = tadoru_core::ChangeOrigin::Api {
            user: "operator".into(),
        };
        let recorded = store.record(
            &id,
            &origin,
            crate::control::tests::tester(),
            "a change",
            UnixSeconds::new(1),
        );
        assert!(
            matches!(recorded, Err(StoreError::Refused { .. })),
            "{recorded:?}"
        );
        let recorded = store.record_without_revision(
            &id,
            &origin,
            crate::control::tests::tester(),
            "an update",
            &["a-test"],
            UnixSeconds::new(1),
        );
        assert!(
            matches!(recorded, Err(StoreError::Refused { .. })),
            "{recorded:?}"
        );
        let refused = |sql: &str| {
            let found = store.lock_for_tests().execute_batch(sql);
            assert!(
                matches!(&found, Err(rusqlite::Error::SqliteFailure(_, Some(message)))
                    if message.contains("records:")),
                "{sql}: {found:?}"
            );
        };
        let other = id_of(2, 0);
        refused(&format!(
            "INSERT INTO commands (id, origin, summary, state, received_at)
             VALUES ('{other}', 'dynamic-update', 'an update', 'received', 1)"
        ));
        refused(&format!(
            "INSERT INTO commands (id, revision, origin, summary, state, received_at)
             VALUES ('{other}', 9, 'api', 'a change', 'received', 1)"
        ));
        audit(&store, &other, 1, None);
        refused(&format!(
            "INSERT OR REPLACE INTO commands (id, origin, summary, state, received_at)
             VALUES ('{other}', 'api', 'again', 'failed', 1)"
        ));
        refused(&format!(
            "UPDATE commands SET id = 'fs-1' WHERE id = '{other}'"
        ));
        refused(&format!(
            "UPDATE commands SET origin = 'fs' WHERE id = '{other}'"
        ));
        // A command of a record change that waits at received.
        let waiting = id_of(3, 0);
        store
            .lock_for_tests()
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES (?1, 'api', 'zone records', 'received', 1)",
                [&waiting],
            )
            .unwrap();
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &limits(1), &floors(&[]), 10)
                .unwrap(),
            1
        );
        assert_eq!(ids(&store), std::slice::from_ref(&waiting));
        // A command of another origin with the prefix, as a ledger from before migration 12 can
        // hold one, stays too, finished and old.
        super::super::tests::without_the_prefix_rule(&store);
        let foreign = id_of(4, 0);
        store
            .lock_for_tests()
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES (?1, 'filesystem', 'a change', 'activated', 1)",
                [&foreign],
            )
            .unwrap();
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &limits(1), &floors(&[]), 10)
                .unwrap(),
            0
        );
        assert_eq!(ids(&store), [waiting, foreign]);
    }

    /// The count of the audit that migration 12 keeps is the count of its commands, through the
    /// start, the settlement, the prune of the window and the prune of the audit, and it starts
    /// from the commands of a ledger from before.
    #[test]
    fn the_count_of_the_audit_is_exact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(crate::state_file::STATE_FILE);
        {
            let connection = super::super::super::open(
                &path,
                super::super::super::Durability::Flush,
                &super::super::super::MIGRATIONS[..11],
            )
            .unwrap();
            for octet in [1, 2] {
                connection
                    .execute(
                        "INSERT INTO commands (id, origin, summary, state, received_at)
                         VALUES (?1, 'api', 'old', 'failed', 1)",
                        [id_of(octet, 0)],
                    )
                    .unwrap();
            }
        }
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        let exact = |store: &ControlStore| {
            let connection = store.lock_for_tests();
            let kept: i64 = connection
                .query_row(AUDIT_COUNT, [], |row| row.get(0))
                .unwrap();
            let counted: i64 = connection
                .query_row(
                    "SELECT count(*) FROM commands WHERE id GLOB 'records:*'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(kept, counted);
            kept
        };
        assert_eq!(exact(&store), 2);
        let request = RecordRequest {
            key: RecordKey::new([7; 16]),
            caller: "alice",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: Revision::new(4),
            zone: "a-test",
            user: "operator",
            by: crate::control::tests::tester(),
            summary: "zone records",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        };
        let started = store.start_record_change(
            &request,
            &limits(u64::MAX),
            &JournalBases::new(Revision::new(4)),
            UnixSeconds::new(1),
            |_| RecordStart::Unchanged {
                outcomes: RecordOutcomes::new(
                    vec![RecordOutcome {
                        list: RecordList::Add,
                        acted: false,
                    }],
                    dns_proto::Serial::new(1),
                )
                .unwrap(),
                version: super::super::kinds::RecordsVersion::new([5; 16]),
                body: super::super::kinds::AnswerBody::new(b"{}".to_vec()).unwrap(),
            },
        );
        assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
        assert_eq!(exact(&store), 3);
        // The prune of the window takes the unchanged row with its command.
        assert_eq!(
            store
                .prune_record_changes(UnixSeconds::new(NOW), 10)
                .unwrap(),
            1
        );
        assert_eq!(exact(&store), 2);
        assert_eq!(
            store
                .prune_record_audit(UnixSeconds::new(NOW), &limits(u64::MAX), &floors(&[]), 10)
                .unwrap(),
            2
        );
        assert_eq!(exact(&store), 0);
        let refused = store
            .lock_for_tests()
            .execute_batch("DELETE FROM record_audit; INSERT INTO record_audit VALUES (1, 0);");
        assert!(refused.is_err(), "{refused:?}");
    }

    /// Write `count` audit commands from the index `from` on, straight into the tables in one
    /// transaction, each that came at `received`, with its place from `sequence` on in the journal
    /// of `journal`.
    fn bulk(
        store: &ControlStore,
        from: u32,
        count: u32,
        received: i64,
        journal: u8,
        sequence: i64,
    ) {
        let connection = store.lock_for_tests();
        connection
            .execute_batch("PRAGMA synchronous = OFF; BEGIN;")
            .unwrap();
        for index in from..from + count {
            let id = format!("records:{}:{index:032x}", "0e".repeat(16));
            connection
                .execute(
                    "INSERT INTO commands (id, origin, summary, state, problem, received_at)
                     VALUES (?1, 'api', 'zone records', 'failed', 'a test', ?2)",
                    rusqlite::params![id, received],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
                    rusqlite::params![id, [journal; 16].as_slice(), sequence + i64::from(index)],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT;").unwrap();
    }

    /// The steps of the virtual machine that `run` takes on the connection of `store`.
    fn steps_of(store: &ControlStore, run: impl FnOnce(&rusqlite::Connection)) -> u64 {
        use std::sync::atomic::AtomicU64;
        static STEPS: AtomicU64 = AtomicU64::new(0);
        STEPS.store(0, Ordering::SeqCst);
        let mut connection = store.lock_for_tests();
        connection
            .progress_handler(
                100,
                Some(|| {
                    STEPS.fetch_add(100, Ordering::SeqCst);
                    false
                }),
            )
            .unwrap();
        run(&connection);
        connection
            .progress_handler(0, None::<fn() -> bool>)
            .unwrap();
        STEPS.load(Ordering::SeqCst)
    }

    /// The commands and places that a walk keeps do not make it long: with 1,500 or 3,000 pinned
    /// commands ahead of one that can go, or one command with 1,500 or 3,000 places, the walk takes
    /// about as many steps, and the command behind them waits. With ten pinned commands ahead it
    /// goes.
    #[test]
    fn the_commands_that_a_walk_keeps_do_not_make_it_long() {
        let walk = |store: &ControlStore| {
            steps_of(store, |connection| {
                super::walk_audit(
                    connection,
                    &limits(u64::MAX),
                    &floors(&[(1, 50)]),
                    (1, NOW),
                    0,
                    10,
                )
                .unwrap();
            })
        };
        let measured = |pinned: u32| {
            let (_dir, store) = fresh();
            bulk(&store, 0, pinned, 1, 1, 100);
            bulk(&store, pinned, 1, 2, 2, 0);
            let steps = walk(&store);
            let pruned = store
                .prune_record_audit(
                    UnixSeconds::new(NOW),
                    &limits(u64::MAX),
                    &floors(&[(1, 50)]),
                    10,
                )
                .unwrap();
            (steps, pruned)
        };
        assert_eq!(measured(10).1, 1, "a command behind ten pinned ones goes");
        let (many, pruned) = measured(1_500);
        let (more, _) = measured(3_000);
        assert!(more <= many + 1_000, "{many} {more}");
        assert_eq!(pruned, 0);
        // One command with many places, all before the base but the last.
        let places = |count: u32| {
            let (_dir, store) = fresh();
            bulk(&store, 0, 1, 1, 1, 0);
            {
                let connection = store.lock_for_tests();
                connection.execute_batch("BEGIN").unwrap();
                let id = format!("records:{}:{:032x}", "0e".repeat(16), 0);
                for sequence in 1..i64::from(count) {
                    connection
                        .execute(
                            "INSERT INTO journal_places VALUES (?1, ?2, ?3)",
                            rusqlite::params![id, [3u8; 16].as_slice(), sequence],
                        )
                        .unwrap();
                }
                connection.execute_batch("COMMIT").unwrap();
            }
            walk(&store)
        };
        let (many, more) = (places(1_500), places(3_000));
        assert!(more <= many + 1_000, "{many} {more}");
    }
}
