//! The history of a journal that the ledger holds with no row of `journals` that names its zone.
//! A stub zone takes no change while any trace of a journal of a primary stands under
//! its id, and this is the trace that the row of `journals` does not show.
//!
//! Supported writes leave such history. A restore can keep a journal and put back an older ledger,
//! and a statement of its freeze state then writes `journal_highest` for that journal with no row
//! of `journals`, as an update appended to it writes its place. A row of `journals` from before
//! migration 5 names no zone at all. So each such journal is tied to a zone where another row says
//! which: a statement that binds it, a place whose command names its zones, or the link of the
//! journal that replaced it. The header of a journal file can tie it too, which the caller reads,
//! because the files are not this store's.

use rusqlite::{OptionalExtension, params};

use super::{ControlStore, Length};
use crate::error::StoreError;

/// The last places of an unmatched journal whose commands can tie it to a zone.
pub const PLACES_READ: i64 = 64;

/// One journal whose history the ledger holds with no row of `journals` that names a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmatchedJournal {
    pub journal: [u8; 16],
    /// A row of `journals` from before migration 5, which names no zone. Without it, rows of
    /// `journal_highest`, `journal_first_revision` or `journal_places` name the journal, and
    /// `journals` holds no row of it.
    pub legacy: bool,
    /// Whether a row ties it to the zone that was asked about.
    pub this_zone: bool,
    /// Whether a row ties it to any zone, that one included.
    pub tied: bool,
}

impl ControlStore {
    /// Each journal whose history the ledger holds with no row of `journals` that names its zone,
    /// in the order of its id, and whether a row ties it to zone `zone` or to any zone: a statement
    /// of a freeze state that binds it, a place of it whose command has zones, or the link of the
    /// journal that replaced it, whose row names a zone. The rows of a journal in
    /// `journal_places` are read through their key, one journal at a time, so a ledger with many
    /// places costs a look per journal, and only the last [`PLACES_READ`] places of an unmatched
    /// journal are read for its tie, or every place where it holds more.
    pub fn unmatched_journals(&self, zone: &str) -> Result<Vec<UnmatchedJournal>, StoreError> {
        let failed = |error: rusqlite::Error| {
            StoreError::failed(
                "reading the history of journals that the ledger holds",
                &error,
            )
        };
        let connection = self.lock();
        let mut found: std::collections::BTreeMap<[u8; 16], bool> = Default::default();
        let mut add = |journal: Vec<u8>, legacy: bool| -> Result<(), StoreError> {
            let journal: [u8; 16] = journal.as_slice().try_into().map_err(|_| {
                StoreError::refused(&"a journal id of the ledger that is not 16 octets")
            })?;
            *found.entry(journal).or_default() |= legacy;
            Ok(())
        };
        for query in [
            "SELECT journal FROM journal_highest h
             WHERE NOT EXISTS (SELECT 1 FROM journals j WHERE j.journal = h.journal)",
            "SELECT journal FROM journal_first_revision f
             WHERE NOT EXISTS (SELECT 1 FROM journals j WHERE j.journal = f.journal)",
        ] {
            let mut statement = connection.prepare(query).map_err(failed)?;
            let rows = statement
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(failed)?;
            for row in rows {
                add(row.map_err(failed)?, false)?;
            }
        }
        // The journals of the places, one at a time by the key, so a journal with many places is
        // one look, not a walk of each place.
        let mut after: Vec<u8> = Vec::new();
        let mut next = connection
            .prepare(
                "SELECT journal FROM journal_places WHERE journal > ?1 ORDER BY journal LIMIT 1",
            )
            .map_err(failed)?;
        let mut recorded = connection
            .prepare("SELECT EXISTS (SELECT 1 FROM journals WHERE journal = ?1)")
            .map_err(failed)?;
        while let Some(journal) = next
            .query_row(params![after], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(failed)?
        {
            let known: bool = recorded
                .query_row(params![journal], |row| row.get(0))
                .map_err(failed)?;
            if !known {
                add(journal.clone(), false)?;
            }
            after = journal;
        }
        let mut legacy = connection
            .prepare("SELECT journal FROM journals WHERE zone IS NULL")
            .map_err(failed)?;
        let rows = legacy
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(failed)?;
        for row in rows {
            add(row.map_err(failed)?, true)?;
        }

        let mut ties = connection
            .prepare(
                "SELECT zone FROM freeze_statements WHERE journal = ?1
                 UNION SELECT j.zone FROM journal_links l JOIN journals j ON j.journal = l.journal
                       WHERE l.replaces = ?1 AND j.zone IS NOT NULL",
            )
            .map_err(failed)?;
        // The zones of the commands of the last places of the journal, by the key, which is the
        // whole history of most journals. A journal with more places is read whole, because a place
        // past them can tie it to another zone. That look took 80 ms on a debug build over 100,000
        // places, and only a journal that took no write since builds began to record its row at the
        // first write needs it.
        let mut placed = connection
            .prepare(
                "SELECT DISTINCT z.zone
                 FROM (SELECT command FROM journal_places WHERE journal = ?1
                       ORDER BY sequence DESC LIMIT ?2) p
                 JOIN command_zones z ON z.command = p.command",
            )
            .map_err(failed)?;
        let mut more = connection
            .prepare(
                "SELECT COUNT(*) FROM (SELECT 1 FROM journal_places WHERE journal = ?1 LIMIT ?2)",
            )
            .map_err(failed)?;
        let mut whole = connection
            .prepare(
                "SELECT DISTINCT z.zone FROM journal_places p
                 JOIN command_zones z ON z.command = p.command
                 WHERE p.journal = ?1",
            )
            .map_err(failed)?;
        let mut unmatched = Vec::with_capacity(found.len());
        for (journal, legacy) in found {
            let zones = ties
                .query_map(params![journal.as_slice()], |row| row.get::<_, String>(0))
                .map_err(failed)?
                .collect::<rusqlite::Result<Vec<String>>>()
                .map_err(failed)?;
            let places: i64 = more
                .query_row(params![journal.as_slice(), PLACES_READ + 1], |row| {
                    row.get(0)
                })
                .map_err(failed)?;
            let mut zones = zones;
            let tied = match places <= PLACES_READ {
                true => placed
                    .query_map(params![journal.as_slice(), PLACES_READ], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(failed)?
                    .collect::<rusqlite::Result<Vec<String>>>(),
                false => whole
                    .query_map(params![journal.as_slice()], |row| row.get::<_, String>(0))
                    .map_err(failed)?
                    .collect::<rusqlite::Result<Vec<String>>>(),
            };
            zones.extend(tied.map_err(failed)?);
            unmatched.push(UnmatchedJournal {
                journal,
                legacy,
                this_zone: zones.iter().any(|tied| tied == zone),
                tied: !zones.is_empty(),
            });
        }
        Ok(unmatched)
    }

    /// Record the row of the journal `journal` of zone `zone`, with the base and the checksum of
    /// its header and `remake` where its header names a remake, in place, where the ledger holds no
    /// row of it, or a row from before migration 5 that names no zone. The writer of the zone calls
    /// it at its first write to such a journal, as a restore that keeps a journal and puts back an
    /// older ledger leaves one, so the history that the next writes leave is tied to the zone for
    /// good. A row that names a zone is left as it is. Whether it wrote.
    pub fn record_found_journal(
        &self,
        journal: [u8; 16],
        zone: &str,
        base: u64,
        base_checksum: [u8; 32],
        remake: bool,
    ) -> Result<bool, StoreError> {
        let base = i64::try_from(base)
            .map_err(|_| StoreError::refused(&"a base past the range of the ledger"))?;
        let written = self.queued(Length::Short, |transaction| {
            transaction
                .execute(
                    "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                     VALUES (?1, ?2, ?3, ?4, ?5, 1)
                     ON CONFLICT (journal) DO UPDATE SET zone = excluded.zone
                       WHERE journals.zone IS NULL",
                    params![
                        journal.as_slice(),
                        zone,
                        base,
                        base_checksum.as_slice(),
                        i64::from(remake)
                    ],
                )
                .map_err(|error| {
                    StoreError::failed("recording a journal that a write found", &error)
                })
        })?;
        Ok(written > 0)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tadoru_core::{Revision, UnixSeconds};

    use super::*;

    const ZONE: &str = "example-test";

    fn ledger() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        (dir, store)
    }

    fn id(octet: u8) -> [u8; 16] {
        [octet; 16]
    }

    fn hex(journal: [u8; 16]) -> String {
        journal.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    /// Run `sql` with the foreign keys off, as a hand with a tool of SQLite does.
    fn run(store: &ControlStore, sql: &str) {
        store
            .lock_for_tests()
            .execute_batch(&format!(
                "PRAGMA foreign_keys = OFF; {sql}; PRAGMA foreign_keys = ON;"
            ))
            .unwrap();
    }

    /// A command of a record change named `command`, with the zones `zones`.
    fn command(store: &ControlStore, command: &str, zones: &[&str]) {
        run(
            store,
            &format!(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                 VALUES ('{command}', NULL, 'dynamic-update', 's', 'activated', 1)"
            ),
        );
        for zone in zones {
            run(
                store,
                &format!("INSERT INTO command_zones VALUES ('{command}', '{zone}')"),
            );
        }
    }

    fn place(store: &ControlStore, command: &str, journal: [u8; 16], sequence: u8) {
        run(
            store,
            &format!(
                "INSERT INTO journal_places VALUES ('{command}', x'{}', {sequence});
                 INSERT INTO journal_highest VALUES (x'{}', {sequence})
                   ON CONFLICT (journal) DO UPDATE SET sequence = excluded.sequence",
                hex(journal),
                hex(journal)
            ),
        );
    }

    fn one(store: &ControlStore) -> Vec<UnmatchedJournal> {
        store.unmatched_journals(ZONE).unwrap()
    }

    /// A healthy ledger holds no unmatched history: a journal recorded with its rows, a cut that
    /// replaces it, a remake, updates placed in them, a link whose `replaces` names a journal that
    /// the ledger never recorded, and a ledger whose prune dropped the commands and their places.
    /// Break: count a `replaces` with no row as history.
    #[test]
    fn a_healthy_ledger_holds_no_unmatched_history() {
        let (_dir, store) = ledger();
        store
            .record_journal(id(1), ZONE, 0, [0; 32], Revision::new(1))
            .unwrap();
        command(&store, "u1", &[ZONE]);
        place(&store, "u1", id(1), 1);
        store
            .record_replacement(
                id(2),
                ZONE,
                0,
                [0; 32],
                Revision::new(1),
                super::super::Replacement::Cut { from: id(1), at: 1 },
                super::super::FreezeRead::Read,
            )
            .unwrap();
        store
            .record_replacement(
                id(3),
                ZONE,
                0,
                [0; 32],
                Revision::new(1),
                super::super::Replacement::Remake { from: Some(id(9)) },
                super::super::FreezeRead::Unread,
            )
            .unwrap();
        // A refused record change of a stub names the zone and places nothing.
        command(&store, "refused", &[ZONE]);
        assert_eq!(one(&store), Vec::new());
        // The prune drops the command and its places; the highest stays, with its journal row.
        run(&store, "DELETE FROM commands WHERE id = 'u1'");
        assert_eq!(one(&store), Vec::new());
    }

    /// Each source of unmatched history alone: a highest sequence, a first revision and a place,
    /// each of a journal that `journals` does not hold, and a row of `journals` with no zone. None
    /// is tied to a zone. Breaks: leave each source out of the query.
    #[test]
    fn each_source_of_unmatched_history_reads() {
        let sources = [
            format!("INSERT INTO journal_highest VALUES (x'{}', 3)", hex(id(4))),
            format!(
                "INSERT INTO journal_first_revision VALUES (x'{}', 1)",
                hex(id(4))
            ),
            format!(
                "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                   VALUES ('p', NULL, 'dynamic-update', 's', 'activated', 1);
                 INSERT INTO journal_places VALUES ('p', x'{}', 2)",
                hex(id(4))
            ),
            format!(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                   VALUES (x'{}', NULL, 0, zeroblob(32), 0, 1)",
                hex(id(4))
            ),
        ];
        for (at, source) in sources.iter().enumerate() {
            let (_dir, store) = ledger();
            store
                .record_journal(id(1), ZONE, 0, [0; 32], Revision::new(1))
                .unwrap();
            run(&store, source);
            assert_eq!(
                one(&store),
                vec![UnmatchedJournal {
                    journal: id(4),
                    legacy: at == 3,
                    this_zone: false,
                    tied: false,
                }],
                "{source}"
            );
        }
    }

    /// The ties of unmatched history to a zone: a statement of a freeze state that binds the
    /// journal, as a statement over a journal that a restore kept with an older ledger writes; a
    /// place whose command names the zone; the link of the journal that replaced it. Each ties it to
    /// this zone, and the same rows of another zone tie it there alone. A place whose command names
    /// no zone ties nothing. Breaks: drop each tie; tie to any zone as this one.
    #[test]
    fn unmatched_history_is_tied_to_its_zone() {
        for zone in [ZONE, "other-test"] {
            let here = zone == ZONE;
            // A statement that binds the journal writes the highest and no journal row.
            let (_dir, store) = ledger();
            store
                .activate_freeze_statement(&super::super::FreezeStating {
                    command: &tadoru_core::CommandId::new("stated").unwrap(),
                    zone,
                    journal: Some(id(5)),
                    sequence: 4,
                    on: super::super::StatedOn::Read,
                    stated: super::super::Stated::NotFrozen,
                    actor: "uid:1000",
                    by: crate::control::tests::tester(),
                    now: UnixSeconds::new(10),
                })
                .unwrap();
            let found = one(&store);
            assert_eq!(found.len(), 1, "{zone}: {found:?}");
            assert_eq!((found[0].this_zone, found[0].tied), (here, true), "{zone}");

            // A place of a command that names the zone.
            let (_dir, store) = ledger();
            command(&store, "u", &[zone]);
            place(&store, "u", id(6), 1);
            let found = one(&store);
            assert_eq!(found.len(), 1, "{zone}: {found:?}");
            assert_eq!((found[0].this_zone, found[0].tied), (here, true), "{zone}");

            // The link of a cut of the journal, whose row names the zone.
            let (_dir, store) = ledger();
            run(
                &store,
                &format!("INSERT INTO journal_highest VALUES (x'{}', 2)", hex(id(7))),
            );
            store
                .record_replacement(
                    id(8),
                    zone,
                    0,
                    [0; 32],
                    Revision::new(1),
                    super::super::Replacement::Cut { from: id(7), at: 2 },
                    super::super::FreezeRead::Unread,
                )
                .unwrap();
            let found = one(&store);
            assert_eq!(found.len(), 1, "{zone}: {found:?}");
            assert_eq!((found[0].this_zone, found[0].tied), (here, true), "{zone}");
        }
        let (_dir, store) = ledger();
        command(&store, "none", &[]);
        place(&store, "none", id(6), 1);
        assert_eq!(
            one(&store),
            vec![UnmatchedJournal {
                journal: id(6),
                legacy: false,
                this_zone: false,
                tied: false,
            }]
        );
    }

    /// The bound of the places that the first look reads: a journal with one place of a command of
    /// this zone and then 64 places of a command of another zone is read whole, so it is tied to
    /// both zones, and the same holds where its row names no zone. With 64 places in all the first
    /// look reads it whole. Break: the first look alone, which reads the 64 places of the other
    /// zone as the whole history.
    #[test]
    fn a_journal_with_more_places_than_the_first_look_is_read_whole() {
        for (legacy, count) in [(false, 65u8), (true, 65), (false, 64)] {
            let (_dir, store) = ledger();
            command(&store, "here", &[ZONE]);
            command(&store, "there", &["other-test"]);
            if legacy {
                run(
                    &store,
                    &format!(
                        "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                         VALUES (x'{}', NULL, 0, zeroblob(32), 0, 1)",
                        hex(id(9))
                    ),
                );
            }
            place(&store, "here", id(9), 1);
            for sequence in 2..=count {
                place(&store, "there", id(9), sequence);
            }
            let found = one(&store);
            assert_eq!(found.len(), 1, "{legacy} {count}: {found:?}");
            assert_eq!(found[0].legacy, legacy);
            assert!(found[0].this_zone, "{legacy} {count}");
            assert!(found[0].tied, "{legacy} {count}");
        }
    }

    /// The first write to a journal with no row records its row with the zone, and a row from
    /// before migration 5 takes the zone; a row that names a zone is left. The journal is then no
    /// unmatched history. Break: an insert that ignores the row with no zone.
    #[test]
    fn the_first_write_records_the_row_of_a_journal_with_none() {
        let (_dir, store) = ledger();
        run(
            &store,
            &format!("INSERT INTO journal_highest VALUES (x'{}', 3)", hex(id(4))),
        );
        assert_eq!(one(&store).len(), 1);
        assert!(
            store
                .record_found_journal(id(4), ZONE, 0, [0; 32], false)
                .unwrap()
        );
        assert_eq!(one(&store), Vec::new());
        assert_eq!(
            store.journal(id(4)).unwrap().unwrap().zone.as_deref(),
            Some(ZONE)
        );

        run(
            &store,
            &format!(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (x'{}', NULL, 0, zeroblob(32), 0, 1)",
                hex(id(5))
            ),
        );
        assert!(
            store
                .record_found_journal(id(5), ZONE, 0, [0; 32], false)
                .unwrap()
        );
        assert_eq!(
            store.journal(id(5)).unwrap().unwrap().zone.as_deref(),
            Some(ZONE)
        );
        assert!(
            !store
                .record_found_journal(id(5), "other-test", 0, [0; 32], false)
                .unwrap()
        );
        assert_eq!(
            store.journal(id(5)).unwrap().unwrap().zone.as_deref(),
            Some(ZONE)
        );
        assert_eq!(one(&store), Vec::new());
    }

    /// A ledger whose table cannot be read answers with an error, not with no history. Break: an
    /// error read as an empty list.
    #[test]
    fn a_ledger_that_does_not_read_is_an_error() {
        let (_dir, store) = ledger();
        run(&store, "DROP TABLE journal_first_revision");
        assert!(store.unmatched_journals(ZONE).is_err());
    }

    /// The cost of the look on a ledger of 100,000 places in 50 journals, all recorded, and of one
    /// journal with 100,000 places of commands with no zone, which the look reads to the end. Run
    /// by hand, with `--ignored --nocapture`.
    #[test]
    #[ignore = "a measure, run by hand"]
    fn measure_the_look_on_a_large_ledger() {
        let (_dir, store) = ledger();
        {
            let mut connection = store.lock();
            let transaction = connection.transaction().unwrap();
            transaction
                .execute_batch(
                    "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                     VALUES ('bulk', NULL, 'dynamic-update', 's', 'activated', 1);
                     INSERT INTO command_zones VALUES ('bulk', 'busy-test');",
                )
                .unwrap();
            for journal in 0..50u8 {
                let mut octets = [0x40; 16];
                octets[0] = journal;
                insert_journal_for_measure(&transaction, octets);
                for sequence in 0..2_000i64 {
                    transaction
                        .execute(
                            "INSERT INTO journal_places VALUES ('bulk', ?1, ?2)",
                            params![octets.as_slice(), sequence],
                        )
                        .unwrap();
                }
            }
            transaction.commit().unwrap();
        }
        let started = std::time::Instant::now();
        let rounds = 20;
        for _ in 0..rounds {
            assert!(store.unmatched_journals(ZONE).unwrap().is_empty());
        }
        println!(
            "healthy, 100,000 places in 50 journals: {:?} a look",
            started.elapsed() / rounds
        );
        {
            let mut connection = store.lock();
            let transaction = connection.transaction().unwrap();
            transaction
                .execute_batch(
                    "INSERT INTO commands (id, revision, origin, summary, state, received_at)
                     VALUES ('lost', NULL, 'dynamic-update', 's', 'activated', 1);",
                )
                .unwrap();
            for sequence in 0..100_000i64 {
                transaction
                    .execute(
                        "INSERT INTO journal_places VALUES ('lost', ?1, ?2)",
                        params![[0xee_u8; 16].as_slice(), sequence],
                    )
                    .unwrap();
            }
            transaction.commit().unwrap();
        }
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            assert_eq!(store.unmatched_journals(ZONE).unwrap().len(), 1);
        }
        println!(
            "one untied journal of 100,000 places beside them: {:?} a look",
            started.elapsed() / rounds
        );
    }

    fn insert_journal_for_measure(transaction: &rusqlite::Transaction<'_>, journal: [u8; 16]) {
        transaction
            .execute(
                "INSERT INTO journals (journal, zone, base, base_checksum, remake, in_place)
                 VALUES (?1, 'busy-test', 0, zeroblob(32), 0, 1)",
                params![journal.as_slice()],
            )
            .unwrap();
    }
}
