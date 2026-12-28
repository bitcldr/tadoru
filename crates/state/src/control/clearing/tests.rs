//! What goes after the days of the audit, what stays, and the clock that says when.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use rusqlite::params;
use tadoru_core::{Acting, ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};

use super::{ACTS_OF_A_KIND, AuditClock, CLEAR_BATCH, Cleaned, REASON_GONE, STEADY_SECONDS};
use crate::control::{Again, ControlStore, NewOverride, OverrideEnd, OverrideRow, OverrideWay};

const DAY: i64 = 86_400;
const NOW: i64 = 2_000 * DAY;
const DAYS: u32 = 365;
/// The time at which an entry is still not too old, by one second less than nothing.
const LIMIT: i64 = NOW - 365 * DAY;

fn store() -> (tempfile::TempDir, ControlStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::control(dir.path()).unwrap();
    (dir, store)
}

fn id(name: &str) -> CommandId {
    CommandId::new(name).unwrap()
}

fn alice() -> Acting {
    Acting::session(
        "a-secret",
        "alice-secret",
        "s-secret",
        Some("2001:db8::7".parse().unwrap()),
    )
}

fn web() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: "alice-secret".to_string(),
    }
}

/// A change `name` of `origin` that ended in `state` at `at`, with its values.
fn change(store: &ControlStore, name: &str, origin: &ChangeOrigin, state: CommandState, at: i64) {
    let (id, at) = (id(name), UnixSeconds::new(at));
    store
        .record(&id, origin, &alice(), "a summary-secret", at)
        .unwrap();
    store.set_values(&id, "a value-secret").unwrap();
    store.set_changes(&id, "the names of files").unwrap();
    store.stage(&id, b"a generation").unwrap();
    // One that runs can have a reason too: the zones that it left out.
    let problem = (state != CommandState::Staged).then_some("a reason-secret");
    if state != CommandState::Staged {
        store.set_state(&id, state, problem, at).unwrap();
    }
}

/// A clock that waited its day already.
fn steady(store: &ControlStore) -> AuditClock {
    store
        .lock_for_tests()
        .execute(
            "INSERT INTO audit_clock (one, seen_at, waited) VALUES (1, ?1, ?2)",
            params![NOW, STEADY_SECONDS],
        )
        .unwrap();
    AuditClock::default()
}

fn clean(store: &ControlStore, clock: &mut AuditClock, kept: &[u64]) -> Cleaned {
    let kept: Vec<Revision> = kept.iter().copied().map(Revision::new).collect();
    let at = (UnixSeconds::new(NOW), Instant::now());
    store.clean_audit(clock, at, DAYS, &kept).unwrap()
}

/// Every text of the row of `name` and of what belongs to it.
fn texts(store: &ControlStore, name: &str) -> String {
    store
        .lock_for_tests()
        .query_row(
            "SELECT concat_ws('|', id, origin, actor, summary, state, problem, generation, changes,
                              actor_id, actor_name, how, credential, client,
                              (SELECT content FROM command_values WHERE command = id),
                              (SELECT actor FROM freeze_statements WHERE command = id))
             FROM commands WHERE id = ?1",
            params![name],
            |row| row.get(0),
        )
        .unwrap()
}

fn acts(store: &ControlStore, action: &str) -> i64 {
    store
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM acts WHERE action = ?1",
            params![action],
            |row| row.get(0),
        )
        .unwrap()
}

/// `count` acts of `action` at `at`, done or started.
fn add_acts(store: &ControlStore, action: &str, outcome: &str, at: i64, count: usize) {
    store
        .lock_for_tests()
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?4)
             INSERT INTO acts (at, action, outcome, finished_at, actor, actor_name, how)
             SELECT ?1, ?2, ?3, CASE WHEN ?3 = 'started' THEN NULL ELSE ?1 END, 'a', 'alice', 'session'
             FROM n",
            params![at, action, outcome, i64::try_from(count).unwrap()],
        )
        .unwrap();
}

/// An old change loses each word of the person and its values, and keeps its number, its state and its
/// record, for each origin of a person and each end. Break: leave one column out of the update.
#[test]
fn an_old_change_loses_the_person_and_keeps_its_record() {
    for (origin, state) in [
        (web(), CommandState::Activated),
        (web(), CommandState::Failed),
        (ChangeOrigin::Filesystem, CommandState::Activated),
        (ChangeOrigin::Filesystem, CommandState::Failed),
    ] {
        let (_dir, store) = store();
        change(&store, "web:1", &origin, state, LIMIT - 1);
        assert!(texts(&store, "web:1").contains("secret"));
        let before = store.get(&id("web:1")).unwrap().unwrap();
        let mut clock = steady(&store);
        assert_eq!(clean(&store, &mut clock, &[]).cleared, 1);

        let left = texts(&store, "web:1");
        assert!(!left.contains("secret") && !left.contains("2001"), "{left}");
        let after = store.get(&id("web:1")).unwrap().unwrap();
        assert_eq!(after.generation, before.generation);
        assert_eq!(after.changes, before.changes);
        assert_eq!(
            (
                after.revision,
                after.state,
                after.received_at,
                after.finished_at
            ),
            (
                before.revision,
                state,
                before.received_at,
                before.finished_at
            )
        );
        let failed = state == CommandState::Failed;
        assert_eq!(after.problem.as_deref(), failed.then_some(REASON_GONE));
        // It goes once.
        assert_eq!(clean(&store, &mut clock, &[]).cleared, 0);
    }
}

/// No list and no read of the audit gives a cleared change, and the reads that the server needs do.
/// Break: leave the condition out of one query.
#[test]
fn a_cleared_change_is_gone_for_a_person_and_there_for_the_server() {
    let (_dir, store) = store();
    change(&store, "web:1", &web(), CommandState::Failed, LIMIT - 1);
    change(&store, "web:2", &web(), CommandState::Activated, LIMIT - 1);
    change(&store, "web:3", &web(), CommandState::Activated, NOW);
    assert!(store.last_failure().unwrap().is_some());
    let mut clock = steady(&store);
    assert_eq!(clean(&store, &mut clock, &[]).cleared, 2);

    let one = Revision::new(1);
    for revisions in [false, true] {
        // The page is full of what stays, so a page of one row finds the third.
        let page = store.commands_page(None, 1, revisions).unwrap();
        assert_eq!(page.len(), 1);
        let below = store.commands_page(Some(page[0].place), 10, revisions);
        assert!(below.unwrap().is_empty());
    }
    assert!(store.command_row(&id("web:1")).unwrap().is_none());
    assert!(store.command_row_of(one).unwrap().is_none());
    assert!(store.changes_of(&id("web:2")).unwrap().is_none());
    assert!(store.values_of(&id("web:2")).unwrap().is_none());
    assert!(store.last_failure().unwrap().is_none());
    assert_eq!(store.history(None, 10).unwrap().len(), 1);
    assert!(
        store
            .history(Some(Revision::new(3)), 10)
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.audit(UnixSeconds::new(0), 10).unwrap().len(), 1);

    assert_eq!(store.revisions(None, 10).unwrap().len(), 3);
    assert!(store.by_revision(one).unwrap().is_some());
    let again = store.newest_attempt(&id("web:1")).unwrap().unwrap();
    assert_eq!(again.problem.as_deref(), Some(REASON_GONE));
    let again = store.answer_of(&id("web:2"), Again::Always).unwrap();
    assert_eq!(again.unwrap().state, CommandState::Activated);
    // A refused change with no key is judged again, and the number goes on.
    assert!(
        store
            .answer_of(&id("web:1"), Again::Always)
            .unwrap()
            .is_none()
    );
    assert_eq!(store.next_revision().unwrap(), Revision::new(4));
}

/// The age counts from the end of a change, to the second. A kept revision and one that did not end keep
/// their words. Break: count from the start, or take the second itself too.
#[test]
fn what_is_young_or_kept_or_not_ended_keeps_its_words() {
    let (_dir, store) = store();
    change(&store, "web:1", &web(), CommandState::Activated, LIMIT - 1);
    change(&store, "web:2", &web(), CommandState::Activated, LIMIT);
    change(&store, "web:3", &web(), CommandState::Staged, LIMIT - 1);
    change(&store, "web:4", &web(), CommandState::Activated, LIMIT - 1);
    // A recovery ended it long after it came.
    change(&store, "web:5", &web(), CommandState::Staged, LIMIT - 1);
    let late = UnixSeconds::new(NOW - 1);
    store
        .set_state(&id("web:5"), CommandState::Activated, None, late)
        .unwrap();
    let mut clock = steady(&store);
    assert_eq!(clean(&store, &mut clock, &[1]).cleared, 1);
    for (name, stays) in [
        ("web:1", true),
        ("web:2", true),
        ("web:3", true),
        ("web:4", false),
        ("web:5", true),
    ] {
        assert_eq!(texts(&store, name).contains("secret"), stays, "{name}");
    }
    // Once its generation is gone, it goes too.
    assert_eq!(clean(&store, &mut clock, &[]).cleared, 1);
}

/// A row that the server made keeps what it reads again: the zone, the summary and the reason of a
/// catalog. A person's act with no revision keeps its summary, which a repeat reads, and loses the
/// person. An update of a zone and a change of records are not touched. Break: clear each origin alike.
#[test]
fn the_words_that_the_server_reads_again_stay() {
    let (_dir, store) = store();
    let catalog = ChangeOrigin::Catalog {
        zone: "a-zone".to_string(),
    };
    change(
        &store,
        "catalog:1",
        &catalog,
        CommandState::Failed,
        LIMIT - 1,
    );
    let old = UnixSeconds::new(LIMIT - 1);
    for (name, origin) in [
        ("freeze:1", web()),
        ("freeze:2", web()),
        (
            "update:1",
            ChangeOrigin::DynamicUpdate {
                zone: "a-zone".to_string(),
            },
        ),
    ] {
        store
            .record_without_revision(
                &id(name),
                &origin,
                &alice(),
                "at serial 7",
                &["a-zone"],
                old,
            )
            .unwrap();
        let (state, problem) = match name {
            "freeze:2" => (CommandState::Failed, Some("a path-secret")),
            _ => (CommandState::Activated, None),
        };
        store.set_state(&id(name), state, problem, old).unwrap();
    }
    store
        .lock_for_tests()
        .execute(
            "INSERT INTO freeze_statements (command, zone, sequence, bound, statement, actor, at)
             VALUES ('freeze:2', 'a-zone', 0, 'gone', 'not-frozen', 'alice-secret', ?1)",
            params![LIMIT - 1],
        )
        .unwrap();
    let mut clock = steady(&store);
    assert_eq!(clean(&store, &mut clock, &[]).cleared, 3);
    let row = store.get(&id("catalog:1")).unwrap().unwrap();
    assert_eq!(row.origin, catalog);
    assert_eq!(row.problem.as_deref(), Some("a reason-secret"));
    let row = store.get(&id("freeze:1")).unwrap().unwrap();
    assert_eq!(row.summary, "at serial 7");
    let row = store.get(&id("freeze:2")).unwrap().unwrap();
    assert_eq!(row.problem.as_deref(), Some(REASON_GONE));
    for name in ["catalog:1", "freeze:1", "freeze:2"] {
        assert!(!texts(&store, name).contains("alice"), "{name}");
        assert!(!texts(&store, name).contains("2001"), "{name}");
    }
    assert!(texts(&store, "update:1").contains("alice"));
}

/// A batch has a bound and says that more waits, also behind kept revisions. Break: stop at the kept
/// ones, or say that nothing waits.
#[test]
fn a_batch_is_bounded_and_the_next_goes_on() {
    let (_dir, store) = store();
    let all = CLEAR_BATCH + 5;
    for at in 1..=all {
        let name = format!("web:{at}");
        change(&store, &name, &web(), CommandState::Activated, LIMIT - 1);
    }
    let mut clock = steady(&store);
    let first = clean(&store, &mut clock, &[1, 2, 3]);
    assert_eq!((first.cleared, first.more), (CLEAR_BATCH, true));
    let second = clean(&store, &mut clock, &[1, 2, 3]);
    assert_eq!((second.cleared, second.more), (2, false));
}

/// SQLite reads the index for the candidates and sorts nothing, so an empty look costs one seek in a
/// ledger of any size. Break: order by the time that a change came.
#[test]
fn the_look_for_old_changes_reads_its_index() {
    let (_dir, store) = store();
    let connection = store.lock_for_tests();
    let mut plan = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {}", super::CANDIDATES))
        .unwrap();
    let steps: Vec<String> = plan
        .query_map(params![1, 1], |row| row.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(
        steps[0].starts_with("SEARCH commands USING INDEX commands_words (<expr><?)"),
        "{steps:?}"
    );
}

/// A flood of one kind takes no row of another, the newest stay, and an act that runs keeps its row.
/// Break: count all kinds together, or take the newest.
#[test]
fn a_flood_of_one_act_takes_no_other() {
    let (_dir, store) = store();
    add_acts(&store, "cache-flush", "started", NOW, 1);
    add_acts(&store, "list-refresh", "done", NOW, 3);
    add_acts(&store, "cache-flush", "done", NOW, 30_000);
    let mut clock = steady(&store);
    let mut rounds = 0;
    while clean(&store, &mut clock, &[]).more {
        rounds += 1;
        assert!(rounds < 20, "it never ends");
    }
    assert_eq!(acts(&store, "list-refresh"), 3);
    // The running one is over the bound, and it stays.
    let bound = i64::try_from(ACTS_OF_A_KIND).unwrap();
    assert_eq!(acts(&store, "cache-flush"), bound + 1);
    let (first, started): (i64, i64) = store
        .lock_for_tests()
        .query_row(
            "SELECT min(seq), sum(outcome = 'started') FROM acts WHERE action = 'cache-flush'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((first, started), (1, 1));
}

/// Old acts go, with a row that says so in the same write. A look that finds nothing writes none, and
/// neither does the end of such a row. Break: write a row for each look.
#[test]
fn a_clean_up_says_what_it_took_once() {
    let (_dir, store) = store();
    add_acts(&store, "cache-flush", "done", LIMIT - 1, 2);
    add_acts(&store, "cache-flush", "started", LIMIT - 1, 1);
    add_acts(&store, "cache-flush", "done", LIMIT, 1);
    let mut clock = steady(&store);
    assert_eq!(clean(&store, &mut clock, &[]).acts, 3);
    assert_eq!(acts(&store, "cache-flush"), 1);
    let said = store.acts(1).unwrap().remove(0);
    assert_eq!(
        (said.action.as_str(), said.actor.as_str()),
        ("audit-pruned", Acting::server().id())
    );
    assert!(
        said.detail
            .unwrap()
            .contains("365 days: 0 changes lost their words and 3 acts went")
    );
    assert_eq!(clean(&store, &mut clock, &[]).acts, 0);
    assert_eq!(acts(&store, "audit-pruned"), 1);

    store
        .lock_for_tests()
        .execute("UPDATE acts SET at = ?1", params![LIMIT - 1])
        .unwrap();
    store
        .lock_for_tests()
        .execute("DELETE FROM acts WHERE action = 'cache-flush'", [])
        .unwrap();
    assert_eq!(clean(&store, &mut clock, &[]).acts, 1);
    assert_eq!(acts(&store, "audit-pruned"), 0);
}

/// The rows of the clean-ups have the bound of a kind too, and a batch that takes only those says nothing,
/// so they come to rest. Break: count only the old ones as such rows.
#[test]
fn the_rows_of_the_clean_ups_come_to_rest_at_their_bound() {
    let (_dir, store) = store();
    add_acts(&store, "audit-pruned", "done", NOW, ACTS_OF_A_KIND + 1);
    let mut clock = steady(&store);
    assert_eq!(clean(&store, &mut clock, &[]).acts, 1);
    assert_eq!(clean(&store, &mut clock, &[]).acts, 0);
    assert_eq!(
        acts(&store, "audit-pruned"),
        i64::try_from(ACTS_OF_A_KIND).unwrap()
    );
}

/// The whole write goes back where one part of it fails. Break: write the row after the commit.
#[test]
fn a_clean_up_with_no_row_of_its_own_takes_nothing() {
    let (_dir, store) = store();
    change(&store, "web:1", &web(), CommandState::Activated, LIMIT - 1);
    store
        .lock_for_tests()
        .execute_batch(
            "CREATE TEMP TRIGGER no_row BEFORE INSERT ON acts
             BEGIN SELECT RAISE(ABORT, 'no row'); END;",
        )
        .unwrap();
    let mut clock = steady(&store);
    let at = (UnixSeconds::new(NOW), Instant::now());
    assert!(store.clean_audit(&mut clock, at, DAYS, &[]).is_err());
    assert!(texts(&store, "web:1").contains("value-secret"));
}

/// Nothing goes before the server ran a day with a steady clock: over restarts, after a jump forward and
/// back, and after a long time off. Each step is the wall time, the seconds that the process ran, whether
/// it is a new process, and whether something can go then. Break: trust the wall clock alone.
#[test]
fn nothing_goes_before_a_day_of_a_steady_clock() {
    let (_dir, store) = store();
    let start = Instant::now();
    let mut clock = AuditClock::default();
    let hour = 3_600;
    let year = 365 * DAY;
    for (step, (wall, ran, new, goes)) in [
        // The first look after the upgrade.
        (NOW, 0, true, false),
        (NOW + DAY - 1, DAY - 1, false, false),
        (NOW + DAY, DAY, false, true),
        // A restart keeps the day.
        (NOW + DAY + 60, 0, true, true),
        // A year forward, and back a minute later.
        (NOW + year, 60, false, false),
        (NOW + DAY + 180, 120, false, false),
        (NOW + 2 * DAY + 179, DAY + 119, false, false),
        (NOW + 2 * DAY + 180, DAY + 120, false, true),
        // Two jumps of 23 hours are two jumps.
        (NOW + 2 * DAY + 180 + 23 * hour, DAY + 121, false, false),
        // A restart does not forget the jump.
        (NOW + 2 * DAY + 181 + 23 * hour, 0, true, false),
        (NOW + 3 * DAY + 180 + 23 * hour, DAY - 1, false, false),
        (NOW + 5 * DAY, 2 * DAY + 1, false, true),
        // Off for two days is a night or a weekend, and more is a jump. So is a start in the past.
        (NOW + 7 * DAY, 0, true, true),
        (NOW + 9 * DAY + 1, 0, true, false),
    ]
    .into_iter()
    .enumerate()
    {
        if new {
            clock = AuditClock::default();
        }
        let at = start + Duration::from_secs(u64::try_from(ran).unwrap());
        let done = store
            .clean_audit(&mut clock, (UnixSeconds::new(wall), at), DAYS, &[])
            .unwrap();
        assert_eq!(done.steady, goes, "step {step}");
    }
}

/// A look of another store writes the clock at a jump alone. The time between two batches of the ledger
/// counts all the same, and a restart after the jump begins the day again.
/// Breaks: write at each look. Do not write the jump.
#[test]
fn a_look_writes_the_clock_at_a_jump_alone() {
    let (_dir, store) = store();
    let start = Instant::now();
    let at = |wall, ran| (UnixSeconds::new(wall), start + Duration::from_secs(ran));
    let stored = || -> (i64, i64) {
        let read = "SELECT seen_at, waited FROM audit_clock";
        let connection = store.lock_for_tests();
        let row = connection.query_row(read, [], |row| Ok((row.get(0)?, row.get(1)?)));
        row.unwrap()
    };
    let mut clock = AuditClock::default();
    let batch =
        |clock: &mut AuditClock, at| store.clean_audit(clock, at, DAYS, &[]).unwrap().steady;
    assert!(!batch(&mut clock, at(NOW, 0)));
    for minute in 1..10 {
        let look = at(NOW + 60 * minute, 60 * minute.unsigned_abs());
        assert!(!store.is_steady(&mut clock, look).unwrap());
        assert_eq!(stored(), (NOW, 0), "minute {minute}");
    }
    assert!(!batch(&mut clock, at(NOW + 600, 600)));
    assert_eq!(stored(), (NOW + 600, 600));
    // The day ends with no batch between.
    let day = DAY.unsigned_abs();
    assert!(
        !store
            .is_steady(&mut clock, at(NOW + DAY - 1, day - 1))
            .unwrap()
    );
    assert!(store.is_steady(&mut clock, at(NOW + DAY, day)).unwrap());
    assert_eq!(stored(), (NOW + 600, 600));

    let ahead = NOW + 365 * DAY;
    assert!(!store.is_steady(&mut clock, at(ahead, day + 60)).unwrap());
    assert_eq!(stored(), (ahead, 0));
    clock = AuditClock::default();
    assert!(!batch(&mut clock, at(ahead + 60, 0)));
    assert_eq!(stored(), (ahead + 60, 0));
}

/// An override of a signing that ended before the limit loses who asked for it, and keeps what it was, what
/// the person saw and how it ended. One that ended later keeps all, also where it was asked for long ago,
/// and so does one with no end. The next look finds nothing. A row of an older build, which has the
/// identifier in one column alone, loses it too.
/// Breaks: leave one column out. Ask the time at which it was asked for. Take a row with no end. Read the
/// mark of a cleared row as an identifier.
#[test]
fn an_old_override_loses_who_asked_and_keeps_the_rest() {
    let (_dir, store) = store();
    let ends = [
        ("a", LIMIT - 9, Some(LIMIT - 1)),
        ("b", LIMIT - 9, Some(LIMIT)),
        ("c", LIMIT - 9, None),
        ("d", LIMIT - 9, Some(LIMIT - 2)),
    ];
    for (name, asked, ended) in ends {
        let (command, by) = (id(name), alice());
        let new = NewOverride {
            audit: [name.as_bytes()[0]; 16],
            command: &command,
            apex: &[&[1][..], name.as_bytes(), b"\x04test\0"].concat(),
            asked: OverrideWay::Leave,
            actor: "a-secret",
            by: &by,
            shown: "it is held",
            said: "the risk",
        };
        store
            .record_override(&new, UnixSeconds::new(asked))
            .unwrap();
        if let Some(ended) = ended {
            let end = OverrideEnd::Applied("the signing ended");
            store
                .end_override(&new, end, UnixSeconds::new(ended))
                .unwrap();
        }
    }
    store
        .lock_for_tests()
        .execute(
            "UPDATE signing_overrides SET actor_id = NULL, actor_name = NULL, how = NULL,
                 credential = NULL, client = NULL WHERE command = 'd'",
            [],
        )
        .unwrap();
    let texts = |name: &str| -> String {
        let sql = "SELECT concat_ws('|', actor, actor_id, actor_name, how, credential, client)
                     FROM signing_overrides WHERE command = ?1";
        let connection = store.lock_for_tests();
        connection
            .query_row(sql, params![name], |row| row.get(0))
            .unwrap()
    };
    let before = ends.map(|(name, ..)| store.signing_override(&id(name)).unwrap().unwrap());
    let whole = "a-secret|a-secret|alice-secret|session|s-secret|2001:db8::7";
    assert_eq!(texts("a"), whole);

    let mut clock = steady(&store);
    let done = clean(&store, &mut clock, &[]);
    assert_eq!((done.cleared, done.more), (2, false));
    let said = store.acts(1).unwrap().remove(0).detail.unwrap();
    assert!(
        said.contains(" 0 changes") && said.contains("; 2 overrides"),
        "{said}"
    );
    for ((name, ..), before) in ends.iter().zip(before) {
        let after = store.signing_override(&id(name)).unwrap().unwrap();
        let (listed, seen) = store.override_seen(&id(name)).unwrap().unwrap();
        let is_cleared = ["a", "d"].contains(name);
        assert_eq!(texts(name), if is_cleared { "-" } else { whole }, "{name}");
        assert_eq!(listed.given.id.is_none(), is_cleared, "{name}");
        assert_eq!((&*seen.shown, &*seen.said), ("it is held", "the risk"));
        let actor = after.actor.clone();
        assert_eq!(after, OverrideRow { actor, ..before }, "{name}");
    }
    assert_eq!(clean(&store, &mut clock, &[]).cleared, 0);
}

/// A batch takes the overrides that ended first, up to its bound, and says that more can wait. Break: the
/// overrides do not say that more waits.
#[test]
fn a_batch_of_old_overrides_has_a_bound() {
    let (_dir, store) = store();
    store
        .lock_for_tests()
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
             INSERT INTO signing_overrides
               (audit, command, apex, asked, actor, shown, said, state, result, received_at, settled_at)
             SELECT CAST(printf('%016d', i) AS BLOB), 'c' || i, X'016100', 'serve', 'a', '', '',
                    'applied', '', 1, ?1 - i FROM n",
            params![LIMIT, i64::try_from(CLEAR_BATCH + 1).unwrap()],
        )
        .unwrap();
    let mut clock = steady(&store);
    let first = clean(&store, &mut clock, &[]);
    assert_eq!((first.cleared, first.more), (CLEAR_BATCH, true));
    let newest = store.signing_override(&id("c1")).unwrap().unwrap();
    assert_eq!(newest.actor, "a");
    let second = clean(&store, &mut clock, &[]);
    assert_eq!((second.cleared, second.more), (1, false));
}
