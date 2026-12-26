//! What a renewal left open: a hold that comes in between, a file that is lost, a publication or a
//! ledger that failed halfway.

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;
use crate::command::signing::guard::tests::hold;

/// A renewal of `run` at `wall` whose row lands, or not, with no known end.
fn left_open(run: &Run, wall: u64, landed: bool) {
    run.store(|store| match landed {
        true => store.fail_next_write_after_commit(),
        false => store.fail_next_write(),
    });
    let renewed = run.renew(wall);
    assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
}

/// A renewal of `run` whose version serves, while its file waited for its name. The way is free now.
fn left_unnamed(run: &Run, fixture: &Fixture) -> u32 {
    left_open(run, T0, true);
    let path = fixture.path(Which::Committed);
    std::fs::create_dir(&path).unwrap();
    assert!(run.settle().is_empty());
    assert_eq!(fixture.files(), (true, true));
    std::fs::remove_dir(&path).unwrap();
    assert_eq!(run.serves(), Ok(fixture.serial()));
    fixture.serial()
}

/// What the row says, but for the time of its last write, which a proof moves.
fn row_of(fixture: &Fixture) -> (Serial, Option<[u8; 32]>) {
    let row = fixture.row();
    (row.serial, row.digest)
}

fn pending(run: &Run) -> usize {
    run.live.record_reserve().pending()
}

fn has_open_work(run: &Run) -> bool {
    let applying = run.manager.hold_for(Purpose::Write).unwrap();
    applying.locked().unsettled().of(&id()).is_some()
}

fn ledger(run: &Run, sql: &str) {
    let ledger = run.manager.control.lock_for_tests();
    ledger.execute_batch(sql).unwrap();
}

/// A hold that comes in between a renewal and its next try ends the open work: the zone serves what
/// it served, both files stay, and the row stays, whatever the proof of the row says.
/// Break: the facts of the signing are not read again after the proof.
#[test]
fn a_hold_ends_the_open_work_and_keeps_each_file() {
    for landed in [true, false] {
        let fixture = Fixture::new();
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        let serial = moved(&run.renew(T0));
        left_open(&run, T0 + 20 * DAY, landed);
        let (octets, row) = (fixture.octets(), row_of(&fixture));
        assert_eq!(fixture.files(), (true, true));
        hold(&fixture.dir, APEX);
        assert!(run.settle().is_empty(), "{landed}");
        assert_eq!(run.serves(), Ok(serial), "{landed}");
        assert!(fixture.octets() == octets, "{landed}");
        assert_eq!(row_of(&fixture), row, "{landed}");
        assert!(!has_open_work(&run), "{landed}");
        assert_eq!(pending(&run), 0, "{landed}");
        let renewed = run.renew(T0 + 20 * DAY);
        let is_held = matches!(renewed, Renewed::Refused(NotRenewed::NotSettled));
        assert!(is_held, "{landed}: {renewed:?}");
        assert!(fixture.octets() == octets, "{landed}");
    }
}

/// A hold that comes in before a new renewal is found by the proof of its row, and the prepared file
/// stays.
/// Break: the facts of the signing are read before the proof alone.
#[test]
fn a_hold_keeps_a_prepared_file() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = moved(&run.renew(T0));
    fixture.prepare(4, Change::Renewal);
    let octets = fixture.octets();
    hold(&fixture.dir, APEX);
    let renewed = run.renew(T0 + 20 * DAY);
    let is_held = matches!(renewed, Renewed::Refused(NotRenewed::NotSettled));
    assert!(is_held, "{renewed:?}");
    assert_eq!(run.serves(), Ok(serial));
    assert!(fixture.octets() == octets);
}

/// A version whose file is gone or damaged, at either name, is lost. Before its publication it is never served, and
/// after it the zone goes on with it. The settlement names the zone, gives its room back and makes
/// no version. The next renewal makes one past the row, also where no signature is due, and only
/// that one ends the command that waits.
/// Breaks: the lost version is published. It waits for ever. The renewal finds nothing due. A header
/// alone counts as the version.
#[test]
fn a_lost_version_is_followed_by_one_past_its_row() {
    let cases = [false, true].into_iter().flat_map(|served| {
        ["gone", "cut", "body", "body with its name"]
            .into_iter()
            .flat_map(move |file| {
                ["settle", "rebuilt", "restart", "renewal"].map(|by| (served, file, by))
            })
    });
    for (served, file, by) in cases {
        let case = format!("served {served}, {file}, {by}");
        let fixture = Fixture::new();
        let command = tadoru_core::CommandId::new("u1").unwrap();
        fixture.leave_received(&command);
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        let committed = fixture.path(Which::Committed);
        match served {
            true => assert!(left_unnamed(&run, &fixture) > 0),
            false => left_open(&run, T0, true),
        }
        let row = row_of(&fixture);
        let next = fixture.path(Which::Next);
        let mut octets = std::fs::read(&next).unwrap();
        std::fs::remove_file(&next).unwrap();
        match file {
            "gone" => {}
            "cut" => std::fs::write(&next, &octets[..20]).unwrap(),
            _ => {
                // The header stays whole.
                *octets.last_mut().unwrap() ^= 1;
                let at = if file == "body" { &next } else { &committed };
                std::fs::write(at, &octets).unwrap();
            }
        }
        if by == "rebuilt" {
            // A generation gives the zone another value in memory, with the same records.
            let zone = run.zone();
            let overrides = zone.overrides().clone();
            let set = run.live.snapshot();
            let set = set.zones.with_zone(zone.with_overrides(overrides));
            run.live.publish_zones(Arc::new(set.unwrap()), |_| {});
        }
        let state = match served {
            true => CommandState::Activated,
            false => CommandState::Received,
        };
        if by != "renewal" {
            assert_eq!(run.settle(), [id()], "{case}");
            assert_eq!(run.serves().is_ok(), served, "{case}");
            assert_eq!(state_of(&run.manager, &command), state, "{case}");
            assert_eq!(row_of(&fixture), row, "{case}");
            assert_eq!(pending(&run), 0, "{case}");
            assert!(!has_open_work(&run), "{case}");
            assert!(run.settle().is_empty(), "{case}");
        }
        let run = match by {
            "restart" => {
                drop(run);
                Run::of(&fixture, Some(&keys))
            }
            _ => run,
        };
        let serial = moved(&run.renew(T0));
        assert_eq!(serial, row.0.value() + 1, "{case}");
        assert_eq!(run.serves(), Ok(serial), "{case}");
        assert_eq!(fixture.serial(), serial, "{case}");
        assert_eq!(fixture.files(), (true, false), "{case}");
        assert_eq!(fixture.aside(), usize::from(file != "gone"), "{case}");
        assert_eq!(
            state_of(&run.manager, &command),
            CommandState::Activated,
            "{case}"
        );
        assert_eq!(pending(&run), 0, "{case}");
        drop(run);
        let run = Run::of(&fixture, Some(&keys));
        assert_eq!(run.serves(), Ok(serial), "{case}");
        assert!(matches!(run.renew(T0), Renewed::Same), "{case}");
    }
}

/// A publication that panics keeps the work of the row and its room, so the next try publishes the
/// version and ends what waits for it.
/// Break: the work goes before the publication.
#[test]
fn a_publication_that_panics_is_tried_again() {
    let fixture = Fixture::new();
    let command = tadoru_core::CommandId::new("u1").unwrap();
    fixture.leave_received(&command);
    let keys = key_octets(1);
    let mut run = Run::of(&fixture, Some(&keys));
    let told = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tells = Arc::clone(&told);
    run.manager = run
        .manager
        .with_zones_commit(Box::new(move |_: &Arc<Zones>| {
            assert!(tells.fetch_add(1, Ordering::SeqCst) > 0, "for a test");
        }));
    let panicked = catch_unwind(AssertUnwindSafe(|| run.renew(T0)));
    assert!(panicked.is_err());
    assert!(has_open_work(&run));
    assert!(pending(&run) > 0);
    assert_eq!(state_of(&run.manager, &command), CommandState::Received);
    assert!(run.settle().is_empty());
    assert_eq!(told.load(Ordering::SeqCst), 2);
    assert_eq!(run.serves(), Ok(fixture.serial()));
    assert_eq!(state_of(&run.manager, &command), CommandState::Activated);
    assert_eq!(pending(&run), 0);
    assert!(!has_open_work(&run));
}

/// A settled change and a pending one of one zone each keep what they wait for, and one version ends
/// both.
/// Break: the second one is only a name beside the first one.
#[test]
fn each_change_that_waits_ends_with_the_version() {
    let (fixture, (settled, (key, left))) = Fixture::left_by(|manager| {
        let settled = applied_change(manager, "k0");
        (settled, crashed_after_its_frame(manager, "k1"))
    });
    fixture.leave_received(&settled);
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let states = |run: &Run| [&settled, &left].map(|id| state_of(&run.manager, id));
    assert_eq!(states(&run), [CommandState::Received; 2]);
    moved(&run.renew(T0));
    assert_eq!(states(&run), [CommandState::Activated; 2]);
    assert!(run.manager.owed_barrier(&id()).is_none());
    let row = run.manager.control.record_change_of(&key).unwrap().unwrap();
    let is_pending = matches!(row.result(), state::RecordResult::Pending { .. });
    assert!(!is_pending, "{row:?}");
}

/// Where the ledger fails once after the publication, the settlement alone ends what waits, and no
/// version is made for it.
/// Breaks: the failure is forgotten. A change of records waits for the next start.
#[test]
fn a_ledger_that_fails_once_is_asked_again() {
    for (case, table) in [
        ("update", "commands"),
        ("pending", "record_changes"),
        ("settled", "commands"),
    ] {
        let (fixture, command) = Fixture::left_by(|manager| match case {
            "pending" => crashed_after_its_frame(manager, "k1").1,
            "settled" => applied_change(manager, "k1"),
            _ => tadoru_core::CommandId::new("u1").unwrap(),
        });
        if case != "pending" {
            fixture.leave_received(&command);
        }
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        ledger(
            &run,
            &format!(
                "CREATE TRIGGER no_end BEFORE UPDATE ON {table}
                 BEGIN SELECT RAISE(ABORT, 'no end, for a test'); END"
            ),
        );
        let serial = moved(&run.renew(T0));
        assert_eq!(run.serves(), Ok(serial), "{case}");
        assert!(run.settle().is_empty(), "{case}");
        assert_eq!(
            state_of(&run.manager, &command),
            CommandState::Received,
            "{case}"
        );
        ledger(&run, "DROP TRIGGER no_end");
        assert!(run.settle().is_empty(), "{case}");
        assert_eq!(
            state_of(&run.manager, &command),
            CommandState::Activated,
            "{case}"
        );
        assert!(run.manager.owed_barrier(&id()).is_none(), "{case}");
        assert_eq!(fixture.serial(), serial, "{case}");
        assert_eq!(run.serves(), Ok(serial), "{case}");
    }
}

/// A store that finds its basis old before it writes refuses the renewal: the file of the call goes
/// and no room is held. The next renewal reads the facts again.
/// Break: the refusal counts as a write with no known end.
#[test]
fn a_basis_that_is_old_is_a_refusal() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = moved(&run.renew(T0));
    let row = row_of(&fixture);
    let state = rusqlite::Connection::open(fixture.root().join(state::STATE_FILE)).unwrap();
    let sql = "UPDATE store SET last_restore = randomblob(16) WHERE one = 1";
    assert_eq!(state.execute(sql, []).unwrap(), 1);
    drop(state);
    let renewed = run.renew(T0 + 20 * DAY);
    let is_refused = matches!(renewed, Renewed::Refused(NotRenewed::Store(_)));
    assert!(is_refused, "{renewed:?}");
    assert_eq!(run.serves(), Ok(serial));
    assert_eq!(row_of(&fixture), row);
    assert_eq!(fixture.files(), (true, false));
    assert!(!has_open_work(&run));
    assert_eq!(pending(&run), 0);
    assert_eq!(moved(&run.renew(T0 + 20 * DAY)), serial + 1);
}

/// Where the way is free again, the settlement alone gives the version that serves its name.
/// Break: only a renewal gives it.
#[test]
fn the_settlement_alone_gives_a_version_its_name() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = left_unnamed(&run, &fixture);
    assert!(run.settle().is_empty());
    assert_eq!(fixture.files(), (true, false));
    assert_eq!(run.serves(), Ok(serial));
    assert!(!has_open_work(&run));
}

/// No file takes another name before the pointer is durable: neither the version that serves nor a
/// damaged one that goes aside. The next try does it.
/// Break: the file moves before the pointer syncs.
#[test]
fn no_file_moves_before_the_pointer_is_durable() {
    for damaged in [false, true] {
        let fixture = Fixture::new();
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        if damaged {
            moved(&run.renew(T0));
            std::fs::write(fixture.path(Which::Next), b"cut").unwrap();
        } else {
            left_unnamed(&run, &fixture);
        }
        let next = std::fs::read(fixture.path(Which::Next)).unwrap();
        let had = fixture.files();
        fail_pointer_sync_for_tests(true);
        let settled = run.settle();
        let renewed = run.renew(T0);
        fail_pointer_sync_for_tests(false);
        assert!(settled.is_empty(), "{damaged}");
        assert!(
            matches!(renewed, Renewed::Waits(_)),
            "{damaged}: {renewed:?}"
        );
        assert_eq!(fixture.files(), had, "{damaged}");
        assert!(
            std::fs::read(fixture.path(Which::Next)).unwrap() == next,
            "{damaged}"
        );
        assert_eq!(fixture.aside(), 0, "{damaged}");
        assert!(matches!(run.renew(T0), Renewed::Same), "{damaged}");
        assert_eq!(fixture.files(), (true, false), "{damaged}");
        assert_eq!(fixture.aside(), usize::from(damaged), "{damaged}");
    }
}
