//! What a look for the task of the renewals says of a zone.

use signer::KeyFileError;
use tadoru_core::{RenewalFault, SecretFault};
use zone::sign::DraftError;
use zone_store::zone_clock::NoSigning;

use super::open::{before_settle, left_open};
use super::*;
use crate::command::signing::guard::tests::hold;
use crate::command::signing::turn::hooks as turns;
use crate::command::{Renewal, RenewalDue, SeenVersions, TryAgain};

fn second(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

impl Run {
    /// The one signed zone as a look at `wall` finds it.
    fn look(&self, seen: &mut SeenVersions, wall: u64) -> Renewal {
        let signing = self.manager.zones().signing();
        let mut found = signing.renewals(seen, second(wall));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].zone, id());
        found.remove(0)
    }

    /// Read the rows of the witness, as each write of a change of signed zones does after it.
    fn read_again(&self) {
        self.manager
            .witness_lock()
            .as_mut()
            .unwrap()
            .reload()
            .unwrap();
    }

    fn is_open(&self) -> bool {
        self.manager.zones().signing().is_open()
    }

    fn settle_open(&self) {
        let now = UnixSeconds::new(NOW + 90);
        self.manager.zones().signing().settle_open(now);
    }
}

/// A zone with no version is due now, and one that serves is due at the second at which a renewal makes
/// new signatures. Two looks at one version find the same, and a new version is another state.
/// Breaks: the due time without the hour. The state without the version.
#[test]
fn a_look_says_when_a_zone_is_due() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let mut seen = SeenVersions::default();
    let first = run.look(&mut seen, T0);
    assert_eq!((first.due, first.ends), (RenewalDue::Now, None));
    let served = run.manager.live.as_ref().unwrap().snapshot();
    let zone = served.zones.iter().find(|zone| *zone.id() == id());
    assert_eq!(first.apex, *zone.unwrap().apex());
    let facts = |found: &Renewal| (found.serial, found.newest_inception, found.half);
    assert_eq!(facts(&first), (None, None, None));
    let serial = moved(&run.renew(T0));
    let served = run.look(&mut seen, T0);
    let due = T0 + 15 * DAY - 3_600;
    assert_eq!(served.due, RenewalDue::At(second(due)));
    assert_eq!(served.ends, Some(second(T0 + 30 * DAY)));
    let begins = second(T0 - 3_600);
    let expected = (Some(serial), Some(begins), Some(second(due)));
    assert_eq!(facts(&served), expected);
    assert_ne!(served.state, first.state);
    assert!(matches!(run.renew(due - 1), Renewed::Same));
    assert_eq!(run.look(&mut seen, due - 1), served);
    assert_eq!(run.look(&mut SeenVersions::default(), due), served);
    assert_eq!(moved(&run.renew(due)), serial + 1);
    let next = run.look(&mut seen, due);
    assert_eq!(next.due, RenewalDue::At(second(due + 15 * DAY - 3_600)));
    assert_ne!(next.state, served.state);
    // The clock went back before the signatures begin, so no validator takes them.
    assert_eq!(run.look(&mut seen, T0).due, RenewalDue::Now);
    drop(run);
    let run = Run::of(&fixture, Some(&keys));
    assert_eq!(run.look(&mut seen, due).due, next.due);
}

/// A zone that is held or stopped is not due, however late it is, and the end of that is another
/// state. The held one serves on, so a look still has its times. The stopped one serves nothing, so
/// a look has none.
/// Breaks: the hold is not asked. The stop is not asked. Half of the days comes from the due time.
#[test]
fn a_zone_that_nothing_may_sign_is_never_due() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    moved(&run.renew(T0));
    let mut seen = SeenVersions::default();
    let late = T0 + 40 * DAY;
    let free = run.look(&mut seen, late);
    assert!(matches!(free.due, RenewalDue::At(due) if due < second(late)));
    hold(&fixture.dir, APEX);
    run.read_again();
    let held = run.look(&mut seen, late);
    assert_eq!(held.due, RenewalDue::Never);
    assert_ne!(held.state, free.state);
    let times = |found: &Renewal| (found.serial, found.ends, found.half);
    assert_eq!(times(&held), times(&free));
    assert!(held.half.is_some_and(|half| half < second(late)));

    // On another disk, because `seen` keeps what it saw of the first one.
    let fixture = Fixture::of_its_own();
    let run = Run::of(&fixture, Some(&keys));
    moved(&run.renew(T0));
    let applying = run.manager.hold_for(Purpose::Stop).unwrap();
    applying.locked().stop_zone(&id(), "a test stopped it");
    drop(applying);
    let stopped = run.look(&mut seen, late);
    assert_eq!(stopped.due, RenewalDue::Never);
    assert_eq!(times(&stopped), (None, None, None));
    assert_eq!(stopped.newest_inception, None);
}

/// A look counts the peak of a rollover once for each version, and says where the set has no room
/// for it.
/// Breaks: each look walks the version. A new version keeps the peak of the old one.
#[test]
fn a_look_counts_a_rollover_once() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    moved(&run.renew(T0));
    let mut seen = SeenVersions::default();
    assert_eq!(run.look(&mut seen, T0).rollover, None);
    let own = seen.0.get_mut(&id()).unwrap();
    assert!(own.peak.is_some_and(|peak| peak < zone::MAX_SET_RECORDS));
    own.peak = Some(2 * zone::MAX_SET_RECORDS);
    let past = run.look(&mut seen, T0).rollover;
    assert!(
        matches!(past, Some((records, zone::MAX_SET_RECORDS)) if records >= 2 * zone::MAX_SET_RECORDS),
        "{past:?}"
    );
    moved(&run.renew(T0 + 20 * DAY));
    assert_eq!(run.look(&mut seen, T0 + 20 * DAY).rollover, None);
}

/// A version that lost its file makes the zone due while its signatures are new, until a renewal gives
/// it a file. A renewal that fails in between leaves the mark.
/// Breaks: no mark at the loss. The mark goes at the try.
#[test]
fn a_lost_file_makes_a_zone_due() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let serial = moved(&run.renew(T0));
    let mut seen = SeenVersions::default();
    let whole = run.look(&mut seen, T0);
    let next = fixture.path(Which::Next);
    before_settle(move || {
        std::fs::remove_file(next).unwrap();
        None
    });
    let later = T0 + 20 * DAY;
    assert!(matches!(run.renew(later), Renewed::Lost));
    let lost = run.look(&mut seen, T0);
    assert_eq!((lost.due, lost.ends), (RenewalDue::Now, whole.ends));
    assert_ne!(lost.state, whole.state);
    run.store(state::SerialWitness::fail_next_write);
    assert!(matches!(run.renew(T0 + DAY), Renewed::Waits(_)));
    assert_eq!(run.look(&mut seen, T0), lost);
    // Only the file is missing, and the renewal gives a new one, with the signatures that stay.
    assert_eq!(moved(&run.renew(T0 + DAY)), serial + 2);
    let found = run.look(&mut seen, T0 + DAY);
    assert_eq!((found.due, found.ends), (whole.due, whole.ends));
}

/// A write with no known end shows with no lock, until a try ends it.
/// Break: the mark is not set at the end of a hold.
#[test]
fn open_work_shows_until_it_ends() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    assert!(!run.is_open());
    left_open(&run, T0, true);
    assert!(run.is_open());
    // The look takes no lock of the applier.
    let held = run.manager.hold_for(Purpose::Read).unwrap();
    assert!(run.is_open());
    let mut seen = SeenVersions::default();
    assert_eq!(run.look(&mut seen, T0).due, RenewalDue::Now);
    drop(held);
    run.settle_open();
    assert!(!run.is_open());
    assert_eq!(run.serves(), Ok(fixture.serial()));
    assert!(matches!(run.look(&mut seen, T0).due, RenewalDue::At(_)));
}

/// A renewal writes no frame of a journal and no row of the ledger.
#[test]
fn a_renewal_leaves_the_journal_and_the_ledger() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let journal = fixture.root().join("zones/example-test/updates.jnl");
    assert!(journal.exists());
    let rows = || -> i64 {
        let ledger = run.manager.control.lock_for_tests();
        let count = "SELECT count(*) FROM commands";
        ledger.query_row(count, [], |row| row.get(0)).unwrap()
    };
    let before = (std::fs::read(&journal).unwrap(), rows());
    for wall in [T0, T0 + 20 * DAY] {
        moved(&run.renew(wall));
    }
    assert!((std::fs::read(&journal).unwrap(), rows()) == before);
}

/// A zone that changes in each of three runs is `Busy`, and a clock that refuses at the start of a run
/// says so. The task tries the two at different times.
/// Break: each of them is a wait with a text.
#[test]
fn a_run_that_gives_nothing_says_why() {
    let fixture = Fixture::new();
    let keys = key_octets(1);
    let run = Run::of(&fixture, Some(&keys));
    let live = Arc::clone(&run.live);
    // Another zone in memory at each run, so no finished run fits.
    turns::before_each_run(move |_| {
        let zones = live.snapshot().zones.clone();
        let zone = zones.iter().find(|zone| *zone.id() == id()).unwrap();
        let set = zones.with_zone(zone.clone()).unwrap();
        live.publish_zones(Arc::new(set), |_| {});
    });
    let renewed = run.renew(T0);
    turns::clear();
    assert!(matches!(renewed, Renewed::Busy), "{renewed:?}");

    let wall = Arc::new(std::sync::atomic::AtomicU64::new(T0));
    let sampled = Arc::clone(&wall);
    let (_dir, clock) = clock_that(Clock::Synchronized, T0, move |_| {
        sampled.load(Ordering::SeqCst)
    });
    turns::before_each_run(move |_| wall.store(T0 - 2 * 3_600, Ordering::SeqCst));
    let renewed = run.manager.zones().renew_signatures(&id(), &clock);
    turns::clear();
    let Renewed::Refused(why) = renewed else {
        panic!("{renewed:?}");
    };
    assert!(matches!(why, NotRenewed::NoTime(_)), "{why}");
    assert_eq!(why.try_again(), TryAgain::AtTheClock);
}

/// What the next try after each refusal waits for, and its word for a report.
/// Breaks: a fault of the disk waits for a change of the zone. Each fault of a key file does. The room
/// does. A zone that is too large for its file is another fault than the room.
#[test]
fn a_refusal_says_what_the_next_try_waits_for() {
    let text = || String::from("why");
    let clock = NoSigning::Gate(Clock::Wrong);
    let step = KeyFileFault::Step {
        step: "a test",
        code: Some(24),
    };
    let unread = KeyFileError::Unread(std::io::ErrorKind::Other).into();
    let store = StoreError::Failed {
        operation: "a test",
        problem: text(),
    };
    for (why, again, fault) in [
        (
            NotRenewed::Clock(clock),
            TryAgain::AtTheClock,
            RenewalFault::Clock,
        ),
        (
            NotRenewed::ClockStopped,
            TryAgain::AtTheClock,
            RenewalFault::Clock,
        ),
        (
            NotRenewed::NotMade(NotMade::Times),
            TryAgain::Later,
            RenewalFault::Clock,
        ),
        (
            NotRenewed::File(text()),
            TryAgain::Later,
            RenewalFault::Disk,
        ),
        (
            NotRenewed::Store(store),
            TryAgain::Later,
            RenewalFault::Other,
        ),
        (NotRenewed::NoKeys, TryAgain::AtAChange, RenewalFault::NoKey),
        (
            NotRenewed::KeyChanged,
            TryAgain::AtAChange,
            RenewalFault::KeyChanged,
        ),
        (
            NotRenewed::NotSettled,
            TryAgain::AtAChange,
            RenewalFault::NotSettled,
        ),
        (
            NotRenewed::NoRoom(text()),
            TryAgain::Later,
            RenewalFault::NoRoom,
        ),
        (
            NotRenewed::Keys(step),
            TryAgain::Later,
            RenewalFault::KeyUnreadable,
        ),
        (
            NotRenewed::Keys(unread),
            TryAgain::Later,
            RenewalFault::KeyUnreadable,
        ),
        (
            NotRenewed::Keys(KeyFileFault::Refused(SecretFault::Unread)),
            TryAgain::Later,
            RenewalFault::KeyUnreadable,
        ),
        (
            NotRenewed::Keys(KeyFileFault::Refused(SecretFault::WrongMode)),
            TryAgain::AtAChange,
            RenewalFault::KeyUnreadable,
        ),
        (
            NotRenewed::Keys(KeyFileFault::Linked),
            TryAgain::AtAChange,
            RenewalFault::KeyUnreadable,
        ),
        (
            NotRenewed::Keys(KeyFileError::NotTheForm.into()),
            TryAgain::AtAChange,
            RenewalFault::KeyUnreadable,
        ),
        (
            NotRenewed::NotMade(NotMade::Draft(DraftError::Fenced)),
            TryAgain::AtAChange,
            RenewalFault::Other,
        ),
        (
            NotRenewed::NotTaken(text()),
            TryAgain::AtAChange,
            RenewalFault::NoRoom,
        ),
        (
            NotRenewed::NotMade(NotMade::AboveFile {
                records: 2,
                octets: 1,
            }),
            TryAgain::AtAChange,
            RenewalFault::NoRoom,
        ),
        (
            NotRenewed::NotMade(NotMade::TooLarge {
                records: 2,
                most: 1,
            }),
            TryAgain::AtAChange,
            RenewalFault::NoRoom,
        ),
    ] {
        assert_eq!(why.try_again(), again, "{why}");
        assert_eq!(why.fault(), fault, "{why}");
    }
}

/// A read of the rows of the witness that fails once after a write leaves nothing open but the read
/// itself. The next try reads them, and the renewals go on: after a write of any change, and after the
/// proof of a row in a renewal that finds a prepared version beside the zone.
/// Breaks: rows that did not read are no open work. A try does not read them.
#[test]
fn a_read_that_fails_once_does_not_end_the_renewals() {
    for case in ["a write", "a renewal"] {
        let fixture = Fixture::new();
        let keys = key_octets(1);
        let run = Run::of(&fixture, Some(&keys));
        moved(&run.renew(T0));
        let later = T0 + 20 * DAY;
        if case == "a write" {
            let applying = run.manager.hold_for(Purpose::Ledger).unwrap();
            let read = applying.locked().on_store(None, |store, _| {
                store.fail_next_read();
                Ok(())
            });
            assert!(read.is_err());
        } else {
            fixture.prepare(3, Change::Renewal);
            run.store(state::SerialWitness::fail_next_read);
            let renewed = run.renew(later);
            assert!(matches!(renewed, Renewed::Waits(_)), "{renewed:?}");
        }
        let mut seen = SeenVersions::default();
        assert_eq!(run.look(&mut seen, later).due, RenewalDue::Never, "{case}");
        assert!(run.is_open(), "{case}");
        // The first try fails too.
        run.store(state::SerialWitness::fail_next_read);
        run.settle_open();
        assert!(run.is_open(), "{case}");
        run.settle_open();
        assert!(!run.is_open(), "{case}");
        let due = run.look(&mut seen, later).due;
        assert!(
            matches!(due, RenewalDue::At(at) if at <= second(later)),
            "{case}: {due:?}"
        );
        moved(&run.renew(later));
    }
}

/// A look can have a set from before the publication of a zone whose file is lost by now, so it leaves
/// the mark. The mark goes where the applier has a set with no such zone.
/// Breaks: a look forgets the marks of the zones that it does not see. No mark is ever forgotten.
#[test]
fn a_look_forgets_no_lost_file() {
    let fixture = Fixture::new();
    let run = Run::of(&fixture, Some(&key_octets(1)));
    moved(&run.renew(T0));
    let marks = &run.manager.renewal_marks;
    let newer = ZoneId::new("newer").unwrap();
    marks.lose(&newer);
    marks.lose(&id());
    run.look(&mut SeenVersions::default(), T0);
    assert!(marks.lost().contains(&newer));
    drop(run.manager.hold_for(Purpose::Read).unwrap());
    let left: Vec<ZoneId> = marks.lost().iter().cloned().collect();
    assert_eq!(left, [id()]);
}

/// The stop of the server ends the wait of a try for the applier, while another writer still has it.
/// Break: the try waits for the applier with no look at the stop.
#[test]
fn a_stop_ends_the_wait_of_a_try() {
    let fixture = Fixture::new();
    let run = Run::of(&fixture, Some(&key_octets(1)));
    left_open(&run, T0, true);
    let (ended, ends) = std::sync::mpsc::channel();
    let run = &run;
    std::thread::scope(|scope| {
        let held = run.manager.hold_for(Purpose::Read).unwrap();
        scope.spawn(move || {
            run.settle_open();
            ended.send(()).unwrap();
        });
        let limit = std::time::Instant::now() + Duration::from_secs(30);
        while run.manager.applier.waiting() == 0 && std::time::Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(1));
        }
        let waits = run.manager.applier.waiting();
        run.manager.stop_runs();
        let heard = ends.recv_timeout(Duration::from_secs(30));
        // The other thread ends in each case, so a failure is no hang.
        drop(held);
        assert_eq!(waits, 1, "the try stands in the line");
        heard.unwrap();
    });
    assert!(run.is_open());
}
