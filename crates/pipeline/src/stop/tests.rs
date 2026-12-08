//! The stop of a zone at the clock of a query, and the hook that the tests of two loads of a cell
//! put between them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dns_proto::Name;
use zone::copy::{Copy, CopyDeadline};
use zone::{Zone, ZoneId};

use super::*;

thread_local! {
    /// What runs just after [`served`] loads a cell, on this thread.
    static AFTER_LOAD: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
    /// The reads of the wall clock on this thread, by every clock of a test build.
    static WALL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The reads of the wall clock on this thread so far, by every clock that reads it. A test takes
/// the count before and after a query, so a second clock in the query counts too.
pub(crate) fn wall_reads() -> usize {
    WALL_READS.with(std::cell::Cell::get)
}

/// One read of the wall clock on this thread.
pub(super) fn count_read() {
    WALL_READS.with(|reads| reads.set(reads.get() + 1));
}

/// Run `hook` just after each load of a cell by [`served`] on this thread, until the value that
/// this gives goes.
pub(crate) fn after_load(hook: impl FnMut() + 'static) -> AfterLoad {
    AFTER_LOAD.with(|held| *held.borrow_mut() = Some(Box::new(hook)));
    AfterLoad
}

/// The hook of [`after_load`], which ends where this goes.
pub(crate) struct AfterLoad;

impl Drop for AfterLoad {
    fn drop(&mut self) {
        AFTER_LOAD.with(|held| *held.borrow_mut() = None);
    }
}

/// The hook of [`after_load`], where one is set.
pub(super) fn loaded() {
    AFTER_LOAD.with(|held| {
        if let Some(hook) = held.borrow_mut().as_mut() {
            hook();
        }
    });
}

const COPY: &str = "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. ( 7 3600 600 604800 300 )\n\
                    @ IN NS ns.copy.test.\nns IN A 192.0.2.7\nwww IN A 192.0.2.80\n";

fn id() -> ZoneId {
    ZoneId::new("copy-test").unwrap()
}

/// `copy.test` as a primary of this server.
fn primary() -> Zone {
    Zone::read(id(), Name::from_text("copy.test").unwrap(), COPY).unwrap()
}

/// `copy.test` as the copy of a secondary, with no cell.
fn bare_copy() -> Copy {
    let mut records: Vec<_> = primary().transfer_order().cloned().collect();
    // The closing SOA is the opening one again.
    records.pop();
    Copy::whole(id(), Name::from_text("copy.test").unwrap(), records).unwrap()
}

/// `copy.test` as the copy of a secondary that answers by `cell`.
fn copy_with(cell: &CopyDeadline) -> Zone {
    bare_copy().with_deadline(cell).into_zone()
}

/// A clock that fails the test where it is read.
fn unread() -> Clock {
    Clock::of_wall(Wall::Unread)
}

/// `served` gives the published reason first, and `expired` for a cell that passed. It gives
/// `Serves` for a cell ahead, with what is left from the same load, and `Serves` with nothing left
/// for a primary and for a zone with no cell. The clock is not read for a zone with no cell nor for
/// a published stop. EDNS EXPIRE gives nothing for a copy past its cell, not 0. Breaks: the read of
/// `zone.stopped()` alone in `seconds_of` gives `Some(0)`; a read of the clock before the check of
/// the cell panics.
#[test]
fn served_reads_the_published_stop_first_and_then_the_cell() {
    let now = SystemTime::now();
    assert_eq!(
        served(&primary(), &unread()),
        Served::Serves { left: None },
        "a primary"
    );
    let bare = bare_copy().into_zone();
    assert_eq!(bare.copy_deadline(), None);
    assert_eq!(
        served(&bare, &unread()),
        Served::Serves { left: None },
        "a copy with no cell"
    );
    let published = copy_with(&CopyDeadline::new(now - Duration::from_secs(60)))
        .with_stopped(Arc::from("damaged"));
    assert_eq!(
        served(&published, &unread()),
        Served::Stopped("damaged"),
        "a published stop"
    );

    let passed = copy_with(&CopyDeadline::new(now - Duration::from_secs(60)));
    assert_eq!(passed.stopped(), None, "no stop is published");
    let at_passed = served(&passed, &Clock::new());
    assert_eq!(at_passed, Served::Stopped(EXPIRED));
    assert_eq!(crate::expire::seconds_of(&passed, at_passed), None);

    let ahead = copy_with(&CopyDeadline::new(now + Duration::from_secs(1_000)));
    let at_ahead = served(&ahead, &Clock::new());
    let Served::Serves { left: Some(left) } = at_ahead else {
        panic!("a copy before its deadline serves: {at_ahead:?}");
    };
    assert!((970..=1_000).contains(&left.as_secs()), "{left:?} is left");
    let seconds = crate::expire::seconds_of(&ahead, at_ahead).unwrap();
    assert_eq!(
        u64::from(seconds),
        left.as_secs(),
        "EXPIRE is the same load"
    );
}

/// One clock reads the wall once, at its first use, and gives that moment at each read after it.
/// Break: a read of the wall at each call counts 3.
#[test]
fn a_clock_reads_the_wall_once() {
    let before = wall_reads();
    let clock = Clock::new();
    assert_eq!(wall_reads(), before, "not before its first use");
    let first = clock.now();
    assert_eq!(clock.now(), first);
    assert_eq!(clock.now(), first);
    assert_eq!(wall_reads() - before, 1);
}

/// A clone made before the first read shares the moment and the mark of its clock. The clock
/// counts its reads of the wall on any thread. A clone of the clock of a query is made before
/// anything reads it, and then a clone of the clock of its flight. Each reads the moment, and the wall
/// is read once, with one moment for all. A touch of the clone of the flight marks the flight and
/// not the query, and a touch of the clone of the query marks the query. Break: a `Clone` derived
/// in place of the one written by hand gives each clone a reading and a mark of its own, so the
/// wall is read twice and the touch of a clone is lost.
#[test]
fn a_clone_before_the_first_read_shares_the_moment_and_the_mark() {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let query = Clock::of_wall(Wall::Counted {
        reads: Arc::clone(&reads),
        ahead: Duration::ZERO,
    });
    let query_step = query.clone();
    let flight = query.for_flight();
    let flight_step = flight.clone();
    let at = flight_step.now();
    assert_eq!(query_step.now(), at);
    assert_eq!(query.now(), at);
    assert_eq!(flight.now(), at);
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one read of the wall"
    );
    assert_eq!(flight_step.moment_of(), query.moment_of(), "one moment");
    flight_step.touch();
    assert!(flight.touched(), "the touch of a clone of the flight");
    assert!(!query.touched(), "the flight has a mark of its own");
    query_step.touch();
    assert!(query.touched(), "the touch of a clone of the query");
}
