//! The drops of the query path and their times: a take that comes while a record is between its
//! times and its count waits for it, so each count keeps an interval that covers its drops. Every
//! time is a time of a drop, 0 and those before 1970 too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::writer::{Dropped, Window};

/// Wait, for real, until `holds`, or fail the test after a minute.
fn until(what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(began.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Break: a take reads the slot with no wait for the records in it, so it gives the count of a
/// record with no times, and the real interval is lost.
#[test]
fn a_take_in_the_middle_of_a_record_waits_and_keeps_the_interval_of_its_count() {
    let dropped = Arc::new(Dropped::default());
    let paused = Arc::new(AtomicBool::new(false));
    let taken = Arc::new(AtomicBool::new(false));
    // The record pauses between its times and its count, until the take waits for it or ends.
    {
        let (of, paused, taken) = (
            Arc::downgrade(&dropped),
            Arc::clone(&paused),
            Arc::clone(&taken),
        );
        dropped.mid_record.set(move || {
            paused.store(true, Ordering::Release);
            until("the take", || {
                taken.load(Ordering::Acquire)
                    || of
                        .upgrade()
                        .is_none_or(|dropped| dropped.take_waited.load(Ordering::Acquire))
            });
        });
    }
    let recorder = {
        let dropped = Arc::clone(&dropped);
        std::thread::spawn(move || dropped.record(5_000))
    };
    until("the pause", || paused.load(Ordering::Acquire));
    // The times are in the slot before the count, and the span reads them.
    assert_eq!(dropped.span(), Some((5_000, 5_000)));
    let window = dropped.take();
    taken.store(true, Ordering::Release);
    recorder.join().unwrap();
    assert_eq!(
        window,
        Some(Window {
            lost: 1,
            first_at: 5_000,
            last_at: 5_000,
        })
    );
    assert_eq!(dropped.take(), None);
}

/// Break: the same. Records and takes at once: each window that a take gives holds times of its
/// own records, and the counts add up.
#[test]
fn records_and_takes_at_once_give_each_count_an_interval_of_real_times() {
    let dropped = Arc::new(Dropped::default());
    let each = 20_000u64;
    let recorders: Vec<_> = (0..4)
        .map(|thread| {
            let dropped = Arc::clone(&dropped);
            std::thread::spawn(move || {
                for n in 0..each {
                    dropped.record(1_000 + i64::try_from((n * 4 + thread) % 1_000).unwrap());
                }
            })
        })
        .collect();
    let mut lost = 0;
    let mut check = |window: Window| {
        assert!(
            (1_000..2_000).contains(&window.first_at) && window.first_at <= window.last_at,
            "{window:?}"
        );
        assert!((1_000..2_000).contains(&window.last_at), "{window:?}");
        lost += window.lost;
    };
    while recorders.iter().any(|recorder| !recorder.is_finished()) {
        if let Some(window) = dropped.take() {
            check(window);
        }
    }
    for recorder in recorders {
        recorder.join().unwrap();
    }
    if let Some(window) = dropped.take() {
        check(window);
    }
    assert_eq!(lost, 4 * each);
    assert_eq!(dropped.total(), 0);
}

/// Break: a record that panics between its times and its count stays in the writers of its slot,
/// so the next take waits for it forever.
#[test]
fn a_record_that_panics_in_its_slot_leaves_it_and_the_take_ends() {
    let dropped = Arc::new(Dropped::default());
    dropped
        .mid_record
        .set(|| panic!("a record that panics in its slot"));
    let recorder = {
        let dropped = Arc::clone(&dropped);
        std::thread::spawn(move || dropped.record(5_000))
    };
    assert!(recorder.join().is_err());
    let taker = {
        let dropped = Arc::clone(&dropped);
        std::thread::spawn(move || dropped.take())
    };
    until("the take", || taker.is_finished());
    // The panic came before the count, so the take gives nothing, and the slot keeps no time.
    assert_eq!(taker.join().unwrap(), None);
    assert_eq!(dropped.span(), None);
}

/// Break: a slot takes the time 0 for no time yet, so a drop at 0 is in no span, and a drop at 0
/// and then one at 100 give a window that begins at 100.
#[test]
fn a_drop_at_the_time_0_keeps_its_time() {
    let dropped = Dropped::default();
    dropped.record(0);
    assert_eq!(dropped.span(), Some((0, 0)));
    dropped.record(100);
    assert_eq!(dropped.span(), Some((0, 100)));
    assert_eq!(
        dropped.take(),
        Some(Window {
            lost: 2,
            first_at: 0,
            last_at: 100,
        })
    );
    assert_eq!(dropped.span(), None);
}

/// Break: the empty ends of a slot are times that a drop can lose to, so a drop after 1970 alone
/// gets a window from 0, or a drop before 1970 alone gets one to 0.
#[test]
fn a_drop_alone_gives_its_own_time_at_each_end() {
    let dropped = Dropped::default();
    for at in [100, -100, i64::MIN, i64::MAX] {
        dropped.record(at);
        assert_eq!(dropped.span(), Some((at, at)), "{at}");
        assert_eq!(
            dropped.take(),
            Some(Window {
                lost: 1,
                first_at: at,
                last_at: at,
            }),
            "{at}"
        );
        assert_eq!(dropped.span(), None, "{at}");
    }
}
