//! The count of the wrong codes: what fills it, what clears it, and what it holds in memory.

use std::sync::{Arc, Barrier};

use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;

const ALICE: &str = "a-1";

/// Two marks that are not the same.
fn marks() -> [AccountMark; 2] {
    let dir = tempfile::tempdir().unwrap();
    let store = state::testing::auth_store(dir.path()).unwrap();
    ["one", "two"].map(|name| {
        let made = store.create_account(
            name,
            Role::Viewer,
            None,
            None,
            state::Vouch::Host,
            &Acting::cli("root", "uid 0"),
            UnixSeconds::new(1),
        );
        made.unwrap().unwrap().mark
    })
}

fn begin(codes: &Arc<Codes>, mark: &AccountMark, now: Instant) -> Result<Place, Duration> {
    codes.begin(ALICE, mark, now)
}

/// The counts of the accounts that reached the alarm.
fn guessed(codes: &Codes) -> Vec<u32> {
    let guessed = codes.guessed();
    guessed.into_iter().map(|(_, _, count)| count).collect()
}

fn hours(count: u64) -> Duration {
    Duration::from_secs(count * 60 * 60)
}

/// A hundred checks at once get ten places, with every place still open. The next one waits until the oldest
/// is a day old, also after a good login, and then exactly one place is free.
/// Breaks: a code counts only after its check. A good login clears the codes of the day.
#[test]
fn a_hundred_codes_at_once_get_ten_checks() {
    let ([mark, _], codes, start) = (marks(), Arc::new(Codes::default()), Barrier::new(100));
    let now = Instant::now();
    let held: Vec<_> = std::thread::scope(|scope| {
        let tries: Vec<_> = (0..100)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    begin(&codes, &mark, now)
                })
            })
            .collect();
        tries.into_iter().map(|one| one.join().unwrap()).collect()
    });
    let (open, refused): (Vec<_>, Vec<_>) = held.into_iter().partition(Result::is_ok);
    assert_eq!((open.len(), refused.len()), (10, 90));
    assert!(refused.into_iter().all(|one| one.unwrap_err() == WINDOW));
    let mut open: Vec<_> = open.into_iter().map(Result::unwrap).collect();
    // One of the ten was right, so nine wrong ones stay, and one place is free again.
    let right = open.pop().unwrap();
    open.into_iter().for_each(Place::wrong);
    assert_eq!(right.good(), 9);
    let later = now + hours(1);
    begin(&codes, &mark, later).unwrap().wrong();
    assert_eq!(begin(&codes, &mark, later).unwrap_err(), hours(23));
    let day = now + WINDOW;
    let after: Vec<_> = (0..10).map(|_| begin(&codes, &mark, day)).collect();
    assert_eq!(after.iter().filter(|one| one.is_ok()).count(), 9);
}

/// A place that nothing settles stays a wrong code, and one that is given back counts nothing and clears nothing.
/// Breaks: the drop gives the place back. A place that is given back clears the count since the last good code.
#[test]
fn a_dropped_check_is_a_wrong_code() {
    let ([mark, _], codes, now) = (marks(), Arc::new(Codes::default()), Instant::now());
    for _ in 0..9 {
        drop(begin(&codes, &mark, now).unwrap());
    }
    for _ in 0..20 {
        begin(&codes, &mark, now).unwrap().given_back();
    }
    let last = begin(&codes, &mark, now).unwrap();
    assert!(begin(&codes, &mark, now).is_err());
    // The nine that were dropped count for the alarm too.
    assert_eq!(codes.alarm(ALICE), None);
    last.wrong();
    assert_eq!(codes.alarm(ALICE), Some(10));
    assert_eq!(codes.alarm(ALICE), None);
    assert_eq!(guessed(&codes), [10]);
}

/// The dropped check that reaches the alarm leaves it with the account until somebody looks, also after a good code
/// that cleared the count, and after a new mark.
/// Breaks: a dropped check raises no alarm. A good code takes the alarm away.
#[test]
fn a_dropped_check_owes_its_alarm() {
    let ([old, new], codes, now) = (marks(), Arc::new(Codes::default()), Instant::now());
    let right = begin(&codes, &old, now).unwrap();
    for _ in 0..9 {
        drop(begin(&codes, &old, now).unwrap());
    }
    begin(&codes, &old, now + WINDOW).unwrap().given_back();
    drop(begin(&codes, &old, now + WINDOW).unwrap());
    assert_eq!(right.good(), 10);
    assert!(codes.guessed().is_empty());
    begin(&codes, &new, now + WINDOW * 3).unwrap().given_back();
    assert_eq!(codes.alarm(ALICE), Some(10));
    assert_eq!(codes.alarm(ALICE), None);
    assert_eq!(codes.locked().len(), 0);
}

/// The alarm comes once, at the tenth wrong code since the last good one, however many days that takes. After a
/// good code it can come again.
/// Breaks: the count of the alarm ends with the day. The alarm comes with each code past the tenth.
#[test]
fn the_alarm_has_no_end_in_time() {
    let ([mark, _], codes, start) = (marks(), Arc::new(Codes::default()), Instant::now());
    let wrong = |day: u32| {
        begin(&codes, &mark, start + WINDOW * day).unwrap().wrong();
        codes.alarm(ALICE)
    };
    let alarms: Vec<_> = (0..12).map(wrong).collect();
    assert_eq!(alarms.iter().flatten().collect::<Vec<_>>(), [&10]);
    assert_eq!(alarms[9], Some(10));
    assert_eq!(guessed(&codes), [12]);
    let good = begin(&codes, &mark, start + WINDOW * 12).unwrap().good();
    assert_eq!(good, 12);
    assert!(codes.guessed().is_empty());
    let again: Vec<_> = (13..23).filter_map(wrong).collect();
    assert_eq!(again, [10]);
}

/// A new mark of the account clears both counts, and a check that began under the old one counts nothing under
/// the new. Another account has a count of its own.
/// Breaks: the mark is not asked. An old place settles in the new entry.
#[test]
fn a_new_mark_clears_the_counts() {
    let ([old, new], codes, now) = (marks(), Arc::new(Codes::default()), Instant::now());
    let late = begin(&codes, &old, now).unwrap();
    for _ in 0..9 {
        begin(&codes, &old, now).unwrap().wrong();
    }
    assert!(begin(&codes, &old, now).is_err());
    codes.begin("a-2", &old, now).unwrap().given_back();
    let first = begin(&codes, &new, now).unwrap();
    late.wrong();
    assert_eq!(first.good(), 0);
}

/// A request that comes late with the mark of before takes nothing from the count of now: ten wrong codes under the
/// new mark, one check under the old one, and the count of the new one is still full. The entry of the old mark ends
/// with its day.
/// Break: a mark that is not the one of the entry starts it again.
#[test]
fn a_late_request_with_the_old_mark_clears_nothing() {
    let ([old, new], codes, now) = (marks(), Arc::new(Codes::default()), Instant::now());
    for _ in 0..10 {
        begin(&codes, &new, now).unwrap().wrong();
    }
    begin(&codes, &old, now).unwrap().wrong();
    assert_eq!(begin(&codes, &new, now).unwrap_err(), WINDOW);
    assert_eq!(guessed(&codes), [10]);
    begin(&codes, &new, now + WINDOW).unwrap().wrong();
    assert_eq!(codes.locked()[ALICE].len(), 1);
}

/// An entry goes where nothing of it counts, and one that counts stays.
/// Break: each check leaves an entry for good.
#[test]
fn an_entry_with_no_count_goes() {
    let ([mark, _], codes, now) = (marks(), Arc::new(Codes::default()), Instant::now());
    let _ = begin(&codes, &mark, now).unwrap().good();
    begin(&codes, &mark, now).unwrap().given_back();
    assert_eq!(codes.locked().len(), 0);
    begin(&codes, &mark, now).unwrap().wrong();
    assert_eq!(codes.locked().len(), 1);
}

/// Wrong first codes of a new seed fill the limit and raise no alarm, also where nothing settles them. The wrong
/// codes of a login before them stay as they are. Breaks, each alone: a wrong code counts as one of a login does,
/// and a dropped one does.
#[test]
fn a_wrong_first_code_raises_no_alarm() {
    for dropped in [false, true] {
        let (codes, now) = (Arc::new(Codes::default()), Instant::now());
        let [mark, _] = marks();
        begin(&codes, &mark, now).unwrap().wrong();
        for _ in 1..WRONG_CODES {
            let place = begin(&codes, &mark, now).unwrap().of_a_new_seed();
            if dropped {
                drop(place);
            } else {
                place.wrong();
            }
        }
        assert!(begin(&codes, &mark, now).is_err(), "{dropped}");
        assert_eq!(codes.alarm(ALICE), None, "{dropped}");
        assert_eq!(codes.recovered(ALICE, &mark), 1, "{dropped}");
        let mut right = begin(&codes, &mark, now + WINDOW).unwrap().of_a_new_seed();
        right.found_right();
        drop(right);
        assert_eq!(codes.locked().len(), 0, "{dropped}");
    }
}
