//! The count of the wrong codes: what fills it, what clears it, and what it holds in memory.

use std::sync::Barrier;

use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;

const ALICE: (&str, &str) = ("a-1", "alice");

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

fn begin<'a>(codes: &'a Codes, mark: &AccountMark, now: Instant) -> Result<Place<'a>, Duration> {
    codes.begin(ALICE, mark, now)
}

fn hours(count: u64) -> Duration {
    Duration::from_secs(count * 60 * 60)
}

/// A hundred checks at once get ten places, with every place still open. The next one waits until the oldest
/// is a day old, also after a good login, and then exactly one place is free.
/// Breaks: a code counts only after its check. A good login clears the codes of the day.
#[test]
fn a_hundred_codes_at_once_get_ten_checks() {
    let ([mark, _], codes, start) = (marks(), Codes::default(), Barrier::new(100));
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
    for place in open {
        assert_eq!(place.wrong(), None);
    }
    assert_eq!(right.good(), 9);
    let later = now + hours(1);
    assert_eq!(begin(&codes, &mark, later).unwrap().wrong(), None);
    assert_eq!(begin(&codes, &mark, later).unwrap_err(), hours(23));
    let day = now + WINDOW;
    let after: Vec<_> = (0..10).map(|_| begin(&codes, &mark, day)).collect();
    assert_eq!(after.iter().filter(|one| one.is_ok()).count(), 9);
}

/// A place that nothing settles stays a wrong code, and one that is given back counts nothing and clears nothing.
/// Breaks: the drop gives the place back. A place that is given back clears the count since the last good code.
#[test]
fn a_dropped_check_is_a_wrong_code() {
    let ([mark, _], codes, now) = (marks(), Codes::default(), Instant::now());
    for _ in 0..9 {
        drop(begin(&codes, &mark, now).unwrap());
    }
    for _ in 0..20 {
        begin(&codes, &mark, now).unwrap().given_back();
    }
    let last = begin(&codes, &mark, now).unwrap();
    assert!(begin(&codes, &mark, now).is_err());
    // The nine that were dropped count for the alarm too.
    assert_eq!(last.wrong(), Some(10));
    assert_eq!(codes.guessed(), [(String::from("alice"), 10)]);
}

/// The alarm comes once, at the tenth wrong code since the last good one, however many days that takes. After a
/// good code it can come again.
/// Breaks: the count of the alarm ends with the day. The alarm comes with each code past the tenth.
#[test]
fn the_alarm_has_no_end_in_time() {
    let ([mark, _], codes, start) = (marks(), Codes::default(), Instant::now());
    let wrong = |day: u32| begin(&codes, &mark, start + WINDOW * day).unwrap().wrong();
    let alarms: Vec<_> = (0..12).map(wrong).collect();
    assert_eq!(alarms.iter().flatten().collect::<Vec<_>>(), [&10]);
    assert_eq!(alarms[9], Some(10));
    assert_eq!(codes.guessed(), [(String::from("alice"), 12)]);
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
    let ([old, new], codes, now) = (marks(), Codes::default(), Instant::now());
    let late = begin(&codes, &old, now).unwrap();
    for _ in 0..9 {
        let _ = begin(&codes, &old, now).unwrap().wrong();
    }
    assert!(begin(&codes, &old, now).is_err());
    codes.begin(("a-2", "bob"), &old, now).unwrap().given_back();
    let first = begin(&codes, &new, now).unwrap();
    assert_eq!(late.wrong(), None);
    assert_eq!(first.good(), 0);
    assert!(codes.guessed().is_empty());
}

/// An entry goes where nothing of it counts, and one that counts stays.
/// Break: each check leaves an entry for good.
#[test]
fn an_entry_with_no_count_goes() {
    let ([mark, _], codes, now) = (marks(), Codes::default(), Instant::now());
    let _ = begin(&codes, &mark, now).unwrap().good();
    begin(&codes, &mark, now).unwrap().given_back();
    assert_eq!(codes.locked().len(), 0);
    let _ = begin(&codes, &mark, now).unwrap().wrong();
    assert_eq!(codes.locked().len(), 1);
}
