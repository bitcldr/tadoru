use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// Another value of one part of a wait.
type Change = fn(&mut SigningWait);

fn wait(apex: &[u8], kind: WaitKind) -> SigningWait {
    SigningWait {
        apex: apex.to_vec(),
        kind,
        restore: None,
        key_identity: Some([5; 32]),
        serial: Some(6),
        needed_ms: 1_000,
        proved_ms: 500,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 0,
        revision: 4,
    }
}

/// A mark stops the step of its own wait, whatever the row of that wait proved since, and no other.
/// Breaks: compare the revision of the row too. Leave out one part of what a wait is about.
#[test]
fn a_mark_stops_the_step_of_its_wait_alone() {
    let seen = OldSeen::default();
    let read = wait(b"a", WaitKind::Dnskey);
    let _ = seen.set(&read);
    let mut later = read.clone();
    (later.proved_ms, later.boot_ms, later.revision) = (1_000, 900, 9);
    assert!(seen.hold().stop(&read));
    assert!(seen.hold().stop(&later));
    let changes: [(&str, Change); 5] = [
        ("apex", |wait| wait.apex = b"b".to_vec()),
        ("kind", |wait| wait.kind = WaitKind::Signature),
        ("key file", |wait| wait.key_identity = Some([6; 32])),
        ("serial", |wait| wait.serial = Some(7)),
        ("goal", |wait| wait.goal = 1),
    ];
    for (part, change) in changes {
        let mut other = read.clone();
        change(&mut other);
        assert!(!seen.hold().stop(&other), "{part}");
    }
}

/// The write of a look takes its own mark away, and never one that a later look set again.
/// Break: take a mark away by what it is about.
#[test]
fn a_mark_that_is_set_again_outlives_the_write_before() {
    let seen = OldSeen::default();
    let read = wait(b"a", WaitKind::Dnskey);
    let first = seen.set(&read);
    let second = seen.set(&read);
    seen.written(&first);
    assert!(seen.hold().stop(&read));
    let rows = [read.clone()];
    assert_eq!(seen.of_waits(b"a", &rows), std::slice::from_ref(&second));
    seen.written(&second);
    assert!(!seen.hold().stop(&read));
}

/// The next look gets each mark of its zone that has its row still. A mark with no row goes, and the
/// marks of another zone stay.
/// Breaks: keep a mark with no row. Drop the marks of each zone that has no row here.
#[test]
fn the_next_look_gets_the_marks_of_its_rows() {
    let seen = OldSeen::default();
    let rows = [
        wait(b"a", WaitKind::Dnskey),
        wait(b"a", WaitKind::Signature),
        wait(b"b", WaitKind::Dnskey),
    ];
    let marks = rows.each_ref().map(|row| seen.set(row));
    assert_eq!(seen.of_waits(b"a", &rows[..1]), marks[..1]);
    assert!(!seen.hold().stop(&rows[1]), "its row is gone");
    assert_eq!(seen.of_waits(b"b", &rows), marks[2..]);
    assert_eq!(seen.of_waits(b"a", &[]), []);
    assert!(!seen.hold().stop(&rows[0]));
    assert!(seen.hold().stop(&rows[2]));
}

/// While a step holds the marks, no look sets one, and the look that waited sets it after.
/// Break: the step looks at the marks and lets them go.
#[test]
fn a_look_sets_its_mark_before_a_step_or_after_it() {
    let seen = OldSeen::default();
    let read = wait(b"a", WaitKind::Dnskey);
    std::thread::scope(|scope| {
        let held = seen.hold();
        let (said, says) = mpsc::channel();
        let (seen, read) = (&seen, &read);
        scope.spawn(move || {
            let _ = seen.set(read);
            said.send(()).unwrap();
        });
        assert!(says.recv_timeout(Duration::from_millis(50)).is_err());
        assert!(!held.stop(read));
        drop(held);
        says.recv().unwrap();
    });
    assert!(seen.hold().stop(&read));
}

/// A look that says its mark comes stops the step at once, also before it has a thread for the write,
/// and the next look gets the mark where that write never ran.
/// Breaks: a step asks the marks that stand alone. A wait that was said is forgotten.
#[test]
fn a_mark_that_comes_stops_the_step_before_it_stands() {
    let seen = OldSeen::default();
    let read = wait(b"a", WaitKind::Dnskey);
    let held = seen.hold();
    // No wait for the step that holds the marks.
    seen.say(&read);
    assert!(held.stop(&read));
    assert!(!held.stop(&wait(b"b", WaitKind::Dnskey)));
    drop(held);
    assert!(seen.saw_since(b"a", seen.last()));
    let marks = seen.of_waits(b"a", std::slice::from_ref(&read));
    assert_eq!(marks.len(), 1);
    seen.written(&marks[0]);
    assert!(!seen.hold().stop(&read));
}
