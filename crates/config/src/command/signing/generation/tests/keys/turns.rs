//! A change of keys whose signatures are made with no lock, and what other writers do meanwhile.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::super::turns::outside;
use super::doubts::is_held;
use super::*;
use crate::command::signing::guard::hooks::with_later_build;
use crate::command::signing::run::TurnBudget;
use crate::command::signing::run::hooks::at_each_part;
use crate::command::signing::turn::hooks as turns;

/// What comes between the run and the turn that takes its version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Between {
    Nothing,
    /// A save moves the row, so the version no longer fits. The base of the keys stands.
    Save,
    /// Another change of keys is made, so the file in place is not the one that the caller named.
    Keys,
    /// The reason for the change goes.
    Reason,
    /// The name gets a hold, so the zone gets no version.
    Hold,
    /// The zone asks for another algorithm, which the new key has not.
    Policy,
    /// The server stops.
    Stop,
}

/// Hold the zone in the store `file` while `server` serves it, so its records stay in memory.
pub(super) fn hold_now(server: &Server, file: &std::path::Path) {
    let store = rusqlite::Connection::open(file).unwrap();
    let holds = "INSERT INTO signing_holds (apex, name, word, restore_id, since)
                 VALUES (?1, 'example.test', 'none', NULL, 1)";
    store.execute(holds, [wire(APEX)]).unwrap();
    let mut held = server.manager.witness_lock();
    held.as_mut().unwrap().reload().unwrap();
}

/// Each signature is made with no lock, so an update of another zone goes through meanwhile, and
/// nothing of the change is on the disk or in the ledger. The next turn asks the caller for its reason
/// again. It makes one key. Where the key file in place is another one now, the change is refused.
/// A hold or another policy that came meanwhile counts. The share of the memory goes back at each end.
/// Breaks: each turn makes a new key. A key file that came meanwhile goes. The reason is asked once.
/// The row of the ledger comes before the run. The turn that writes takes the hold of the first one. The
/// key is not compared with the policy of now.
#[test]
fn a_change_of_keys_signs_with_no_lock() {
    use Between::*;
    for between in [Nothing, Save, Keys, Reason, Hold, Policy, Stop] {
        let case = format!("{between:?}");
        let zone = Zoned::new();
        let server = Rc::new(zone.start());
        let wall = T0 + 12 * DAY;
        server.hands.wall.store(wall, Ordering::SeqCst);
        let is_gone = Rc::new(Cell::new(false));
        let before = Rc::new(RefCell::new(None));
        let (_hooked, _) = outside({
            let server = Rc::clone(&server);
            let (is_gone, before) = (Rc::clone(&is_gone), Rc::clone(&before));
            let keys = zone.keys.clone();
            let next = zone.disk.path(Which::Next);
            let file = state_root(&zone.disk.dir).join(state::STATE_FILE);
            move |_, run| {
                assert!(!server.has_row("k"));
                assert!(keys.octets(NEXT).is_none() && !next.exists());
                if run > 1 {
                    return;
                }
                server.update("u1", 7).unwrap();
                match between {
                    Nothing => {}
                    Save => drop(server.edit("edit", 2, 9).unwrap()),
                    Keys => *before.borrow_mut() = Some(server.change("other").unwrap()),
                    Reason => is_gone.set(true),
                    Hold => hold_now(&server, &file),
                    Policy => {
                        let other = signed_for(14) + "algorithm = \"ed25519\"\n";
                        let save = || server.save("other-policy", replace(META, &other));
                        with_later_build(save).unwrap();
                    }
                    Stop => server.manager.zones().signing().stop_runs(),
                }
            }
        });
        let (mut judged, mut made) = (0, 0);
        let done = server.change_where(
            "k",
            ("a new key", None),
            &mut |_| {
                judged += 1;
                match is_gone.get() {
                    false => Ok(()),
                    true => Err(CommandError::Storage(StoreError::Failed {
                        operation: "changing a key",
                        problem: String::from("the reason is gone"),
                    })),
                }
            },
            &mut |base| {
                made += 1;
                Ok(new_file(APEX, base.revision))
            },
        );
        // A version that was served counts for a minute, and then only while somebody reads it.
        let later = std::time::Instant::now() + std::time::Duration::from_secs(120);
        for _ in 0..2 {
            drop(server.manager.admission.retired(later));
        }
        assert_eq!(server.manager.admission.used(), 0, "{case}");
        // Another key file in place is refused before the caller is asked again.
        assert!(judged >= 2 || matches!(between, Keys | Stop), "{case}");
        assert_eq!(made, 1, "{case}");
        match between {
            Hold => {
                assert_eq!(done.unwrap().serial, None);
                assert!(is_held(&server));
                assert_eq!(zone.served_key(), Some(zone.from));
                assert_ne!(zone.keys.identity(CURRENT), Some(zone.from));
            }
            Keys => {
                assert!(done.is_err() && !is_open(&done), "{case}: {done:?}");
                assert!(!server.has_row("k"), "{case}");
                let other = before.borrow().clone().unwrap();
                assert_eq!(server.serves().ok(), other.serial, "{case}");
                assert_eq!(zone.keys.identity(CURRENT), Some(other.key), "{case}");
            }
            Reason | Policy | Stop => {
                assert!(done.is_err() && !is_open(&done), "{case}: {done:?}");
                assert!(!server.has_row("k"), "{case}");
                if between != Policy {
                    assert_eq!(server.serves(), Ok(zone.serial), "{case}");
                }
                assert_eq!(zone.keys.identity(CURRENT), Some(zone.from), "{case}");
            }
            _ => {
                let done = done.unwrap();
                assert_eq!(server.serves().ok(), done.serial, "{case}");
                assert_eq!(zone.keys.identity(CURRENT), Some(done.key), "{case}");
                assert_eq!(zone.served_key(), Some(done.key), "{case}");
                assert!(done.serial > Some(zone.serial), "{case}");
            }
        }
        zone.is_clean(&case);
    }
}

/// The zone is too large for the lock. The digest of its source and the difference to the new version
/// come from the work with no lock, and the turn that writes makes neither again. In a hold that came
/// while the server ran, the digest comes the same way.
/// Breaks: the publication makes a copy of the version. The walk makes the digest again. A held zone is
/// read under the lock.
#[test]
fn a_large_change_of_keys_reads_no_zone_under_the_lock() {
    for in_hold in [false, true] {
        let zone = Zoned::new();
        let server = zone.start();
        if in_hold {
            hold_now(&server, &state_root(&zone.disk.dir).join(state::STATE_FILE));
        }
        let parts = Rc::new(RefCell::new(Vec::new()));
        let own = Rc::clone(&parts);
        at_each_part(move |part| own.borrow_mut().push(part));
        let (_hooked, _) = outside(|_, _| {});
        turns::set_budget(Some(TurnBudget::of_records(0)));
        turns::take_digests();
        let done = server.change("k").unwrap();
        at_each_part(|_| {});
        assert_eq!(done.serial.is_none(), in_hold);
        assert_eq!(turns::take_digests(), 0, "{in_hold}");
        assert!(parts.borrow().contains(&"size"), "{in_hold}");
        assert_eq!(parts.borrow().contains(&"difference"), !in_hold);
    }
}

/// A change that a start left takes the place of a large version. That version counts until nobody reads
/// it, as after a change that this process made.
/// Break: the version of a file takes the place of the one before with no count.
#[test]
fn a_large_version_before_counts_after_a_change_that_a_start_left() {
    let zone = Zoned::new();
    let server = zone.start();
    zone.keys.fail("commit", STEP, usize::MAX);
    assert!(is_open(&server.change("k")));
    drop(server);
    let server = zone.start();
    assert_eq!(server.serves(), Ok(zone.serial));
    zone.keys.heal();
    assert_eq!(server.manager.admission.used(), 0);
    turns::set_budget(Some(TurnBudget::of_records(0)));
    assert!(server.settle().is_empty());
    turns::clear();
    assert!(server.serves() > Ok(zone.serial));
    assert!(server.manager.admission.used() > 0);
    zone.is_clean("settled");
}
