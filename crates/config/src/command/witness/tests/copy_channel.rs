//! The channel turn of a secondary under the lock of the applier: a revision that changes how the
//! zone asks its primaries moves the turn before the query path takes the revision, and a zone that
//! leaves moves the cell of its tries before it goes, so no try of the zone before passes its gate
//! again, also where the zone comes back and switches back.

use std::sync::Mutex;

use super::copies::*;
use super::*;
use crate::command::journal::book::ChannelTurn;

/// The revision that writes the `zone.toml` of `copy.test` with `primaries` and `lines`.
fn meta_of(primaries: &str, lines: &str) -> Payload {
    Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"{primaries}\"]\n{lines}"
        ),
    }
}

/// The turn and the cell that a try of `copy.test` takes now.
fn turn_of(manager: &ConfigManager, live: &Live) -> (u64, ChannelTurn) {
    let snapshot = live.snapshot();
    let asked = snapshot.encrypted_secondaries.get(&copy_id());
    let book = manager
        .zones()
        .secondary_book(&snapshot, &copy_id(), asked)
        .unwrap();
    (book.channel_turn, book.channel_cell)
}

/// A revision that makes `copy.test` encrypted at the same address moves the turn before the query
/// path takes it: the commit of the revision, which runs before the publish, already finds the cell
/// moved. The control: a revision that keeps the channel keeps the turn through its commit. Break:
/// the turn moves only at the note after the publish.
#[test]
fn a_switch_moves_the_turn_before_the_query_path_takes_it() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let watched: Arc<Mutex<Option<ChannelTurn>>> = Arc::default();
    let seen: Arc<Mutex<Vec<(u64, u64)>>> = Arc::default();
    let (cell, kept) = (Arc::clone(&watched), Arc::clone(&seen));
    let commit = move |snapshot: &settings::Snapshot| {
        if let Some(cell) = cell.lock().unwrap().as_ref() {
            kept.lock()
                .unwrap()
                .push((snapshot.revision.value(), cell.now()));
        }
    };
    let (manager, live) = opened_with(&dir, NOW + 100, |manager| {
        manager.with_commit(Box::new(commit))
    });
    replay(&manager, &live, true).unwrap();
    let (turn, cell) = turn_of(&manager, &live);
    *watched.lock().unwrap() = Some(cell.clone());
    generation(
        &manager,
        "refresh",
        meta_of("192.0.2.53", "min_refresh = 600\n"),
        NOW + 200,
    );
    let kept_turn = seen.lock().unwrap().last().unwrap().1;
    assert_eq!(
        kept_turn, turn,
        "a revision that keeps the channel moved the turn"
    );
    generation(
        &manager,
        "to-tls",
        meta_of("tls://192.0.2.53", ""),
        NOW + 300,
    );
    let (revision, during) = *seen.lock().unwrap().last().unwrap();
    assert_eq!(revision, live.revision());
    assert_ne!(
        during, turn,
        "the commit of the switch found the turn of the tries before"
    );
    assert_ne!(cell.now(), turn, "the turn went back after the publish");
}

/// A plain zone that leaves, comes back encrypted at the same id, and switches back to plain never
/// gives a try of the zone before a cell that matches its turn: the cell moves before the zone
/// goes, and the zone that comes back takes a cell of its own. Break: the cell of a zone that
/// leaves goes with no move.
#[test]
fn a_zone_that_leaves_and_comes_back_stops_the_tries_before() {
    let (_dir, manager, live) = secondary();
    let (turn, cell) = turn_of(&manager, &live);
    assert_eq!(cell.now(), turn);
    let gone = Payload::DeleteFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
    };
    generation(&manager, "gone", gone, NOW + 200);
    assert_ne!(
        cell.now(),
        turn,
        "the cell of the zone that left still matches its tries"
    );
    let back = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/copy-test/zone.toml"),
        content: String::from(
            "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n",
        ),
    };
    generation(&manager, "back", back, NOW + 300);
    generation(&manager, "to-plain", meta_of("192.0.2.53", ""), NOW + 400);
    assert_ne!(cell.now(), turn, "a try of the zone before matches again");
    let (now, fresh) = turn_of(&manager, &live);
    assert_eq!(fresh.now(), now);
    assert_ne!(now, turn);
}

/// A plain try of a revision before the one that makes the zone encrypted reads its turn once that
/// revision is in force. Its channel is not the one noted for the zone, so it gets a turn that no
/// cell holds, and its gate fails at its first send. The control: before the switch, the plain try
/// gets the turn of its cell. Break: the book grants the turn of the cell with no compare of the
/// channel.
#[test]
fn a_plain_try_of_a_zone_made_encrypted_gets_no_turn() {
    let (_dir, manager, live) = secondary();
    let followed = live.snapshot();
    let (turn, cell) = turn_of(&manager, &live);
    assert_eq!(cell.now(), turn);
    generation(
        &manager,
        "to-tls",
        meta_of("tls://192.0.2.53", ""),
        NOW + 200,
    );
    let book = manager
        .zones()
        .secondary_book(
            &followed,
            &copy_id(),
            followed.encrypted_secondaries.get(&copy_id()),
        )
        .unwrap();
    assert_ne!(book.channel_turn, book.channel_cell.now());
}

/// The manager over `dir` with a commit hook that panics once each time the flag is set, after the
/// replay of the start, and that flag.
pub(super) fn panicking_commit(
    dir: &tempfile::TempDir,
) -> (ConfigManager, Arc<Live>, Arc<std::sync::atomic::AtomicBool>) {
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&armed);
    let commit = move |_: &settings::Snapshot| {
        if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a commit hook that panics once");
        }
    };
    let (manager, live) = opened_with(dir, NOW + 100, |manager| {
        manager.with_commit(Box::new(commit))
    });
    replay(&manager, &live, true).unwrap();
    (manager, live, armed)
}

/// Run the revision `name` that writes `primaries` and `lines` at `now`, which must panic.
pub(super) fn unwound(manager: &ConfigManager, name: &str, primaries: &str, lines: &str, now: i64) {
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(manager, name, meta_of(primaries, lines), now);
    }));
    assert!(failed.is_err(), "{name} did not panic");
}

/// A publish whose commit hook panics, after the switch of `copy.test` to TLS moved its turn,
/// leaves `Live` at the plain revision before it, while the query path may serve the new one. A try
/// that reads its book then gets a turn that no cell holds. A later revision with the channel of
/// the failed one moves the turn again, since the notes still hold the revision in force, and
/// settles the zone. Breaks: no denial of a zone that the publish left unsettled; the move before
/// the publish writes the notes too.
#[test]
fn a_publish_that_unwinds_in_its_commit_leaves_the_zone_denied() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&armed);
    let commit = move |_: &settings::Snapshot| {
        if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a commit hook that panics once");
        }
    };
    let (manager, live) = opened_with(&dir, NOW + 100, |manager| {
        manager.with_commit(Box::new(commit))
    });
    replay(&manager, &live, true).unwrap();
    let (turn, cell) = turn_of(&manager, &live);
    let before = live.revision();
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(
            &manager,
            "to-tls",
            meta_of("tls://192.0.2.53", ""),
            NOW + 200,
        );
    }));
    assert!(failed.is_err(), "the commit hook did not panic");
    assert_eq!(
        live.revision(),
        before,
        "the revision before stays published"
    );
    assert!(!live.snapshot().encrypted_secondaries.contains(&copy_id()));
    let moved = cell.now();
    assert_ne!(moved, turn, "the turn did not move before the activation");
    let (denied, _) = turn_of(&manager, &live);
    assert_ne!(
        denied,
        cell.now(),
        "a fresh try of the unsettled zone may send"
    );
    generation(
        &manager,
        "to-tls-again",
        meta_of("tls://192.0.2.53", "min_refresh = 600\n"),
        NOW + 300,
    );
    assert!(live.snapshot().encrypted_secondaries.contains(&copy_id()));
    assert_ne!(
        cell.now(),
        moved,
        "the revision of the failed channel moved no turn"
    );
}

/// A publish that unwinds after `Live` took its revision, here in the step after the store, has
/// that revision in force: its note runs, so the zone that it makes plain again is settled, and a
/// try that reads its book gets the turn of its cell. Break: an unwound publish never notes.
#[cfg(debug_assertions)]
#[test]
fn a_publish_that_unwinds_after_its_store_settles_the_zone() {
    let (_dir, manager, live) = secondary();
    generation(
        &manager,
        "to-tls",
        meta_of("tls://192.0.2.53", ""),
        NOW + 200,
    );
    live.set_after_store_for_tests(Box::new(|| panic!("a step after the store that panics")));
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(&manager, "to-plain", meta_of("192.0.2.53", ""), NOW + 300);
    }));
    assert!(failed.is_err(), "the step after the store did not panic");
    assert!(!live.snapshot().encrypted_secondaries.contains(&copy_id()));
    let (turn, cell) = turn_of(&manager, &live);
    assert_eq!(turn, cell.now(), "the plain zone in force stays denied");
}

/// A publish that unwinds before its activation, here in a step of the publish right before it,
/// never reached the query path, so the plain revision in force still serves: the turn of
/// `copy.test` goes back, a try that read it before passes its gate again, and a fresh try gets the
/// same turn. The same switch then moves the turn, as the notes still hold the plain revision.
/// Break: a publish that unwound before its activation leaves the zone denied.
#[cfg(debug_assertions)]
#[test]
fn a_publish_that_unwinds_before_its_activation_gives_the_turn_back() {
    let (_dir, manager, live) = secondary();
    let (turn, cell) = turn_of(&manager, &live);
    let before = live.revision();
    live.set_before_activate_for_tests(Box::new(|| {
        panic!("a step before the activation that panics")
    }));
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(
            &manager,
            "to-tls",
            meta_of("tls://192.0.2.53", ""),
            NOW + 200,
        );
    }));
    assert!(
        failed.is_err(),
        "the step before the activation did not panic"
    );
    assert_eq!(
        live.revision(),
        before,
        "the revision before stays published"
    );
    assert_eq!(
        cell.now(),
        turn,
        "the turn of the revision in force did not come back"
    );
    let (fresh, _) = turn_of(&manager, &live);
    assert_eq!(fresh, turn, "a fresh try of the zone in force is denied");
    generation(
        &manager,
        "to-tls-again",
        meta_of("tls://192.0.2.53", ""),
        NOW + 300,
    );
    assert!(live.snapshot().encrypted_secondaries.contains(&copy_id()));
    assert_ne!(cell.now(), turn, "the switch moved no turn");
}

/// A publish whose commit hook panics leaves `copy.test` unsettled. A second publish of the switch
/// then unwinds before its activation. Its turns go back, but the zone stays unsettled, as the
/// query path can still serve the first one: a fresh try is denied. A publish that works settles
/// the zone, and a switch back to plain gives a fresh try the turn of its cell again. Break: the
/// unwind before the activation settles a zone that an earlier unwind left unsettled.
#[cfg(debug_assertions)]
#[test]
fn a_second_unwind_keeps_the_zone_that_the_first_left_unsettled() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let (manager, live, armed) = panicking_commit(&dir);
    let (turn, cell) = turn_of(&manager, &live);
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    unwound(&manager, "to-tls", "tls://192.0.2.53", "", NOW + 200);
    live.set_before_activate_for_tests(Box::new(|| {
        panic!("a step before the activation that panics")
    }));
    unwound(&manager, "to-tls-again", "tls://192.0.2.53", "", NOW + 300);
    assert!(!live.snapshot().encrypted_secondaries.contains(&copy_id()));
    assert_ne!(cell.now(), turn, "the turn of the plain try came back");
    let (denied, _) = turn_of(&manager, &live);
    assert_ne!(denied, cell.now(), "the second unwind settled the zone");
    generation(
        &manager,
        "to-tls-done",
        meta_of("tls://192.0.2.53", ""),
        NOW + 400,
    );
    generation(&manager, "to-plain", meta_of("192.0.2.53", ""), NOW + 500);
    let (fresh, now) = turn_of(&manager, &live);
    assert_eq!(
        fresh,
        now.now(),
        "a publish that worked left the zone unsettled"
    );
}

/// A publish whose commit hook panics before any read of the book since the start still leaves
/// `copy.test` unsettled: the publish seeds the notes from the revision in force first, so its
/// switch moves the turn. Break: a publish that finds no notes moves and marks nothing.
#[test]
fn an_unwind_before_any_read_leaves_the_zone_unsettled() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let (manager, live, armed) = panicking_commit(&dir);
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    unwound(&manager, "to-tls", "tls://192.0.2.53", "", NOW + 200);
    assert!(!live.snapshot().encrypted_secondaries.contains(&copy_id()));
    let (denied, cell) = turn_of(&manager, &live);
    assert_ne!(
        denied,
        cell.now(),
        "a fresh try of the unsettled zone may send"
    );
}

/// A publish that unwinds after `Live` took its switch of `copy.test` to TLS has that revision in
/// force. A plain try that read its turn before it fails its gate, and a fresh try that follows the
/// plain revision is denied. Break: the unwind after the store puts the turns back.
#[cfg(debug_assertions)]
#[test]
fn a_switch_that_unwinds_after_its_store_stops_the_plain_tries() {
    let (_dir, manager, live) = secondary();
    let followed = live.snapshot();
    let (turn, cell) = turn_of(&manager, &live);
    live.set_after_store_for_tests(Box::new(|| panic!("a step after the store that panics")));
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(
            &manager,
            "to-tls",
            meta_of("tls://192.0.2.53", ""),
            NOW + 200,
        );
    }));
    assert!(failed.is_err(), "the step after the store did not panic");
    assert!(live.snapshot().encrypted_secondaries.contains(&copy_id()));
    assert_ne!(
        cell.now(),
        turn,
        "a plain try of the revision before passes its gate"
    );
    let book = manager
        .zones()
        .secondary_book(
            &followed,
            &copy_id(),
            followed.encrypted_secondaries.get(&copy_id()),
        )
        .unwrap();
    assert_ne!(book.channel_turn, book.channel_cell.now());
}

/// A publish that adds the plain secondary `new.test` and unwinds after `Live` took it notes the
/// zone as a publish that works does, so its book has a generation and a try can read it, and the
/// readers of revisions wake. Breaks: the unwind after the store notes the channels alone; the wake
/// comes after the step that unwinds.
#[cfg(debug_assertions)]
#[test]
fn a_secondary_that_a_publish_adds_before_it_unwinds_can_refresh() {
    let (_dir, manager, live) = secondary();
    let _ = turn_of(&manager, &live);
    let mut revisions = live.changed();
    let _ = revisions.borrow_and_update();
    live.set_after_store_for_tests(Box::new(|| panic!("a step after the store that panics")));
    let added = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/new-test/zone.toml"),
        content: String::from(
            "name = \"new.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.54\"]\n",
        ),
    };
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(&manager, "add", added, NOW + 200);
    }));
    assert!(failed.is_err(), "the step after the store did not panic");
    let id = zone::ZoneId::new("new-test").unwrap();
    assert!(live.snapshot().secondaries.contains(&id));
    let book = manager.zones().secondary_book(&live.snapshot(), &id, None);
    assert!(book.is_some(), "the added secondary has no generation");
    assert!(
        revisions.has_changed().unwrap(),
        "the readers of revisions did not wake"
    );
    assert_eq!(*revisions.borrow(), live.revision());
}

/// The book of the secondary `id` as a try of it reads it now: its turn and its cell.
#[cfg(debug_assertions)]
fn turn_of_zone(manager: &ConfigManager, live: &Live, id: &zone::ZoneId) -> (u64, ChannelTurn) {
    let snapshot = live.snapshot();
    let book = manager
        .zones()
        .secondary_book(&snapshot, id, snapshot.encrypted_secondaries.get(id))
        .unwrap();
    (book.channel_turn, book.channel_cell)
}

/// The `zone.toml` of the secondary `other.test` with `primaries`.
#[cfg(debug_assertions)]
fn other_meta(primaries: &str) -> (std::path::PathBuf, String) {
    (
        std::path::PathBuf::from("zones/other-test/zone.toml"),
        format!("name = \"other.test\"\nkind = \"secondary\"\nprimaries = [\"{primaries}\"]\n"),
    )
}

/// A commit hook that panics leaves `copy.test` unsettled. A second publish switches both it and
/// the plain sibling `other.test` to TLS, and unwinds before its activation. The mark is per zone:
/// `copy.test` stays denied, and `other.test`, which only this publish marked, gets its turn back,
/// so a plain try of it that read the turn before passes its gate, and a fresh try is not denied.
/// Break: each move records whether any zone was unsettled, in place of its own zone.
#[cfg(debug_assertions)]
#[test]
fn an_unwind_before_the_activation_settles_only_the_zones_that_it_marked() {
    let (dir, manager, _live) = secondary();
    drop(manager);
    let (manager, live, armed) = panicking_commit(&dir);
    let (path, content) = other_meta("192.0.2.54");
    generation(
        &manager,
        "other",
        Payload::CreateFile { path, content },
        NOW + 150,
    );
    let other = zone::ZoneId::new("other-test").unwrap();
    let (copy_turn, copy_cell) = turn_of(&manager, &live);
    let (other_turn, other_cell) = turn_of_zone(&manager, &live, &other);
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    unwound(&manager, "to-tls", "tls://192.0.2.53", "", NOW + 200);
    assert_ne!(copy_cell.now(), copy_turn);
    assert_eq!(
        other_cell.now(),
        other_turn,
        "the first unwind moved the sibling"
    );
    live.set_before_activate_for_tests(Box::new(|| {
        panic!("a step before the activation that panics")
    }));
    let (path, content) = other_meta("tls://192.0.2.54");
    let both = Payload::Batch(vec![
        meta_of("tls://192.0.2.53", "min_refresh = 600\n"),
        Payload::ReplaceFile { path, content },
    ]);
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        generation(&manager, "both-to-tls", both, NOW + 300);
    }));
    assert!(
        failed.is_err(),
        "the step before the activation did not panic"
    );
    let (denied, _) = turn_of(&manager, &live);
    assert_ne!(
        denied,
        copy_cell.now(),
        "the zone that the first unwind left is settled"
    );
    assert_eq!(
        other_cell.now(),
        other_turn,
        "the turn of the sibling did not come back"
    );
    let (fresh, _) = turn_of_zone(&manager, &live, &other);
    assert_eq!(fresh, other_turn, "the sibling stays denied");
}
