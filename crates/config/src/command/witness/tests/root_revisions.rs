//! The local root through the revisions: the generation that a change of what a revision says of
//! it moves, the state that every revision publishes after its snapshot, the refusals of a load
//! and of a check that the revision gives, the token of a try across a delete and a re-create, the
//! files of a deleted local root, the check of a copy, and the watch of the state.

use std::sync::{Mutex, OnceLock};
use tadoru_core::Revision;

use super::copies::*;
use super::root_loads::*;
use super::*;
use crate::command::copies::root::RootCheck;
use crate::command::copies::{AskHolds, CheckRefused, CopyFiles, CopyGone, LoadRefused, hooks};
use settings::local_root_state::RootUse;

/// The generation of the local root that `live` publishes.
fn generation_of(live: &Live) -> u64 {
    live.local_root().generation().value()
}

/// A revision `name` at `now` that writes the `zone.toml` of the local root from 192.0.2.53 with
/// `lines`. The check of a hand edit refuses an edit of the `zone.toml` of a local root in this
/// build, because no file holds its records, so the test skips it.
fn edit_root(manager: &ConfigManager, name: &str, lines: &str, now: i64) {
    crate::command::hand_edit::uncheck_hand_edits();
    generation(manager, name, root_meta_now(&["192.0.2.53"], lines), now);
}

/// A check that worked of the copy of the root at `serial`, from `from` at `now`, with the token
/// that `live` holds now.
fn root_check(live: &Live, serial: u32, from: std::net::SocketAddr, now: i64) -> RootCheck {
    RootCheck {
        since: live.local_root().since(),
        serial: Serial::new(serial),
        from,
        at: at(now),
        expire: None,
        holds: Box::new(|| AskHolds::Holds),
    }
}

/// What a check moves: the text of `secondary.checked`, the row of `.`, and the deadline of the
/// copy in the book.
fn checked_standing(
    manager: &ConfigManager,
    live: &Live,
) -> (
    Option<String>,
    Option<WitnessRow>,
    Option<std::time::SystemTime>,
) {
    (
        root_check_on_disk(manager),
        root_row(manager),
        live.local_root().copy().map(|held| held.deadline().at()),
    )
}

/// A revision that turns the local root off moves the generation by one and keeps the copy, and
/// one that turns it on again moves it again. Break: the note compares without `enabled`.
#[test]
fn a_revision_that_turns_the_zone_off_moves_the_generation() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let before = generation_of(&live);
    edit_root(&manager, "root-off", "enabled = false\n", NOW + 300);
    assert_eq!(generation_of(&live), before + 1);
    assert_eq!(live.local_root().usage(), RootUse::Off);
    assert!(live.local_root().copy().is_some());
    edit_root(&manager, "root-on", "", NOW + 400);
    assert_eq!(generation_of(&live), before + 2);
    assert_eq!(live.local_root().usage(), RootUse::Usable);
}

/// A revision that deletes the local root drops the copy from the book, moves the generation, and
/// sets the cell of the records that the set leaves free to 0. Break: the drop left out.
#[test]
fn a_revision_that_deletes_the_local_root_drops_the_copy() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, &root_lines(3)), NOW + 200).unwrap();
    assert_eq!(live.record_reserve().get(), 7);
    let before = generation_of(&live);
    generation(&manager, "root-gone", root_deleted(), NOW + 300);
    let state = live.local_root();
    assert!(state.zone().is_none());
    assert!(state.copy().is_none());
    assert_eq!(state.generation().value(), before + 1);
    assert_eq!(live.record_reserve().get(), 0);
}

/// A revision that names other sources moves the generation by one. Break: the note compares
/// without the sources.
#[test]
fn a_revision_with_new_primaries_moves_the_generation() {
    let (_dir, manager, live) = rooted();
    let before = generation_of(&live);
    let since = live.local_root().since();
    crate::command::hand_edit::uncheck_hand_edits();
    generation(
        &manager,
        "root-moved",
        root_meta_now(&["192.0.2.54"], ""),
        NOW + 300,
    );
    assert_eq!(generation_of(&live), before + 1);
    assert_eq!(live.local_root().since(), since);
}

/// A revision to `resolution = "forward"` makes the local root idle and moves the generation, and
/// the revision back moves it again. Break: the use of a local root skips the mode of the server.
#[test]
fn a_revision_to_forward_moves_the_generation_and_back() {
    let (_dir, manager, live) = rooted();
    let before = generation_of(&live);
    let forward = server_toml("resolution = \"forward\"\n");
    generation(&manager, "forward", forward, NOW + 300);
    assert_eq!(live.local_root().usage(), RootUse::Forwarding);
    assert_eq!(generation_of(&live), before + 1);
    generation(&manager, "recurse", server_toml(RECURSE), NOW + 400);
    assert_eq!(live.local_root().usage(), RootUse::Usable);
    assert_eq!(generation_of(&live), before + 2);
}

/// A revision that turns off validation makes the local root idle and moves the generation, and
/// the revision back moves it again. Break: the use of a local root skips `dnssec_validation`.
#[test]
fn a_revision_that_turns_off_validation_moves_the_generation_and_back() {
    let (_dir, manager, live) = rooted();
    let before = generation_of(&live);
    let blind = server_toml(&format!("{RECURSE}dnssec_validation = false\n"));
    generation(&manager, "blind", blind, NOW + 300);
    assert_eq!(live.local_root().usage(), RootUse::NotValidating);
    assert_eq!(generation_of(&live), before + 1);
    generation(&manager, "validating", server_toml(RECURSE), NOW + 400);
    assert_eq!(live.local_root().usage(), RootUse::Usable);
    assert_eq!(generation_of(&live), before + 2);
}

/// A revision that changes a clamp of `[zones]` alone keeps what the revision says of the local
/// root: the generation and the token stay, and the state follows the revision with a move of the
/// watch. Breaks: the publish skipped for a revision with the same note, and the generation moved
/// for it.
#[test]
fn a_revision_that_keeps_noted_moves_the_state_and_keeps_the_generation() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let before = live.local_root();
    let changed = live.local_root_changed();
    let clamped = server_toml(&format!("{RECURSE}[zones]\nmin_refresh = 600\n"));
    generation(&manager, "clamped", clamped, NOW + 300);
    assert!(changed.has_changed().unwrap());
    let after = live.local_root();
    assert_eq!(after.revision(), live.snapshot().revision);
    assert_ne!(after.revision(), before.revision());
    assert_eq!(after.generation(), before.generation());
    assert_eq!(after.since(), before.since());
    assert_eq!(after.copy().unwrap().serial(), Serial::new(5));
}

/// A load of a local root that is off, idle, at another id, or from a source that the revision
/// does not name is refused, and writes nothing. Breaks, one for each: the check of `enabled`, of
/// the use, of the id, and of the source left out.
#[test]
fn a_load_of_a_zone_off_idle_gone_or_from_another_source_is_refused() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();

    let stranger: std::net::SocketAddr = "192.0.2.99:53".parse().unwrap();
    let before = root_standing(&manager, &live);
    let load = root_load_from(&manager, &live, root_of(6, ""), stranger, NOW + 250);
    let refused = manager
        .zones()
        .load_root(load, UnixSeconds::new(NOW + 250))
        .map(|_| ());
    assert!(
        matches!(&refused, Err(LoadRefused::Gone(CopyGone::Primary { from, .. })) if *from == stranger),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);

    let elsewhere = zone::ZoneId::new("elsewhere").unwrap();
    let records = root_of(6, "").received().cloned().collect();
    let copy = zone::copy::RootRecords::whole(elsewhere.clone(), records).unwrap();
    let load = root_load_from(&manager, &live, copy, source(), NOW + 260);
    let refused = manager
        .zones()
        .load_root(load, UnixSeconds::new(NOW + 260))
        .map(|_| ());
    assert!(
        matches!(&refused, Err(LoadRefused::Gone(CopyGone::LocalRoot(id))) if *id == elsewhere),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);

    edit_root(&manager, "root-off", "enabled = false\n", NOW + 300);
    let before = root_standing(&manager, &live);
    let refused = load_root(&manager, &live, root_of(6, ""), NOW + 310);
    assert!(matches!(refused, Err(LoadRefused::Off)), "{refused:?}");
    assert_eq!(root_standing(&manager, &live), before);

    edit_root(&manager, "root-on", "", NOW + 400);
    let forward = server_toml("resolution = \"forward\"\n");
    generation(&manager, "forward", forward, NOW + 410);
    let before = root_standing(&manager, &live);
    let refused = load_root(&manager, &live, root_of(6, ""), NOW + 420);
    assert!(
        matches!(
            refused,
            Err(LoadRefused::Gone(CopyGone::Idle {
                usage: RootUse::Forwarding,
                ..
            }))
        ),
        "{refused:?}"
    );
    assert_eq!(root_standing(&manager, &live), before);
}

/// A try reads the token, then a revision deletes the local root and the next makes it again at
/// the same id and source before the lock. The load answers `Left` and the check answers
/// `Refused(Left)`, and neither writes. Break: the compare of the token left out.
#[test]
fn a_stale_load_and_a_stale_check_are_refused_after_a_recreate() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let recreate = |name: &'static str, now: i64| {
        move |manager: &ConfigManager| {
            generation(manager, &format!("{name}-gone"), root_deleted(), now);
            let made = root_meta(&["192.0.2.53"], "");
            generation(manager, &format!("{name}-again"), made, now + 1);
        }
    };

    let load = root_load_from(&manager, &live, root_of(6, ""), source(), NOW + 300);
    let since = load.since;
    hooks::before_next_lock(recreate("load", NOW + 300));
    let refused = manager
        .zones()
        .load_root(load, UnixSeconds::new(NOW + 310))
        .map(|_| ());
    assert!(matches!(refused, Err(LoadRefused::Left)), "{refused:?}");
    assert_ne!(live.local_root().since(), since);
    assert!(live.local_root().copy().is_none());
    assert_eq!(root_on_disk(&manager), Some(5));

    load_root(&manager, &live, root_of(6, ""), NOW + 400).unwrap();
    let before = checked_standing(&manager, &live);
    let check = root_check(&live, 6, source(), NOW + 500);
    hooks::before_next_lock(recreate("check", NOW + 500));
    let refused = manager
        .zones()
        .checked_root(&root_id(), &check, UnixSeconds::new(NOW + 510))
        .map(|_| ());
    assert!(
        matches!(refused, Err(CheckRefused::Refused(LoadRefused::Left))),
        "{refused:?}"
    );
    assert_eq!(checked_standing(&manager, &live).0, before.0);
    assert_eq!(checked_standing(&manager, &live).1, before.1);
}

/// While the book holds the copy of the local root, its files stay. Once a revision deletes the
/// local root, the book drops the copy and the files can go. Break: the deletion reads the copies
/// of the secondaries alone.
#[test]
fn a_deleted_local_root_leaves_the_book_and_its_files_can_go() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let held = manager.zones().remove_copy_files(&root_id()).unwrap();
    assert!(matches!(held, CopyFiles::Held), "{held:?}");
    assert_eq!(root_on_disk(&manager), Some(5));
    generation(&manager, "root-gone", root_deleted(), NOW + 300);
    let removed = manager.zones().remove_copy_files(&root_id()).unwrap();
    assert!(matches!(removed, CopyFiles::Removed(true)), "{removed:?}");
    assert_eq!(root_on_disk(&manager), None);
}

/// A check at the serial of the copy writes `secondary.checked`, moves the deadline of the copy in
/// the book, raises the largest EXPIRE of the row where the row holds less, and moves no
/// generation. Break: the write of the row left out of the check.
#[cfg(debug_assertions)]
#[test]
fn a_check_at_the_serial_of_the_copy_moves_its_deadline_and_raises_its_row() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let row = root_row(&manager).unwrap();
    {
        let mut witness = manager.witness_lock();
        let held = witness.as_mut().unwrap();
        let lowered = WitnessRow {
            max_expire: Some(100),
            ..row.clone()
        };
        held.store.write_row_as_is(&lowered).unwrap();
        held.reload().unwrap();
    }
    let generation = generation_of(&live);
    let before = checked_standing(&manager, &live);
    let check = root_check(&live, 5, source(), NOW + 400);
    let held = manager
        .zones()
        .checked_root(&root_id(), &check, UnixSeconds::new(NOW + 400))
        .unwrap();
    let raised = root_row(&manager).unwrap();
    assert_eq!(raised.max_expire, Some(WEEK));
    assert_eq!((raised.serial, raised.digest), (row.serial, row.digest));
    assert_ne!(root_check_on_disk(&manager), before.0);
    assert_eq!(
        held.deadline().at(),
        at(NOW + 400 + i64::from(WEEK)),
        "the deadline moves to a week after the check"
    );
    assert_eq!(
        live.local_root().copy().unwrap().deadline().at(),
        held.deadline().at()
    );
    assert_eq!(generation_of(&live), generation);
}

/// A check that the revision refuses writes nothing: a serial that the book does not hold, a local
/// root turned off, an idle one, and a check from a source that the revision does not name. The
/// check on the disk, the row and the deadline stay. Break: step 1 of a load left out of the check.
#[test]
fn a_check_that_the_revision_refuses_writes_nothing() {
    let (_dir, manager, live) = rooted();
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    let id = root_id();
    let before = checked_standing(&manager, &live);

    let refused = manager
        .zones()
        .checked_root(
            &id,
            &root_check(&live, 6, source(), NOW + 300),
            UnixSeconds::new(NOW + 300),
        )
        .map(|_| ());
    assert!(
        matches!(refused, Err(CheckRefused::NotHeld { .. })),
        "{refused:?}"
    );
    let stranger: std::net::SocketAddr = "192.0.2.99:53".parse().unwrap();
    let refused = manager
        .zones()
        .checked_root(
            &id,
            &root_check(&live, 5, stranger, NOW + 310),
            UnixSeconds::new(NOW + 310),
        )
        .map(|_| ());
    assert!(
        matches!(
            refused,
            Err(CheckRefused::Refused(LoadRefused::Gone(
                CopyGone::Primary { .. }
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(checked_standing(&manager, &live), before);

    edit_root(&manager, "root-off", "enabled = false\n", NOW + 400);
    let refused = manager
        .zones()
        .checked_root(
            &id,
            &root_check(&live, 5, source(), NOW + 410),
            UnixSeconds::new(NOW + 410),
        )
        .map(|_| ());
    assert!(
        matches!(refused, Err(CheckRefused::Refused(LoadRefused::Off))),
        "{refused:?}"
    );
    assert_eq!(checked_standing(&manager, &live), before);

    edit_root(&manager, "root-on", "", NOW + 500);
    let blind = server_toml(&format!("{RECURSE}dnssec_validation = false\n"));
    generation(&manager, "blind", blind, NOW + 510);
    let refused = manager
        .zones()
        .checked_root(
            &id,
            &root_check(&live, 5, source(), NOW + 520),
            UnixSeconds::new(NOW + 520),
        )
        .map(|_| ());
    assert!(
        matches!(
            refused,
            Err(CheckRefused::Refused(LoadRefused::Gone(CopyGone::Idle {
                usage: RootUse::NotValidating,
                ..
            })))
        ),
        "{refused:?}"
    );
    assert_eq!(checked_standing(&manager, &live), before);
}

/// The watch of the local root moves at a load and at each revision, and not at a check, which
/// moves no generation. Break: the send of the watch left out.
#[test]
fn the_watch_of_the_local_root_moves_at_a_load_and_at_each_revision() {
    let (_dir, manager, live) = rooted();
    let mut changed = live.local_root_changed();
    assert!(!changed.has_changed().unwrap());
    load_root(&manager, &live, root_of(5, ""), NOW + 200).unwrap();
    assert!(changed.has_changed().unwrap());
    changed.borrow_and_update();
    let check = root_check(&live, 5, source(), NOW + 300);
    manager
        .zones()
        .checked_root(&root_id(), &check, UnixSeconds::new(NOW + 300))
        .unwrap();
    assert!(!changed.has_changed().unwrap());
    generation(
        &manager,
        "note",
        crate::command::journal::updates::tests::note(),
        NOW + 400,
    );
    assert!(changed.has_changed().unwrap());
}

/// What the commit of each revision saw of `Live`: the revision that it commits, the revision of
/// the snapshot in force, and the revision of the state of the local root.
#[derive(Default)]
struct Seen {
    live: OnceLock<Arc<Live>>,
    seen: Mutex<Vec<(Revision, Revision, Revision)>>,
}

/// The commit of a test, which reads `Live` before the publish of each revision.
struct Watching(Arc<Seen>);

impl crate::command::Committed for Watching {
    fn commit(&self, snapshot: &settings::live::Snapshot) {
        if let Some(live) = self.0.live.get() {
            let seen = (
                snapshot.revision,
                live.snapshot().revision,
                live.local_root().revision(),
            );
            self.0
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(seen);
        }
    }
}

/// A reader never sees the state of the local root ahead of the snapshot in force: before the
/// publish of a revision, the state holds the revision before, and after it both hold the new
/// one. Break: the state published before the snapshot.
#[test]
fn a_reader_never_sees_the_state_ahead_of_the_snapshot() {
    let seen = Arc::new(Seen::default());
    let watching = Watching(Arc::clone(&seen));
    let (_dir, manager, live) = rooted_with(|manager| manager.with_commit(Box::new(watching)));
    seen.live.set(Arc::clone(&live)).ok();
    let before = live.snapshot().revision;
    edit_root(&manager, "off", "enabled = false\n", NOW + 300);
    let after = live.snapshot().revision;
    let seen = seen
        .seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(seen, vec![(after, before, before)]);
    assert_eq!(live.local_root().revision(), after);
    assert_eq!(live.local_root().usage(), RootUse::Off);
}
