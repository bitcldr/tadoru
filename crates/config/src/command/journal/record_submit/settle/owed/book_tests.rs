//! The tests of a result owed that set or read the book of the zones of the applier.

use super::super::Served;
use super::tests::*;
use super::*;

/// A zone that holds a head of another journal before the try, as one made again with
/// another journal would, is another life of the zone: the try settles the ledger alone and
/// leaves that head, and a ledger that disagrees stops no zone.
#[test]
fn a_try_leaves_a_head_of_another_journal() {
    for disagrees in [false, true] {
        a_try_leaves_a_head_of_another_journal_where(disagrees);
    }
}

fn a_try_leaves_a_head_of_another_journal_where(disagrees: bool) {
    let (row, served) = owing(Kind::Unwitnessed);
    if disagrees {
        settled_otherwise(&row);
    }
    let Head::At {
        place,
        history,
        revision,
        header_base,
    } = served.unwrap().head()
    else {
        panic!("a head At");
    };
    let other = Head::At {
        place: state::JournalPlace {
            journal: [0xee; 16],
            ..place
        },
        history,
        revision,
        header_base,
    };
    row.manager.set_head(&row.id, other);
    assert_eq!(try_at(&row, 130), Tried::Settled, "{disagrees}");
    assert!(settled_at(&row).is_some(), "{disagrees}");
    assert!(row.owed().is_none(), "{disagrees}");
    assert_eq!(row.manager.head(&row.id), Some(other), "{disagrees}");
    assert!(
        row.manager.locked_for_tests(|locked| locked
            .zone_book()
            .stopped
            .lock()
            .unwrap()
            .is_empty()),
        "{disagrees}"
    );
}

/// A zone that a generation serves at its files no longer holds the journal of the result: a
/// rollback that lists it unmarked, and a delete and a create of its files in one generation.
/// The generation drops its head, so the try settles the ledger alone and leaves no `Unsettled`
/// head behind. For each kind of a decided result.
#[test]
fn a_try_of_a_zone_that_a_generation_serves_at_its_files() {
    use crate::Payload;
    for case in ["rollback", "one generation"] {
        for kind in [Kind::Unwitnessed, Kind::Witnessed, Kind::Refused] {
            let (row, _) = owing(kind);
            let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
            let file = |name: &str, content: &str| Payload::CreateFile {
                path: at(name),
                content: content.into(),
            };
            let generation = |name: &str, payload: Payload, now: i64| {
                held_generation(&row.manager, name, payload, now);
            };
            match case {
                "rollback" => {
                    generation("note", crate::command::journal::updates::tests::note(), 124);
                    generation("back", Payload::Rollback { to: 1 }, 125);
                }
                _ => {
                    crate::command::hand_edit::uncheck_hand_edits();
                    generation(
                        "again",
                        Payload::Batch(vec![
                            Payload::DeleteFile {
                                path: at("zone.toml"),
                            },
                            Payload::DeleteFile {
                                path: at("records.zone"),
                            },
                            file("zone.toml", crate::command::tests::ZONE_META),
                            file(
                                "records.zone",
                                &format!(
                                    "{}x 3600 IN A 192.0.2.77\n",
                                    crate::command::tests::ZONE_RECORDS
                                ),
                            ),
                        ]),
                        125,
                    );
                }
            }
            assert_eq!(row.manager.head(&row.id), None, "{case}, {kind:?}");
            LEDGER_CALLS.with(|calls| calls.set(0));
            assert_eq!(try_at(&row, 130), Tried::Settled, "{case}, {kind:?}");
            assert_eq!(
                LEDGER_CALLS.with(std::cell::Cell::get),
                1,
                "{case}, {kind:?}"
            );
            assert!(settled_at(&row).is_some(), "{case}, {kind:?}");
            assert!(row.owed().is_none(), "{case}, {kind:?}");
            assert_eq!(row.manager.head(&row.id), None, "{case}, {kind:?}");
            assert!(
                row.manager.locked_for_tests(|locked| locked
                    .zone_book()
                    .stopped
                    .lock()
                    .unwrap()
                    .is_empty()),
                "{case}, {kind:?}"
            );
        }
    }
}

/// A zone that this process holds stopped is not at its files for a generation: it keeps
/// its head and its entry through the generation, for each kind of a decided result.
#[test]
fn a_zone_held_stopped_keeps_its_head_through_a_generation() {
    for kind in [Kind::Unwitnessed, Kind::Witnessed, Kind::Refused] {
        let (row, _) = owing(kind);
        row.manager
            .locked_for_tests(|locked| locked.stop_zone(&row.id, "a test stops the zone"));
        let head = row.manager.head(&row.id);
        assert!(head.is_some(), "{kind:?}");
        held_generation(
            &row.manager,
            "note",
            crate::command::journal::updates::tests::note(),
            125,
        );
        assert_eq!(row.manager.head(&row.id), head, "{kind:?}");
        assert!(row.owed().is_some(), "{kind:?}");
    }
}

/// A result of a zone that a generation deleted settles the ledger alone: no head goes back, no
/// zone stops, and the entry goes. The restore is bound to the journal of the zone, which is
/// its lineage. A zone made again over the journal that the generation kept is of that lineage,
/// but the generation lists it unmarked at its files, so it holds no head of the journal, and
/// the try puts none back: the zone stays at its files. A zone made again with another journal
/// is another lineage, so the result holds it only until the try, and a client update of it
/// then goes on.
#[test]
fn a_try_of_a_zone_that_a_generation_deleted() {
    use crate::Payload;
    use crate::command::journal::updates::tests::{add, command as update};
    let generation = held_generation;
    for case in ["deleted", "kept journal", "another journal"] {
        let (row, _) = owing(Kind::Unwitnessed);
        let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
        generation(
            &row.manager,
            "delete",
            Payload::Batch(vec![
                Payload::DeleteFile {
                    path: at("zone.toml"),
                },
                Payload::DeleteFile {
                    path: at("records.zone"),
                },
            ]),
            125,
        );
        assert_eq!(row.manager.head(&row.id), None, "{case}");
        let journal = row
            ._dir
            .path()
            .join("state")
            .join(crate::zones::DIR)
            .join("example-test")
            .join(zone_store::journal::FILE);
        assert!(journal.exists(), "{case}: the generation keeps the journal");
        if case == "another journal" {
            std::fs::remove_file(&journal).unwrap();
        }
        if case != "deleted" {
            let file = |name: &str, content: &str| Payload::CreateFile {
                path: at(name),
                content: content.into(),
            };
            generation(
                &row.manager,
                "again",
                Payload::Batch(vec![
                    file("zone.toml", crate::command::tests::ZONE_META),
                    file("records.zone", crate::command::tests::ZONE_RECORDS),
                ]),
                126,
            );
            assert_eq!(row.manager.head(&row.id), None, "{case}: at its files");
            // A writer whose try finds a ledger that fails is held by the old result.
            LEDGER_FAILS.with(|fails| fails.set(2));
            let held = row
                .manager
                .zones()
                .submit_update(update("u8", add("x", 7)), 127)
                .expect_err("the old result holds the zone until a try");
            assert!(
                held.to_string().contains("owes the result"),
                "{case}: {held}"
            );
        }
        LEDGER_CALLS.with(|calls| calls.set(0));
        assert_eq!(try_at(&row, 130), Tried::Settled, "{case}");
        assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 1, "{case}");
        assert!(settled_at(&row).is_some(), "{case}");
        assert!(row.owed().is_none(), "{case}");
        assert_eq!(row.manager.head(&row.id), None, "{case}");
        assert!(
            row.manager.locked_for_tests(|locked| locked
                .zone_book()
                .stopped
                .lock()
                .unwrap()
                .is_empty()),
            "{case}"
        );
        let next = row
            .manager
            .zones()
            .submit_update(update("u9", add("y", 8)), 140);
        match case {
            "another journal" => {
                next.unwrap();
                assert!(matches!(row.manager.head(&row.id), Some(Head::At { .. })));
            }
            "kept journal" => {
                let refused = next.expect_err("an unmarked zone takes no update");
                assert!(refused.to_string().contains("unmarked"), "{refused}");
            }
            _ => assert!(next.is_err(), "no zone"),
        }
    }
}

/// A disagreement of a result of a zone that a generation deleted is logged, and the entry
/// goes, with no zone stopped.
#[test]
fn a_disagreement_of_a_deleted_zone_stops_no_zone() {
    use crate::Payload;
    let (row, _) = owing(Kind::Witnessed);
    settled_otherwise(&row);
    let at = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    held_generation(
        &row.manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: at("zone.toml"),
            },
            Payload::DeleteFile {
                path: at("records.zone"),
            },
        ]),
        125,
    );
    assert_eq!(try_at(&row, 130), Tried::Settled);
    assert!(row.owed().is_none());
    assert!(
        row.manager.locked_for_tests(|locked| locked
            .zone_book()
            .stopped
            .lock()
            .unwrap()
            .is_empty())
    );
}

/// A change served with no version known settles at a try. The try reads the version at the
/// head that it puts back, and no reader sees it before the ledger takes the settlement: the
/// view built and the view published give none at that point. The row then holds that version,
/// at the one time that the clock gave, with the body built from its outcomes byte for byte,
/// and its outcomes as they were. The head goes back to the change, and the view gives the same
/// version.
#[test]
fn a_change_with_no_version_known_settles_at_a_try() {
    let (row, served, outcomes) = landing(|served| served);
    assert_eq!(version_now(&row), None);
    let seen = std::rc::Rc::new(std::cell::Cell::new(false));
    let hook_seen = std::rc::Rc::clone(&seen);
    let id = row.id.clone();
    AFTER_TRY_VERSION.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |manager: crate::command::Locked<'_>| {
            hook_seen.set(true);
            assert_eq!(
                manager
                    .built_view()
                    .and_then(|view| view.records_version(&id)),
                None
            );
            assert_eq!(
                manager
                    .zones()
                    .zone_view()
                    .and_then(|view| view.records_version(&id)),
                None
            );
            assert!(matches!(manager.head(&id), Some(Head::Unsettled { .. })));
        }));
    });
    let (tried, given) = try_counted(&row);
    assert!(seen.get(), "the hook ran");
    assert_eq!(tried, Tried::Settled);
    assert_eq!(given, [1000]);
    assert_eq!(settled_at(&row), Some(1000));
    let (version, body) = settled_applied(&row).expect("applied");
    let version = version.expect("a version");
    assert_eq!(body, applied_body(&row, Some(&version), &outcomes));
    let stored = row
        .manager
        .control
        .record_change_of(&row.sent.key())
        .unwrap()
        .unwrap();
    assert_eq!(outcomes_of(&stored), Some(&outcomes));
    assert_eq!(row.manager.head(&row.id), Some(served.head()));
    assert_eq!(version_now(&row), Some(version));
    assert!(row.owed().is_none());
}

/// A change with no version known whose version is not known yet stays owed, with no call of
/// the ledger, no read of the clock and one warning of its own: a zone stopped, a restore of
/// another revision, and a generation that replays the zone under another revision (the
/// version comes from the files of the revision of the row).
#[test]
fn a_change_with_no_version_known_waits_for_its_revision() {
    for case in ["stopped", "another revision", "generation"] {
        let (row, _, _) = landing(|served| match case {
            "another revision" => {
                let Head::At {
                    place,
                    history,
                    revision,
                    header_base,
                } = served.head()
                else {
                    panic!("a head At");
                };
                Served::forged(Head::At {
                    place,
                    history,
                    revision: revision + 1,
                    header_base,
                })
            }
            _ => served,
        });
        match case {
            "stopped" => row
                .manager
                .locked_for_tests(|locked| locked.stop_zone(&row.id, "a test stops the zone")),
            "generation" => held_generation(
                &row.manager,
                "note",
                crate::command::journal::updates::tests::note(),
                125,
            ),
            _ => {}
        }
        LEDGER_CALLS.with(|calls| calls.set(0));
        WARNINGS.with(|warnings| warnings.set(0));
        let tried = try_unclocked(&row);
        assert!(matches!(tried, Tried::Owed { .. }), "{case}: {tried:?}");
        assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0, "{case}");
        assert_eq!(WARNINGS.with(std::cell::Cell::get), 1, "{case}");
        assert_eq!(
            LAST_WARNING.with(std::cell::Cell::get),
            Some(Owing::Unversioned),
            "{case}"
        );
        assert!(row.owed().is_some(), "{case}");
        assert!(settled_applied(&row).is_none(), "{case}");
        assert_eq!(version_now(&row), None, "{case}");
    }
}

/// The version that the try reads at a head is the version that the view gives once the head
/// is set, and none is given before.
#[test]
fn the_version_at_a_head_is_the_version_once_the_head_is_set() {
    let (row, served, _) = landing(|served| served);
    let at = row.manager.locked_for_tests(|locked| {
        locked
            .built_view()
            .and_then(|view| view.records_version_at(&row.id, served.head()))
    });
    assert!(at.is_some());
    assert_eq!(version_now(&row), None);
    row.manager.set_head(&row.id, served.head());
    assert_eq!(version_now(&row), at);
}

/// A change with no version known of a zone that this process holds stopped, through a
/// generation: the head and the entry stay, and the try leaves the result owed for its
/// version, with no call of the ledger and no read of the clock.
#[test]
fn a_change_with_no_version_known_of_a_zone_held_stopped_stays_owed() {
    let (row, served, _) = landing(|served| served);
    row.manager
        .locked_for_tests(|locked| locked.stop_zone(&row.id, "a test stops the zone"));
    held_generation(
        &row.manager,
        "note",
        crate::command::journal::updates::tests::note(),
        125,
    );
    assert_eq!(
        row.manager.head(&row.id),
        Some(Head::Unsettled {
            known: served.place()
        })
    );
    LEDGER_CALLS.with(|calls| calls.set(0));
    LAST_WARNING.with(|last| last.set(None));
    let tried = try_unclocked(&row);
    assert!(matches!(tried, Tried::Owed { .. }), "{tried:?}");
    assert_eq!(LEDGER_CALLS.with(std::cell::Cell::get), 0);
    assert_eq!(
        LAST_WARNING.with(std::cell::Cell::get),
        Some(Owing::Unversioned)
    );
    assert!(row.owed().is_some());
    assert!(settled_applied(&row).is_none());
}
