//! The edit of a zone whose freeze state is in doubt waits in the configuration root. The pass of
//! the start adopts the edits that wait before the replay reads the journals, so without the hold
//! an edit of a zone that a remake left in doubt reaches a revision before the start finds the
//! doubt. Where the zone was frozen, that edit skips its thaw.

use super::freeze::seeded_pair;
use super::start::a_start;
use super::thaws::freeze;
use super::*;
use crate::command::witness::STOP_FREEZE_UNCERTAIN;
use crate::command::{Stated, StatementDecision};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// The record that the edit adds to `lab.test`.
const EDITED: &str = "192.0.2.80";

/// `lab-test`, the static zone of [`seeded_pair`].
pub(super) fn lab() -> zone::ZoneId {
    zone::ZoneId::new("lab-test").unwrap()
}

/// Edit `records.zone` of `lab.test` in the configuration root of `dir` with the server stopped:
/// one record more, and the serial kept.
pub(super) fn edit_lab(dir: &tempfile::TempDir) {
    let path = roots_of(dir)
        .config
        .path
        .join("zones/lab-test/records.zone");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{text}www IN A {EDITED}\n")).unwrap();
}

/// Whether the running revision of `manager` holds the edit of [`edit_lab`].
fn edit_running(manager: &ConfigManager) -> bool {
    let running = manager.generations.current().unwrap().unwrap();
    let files = manager.files_of(running).unwrap();
    let (records, _) = &files[std::path::Path::new("zones/lab-test/records.zone")];
    String::from_utf8_lossy(records).contains(EDITED)
}

/// Whether the configuration root of `dir` still holds the edit of [`edit_lab`].
fn edit_waits(dir: &tempfile::TempDir) -> bool {
    std::fs::read_to_string(
        roots_of(dir)
            .config
            .path
            .join("zones/lab-test/records.zone"),
    )
    .unwrap()
    .contains(EDITED)
}

/// The journal of `lab.test` in `dir`.
pub(super) fn lab_journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    state_root(dir)
        .join(crate::ZONES_DIR)
        .join("lab-test")
        .join(zone_store::journal::FILE)
}

/// Freeze `lab.test` at a start of `dir`, and stop the server.
pub(super) fn frozen_lab(dir: &tempfile::TempDir) {
    let (manager, live, _) = a_start(dir, NOW);
    freeze(&manager, "lab-test", NOW + 10);
    drop((manager, live));
}

/// Damage the freeze frame of the journal of `lab.test`, its last frame, and make the journal
/// again with the server stopped, as `tadoru zone journal remake` does. The remake reads no
/// freeze, so it takes the journal, and it records `unread`: the freeze is gone with no word.
fn remade_lab(dir: &tempfile::TempDir) {
    let path = lab_journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let id = crate::command::tests::id("remake-lab");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal remake lab-test",
        now: UnixSeconds::new(NOW + 50),
    };
    let crate::command::RemakeDecision::Remake(made) =
        manager.stopped().decide_remake(&lab()).unwrap()
    else {
        panic!("a remake");
    };
    manager.stopped().make_remake(made, &command).unwrap();
}

/// A frozen static zone with an edit that waits, whose freeze a remake of its damaged journal
/// dropped: with the witness held, the pass of the start leaves the edit in the configuration
/// root, and no revision takes it. The replay then stops the zone `freeze-uncertain`, and a pass of
/// the watcher after the replay holds the edit too. The control: the same edit of the zone that was
/// never frozen goes into the revision of the start, and the zone serves past its row. Break: the
/// pass that reads no doubt, which adopts the edit at the start.
#[test]
fn the_start_holds_the_edit_of_a_zone_whose_freeze_a_remake_dropped() {
    for frozen in [true, false] {
        let dir = seeded_pair();
        if frozen {
            frozen_lab(&dir);
        }
        edit_lab(&dir);
        if frozen {
            remade_lab(&dir);
        }
        let (manager, live, _) = a_start(&dir, NOW + 100);
        let stop = stop_in(&live, "lab-test").unwrap();
        if !frozen {
            assert!(edit_running(&manager), "the control takes the edit");
            assert_eq!(stop, None);
            assert_eq!(
                served(&live, "lab-test").0,
                4,
                "the edit moved past serial 3"
            );
            continue;
        }
        assert!(!edit_running(&manager), "no revision takes the edit");
        assert!(edit_waits(&dir), "the edit waits in the configuration root");
        let stop = stop.unwrap();
        assert!(stop.starts_with(STOP_FREEZE_UNCERTAIN), "{stop}");
        crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(NOW + 120))
            .unwrap();
        assert!(!edit_running(&manager), "the watcher holds the edit too");
        assert!(edit_waits(&dir));
    }
}

/// A statement of the operator ends the hold: after `settle-freeze --not-frozen` with the server
/// stopped, the first pass of the watcher after the next start takes the edit that waited, and the
/// zone serves past its row. The
/// control: with no statement, the next start holds the edit again.
#[test]
fn a_statement_ends_the_hold_of_the_edit() {
    for stated in [true, false] {
        let dir = seeded_pair();
        frozen_lab(&dir);
        edit_lab(&dir);
        remade_lab(&dir);
        let (manager, live, _) = a_start(&dir, NOW + 100);
        assert!(!edit_running(&manager));
        drop((manager, live));
        if stated {
            let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
            let StatementDecision::Statement(statement) = manager
                .stopped()
                .decide_statement(&lab(), Stated::NotFrozen, UnixSeconds::new(NOW + 150))
                .unwrap()
            else {
                panic!("a statement to make");
            };
            manager
                .stopped()
                .make_statement(
                    statement,
                    &crate::command::tests::id("settle-lab"),
                    ("uid:1000", &tadoru_core::Acting::server()),
                    UnixSeconds::new(NOW + 150),
                )
                .unwrap();
        }
        let (manager, live, _) = a_start(&dir, NOW + 200);
        // The pass of the start holds every zone with a journal until its replay, and the pass of
        // the watcher after it takes the edit of a zone that the replay found certain.
        crate::watcher::Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(NOW + 210))
            .unwrap();
        assert_eq!(edit_running(&manager), stated, "stated: {stated}");
        let stop = stop_in(&live, "lab-test").unwrap();
        match stated {
            true => {
                assert_eq!(stop, None);
                assert_eq!(served(&live, "lab-test").0, 4);
            }
            false => assert!(stop.unwrap().starts_with(STOP_FREEZE_UNCERTAIN)),
        }
    }
}

/// A journal that is not there holds the edit too: `lab.test` was frozen, its journal is deleted
/// with the server stopped, and the edit waits while the start stops the zone for its lost journal
/// and `freeze-uncertain`. The control is the zone of the first test that never had a journal,
/// whose edit goes in.
#[test]
fn the_start_holds_the_edit_of_a_zone_whose_journal_is_gone() {
    let dir = seeded_pair();
    frozen_lab(&dir);
    edit_lab(&dir);
    std::fs::remove_file(lab_journal(&dir)).unwrap();
    let (manager, live, _) = a_start(&dir, NOW + 100);
    assert!(!edit_running(&manager));
    assert!(edit_waits(&dir));
    let stop = stop_in(&live, "lab-test").unwrap().unwrap();
    assert!(stop.contains(STOP_FREEZE_UNCERTAIN), "{stop}");
}

/// A start that holds no serial witness takes the same edit: the hold is a part of the stop of the
/// witness, and with no witness a doubt stops no zone. The control is the first test, whose start
/// holds the witness. Break: a hold with no witness held.
#[test]
fn a_start_with_no_witness_takes_the_edit() {
    let dir = seeded_pair();
    frozen_lab(&dir);
    edit_lab(&dir);
    remade_lab(&dir);
    let live = Arc::new(Live::starting());
    let manager = Arc::new(
        ConfigManager::open(&roots_of(&dir))
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.recover(UnixSeconds::new(NOW + 100)).unwrap();
    manager.adopt(UnixSeconds::new(NOW + 100)).unwrap();
    crate::watcher::Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(NOW + 100))
        .unwrap();
    assert!(
        edit_running(&manager),
        "a process with no witness takes the edit"
    );
}

/// How the journal of `lab.test` stands at the start of
/// [`the_start_holds_each_edit_of_a_zone_with_a_journal_until_its_replay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Journal {
    /// Frozen and thawed, whole.
    Thawed,
    /// The same, with a torn last append, which the replay cuts.
    Torn,
    /// The same journal put back over the journal that a cut of it made: whole and thawed, but not
    /// the journal that the ledger holds now, so the replay stops the zone.
    PutBack,
}

/// Before the first replay, with the witness held, the files of every zone with a journal wait,
/// since only the replay reads whether its freeze state is in doubt. The pass of the start leaves
/// each edit in the configuration root. After the replay, a pass of the watcher takes the edit of a
/// zone that the replay found certain: the whole thawed journal, and the torn one that the replay
/// cut, with no line of a doubt. It keeps holding the edit of the zone whose old journal was put
/// back, which the replay stops `freeze-uncertain`. Break: the reading before the replay that walks
/// the ledger from the header of the file, which takes the edit of the journal put back, and of the
/// whole thawed one, at the start.
#[test]
fn the_start_holds_each_edit_of_a_zone_with_a_journal_until_its_replay() {
    for journal in [Journal::Thawed, Journal::Torn, Journal::PutBack] {
        let dir = seeded_pair();
        let (manager, live, _) = a_start(&dir, NOW);
        freeze(&manager, "lab-test", NOW + 10);
        super::thaws::thaw(&manager, "lab-test", NOW + 20, false).unwrap();
        drop((manager, live));
        let path = lab_journal(&dir);
        match journal {
            Journal::Thawed => {}
            Journal::Torn => {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes.extend_from_slice(&[0x01; 5]);
                std::fs::write(&path, &bytes).unwrap();
            }
            Journal::PutBack => {
                let kept = std::fs::read(&path).unwrap();
                cut_lab(&dir);
                std::fs::write(&path, &kept).unwrap();
            }
        }
        edit_lab(&dir);
        let (manager, live, _) = a_start(&dir, NOW + 100);
        assert!(
            !edit_running(&manager),
            "{journal:?}: the pass of the start holds it"
        );
        let (dispatch, logs) = crate::testing::capture();
        tracing::dispatcher::with_default(&dispatch, || {
            crate::watcher::Reconciler::new(Arc::clone(&manager))
                .reconcile(UnixSeconds::new(NOW + 120))
                .unwrap()
        });
        let stop = stop_in(&live, "lab-test").unwrap();
        match journal {
            Journal::Thawed | Journal::Torn => {
                assert!(edit_running(&manager), "{journal:?}: the watcher takes it");
                assert!(
                    !logs().contains("its freeze state is not certain"),
                    "{journal:?}: {}",
                    logs()
                );
                assert_eq!(stop, None, "{journal:?}");
            }
            Journal::PutBack => {
                assert!(!edit_running(&manager));
                assert!(edit_waits(&dir));
                let stop = stop.unwrap();
                assert!(stop.contains(STOP_FREEZE_UNCERTAIN), "{stop}");
            }
        }
    }
}

/// Cut the journal of `lab.test` at its last good frame with the server stopped, after a damaged
/// tail, as `tadoru zone journal cut` does.
fn cut_lab(dir: &tempfile::TempDir) {
    let path = lab_journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0xff; 64]);
    std::fs::write(&path, &bytes).unwrap();
    let manager = ConfigManager::open(&roots_of(dir)).unwrap();
    let id = crate::command::tests::id("cut-lab");
    let origin = crate::command::tests::by_hand();
    let command = state::JournalCommand {
        id: &id,
        origin: &origin,
        by: &tadoru_core::Acting::server(),
        summary: "zone journal cut lab-test",
        now: UnixSeconds::new(NOW + 60),
    };
    let crate::command::CutDecision::Cut(cut) = manager.stopped().decide_cut(&lab(), None).unwrap()
    else {
        panic!("a cut");
    };
    manager.stopped().make_cut(cut, &command).unwrap();
}

/// A command of the running server is refused for a zone whose freeze state is in doubt, as for a
/// frozen zone: an edit of its records and a delete of the zone each leave the revision and the
/// configuration root as they were, and name the statement. The control: after `settle-freeze
/// --not-frozen` with the server stopped and a start, both land. Break: commands that pass the
/// hold, as the first build with the hold let them.
#[test]
fn a_command_is_refused_for_a_zone_whose_freeze_state_is_in_doubt() {
    for stated in [false, true] {
        let dir = seeded_pair();
        frozen_lab(&dir);
        remade_lab(&dir);
        if stated {
            let manager = ConfigManager::open(&roots_of(&dir)).unwrap();
            let StatementDecision::Statement(statement) = manager
                .stopped()
                .decide_statement(&lab(), Stated::NotFrozen, UnixSeconds::new(NOW + 60))
                .unwrap()
            else {
                panic!("a statement to make");
            };
            manager
                .stopped()
                .make_statement(
                    statement,
                    &crate::command::tests::id("settle-lab"),
                    ("uid:1000", &tadoru_core::Acting::server()),
                    UnixSeconds::new(NOW + 60),
                )
                .unwrap();
        }
        let (manager, _live, _) = a_start(&dir, NOW + 100);
        let records = roots_of(&dir)
            .config
            .path
            .join("zones/lab-test/records.zone");
        let text = std::fs::read_to_string(&records).unwrap();
        let edit = Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/lab-test/records.zone"),
            content: format!("{text}www IN A {EDITED}\n"),
        };
        let delete = Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/lab-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/lab-test/records.zone"),
            },
        ]);
        for (name, payload) in [("edit-lab", edit), ("delete-lab", delete)] {
            let before = manager.generations.current().unwrap();
            let answered = manager.submit(
                crate::command::tests::command(name, payload),
                UnixSeconds::new(NOW + 110),
            );
            match stated {
                true => {
                    answered.unwrap();
                }
                false => {
                    let refused = answered.unwrap_err().to_string();
                    assert!(
                        refused.contains("while its freeze state is not certain")
                            && refused.contains("settle-freeze --not-frozen lab-test"),
                        "{name}: {refused}"
                    );
                    assert_eq!(manager.generations.current().unwrap(), before, "{name}");
                    assert_eq!(std::fs::read_to_string(&records).unwrap(), text, "{name}");
                }
            }
        }
    }
}

/// The wait for the replay of the start and the doubt that the replay finds are two lines, each
/// logged once: the start logs that the files wait for its replay, and the first pass of the
/// watcher after it logs that they wait for a statement, which a second pass does not log again.
/// Break: one key for both waits, so the line of the doubt never logs.
#[test]
fn the_line_of_a_doubt_logs_once_after_the_wait_for_the_replay() {
    let dir = seeded_pair();
    frozen_lab(&dir);
    edit_lab(&dir);
    remade_lab(&dir);
    let (dispatch, logs) = crate::testing::capture();
    let (manager, _live, _) =
        tracing::dispatcher::with_default(&dispatch, || a_start(&dir, NOW + 100));
    assert!(
        logs().contains("its files wait for the replay of the start"),
        "{}",
        logs()
    );
    let (dispatch, logs) = crate::testing::capture();
    tracing::dispatcher::with_default(&dispatch, || {
        for now in [NOW + 120, NOW + 130] {
            crate::watcher::Reconciler::new(Arc::clone(&manager))
                .reconcile(UnixSeconds::new(now))
                .unwrap();
        }
    });
    assert_eq!(
        logs()
            .matches("its files wait for a statement of its freeze state")
            .count(),
        1,
        "{}",
        logs()
    );
}

/// A writer of the files of `lab.test` that a test sends before and after the replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writer {
    /// A delete of the zone.
    Delete,
    /// A change whose files do not build, which meets the check of the files it touches.
    Touched,
    /// A zone made while the directory of `lab.test` is gone from the configuration root.
    Vanished,
    /// A rollback to the revision before `lab.test`.
    Rollback,
}

/// Before the replay of a process that holds the witness, every writer of the files of a zone with
/// a journal is refused, as the pass of the start holds its edit, since only the replay says
/// whether the zone is frozen: a delete, a change that does not build, a zone made while the
/// directory is gone, and a rollback. The control: after the replay finds the zone certain, the
/// same writer lands, or for the change that does not build, gets its own error. Break: refuse only
/// an edit before the replay.
#[test]
fn each_writer_of_the_files_waits_for_the_replay_of_the_start() {
    for writer in [
        Writer::Delete,
        Writer::Touched,
        Writer::Vanished,
        Writer::Rollback,
    ] {
        let dir = seeded_pair();
        let (manager, live, _) = a_start(&dir, NOW);
        freeze(&manager, "lab-test", NOW + 10);
        super::thaws::thaw(&manager, "lab-test", NOW + 20, false).unwrap();
        let before_lab = (1..manager.generations.current().unwrap().unwrap().value())
            .rev()
            .find(|revision| {
                manager
                    .files_of(Revision::new(*revision))
                    .is_ok_and(|files| {
                        !files.contains_key(std::path::Path::new("zones/lab-test/zone.toml"))
                    })
            })
            .unwrap();
        drop((manager, live));
        let file = |id: &str, name: &str| std::path::PathBuf::from(format!("zones/{id}/{name}"));
        let payload = match writer {
            Writer::Delete => Payload::Batch(vec![
                Payload::DeleteFile {
                    path: file("lab-test", "zone.toml"),
                },
                Payload::DeleteFile {
                    path: file("lab-test", "records.zone"),
                },
            ]),
            Writer::Touched => Payload::ReplaceFile {
                path: file("lab-test", "zone.toml"),
                content: String::from("name = [\n"),
            },
            Writer::Vanished => {
                std::fs::remove_dir_all(roots_of(&dir).config.path.join("zones/lab-test")).unwrap();
                Payload::Batch(vec![
                    Payload::CreateFile {
                        path: file("new-test", "zone.toml"),
                        content: String::from("name = \"new.test\"\nkind = \"primary\"\n"),
                    },
                    Payload::CreateFile {
                        path: file("new-test", "records.zone"),
                        content: String::from(
                            "$TTL 300\n@ IN SOA ns.new.test. admin.new.test. (1 3600 600 604800 \
                             300)\n@ IN NS ns.new.test.\nns IN A 192.0.2.7\n",
                        ),
                    },
                ])
            }
            Writer::Rollback => Payload::Rollback {
                to: Revision::new(before_lab),
            },
        };
        let waits = "before the replay of the start reads its journal";
        let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
            let refused = manager
                .submit(
                    crate::command::tests::command("early", payload.clone()),
                    UnixSeconds::new(NOW + 100),
                )
                .unwrap_err()
                .to_string();
            assert!(refused.contains(waits), "{writer:?}: {refused}");
        });
        replayed.unwrap();
        let answered = manager.submit(
            crate::command::tests::command("late", payload),
            UnixSeconds::new(NOW + 110),
        );
        match writer {
            Writer::Touched => {
                let error = answered.unwrap_err().to_string();
                assert!(!error.contains(waits), "{error}");
            }
            _ => {
                answered.unwrap_or_else(|error| panic!("{writer:?}: {error}"));
            }
        }
    }
}

/// A zone in doubt whose directory goes while a new zone comes gets one line of its own, which
/// names the statement, and not the line of a frozen zone, which names a thaw. The control: a
/// frozen zone moved the same way gets the line of a frozen zone. Break: the line of a frozen zone
/// for both.
#[test]
fn a_moved_zone_in_doubt_names_the_statement_and_no_thaw() {
    for doubted in [true, false] {
        let dir = seeded_pair();
        frozen_lab(&dir);
        if doubted {
            remade_lab(&dir);
        }
        let (manager, _live, _) = a_start(&dir, NOW + 100);
        let zones = roots_of(&dir).config.path.join("zones");
        // The directory goes, and a new zone of another apex comes, which nothing ties to it: the
        // rule of a vanished directory holds the new zone.
        std::fs::remove_dir_all(zones.join("lab-test")).unwrap();
        std::fs::create_dir(zones.join("moved-test")).unwrap();
        std::fs::write(
            zones.join("moved-test/zone.toml"),
            "name = \"moved.test\"\nkind = \"primary\"\n",
        )
        .unwrap();
        std::fs::write(
            zones.join("moved-test/records.zone"),
            "$TTL 300\n@ IN SOA ns.moved.test. admin.moved.test. (1 3600 600 604800 300)\n\
             @ IN NS ns.moved.test.\nns IN A 192.0.2.7\n",
        )
        .unwrap();
        let (dispatch, logs) = crate::testing::capture();
        tracing::dispatcher::with_default(&dispatch, || {
            crate::watcher::Reconciler::new(Arc::clone(&manager))
                .reconcile(UnixSeconds::new(NOW + 120))
                .unwrap()
        });
        let logs = logs();
        assert_eq!(
            logs.contains("whose freeze state is not certain is gone"),
            doubted,
            "{logs}"
        );
        assert_eq!(
            logs.contains("the directory of a frozen zone is gone"),
            !doubted,
            "{logs}"
        );
    }
}
