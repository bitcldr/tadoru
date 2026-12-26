#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::roots::{Decided, Roots, Source};
use tadoru_core::{CommandState, Revision};

/// A pass while a change of signed zones is not at its end.
mod open_change;

/// The files of one pass, each left for its own command.
mod pass;

/// A list of bytes whose source the save takes away survives a stop.
mod owed;

/// A rename in case alone, and back.
mod case;

/// A whole file and a hand edit with a setting of transfers over TLS of a wrong shape.
mod xot_words;

/// A hand edit with a value of the wrong type of any other setting.
mod decode_words;

fn setup() -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    crate::prepare(&roots).unwrap();
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let reconciler = Reconciler::new(Arc::clone(&manager));
    (dir, manager, reconciler)
}

/// Something has to be running before an edit is a difference from
/// anything, so every test starts by making a revision.
fn first_revision(manager: &ConfigManager) {
    let command = Command {
        id: CommandId::new("start").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("server.toml"),
            content: "# the beginning\n".into(),
        },
    };
    manager.submit(command, UnixSeconds::new(100)).unwrap();
}

fn config(dir: &tempfile::TempDir) -> PathBuf {
    dir.path().join("config")
}

/// Wait until something is true, and fail the test when it never is.
///
/// The wait is well past the quiet period and under [`RECONCILE_EVERY`], so what
/// passes here passed on the event path rather than on the fallback timer.
///
/// Ten seconds was that, until a loaded machine said otherwise. Every test in this
/// group runs in one binary with a watcher of its own, and two of them failed at
/// random in a full run and passed alone. A wait is a bound on a property rather
/// than a measurement of one, so it is generous.
///
/// A timeout panics, naming what it waited for. Returning quietly let the
/// test carry on and fail further down on something unrelated, which is a
/// failure that sends the reader to the wrong place. Found by review.
const WAIT_FOR_THE_WATCHER: Duration = Duration::from_secs(20);

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let stop = std::time::Instant::now() + WAIT_FOR_THE_WATCHER;
    while std::time::Instant::now() < stop {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("waited {WAIT_FOR_THE_WATCHER:?} for {what}");
}

/// The record of what this server wrote, for a test that reads it.
///
/// Panics when there is none, because a test that means to inspect the
/// record and finds nothing has already failed.
fn record(manager: &ConfigManager) -> Projection {
    Record::read(&manager.roots().state.path)
        .usable()
        .expect("there is a record to read")
}

/// Wait until this revision is the running one.
fn wait_for(manager: &ConfigManager, revision: u64) {
    wait_until(&format!("revision {revision} to be running"), || {
        manager.generations().current().unwrap() == Some(Revision::new(revision))
    });
}

/// A removal and an addition whose paths differ in ASCII case alone make one command, and a
/// directory renamed that way makes one command with all its files, and with a rename below it.
/// Two renames that share no entry are two commands, so a refused one does not hold up the
/// other. A rename whose one side is in a zone, `zones/` renamed to `Zones/`, goes with the
/// zones, so the removal of the zone never lands without its other side. Other changes keep a
/// command each. Break: one group for every rename of the pass, and `Notes.md` joins `Docs/`.
#[test]
fn a_rename_in_case_alone_makes_one_command() {
    let added = |path: &str| Change::Added(PathBuf::from(path), String::new());
    let removed = |path: &str| Change::Removed(PathBuf::from(path));
    let changes = vec![
        added("Docs/a.md"),
        added("Docs/b.md"),
        added("Docs/sub/c.md"),
        added("NOTES.md"),
        added("README.md"),
        added("Zones/a/zone.toml"),
        added("docs/SUB/d.md"),
        removed("docs/a.md"),
        removed("docs/b.md"),
        removed("docs/sub/c.md"),
        removed("docs/sub/d.md"),
        Change::Edited(PathBuf::from("server.toml"), String::new()),
        added("t.md"),
        removed("u.md"),
        removed("notes.md"),
        removed("readme.md"),
        removed("zones/a/zone.toml"),
    ];
    let paths: Vec<Vec<String>> = grouped(changes)
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|change| change.path().display().to_string())
                .collect()
        })
        .collect();
    assert_eq!(
        paths,
        [
            vec![
                "Docs/a.md",
                "Docs/b.md",
                "Docs/sub/c.md",
                "docs/SUB/d.md",
                "docs/a.md",
                "docs/b.md",
                "docs/sub/c.md",
                "docs/sub/d.md",
            ],
            vec!["NOTES.md", "notes.md"],
            vec!["README.md", "readme.md"],
            vec!["Zones/a/zone.toml", "zones/a/zone.toml"],
            vec!["server.toml"],
            vec!["t.md"],
            vec!["u.md"],
        ]
    );
}

#[test]
fn an_edit_becomes_a_revision_with_origin_filesystem() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(Revision::new(2))
                .join("server.toml")
        )
        .unwrap(),
        "# typed by hand\n"
    );

    let row = manager.audit(UnixSeconds::new(0), 10).unwrap();
    assert_eq!(row[0].origin, ChangeOrigin::Filesystem);
    assert_eq!(row[0].revision, Some(Revision::new(2)));
}

/// Reading the same content again makes no second revision. The identifier
/// comes from what is being applied, so a file that has not changed is the
/// command that was already applied.
#[test]
fn an_unchanged_file_makes_no_revision() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );

    // Again, over a config root that now matches what is running.
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );

    // And again after writing the identical bytes back, which is what an
    // editor that saves without changing anything does.
    std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(400))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// A rename over the file is what `vim` and `sed -i` do, and it is the case
/// that matters most.
#[test]
fn a_rename_over_the_file_is_picked_up() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let target = config(&dir).join("server.toml");
    let beside = config(&dir).join("server.toml.new");
    std::fs::write(&beside, "# written beside and renamed\n").unwrap();
    std::fs::rename(&beside, &target).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// A damaged edit is refused, the reason is recorded, and what was running
/// keeps running.
#[test]
fn a_damaged_edit_is_refused_and_the_old_configuration_keeps_serving() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "forwarders = \n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert_eq!(done.refused.len(), 1, "{done:?}");
    assert!(done.refused[0].1.contains("server.toml"), "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1)),
        "a damaged edit became a revision"
    );

    // The reason is in the log, which is what an operator reads.
    let audit = manager.audit(UnixSeconds::new(0), 10).unwrap();
    assert!(
        audit.iter().any(|row| row.problem.is_some()),
        "the refusal was not recorded"
    );
}

/// A manager on the roots under `dir` whose preflight refuses while `refusing` holds, as a port
/// in use or a certificate file not there yet refuses. A new one on the same roots is a start.
fn started(
    dir: &tempfile::TempDir,
    refusing: &Arc<std::sync::atomic::AtomicBool>,
) -> Arc<ConfigManager> {
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    let refuses = Arc::clone(refusing);
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_preflight(Box::new(
            move |_snapshot: &settings::Snapshot| match refuses
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                true => Err(crate::MachineRefusal::Bind(
                    crate::command::SettingRefusal::new("listen", "the port is in use"),
                )),
                false => Ok(()),
            },
        ));
    manager.recover(UnixSeconds::new(50)).unwrap();
    Arc::new(manager)
}

/// Each row of the history as (revision, state, name), newest first.
fn history(manager: &ConfigManager) -> Vec<(Option<Revision>, CommandState, String)> {
    manager
        .revisions(None, 20)
        .unwrap()
        .into_iter()
        .map(|row| (row.revision, row.state, row.id.as_str().to_string()))
        .collect()
}

/// An edit that the machine refused is judged again by the pass of the next start, and lands
/// once the machine takes it. Before a refused edit was judged again, the start answered
/// "already refused" with the old reason, for as long as the file and the revision stayed.
#[test]
fn a_refused_edit_is_judged_again_at_the_next_start() {
    let (dir, manager, _) = setup();
    first_revision(&manager);
    drop(manager);
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let manager = started(&dir, &refusing);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .refused
            .len(),
        1
    );
    // A later pass of the same run answers with the refusal and records nothing.
    let rows = history(&manager);
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(210))
            .unwrap()
            .refused
            .len(),
        1
    );
    assert_eq!(
        history(&manager),
        rows,
        "a pass recorded the refused edit again"
    );
    drop((reconciler, manager));

    refusing.store(false, std::sync::atomic::Ordering::SeqCst);
    let manager = started(&dir, &refusing);
    let mut done = None;
    let said = logged(|| {
        done =
            Some(Reconciler::new(Arc::clone(&manager)).reconcile_at_start(UnixSeconds::new(300)));
    });
    let done = done.unwrap().unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    // The log names the file of the attempt, which is known by the name the pass made.
    assert!(
        said.contains("server.toml") && !said.contains("unknown"),
        "{said}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
    let rows = history(&manager);
    assert_eq!(
        (rows[0].0, rows[0].1),
        (Some(Revision::new(3)), CommandState::Activated),
        "{rows:?}"
    );
    assert_eq!(
        (rows[1].0, rows[1].1),
        (Some(Revision::new(2)), CommandState::Failed),
        "{rows:?}"
    );
    assert_eq!(rows[0].2, format!("{}#3", rows[1].2), "{rows:?}");
}

/// An edit that the last run recorded and did not finish is judged again at the next start.
/// Before, the recovery wrote it off and the start answered "already refused: the server
/// stopped before this was staged" for an edit nobody refused.
#[test]
fn an_edit_the_last_run_did_not_finish_is_judged_again() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
    crate::command::CRASH_BEFORE.with(|crash| crash.set(Some(crate::command::CrashBefore::Judge)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reconciler.reconcile_at_start(UnixSeconds::new(200))
    }));
    crate::command::CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the crash came");
    drop((reconciler, manager));

    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let manager = started(&dir, &refusing);
    let done = Reconciler::new(Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(300))
        .unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
}

/// An edit that stays refused is judged again at a start until it was refused
/// [`START_ATTEMPTS`] times, a refusal of a pass of the watcher counted too. The start after
/// that answers with its newest refusal, records nothing and says the way out, and so does the
/// watcher after the start pass. Each refusal names the row that holds it, an attempt with a
/// name of its own after the first.
#[test]
fn a_lasting_refusal_stops_at_five_refusals() {
    let (dir, manager, _) = setup();
    first_revision(&manager);
    drop(manager);
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
    // The first refusal comes from a pass of the watcher, not from a start.
    {
        let manager = started(&dir, &refusing);
        Reconciler::new(Arc::clone(&manager))
            .reconcile(UnixSeconds::new(150))
            .unwrap();
        assert_eq!(history(&manager)[0].1, CommandState::Failed);
    }
    let mut last = String::new();
    for start in 0..START_ATTEMPTS + 1 {
        let manager = started(&dir, &refusing);
        let reconciler = Reconciler::new(Arc::clone(&manager));
        let mut done = None;
        last = logged(|| {
            done = Some(
                reconciler
                    .reconcile_at_start(UnixSeconds::new(200 + i64::from(start)))
                    .unwrap(),
            );
        });
        let done = done.unwrap();
        let newest = history(&manager)[0].2.clone();
        assert_eq!(done.refused.len(), 1, "start {start}: {done:?}");
        assert_eq!(
            done.refused[0].0.as_str(),
            newest,
            "start {start}: not the newest row"
        );
        // The pass of the watcher after the start pass records nothing more.
        let rows = history(&manager).len();
        reconciler.reconcile(UnixSeconds::new(400)).unwrap();
        assert_eq!(history(&manager).len(), rows, "start {start}");
    }
    let manager = started(&dir, &refusing);
    let refused = history(&manager)
        .into_iter()
        .filter(|row| row.1 == CommandState::Failed)
        .count();
    assert_eq!(refused, START_ATTEMPTS as usize, "{:?}", history(&manager));
    assert!(last.contains("refused 5 times"), "{last}");
    assert!(last.contains("tadoru config apply"), "{last}");
}

/// The line of the bound names the bound that the pass used, not the bound of a start.
#[test]
fn the_line_of_the_bound_names_the_bound_of_the_pass() {
    let (dir, manager, _) = setup();
    first_revision(&manager);
    drop(manager);
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    std::fs::write(config(&dir).join("server.toml"), "max_retries = 4\n").unwrap();
    let manager = started(&dir, &refusing);
    let reconciler = Reconciler::new(Arc::clone(&manager));
    for at in 0..2 {
        reconciler
            .reconcile_with(Again::Below(2), 200 + at, false)
            .unwrap();
    }
    let said = logged(|| {
        reconciler
            .reconcile_with(Again::Below(2), 300, false)
            .unwrap();
    });
    assert!(said.contains("refused 2 times"), "{said}");
    assert!(!said.contains("refused 5 times"), "{said}");
}

/// A refused deletion is put back at every start, the start that no longer judges it too.
/// Review found the file left out of the config root once the bound was reached.
#[test]
fn a_refused_deletion_comes_back_once_it_is_no_longer_judged() {
    let (dir, manager, _) = setup();
    first_revision(&manager);
    drop(manager);
    let refusing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let file = config(&dir).join("server.toml");
    for start in 0..START_ATTEMPTS + 1 {
        std::fs::remove_file(&file).unwrap();
        let manager = started(&dir, &refusing);
        let done = Reconciler::new(Arc::clone(&manager))
            .reconcile_at_start(UnixSeconds::new(200 + i64::from(start)))
            .unwrap();
        assert_eq!(done.refused.len(), 1, "start {start}: {done:?}");
        assert!(
            file.exists(),
            "start {start}: the refused deletion was not put back"
        );
    }
}

/// A refused edit is not retried for ever. The identifier comes from the
/// content, so the same broken file is the same command, and fixing it is a
/// new one.
#[test]
fn a_refused_edit_is_not_retried_until_it_changes() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let target = config(&dir).join("server.toml");

    std::fs::write(&target, "forwarders = \n").unwrap();
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    let after_first = manager.audit(UnixSeconds::new(0), 100).unwrap().len();

    // The same broken content, again. No new command.
    reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(
        manager.audit(UnixSeconds::new(0), 100).unwrap().len(),
        after_first,
        "the same broken file was recorded twice"
    );

    // Fixed, and it goes through. The refused attempt spent a revision
    // number, so this is 3 rather than 2: numbers are identifiers, not a
    // count of what is running.
    std::fs::write(&target, "# fixed\n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(Revision::new(3))
                .join("server.toml")
        )
        .unwrap(),
        "# fixed\n"
    );
}

/// A file somebody adds becomes a revision that has it.
#[test]
fn a_new_file_is_picked_up() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let notes = config(&dir).join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("example.md"), "# a note somebody added\n").unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(revision)
                .join("notes/example.md")
        )
        .unwrap(),
        "# a note somebody added\n"
    );
}

/// A pass whose walk meets a directory swapped for a link makes no revision and reads nothing
/// outside the config root. Once the directory is back, the next pass imports the edit. The
/// hook swaps `notes` right before the open of the file in it, which a walk by path followed.
#[cfg(unix)]
#[test]
fn a_pass_with_a_swapped_directory_makes_no_revision() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let before = manager.generations().current().unwrap();

    let notes = config(&dir).join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("example.md"), "# a note somebody added\n").unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("example.md"), "outside\n").unwrap();
    let moved = dir.path().join("moved");

    let swapped = {
        let (notes, outside, moved) = (notes.clone(), outside.clone(), moved.clone());
        let mut once = true;
        crate::walk::hook(move |path, point| {
            if once && point == crate::walk::Point::File && path == notes.join("example.md") {
                once = false;
                std::fs::rename(&notes, &moved).unwrap();
                std::os::unix::fs::symlink(&outside, &notes).unwrap();
            }
        })
    };
    let error = reconciler
        .reconcile(UnixSeconds::new(200))
        .expect_err("the link was followed");
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert_eq!(manager.generations().current().unwrap(), before);
    drop(swapped);

    // The directory back where it was, and the pass reads it.
    std::fs::remove_file(&notes).unwrap();
    std::fs::rename(&moved, &notes).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(revision)
                .join("notes/example.md")
        )
        .unwrap(),
        "# a note somebody added\n"
    );
}

/// A zone somebody adds by hand becomes one revision, and deleting it becomes one more.
///
/// Two commands cannot do it. A zone is `zone.toml` with `records.zone`, so the first
/// command would carry a name with no records and the second records with no name, and the
/// write path refuses both. The pass makes one `Batch` for the zone directory instead.
/// Review found the two-command version, which made a zone impossible to add by hand.
#[test]
fn a_zone_added_by_hand_becomes_one_revision() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let zone = config(&dir).join("zones").join("home-arpa");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(
        zone.join("records.zone"),
        "$TTL 300\n\
             @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
             @  IN NS  ns.home.arpa.\n\
             ns IN A   192.168.1.2\n",
    )
    .unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.refused.is_empty(), "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    let generation = manager.generations().directory(revision);
    assert!(generation.join("zones/home-arpa/zone.toml").is_file());
    assert!(generation.join("zones/home-arpa/records.zone").is_file());

    // And the zone deleted, which is the same story backwards: one file at a time leaves
    // half a zone, and half a zone is refused.
    std::fs::remove_dir_all(&zone).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.refused.is_empty(), "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    assert!(
        !manager
            .generations()
            .directory(revision)
            .join("zones/home-arpa/zone.toml")
            .exists()
    );
}

/// A zone directory renamed by hand keeps the zone, in one revision.
///
/// The rename is one removal and one addition. As one command per zone the order decided the
/// outcome: the addition is refused, because the old directory still holds the same apex
/// name, and the removal then takes the zone away. So a rename deleted the zone. Grouping
/// every zone of the pass into one command carries the whole rename. Review found it.
#[test]
fn a_zone_renamed_by_hand_keeps_it() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let records = "$TTL 300\n\
                       @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                       @  IN NS  ns.home.arpa.\n\
                       ns IN A   192.168.1.2\n";
    let before = config(&dir).join("zones").join("home-arpa");
    std::fs::create_dir_all(&before).unwrap();
    std::fs::write(before.join("zone.toml"), "name = \"home.arpa\"\n").unwrap();
    std::fs::write(before.join("records.zone"), records).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");

    // The same zone under a new identity, which is what a rename is: the identity changes while
    // the content stays. The new name sorts before the old one on purpose: a pass that judged
    // each zone on its own would judge the arrival first, see `home.arpa` twice and refuse it,
    // and then apply the departure and lose the zone.
    let after = config(&dir).join("zones").join("attic-arpa");
    std::fs::rename(&before, &after).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(
        done.applied.len(),
        1,
        "one command carries a rename: {done:?}"
    );
    assert!(done.refused.is_empty(), "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    let generation = manager.generations().directory(revision);
    assert!(
        generation.join("zones/attic-arpa/records.zone").is_file(),
        "the renamed zone is in the generation"
    );
    assert!(
        !generation.join("zones/home-arpa/zone.toml").exists(),
        "the old identity is gone"
    );
}

/// One broken zone refuses the other zone changes of the same save, and puts back what
/// the save deleted.
///
/// This is the cost of one command for every zone of the pass, and it is the cost this
/// design accepts. A zone that does not read takes the whole group down with it, so a
/// deletion saved beside it does not apply. The config root keeps the broken text, so the
/// person can fix it, and the deleted zone comes back rather than staying half gone. The
/// other order costs a zone: a command per zone loses a renamed zone outright, which
/// `a_zone_renamed_by_hand_keeps_it` shows.
#[test]
fn a_broken_zone_refuses_the_zone_deleted_with_it() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let records = |apex: &str| {
        format!(
            "$TTL 300\n\
                 @  IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.{apex}.\n\
                 ns IN A   192.168.1.2\n"
        )
    };
    let home = config(&dir).join("zones").join("home-arpa");
    let lab = config(&dir).join("zones").join("lab-arpa");
    for (zone, apex) in [(&home, "home.arpa"), (&lab, "lab.arpa")] {
        std::fs::create_dir_all(zone).unwrap();
        std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
        std::fs::write(zone.join("records.zone"), records(apex)).unwrap();
    }
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    let running = manager.generations().current().unwrap().unwrap();

    // One save: one zone broken, one zone deleted.
    std::fs::write(home.join("records.zone"), "@ IN SOA not a record at all\n").unwrap();
    std::fs::remove_dir_all(&lab).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.applied.is_empty(), "{done:?}");
    assert_eq!(done.refused.len(), 1, "one group, one refusal: {done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(running),
        "what was running keeps running"
    );

    // The broken text stays, because the person has to fix it.
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        "@ IN SOA not a record at all\n"
    );
    // The zone they deleted is back, because a file that is gone has no text to keep.
    assert!(lab.join("zone.toml").is_file(), "{done:?}");
    assert!(lab.join("records.zone").is_file(), "{done:?}");

    // And with the broken file fixed, the edit applies. The text differs from what was
    // running, so this asserts a command rather than the absence of one: writing the original
    // bytes back would leave nothing to apply and pass either way. Review found that.
    let fixed = records("home.arpa").replace("( 1 3600", "( 2 3600");
    std::fs::write(home.join("records.zone"), &fixed).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(done.applied.len(), 1, "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    let generation = manager.generations().directory(revision);
    assert_eq!(
        std::fs::read_to_string(generation.join("zones/home-arpa/records.zone")).unwrap(),
        fixed
    );
    assert!(
        generation.join("zones/lab-arpa/zone.toml").is_file(),
        "the zone came back, so it is still running"
    );
}

/// A broken zone holds up a zone change saved after it, until somebody fixes the broken one.
///
/// A pass compares the whole config root against what is running, so it sees every zone
/// difference that is not applied yet rather than the last save. The broken zone stays a
/// difference, so it joins the group every time. This is the cost of one command for every
/// zone of the pass, and review asked for it in a test rather than in a sentence.
#[test]
fn a_broken_zone_holds_up_a_zone_change_saved_later() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let records = |apex: &str| {
        format!(
            "$TTL 300\n\
                 @  IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.{apex}.\n\
                 ns IN A   192.168.1.2\n"
        )
    };
    let write_zone = |id: &str, apex: &str| {
        let zone = config(&dir).join("zones").join(id);
        std::fs::create_dir_all(&zone).unwrap();
        std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
        std::fs::write(zone.join("records.zone"), records(apex)).unwrap();
        zone
    };
    let home = write_zone("home-arpa", "home.arpa");
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    // One zone broken, and refused on its own.
    std::fs::write(home.join("records.zone"), "@ IN SOA not a record at all\n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.refused.len(), 1, "{done:?}");

    // A zone added later, which is valid on its own and refused with the broken one.
    write_zone("lab-arpa", "lab.arpa");
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert!(done.applied.is_empty(), "the new zone waits: {done:?}");
    assert_eq!(done.refused.len(), 1, "one group, one refusal: {done:?}");

    // The broken zone taken out of `zones/` lets the new one through, which is the way out
    // an operator has besides fixing the file.
    std::fs::remove_dir_all(&home).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(500)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(done.applied.len(), 1, "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    let generation = manager.generations().directory(revision);
    assert!(generation.join("zones/lab-arpa/records.zone").is_file());
    assert!(!generation.join("zones/home-arpa/zone.toml").exists());
}

/// The records of a zone `id` at `apex`, with the serial `serial`.
fn zone_records(apex: &str, serial: u32) -> String {
    format!(
        "$TTL 300\n\
             @  IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
             @  IN NS  ns.{apex}.\n\
             ns IN A   192.168.1.2\n"
    )
}

/// Write the two files of zone `id` at `apex` into the config root, and return its directory.
fn write_zone(dir: &tempfile::TempDir, id: &str, apex: &str) -> PathBuf {
    let zone = config(dir).join("zones").join(id);
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
    std::fs::write(zone.join("records.zone"), zone_records(apex, 1)).unwrap();
    zone
}

/// A pass lists `zones/` once: the directories of zones that the rule of a frozen zone moved
/// away needs come from the walk of the files. A listing of its own before the walk left a
/// window between the two, where a frozen zone renamed and edited was seen under both names,
/// so it was not gone and its new name did not wait. Two listings are that window, and one
/// is none. Putting the listing before the walk back counts two.
#[test]
fn a_pass_lists_the_zones_directory_once() {
    let (dir, _manager, reconciler, _home) = frozen_beside_thawed();
    let zones = config(&dir).join("zones");
    let opens = std::rc::Rc::new(std::cell::Cell::new(0));
    let _hooked = {
        let opens = std::rc::Rc::clone(&opens);
        crate::walk::hook(move |path, point| {
            if point == crate::walk::Point::Directory && path == zones {
                opens.set(opens.get() + 1);
            }
        })
    };
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert!(done.applied.is_empty(), "{done:?}");
    assert_eq!(opens.get(), 1);
}

/// Zones `home-arpa`, frozen, and `lab-arpa`, not frozen, both in the running revision.
fn frozen_beside_thawed() -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler, PathBuf) {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    write_zone(&dir, "lab-arpa", "lab.arpa");
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        1
    );
    manager
        .zones()
        .freeze(
            &ZoneId::new("home-arpa").unwrap(),
            CommandId::new("freeze-home").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap();
    (dir, manager, reconciler, home)
}

fn home_arpa() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

/// An edit of both files of a frozen zone makes no command: the files wait for its thaw, and
/// the first pass logs the zone, the later ones not. The edit of a zone that is not frozen,
/// saved later, and the edit of another file still become revisions.
#[test]
fn the_files_of_a_frozen_zone_wait_for_its_thaw() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let revision = manager.generations().current().unwrap().unwrap();
    let generation = manager.generations().directory(revision);
    let records = std::fs::read(generation.join("zones/home-arpa/records.zone")).unwrap();
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    std::fs::write(home.join("zone.toml"), "# by hand\nname = \"home.arpa\"\n").unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    let Held::Frozen(frozen) = manager.files_held(&home_arpa()) else {
        panic!("the zone is frozen");
    };
    assert!(
        !manager.first_wait(&home_arpa(), &Held::Frozen(frozen)),
        "logged by the pass"
    );
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    assert_eq!(manager.generations().current().unwrap(), Some(revision));
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        zone_records("home.arpa", 2),
        "the edit stays in the config root"
    );
    // A later freeze of the zone is another freeze, and is logged again.
    let later = zone::journal::Frozen {
        sequence: frozen.sequence + 2,
        ..frozen
    };
    assert!(manager.first_wait(&home_arpa(), &Held::Frozen(later)));

    let lab = config(&dir).join("zones/lab-arpa/records.zone");
    std::fs::write(&lab, zone_records("lab.arpa", 2)).unwrap();
    std::fs::write(config(&dir).join("server.toml"), "# typed by hand\n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(500)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(
        done.applied.len(),
        2,
        "the server and the lab zone: {done:?}"
    );
    assert_eq!(done.waiting, [home_arpa()]);
    let now = manager.generations().current().unwrap().unwrap();
    let generation = manager.generations().directory(now);
    assert_eq!(
        std::fs::read(generation.join("zones/home-arpa/records.zone")).unwrap(),
        records,
        "the frozen zone keeps its files"
    );
    assert_eq!(
        std::fs::read_to_string(generation.join("zones/home-arpa/zone.toml")).unwrap(),
        "name = \"home.arpa\"\n"
    );
    assert_eq!(
        std::fs::read_to_string(generation.join("zones/lab-arpa/records.zone")).unwrap(),
        zone_records("lab.arpa", 2)
    );
}

/// Only a zone that the running revision holds waits. A zone removed by a command leaves the
/// config root, and a zone added by hand over an old journal that ends in a freeze is added.
#[test]
fn a_zone_added_over_a_frozen_journal_is_added() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    let file = |name: &str| PathBuf::from(format!("zones/home-arpa/{name}"));
    manager
        .submit(
            Command {
                id: CommandId::new("remove-home").unwrap(),
                origin: ChangeOrigin::Api {
                    user: "test".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: file("zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: file("records.zone"),
                    },
                ]),
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    let journal = manager
        .roots()
        .state
        .path
        .join(crate::ZONES_DIR)
        .join("home-arpa")
        .join(zone_store::journal::FILE);
    assert!(journal.is_file(), "the old journal stays");
    // The projection removes the files of a zone that the generation does not hold, an edit
    // of them kept as a copy, frozen or not.
    assert!(!home.join("records.zone").exists());
    assert!(!home.join("zone.toml").exists());
    assert_eq!(rescued(&dir), 1);
    let reading = zone::journal::outline(&std::fs::read(&journal).unwrap()).unwrap();
    assert!(
        reading.state().unwrap().frozen().is_some(),
        "the old journal ends in its freeze"
    );

    write_zone(&dir, "home-arpa", "home.arpa");
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.waiting.is_empty(), "{done:?}");
}

/// A command of the API on another file, in the way of the projection after its generation.
fn api_edit(manager: &ConfigManager, id: &str, now: i64) {
    manager
        .submit(
            Command {
                id: CommandId::new(id).unwrap(),
                origin: ChangeOrigin::Api {
                    user: "test".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from("server.toml"),
                    content: format!("# {id}\n"),
                },
            },
            UnixSeconds::new(now),
        )
        .unwrap();
}

/// The copies of overwritten edits in the state root.
fn rescued(dir: &tempfile::TempDir) -> usize {
    std::fs::read_dir(dir.path().join("state").join("overwritten")).map_or(0, Iterator::count)
}

/// The projection after a generation writes nothing over a file of a frozen zone that somebody
/// edited or deleted, removes no file added to it, keeps no copy, and leaves the record at what this server wrote. The next
/// pass still sees the edit wait. The edit of a zone that is not frozen is overwritten, and
/// its copy kept.
#[test]
fn a_generation_leaves_the_files_of_a_frozen_zone() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let records = std::fs::read(home.join("records.zone")).unwrap();
    let edited = zone_records("home.arpa", 2);
    std::fs::write(home.join("records.zone"), &edited).unwrap();
    std::fs::remove_file(home.join("zone.toml")).unwrap();
    std::fs::write(home.join("extra.zone"), "extra IN A 192.168.1.9\n").unwrap();
    let lab = config(&dir).join("zones/lab-arpa/records.zone");
    let lab_records = std::fs::read(&lab).unwrap();
    std::fs::write(&lab, zone_records("lab.arpa", 2)).unwrap();

    api_edit(&manager, "api-1", 300);
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        edited
    );
    assert!(!home.join("zone.toml").exists(), "the deletion stays");
    assert!(home.join("extra.zone").exists(), "the added file stays");
    assert_eq!(std::fs::read(&lab).unwrap(), lab_records, "overwritten");
    assert_eq!(rescued(&dir), 1, "the lab edit alone is kept");
    let kept = record(&manager);
    assert!(kept.matches(Path::new("zones/home-arpa/records.zone"), Some(&records)));

    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
}

/// Say that this server wrote `bytes` at `path`, as a projection that stopped part way leaves
/// the record, or that it never wrote the path, where `bytes` is `None`.
fn record_as_ours(manager: &ConfigManager, path: &str, bytes: Option<&[u8]>) {
    let mut kept = record(manager);
    match bytes {
        Some(bytes) => kept.set(Path::new(path), bytes),
        None => kept.remove(Path::new(path)),
    }
    kept.write(&manager.roots().state.path).unwrap();
}

/// The projection of the start, and a put-back of what this server wrote, leave a file of a
/// frozen zone that differs from the generation, even where the record says that this server
/// wrote it: no projection writes the files of a frozen zone. Without the freeze, both write it.
#[test]
fn a_start_and_a_put_back_leave_the_files_of_a_frozen_zone() {
    let (dir, manager, _reconciler, home) = frozen_beside_thawed();
    let path = PathBuf::from("zones/home-arpa/records.zone");
    let ours = zone_records("home.arpa", 2);
    std::fs::write(home.join("records.zone"), &ours).unwrap();
    record_as_ours(
        &manager,
        "zones/home-arpa/records.zone",
        Some(ours.as_bytes()),
    );
    let done = manager.reproject().unwrap();
    assert_eq!(done.frozen, std::slice::from_ref(&path));
    assert!(done.written.is_empty(), "{done:?}");

    let roots = manager.roots().clone();
    drop(manager);
    let manager = ConfigManager::open(&roots).unwrap();
    manager.recover(UnixSeconds::new(500)).unwrap();
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        ours
    );
    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(
        std::fs::read_to_string(manager.generations().directory(revision).join(&path)).unwrap(),
        zone_records("home.arpa", 1),
        "the zone serves its records of the freeze"
    );
    assert_eq!(rescued(&dir), 0);

    // The same file of a zone that is not frozen is put back.
    let lab = config(&dir).join("zones/lab-arpa/records.zone");
    let lab_ours = zone_records("lab.arpa", 2);
    std::fs::write(&lab, &lab_ours).unwrap();
    record_as_ours(
        &manager,
        "zones/lab-arpa/records.zone",
        Some(lab_ours.as_bytes()),
    );
    manager.recover(UnixSeconds::new(600)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&lab).unwrap(),
        zone_records("lab.arpa", 1)
    );
}

/// A file of a frozen zone waits whoever wrote it: a pass and a projection take none of these
/// for this server's own unfinished work. A file that the record says this server wrote, a
/// file gone that the record never named, and a file that the generation lacks and the record
/// names, which a projection would remove. A file there that is no file of a zone waits too.
#[test]
fn the_files_of_a_frozen_zone_wait_whoever_wrote_them() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let ours = zone_records("home.arpa", 2);
    std::fs::write(home.join("records.zone"), &ours).unwrap();
    record_as_ours(
        &manager,
        "zones/home-arpa/records.zone",
        Some(ours.as_bytes()),
    );
    std::fs::remove_file(home.join("zone.toml")).unwrap();
    record_as_ours(&manager, "zones/home-arpa/zone.toml", None);
    let extra = b"extra IN A 192.168.1.9\n";
    std::fs::write(home.join("extra.zone"), extra).unwrap();
    record_as_ours(&manager, "zones/home-arpa/extra.zone", Some(extra));
    std::fs::write(home.join("notes.txt"), "what I am changing\n").unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    api_edit(&manager, "api-1", 400);
    let done = reconciler.reconcile(UnixSeconds::new(500)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        ours
    );
    assert!(!home.join("zone.toml").exists(), "not put back");
    assert_eq!(std::fs::read(home.join("extra.zone")).unwrap(), extra);
    assert!(home.join("notes.txt").exists());
    assert_eq!(rescued(&dir), 0);
}

/// A projection writes no file of a frozen zone that a generation changes, though nobody edited
/// it: a rollback past an edit of the zone leaves the files of the freeze in the config root.
/// The refusal of such a rollback is the task of the hand edit.
#[test]
fn a_rollback_leaves_the_files_of_a_frozen_zone() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    let before = manager.generations().current().unwrap().unwrap();
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(210))
            .unwrap()
            .applied
            .len(),
        1
    );
    manager
        .zones()
        .freeze(
            &home_arpa(),
            CommandId::new("freeze-home").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap();
    manager
        .submit(
            Command {
                id: CommandId::new("back").unwrap(),
                origin: ChangeOrigin::Api {
                    user: "test".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Rollback { to: before },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        zone_records("home.arpa", 2)
    );
    assert_eq!(rescued(&dir), 0);
}

/// A rollback to a revision without a file of a frozen zone that somebody deleted keeps the
/// record of what this server wrote there, as it keeps every file of the zone, until the thaw.
#[test]
fn a_rollback_keeps_the_record_of_a_deleted_file_of_a_frozen_zone() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    let before = manager.generations().current().unwrap().unwrap();
    std::fs::write(
        home.join("records.zone"),
        format!("{}$INCLUDE extra.zone\n", zone_records("home.arpa", 2)),
    )
    .unwrap();
    std::fs::write(home.join("extra.zone"), "extra IN A 192.168.1.9\n").unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(210))
            .unwrap()
            .applied
            .len(),
        1
    );
    manager
        .zones()
        .freeze(
            &home_arpa(),
            CommandId::new("freeze-home").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap();
    std::fs::remove_file(home.join("extra.zone")).unwrap();
    manager
        .submit(
            Command {
                id: CommandId::new("back").unwrap(),
                origin: ChangeOrigin::Api {
                    user: "test".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::Rollback { to: before },
            },
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(
        record(&manager)
            .paths()
            .any(|path| path == Path::new("zones/home-arpa/extra.zone")),
        "the record keeps the file"
    );
    assert!(!home.join("extra.zone").exists());
}

/// A refused deletion is put back after the lock of its pass was let go, so the zone can be
/// frozen in between. The put-back then leaves the file of the frozen zone gone.
#[test]
fn a_put_back_leaves_a_file_of_a_zone_frozen_since() {
    let (_dir, manager, _reconciler, home) = frozen_beside_thawed();
    std::fs::remove_file(home.join("records.zone")).unwrap();
    let path = PathBuf::from("zones/home-arpa/records.zone");
    let done = manager
        .restore_missing(std::slice::from_ref(&path))
        .unwrap();
    assert_eq!(done.frozen, std::slice::from_ref(&path));
    assert!(done.written.is_empty());
    assert!(!home.join("records.zone").exists());
}

/// A frozen zone moved to another directory waits as a whole, though it is no zone that the
/// revision holds: a pass makes no zone of it, and a projection keeps its files, whichever
/// comes first. Its edited records come with the `zone.toml` that names the apex.
#[test]
fn a_frozen_zone_moved_to_another_directory_waits() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let moved = config(&dir).join("zones/home-moved");
    std::fs::rename(&home, &moved).unwrap();
    std::fs::write(moved.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    let revision = manager.generations().current().unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    assert_eq!(manager.generations().current().unwrap(), revision);

    api_edit(&manager, "api-1", 400);
    assert_eq!(
        std::fs::read_to_string(moved.join("records.zone")).unwrap(),
        zone_records("home.arpa", 2)
    );
    assert!(moved.join("zone.toml").exists());
    assert_eq!(rescued(&dir), 0);
    let done = reconciler.reconcile(UnixSeconds::new(500)).unwrap();
    assert!(done.is_empty(), "{done:?}");
}

/// A projection that comes before any pass keeps a frozen zone moved to another directory too.
#[test]
fn a_projection_first_keeps_a_frozen_zone_moved_to_another_directory() {
    let (dir, manager, _reconciler, home) = frozen_beside_thawed();
    let moved = config(&dir).join("zones/home-moved");
    std::fs::rename(&home, &moved).unwrap();
    api_edit(&manager, "api-1", 300);
    assert!(moved.join("records.zone").exists());
    assert!(moved.join("zone.toml").exists());
    assert_eq!(rescued(&dir), 0);
}

/// A new zone that shares a file with a frozen zone, such as a records file of the same bytes,
/// and names another apex, is no frozen zone moved: it is added.
#[test]
fn a_new_zone_that_shares_a_file_with_a_frozen_zone_is_added() {
    let (dir, _manager, reconciler, _home) = frozen_beside_thawed();
    let copy = config(&dir).join("zones/home-copy");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::write(copy.join("zone.toml"), "name = \"copy.arpa\"\n").unwrap();
    std::fs::write(copy.join("records.zone"), zone_records("home.arpa", 1)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.waiting.is_empty(), "{done:?}");
}

/// Rename the directory of the frozen zone `home` to `zones/<to>/` and edit every file of it
/// for the apex `apex`, and give the new directory.
fn renamed(dir: &tempfile::TempDir, home: &Path, to: &str, apex: &str) -> PathBuf {
    let moved = config(dir).join("zones").join(to);
    std::fs::rename(home, &moved).unwrap();
    std::fs::write(moved.join("zone.toml"), format!("name = \"{apex}\"\n")).unwrap();
    std::fs::write(moved.join("records.zone"), zone_records(apex, 2)).unwrap();
    moved
}

/// A frozen zone whose directory is renamed, with a new apex and every file edited, is paired
/// with its new directory, because its own directory is gone: a pass makes no zone of it, the
/// log says so once in the process, and a projection keeps its files.
#[test]
fn a_frozen_zone_renamed_and_edited_waits_with_its_new_directory() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
    let revision = manager.generations().current().unwrap();
    let said = logged(|| {
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
    });
    assert!(
        said.contains("the directory of a frozen zone is gone") && said.contains("new-arpa"),
        "{said}"
    );
    assert_eq!(manager.generations().current().unwrap(), revision);
    let again = logged(|| {
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(310))
                .unwrap()
                .is_empty()
        )
    });
    assert!(!again.contains("is gone"), "logged once: {again}");
    api_edit(&manager, "api-1", 400);
    assert_eq!(
        std::fs::read_to_string(moved.join("records.zone")).unwrap(),
        zone_records("new.arpa", 2)
    );
    assert_eq!(rescued(&dir), 0);
}

/// A projection that comes before any pass keeps the directory of a frozen zone renamed and
/// edited too: it removes nothing and keeps no copy.
#[test]
fn a_projection_first_keeps_a_frozen_zone_renamed_and_edited() {
    let (dir, manager, _reconciler, home) = frozen_beside_thawed();
    let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
    api_edit(&manager, "api-1", 300);
    assert!(moved.join("records.zone").exists());
    assert!(moved.join("zone.toml").exists());
    assert_eq!(rescued(&dir), 0);
}

/// The pass of a start that finds a frozen zone renamed and edited while the server was stopped
/// makes no zone of it either.
#[test]
fn a_start_keeps_a_frozen_zone_renamed_while_stopped() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    drop(reconciler);
    drop(manager);
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let roots = Roots {
        config: Decided {
            path: config(&dir),
            source: Source::Flag,
        },
        state: Decided {
            path: dir.path().join("state"),
            source: Source::Flag,
        },
        runtime: Decided {
            path: dir.path().join("run"),
            source: Source::Flag,
        },
    };
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    manager.recover(UnixSeconds::new(300)).unwrap();
    let revision = manager.generations().current().unwrap();
    let done = Reconciler::new(Arc::clone(&manager))
        .reconcile(UnixSeconds::new(310))
        .unwrap();
    assert!(done.applied.is_empty(), "{done:?}");
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// A copy beside a frozen zone, with a new apex and every file edited, is added: the directory
/// of the frozen zone is still there, so nothing moved.
#[test]
fn an_edited_copy_beside_a_frozen_zone_is_added() {
    let (dir, _manager, reconciler, _home) = frozen_beside_thawed();
    let copy = config(&dir).join("zones/home-copy");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::write(copy.join("zone.toml"), "name = \"copy.arpa\"\n").unwrap();
    std::fs::write(copy.join("records.zone"), zone_records("copy.arpa", 1)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.waiting.is_empty(), "{done:?}");
}

/// Where the directory of a frozen zone is gone and two new zones are there, it is not clear
/// which moved, so both wait, and the log names the doubt once.
#[test]
fn two_new_zones_beside_a_vanished_frozen_zone_both_wait() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let other = config(&dir).join("zones/other-arpa");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
    std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
    let revision = manager.generations().current().unwrap();
    let said = logged(|| {
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
        assert_eq!(done.waiting, [home_arpa()]);
    });
    assert!(
        said.contains("not clear which moved where")
            && said.contains("new-arpa")
            && said.contains("other-arpa"),
        "{said}"
    );
    assert_eq!(said.matches("not clear which moved where").count(), 1);
    assert!(said.contains("until that zone is thawed"), "{said}");
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// The thaw of a frozen zone renamed and edited is refused, names the new directory and the
/// way back, and leaves the zone frozen. Moved back, the zone thaws, and a rename after the
/// thaw is a deletion and a creation that the watcher takes.
#[test]
fn a_thaw_of_a_renamed_frozen_zone_names_the_move_back() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
    let origin = || ChangeOrigin::Api {
        user: "test".into(),
    };
    let thaw = |name: &str, now: i64| {
        manager.zones().thaw(
            &home_arpa(),
            CommandId::new(name).unwrap(),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(now),
            crate::ThawSerial::AsWritten,
        )
    };
    let error = thaw("thaw-1", 300).expect_err("the directory is gone");
    let text = error.to_string();
    assert!(
        text.contains("zones/new-arpa/ looks like it moved there")
            && text.contains("Move it back to zones/home-arpa/"),
        "{text}"
    );
    assert!(manager.files_held(&home_arpa()).waits());

    std::fs::rename(&moved, &home).unwrap();
    thaw("thaw-2", 310).unwrap();
    assert_eq!(manager.files_held(&home_arpa()), Held::Free);
    std::fs::rename(&home, &moved).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(320)).unwrap();
    assert!(done.refused.is_empty(), "{done:?}");
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.waiting.is_empty(), "{done:?}");
}

/// Zones `home-arpa` alone in a revision, then with `lab-arpa` in the next, and `home-arpa`
/// frozen: the manager, its reconciler, the revision of `home-arpa` alone, and the directory
/// of `home-arpa`.
fn frozen_with_history() -> (
    tempfile::TempDir,
    Arc<ConfigManager>,
    Reconciler,
    u64,
    PathBuf,
) {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        1
    );
    let alone = manager.generations().current().unwrap().unwrap();
    write_zone(&dir, "lab-arpa", "lab.arpa");
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(210))
            .unwrap()
            .applied
            .len(),
        1
    );
    manager
        .zones()
        .freeze(
            &home_arpa(),
            CommandId::new("freeze-home").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap();
    (dir, manager, reconciler, alone.value(), home)
}

/// A command that makes a zone while the directory of a frozen zone is gone is refused and
/// names the frozen zone: here a batch of files, as `zone import` sends it.
#[test]
fn a_command_that_makes_a_zone_while_a_frozen_directory_is_gone_is_refused() {
    let (dir, manager, _reconciler, _alone, home) = frozen_with_history();
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let file = |name: &str, content: String| Payload::CreateFile {
        path: PathBuf::from(format!("zones/import-arpa/{name}")),
        content,
    };
    let import = Command {
        id: CommandId::new("import").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Batch(vec![
            file("zone.toml", "name = \"import.arpa\"\n".into()),
            file("records.zone", zone_records("import.arpa", 1)),
        ]),
    };
    let error = manager
        .submit(import, UnixSeconds::new(300))
        .expect_err("a zone can have moved");
    assert!(
        error
            .to_string()
            .contains("the directory of frozen zone home-arpa is gone"),
        "{error}"
    );
}

/// A rollback that makes a zone again, from a revision that ran, passes while the directory of
/// a frozen zone is gone, where nothing of that zone is in the configuration root. A directory
/// of it that this server did not write can be the frozen zone moved there, and refuses it.
#[test]
fn a_rollback_that_makes_a_zone_again_is_refused_only_over_a_directory_of_a_person() {
    let (dir, manager, reconciler, _alone, home) = frozen_with_history();
    let with_lab = manager.generations().current().unwrap().unwrap();
    let lab = config(&dir).join("zones/lab-arpa");
    std::fs::remove_dir_all(&lab).unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(260))
            .unwrap()
            .applied
            .len(),
        1
    );
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let back = |name: &str| Command {
        id: CommandId::new(name).unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Rollback { to: with_lab },
    };
    std::fs::create_dir_all(&lab).unwrap();
    std::fs::write(lab.join("zone.toml"), "name = \"lab.arpa\"\n# by hand\n").unwrap();
    let error = manager
        .submit(back("back-1"), UnixSeconds::new(300))
        .expect_err("a zone can have moved");
    assert!(
        error
            .to_string()
            .contains("the directory of frozen zone home-arpa is gone"),
        "{error}"
    );
    std::fs::remove_dir_all(&lab).unwrap();
    manager
        .submit(back("back-2"), UnixSeconds::new(310))
        .unwrap();
    assert!(lab.join("records.zone").exists());
}

/// A rollback that deletes a zone while the directory of a frozen zone is gone removes the
/// files that the projection wrote for it: they are the generation's, not a zone moved.
#[test]
fn a_rollback_that_deletes_a_zone_removes_its_files_while_a_frozen_directory_is_gone() {
    let (dir, manager, _reconciler, alone, home) = frozen_with_history();
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let back = Command {
        id: CommandId::new("back").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::Rollback {
            to: Revision::new(alone),
        },
    };
    manager.submit(back, UnixSeconds::new(300)).unwrap();
    let lab = config(&dir).join("zones/lab-arpa");
    assert!(!lab.join("records.zone").exists());
    assert!(!lab.join("zone.toml").exists());
    assert!(config(&dir).join("zones/new-arpa/records.zone").exists());
}

/// A pass decides the rule of a vanished directory from what its walk saw: a frozen zone moved
/// back after the walk passed its old place still holds the new directory of that walk.
#[test]
fn a_pass_decides_a_vanished_directory_from_its_walk() {
    let (dir, manager, _reconciler, home) = frozen_beside_thawed();
    let moved = renamed(&dir, &home, "new-arpa", "new.arpa");
    let revision = manager.generations().current().unwrap().unwrap();
    let running = manager.recorded_digests(revision).unwrap();
    let mut waiting = Waiting::new(&manager, &running, revision);
    crate::command::walk_set(&config(&dir), |path, contents, _| {
        waiting.saw(&path);
        waiting.note_new([(path.as_path(), contents.as_slice())]);
        Ok(())
    })
    .unwrap();
    // Moved back after the walk.
    std::fs::rename(&moved, &home).unwrap();
    waiting.walked();
    assert_eq!(
        waiting.waits(Path::new("zones/new-arpa/records.zone")),
        Some(home_arpa())
    );
}

/// A `zone.toml` of a frozen zone that an editor saves by a rename leaves its directory, so a
/// new zone beside it is added rather than held.
#[test]
fn a_frozen_zone_toml_saved_by_a_rename_moves_nothing() {
    let (dir, _manager, reconciler, home) = frozen_beside_thawed();
    std::fs::remove_file(home.join("zone.toml")).unwrap();
    let other = config(&dir).join("zones/other-arpa");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
    std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
}

/// The log names each new zone once: a second zone in a later pass is named alone.
#[test]
fn a_later_new_zone_beside_a_vanished_directory_is_logged_alone() {
    let (dir, _manager, reconciler, home) = frozen_beside_thawed();
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let first = logged(|| {
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(300))
                .unwrap()
                .applied
                .is_empty()
        )
    });
    assert!(first.contains("new-arpa"), "{first}");
    let other = config(&dir).join("zones/other-arpa");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
    std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
    let second = logged(|| {
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(310))
                .unwrap()
                .applied
                .is_empty()
        )
    });
    assert!(
        second.contains("other-arpa")
            && !second.contains("new-arpa")
            && second.contains("the directory of a frozen zone is gone and new zones are there"),
        "{second}"
    );
}

/// An empty directory of a frozen zone is still there, so a new zone beside it is added.
#[test]
fn an_empty_frozen_directory_moves_nothing() {
    let (dir, _manager, reconciler, home) = frozen_beside_thawed();
    std::fs::remove_file(home.join("zone.toml")).unwrap();
    std::fs::remove_file(home.join("records.zone")).unwrap();
    assert!(home.is_dir());
    let other = config(&dir).join("zones/other-arpa");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
    std::fs::write(other.join("records.zone"), zone_records("other.arpa", 1)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
}

/// A projection says why it cannot look at the directory of a frozen zone, rather than count
/// it as gone and hold every new zone: here `zones` of the configuration root is a file.
#[test]
fn a_projection_that_cannot_look_at_a_frozen_directory_says_why() {
    let (dir, manager, _reconciler, _home) = frozen_beside_thawed();
    let zones = config(&dir).join("zones");
    std::fs::remove_dir_all(&zones).unwrap();
    std::fs::write(&zones, "not a directory\n").unwrap();
    let revision = manager.generations().current().unwrap().unwrap();
    let running = manager.recorded_digests(revision).unwrap();
    let mut waiting = Waiting::new(&manager, &running, revision);
    let error = waiting.look_at_directories().expect_err("zones is a file");
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
}

/// A new zone that waits for one vanished directory is named again when a second frozen
/// directory vanishes: each pair of a new zone and a vanished zone is logged once.
#[test]
fn a_new_zone_is_named_again_for_a_second_vanished_directory() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    manager
        .zones()
        .freeze(
            &ZoneId::new("lab-arpa").unwrap(),
            CommandId::new("freeze-lab").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(260),
        )
        .unwrap();
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let first = logged(|| {
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(300))
                .unwrap()
                .applied
                .is_empty()
        )
    });
    assert!(first.contains("new-arpa"), "{first}");
    std::fs::remove_dir_all(config(&dir).join("zones/lab-arpa")).unwrap();
    let second = logged(|| {
        assert!(
            reconciler
                .reconcile(UnixSeconds::new(310))
                .unwrap()
                .applied
                .is_empty()
        )
    });
    assert!(
        second.contains("new-arpa")
            && second.contains("lab-arpa")
            && second.contains("the directories of frozen zones are gone and a new zone is there")
            && second.contains("until those zones are thawed"),
        "{second}"
    );
}

/// The thaw takes only a directory that is not there as gone: a directory without its
/// `zone.toml` keeps the refusal of a zone that does not read, and a directory that cannot be
/// looked at says why.
#[cfg(unix)]
#[test]
fn a_thaw_reads_only_a_missing_directory_as_moved() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, manager, _reconciler, home) = frozen_beside_thawed();
    let thaw = |name: &str| {
        manager
            .zones()
            .thaw(
                &home_arpa(),
                CommandId::new(name).unwrap(),
                (
                    ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(300),
                crate::ThawSerial::AsWritten,
            )
            .expect_err("the thaw is refused")
            .to_string()
    };
    std::fs::remove_file(home.join("zone.toml")).unwrap();
    let other = config(&dir).join("zones/other-arpa");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("zone.toml"), "name = \"other.arpa\"\n").unwrap();
    let text = thaw("thaw-1");
    assert!(
        !text.contains("moved") && text.contains("no zone.toml"),
        "{text}"
    );

    let zones = config(&dir).join("zones");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&zones, mode(0o000)).unwrap();
    // A user that the mode does not stop, such as root, cannot run the rest.
    if std::fs::symlink_metadata(&home).is_ok() {
        std::fs::set_permissions(&zones, mode(0o755)).unwrap();
        return;
    }
    let text = thaw("thaw-2");
    std::fs::set_permissions(&zones, mode(0o755)).unwrap();
    assert!(text.contains("cannot be looked at"), "{text}");
}

/// The text of the log under `f`, at the info level and above.
fn logged(f: impl FnOnce()) -> String {
    logged_as(false, f)
}

/// The log under `f`, at the info level and above, in the text form or the JSON form.
fn logged_as(json: bool, f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, as `zones.rs` says, so a callsite that
    // another thread meets first still reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let builder = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_max_level(tracing::Level::INFO);
    match json {
        true => tracing::subscriber::with_default(builder.json().finish(), f),
        false => tracing::subscriber::with_default(builder.finish(), f),
    }
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// A refused edit is logged by its file, its setting and its rule, never by a value of the
/// file: a level that is no level, a string where a boolean goes, and a source URL with a user,
/// a password, a path and a query, each with its own sentinel. In both forms of the log the
/// line of the refusal is there and names the file, and no sentinel is in the log. The reason
/// that the pass gives back quotes the level, so a line that logged it would show it. The reason
/// of the string where a boolean goes has the fixed words of a decode, and that of the URL quotes
/// none of its parts. Break: the reason logged in place of the summary.
#[test]
fn a_refused_edit_logs_no_value_of_the_file() {
    let edits = [
        (
            "node.toml",
            "log_level = \"hunter2-level\"\n",
            "hunter2-level",
            true,
            "node.toml, setting log_level: refused",
        ),
        (
            "node.toml",
            "acme_terms_agreed = \"hunter2-type\"\n",
            "hunter2-type",
            false,
            "node.toml, setting acme_terms_agreed, line 1: refused",
        ),
        (
            "blocking.toml",
            "[[source]]\nid = \"home\"\n\
                 url = \"ftp://user:hunter2-user@example.test/hunter2-path?t=hunter2-query\"\n",
            "hunter2",
            false,
            "blocking.toml, setting source[0].url: refused",
        ),
    ];
    for json in [false, true] {
        for (at, (file, text, sentinel, quoted, summary)) in edits.iter().enumerate() {
            let (dir, manager, reconciler) = setup();
            first_revision(&manager);
            std::fs::write(config(&dir).join(file), text).unwrap();
            let mut done = None;
            let said = logged_as(json, || {
                done =
                    Some(reconciler.reconcile(UnixSeconds::new(200 + i64::try_from(at).unwrap())));
            });
            let done = done.unwrap().unwrap();
            assert_eq!(done.refused.len(), 1, "{file}: {done:?}");
            assert_eq!(
                done.refused[0].1.contains(sentinel),
                *quoted,
                "{file}: the reason is {:?}",
                done.refused[0].1
            );
            assert!(
                said.contains("an edit was refused"),
                "{json} {file}: {said}"
            );
            assert!(said.contains(file), "{json} {file}: {said}");
            // The summary itself, in both forms.
            assert!(said.contains(summary), "{json} {file}: {said}");
            assert!(!said.contains("hunter2"), "{json} {file}: {said}");
        }
    }
}

/// A save of `records.zone` of a zone with an update policy is refused, with the freeze in the
/// reason. The file stays in the configuration root, and the zone serves what it served.
#[test]
fn a_save_of_a_zone_with_an_update_policy_is_refused() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let lab = write_zone(&dir, "lab-arpa", "lab.arpa");
    std::fs::write(
        lab.join("zone.toml"),
        "name = \"lab.arpa\"\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
             names = [\"lab.arpa\"]\ntypes = [\"*\"]\n",
    )
    .unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        1
    );
    let edit = format!("{}new IN A 192.168.1.9\n", zone_records("lab.arpa", 2));
    std::fs::write(lab.join("records.zone"), &edit).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.applied.is_empty(), "{done:?}");
    assert_eq!(done.refused.len(), 1, "{done:?}");
    assert!(
        done.refused[0]
            .1
            .contains("freeze the zone first: tadoru zone freeze lab-arpa"),
        "{done:?}"
    );
    assert_eq!(
        std::fs::read_to_string(lab.join("records.zone")).unwrap(),
        edit
    );
}

/// A hand edit of a static zone whose records changed and whose serial did not move forward is
/// taken, with a warning that names the zone: at the same serial, and at a lower one. A zone new
/// to the revision, a raised serial, a change of the layout alone, a change of `zone.toml`
/// alone, and a zone with an update policy give none.
#[test]
fn an_edit_of_a_static_zone_that_keeps_its_serial_warns() {
    const SAID: &str = "serial did not move forward";
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    let added = logged(|| {
        assert_eq!(
            reconciler
                .reconcile(UnixSeconds::new(200))
                .unwrap()
                .applied
                .len(),
            1
        )
    });
    assert!(!added.contains(SAID), "{added}");
    let added_at = crate::Generations::new(&dir.path().join("state"))
        .current()
        .unwrap()
        .unwrap();
    let edit = |records: String, now: i64| {
        logged(|| {
            std::fs::write(home.join("records.zone"), records).unwrap();
            assert_eq!(
                reconciler
                    .reconcile(UnixSeconds::new(now))
                    .unwrap()
                    .applied
                    .len(),
                1
            );
        })
    };
    let kept = edit(
        format!("{}new IN A 192.168.1.9\n", zone_records("home.arpa", 1)),
        300,
    );
    assert!(
        kept.contains("WARN") && kept.contains(SAID) && kept.contains("home-arpa"),
        "{kept}"
    );
    // A rollback past the edit changes the records at the same serial, and is no hand edit.
    let rolled_back = logged(|| {
        manager
            .submit(
                Command {
                    id: CommandId::new("back").unwrap(),
                    origin: ChangeOrigin::Api {
                        user: "test".into(),
                    },
                    authority: tadoru_core::rights::Authority::Socket,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: Payload::Rollback { to: added_at },
                },
                UnixSeconds::new(350),
            )
            .unwrap();
    });
    assert!(!rolled_back.contains(SAID), "{rolled_back}");
    let raised = edit(
        format!("{}new IN A 192.168.1.8\n", zone_records("home.arpa", 3)),
        400,
    );
    assert!(!raised.contains(SAID), "{raised}");
    let layout = edit(
        format!(
            "; a note\n{}new IN A 192.168.1.8\n",
            zone_records("home.arpa", 3)
        ),
        450,
    );
    assert!(!layout.contains(SAID), "{layout}");
    let lowered = edit(
        format!("{}new IN A 192.168.1.7\n", zone_records("home.arpa", 2)),
        470,
    );
    assert!(lowered.contains(SAID), "{lowered}");
    let meta = logged(|| {
        std::fs::write(home.join("zone.toml"), "# a note\nname = \"home.arpa\"\n").unwrap();
        assert_eq!(
            reconciler
                .reconcile(UnixSeconds::new(500))
                .unwrap()
                .applied
                .len(),
            1
        );
    });
    assert!(!meta.contains(SAID), "{meta}");

    // A zone with an update policy is no static zone.
    let lab = write_zone(&dir, "lab-arpa", "lab.arpa");
    std::fs::write(
        lab.join("zone.toml"),
        "name = \"lab.arpa\"\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
             names = [\"lab.arpa\"]\ntypes = [\"*\"]\n",
    )
    .unwrap();
    reconciler.reconcile(UnixSeconds::new(600)).unwrap();
    let dynamic = logged(|| {
        std::fs::write(
            lab.join("records.zone"),
            format!("{}new IN A 192.168.1.9\n", zone_records("lab.arpa", 1)),
        )
        .unwrap();
        reconciler.reconcile(UnixSeconds::new(700)).unwrap();
    });
    assert!(!dynamic.contains(SAID), "{dynamic}");

    // A thaw that changes the records is no hand edit either.
    let origin = || ChangeOrigin::Api {
        user: "test".into(),
    };
    manager
        .zones()
        .freeze(
            &home_arpa(),
            CommandId::new("freeze").unwrap(),
            (
                origin(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(800),
        )
        .unwrap();
    std::fs::write(
        home.join("records.zone"),
        format!("{}new IN A 192.168.1.6\n", zone_records("home.arpa", 4)),
    )
    .unwrap();
    let thawed = logged(|| {
        manager
            .zones()
            .thaw(
                &home_arpa(),
                CommandId::new("thaw").unwrap(),
                (
                    origin(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(900),
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
    });
    assert!(!thawed.contains(SAID), "{thawed}");
}

/// A hand edit whose generation is refused after the check of its files, here by the
/// preflight, gives no warning of its serial, because the edit is not taken. An edit taken
/// later warns.
#[test]
fn a_refused_edit_gives_no_warning_of_its_serial() {
    let (dir, _manager, _reconciler) = setup();
    let roots = Roots {
        config: Decided {
            path: config(&dir),
            source: Source::Flag,
        },
        state: Decided {
            path: dir.path().join("state"),
            source: Source::Flag,
        },
        runtime: Decided {
            path: dir.path().join("run"),
            source: Source::Flag,
        },
    };
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failing = Arc::clone(&fail);
    let manager = Arc::new(
        ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |_snapshot: &settings::Snapshot| {
                if failing.load(std::sync::atomic::Ordering::SeqCst) {
                    Err(crate::MachineRefusal::Bind(
                        crate::command::SettingRefusal::new("listen", "refused for a test"),
                    ))
                } else {
                    Ok(())
                }
            })),
    );
    let reconciler = Reconciler::new(Arc::clone(&manager));
    first_revision(&manager);
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = logged(|| {
        std::fs::write(
            home.join("records.zone"),
            format!("{}new IN A 192.168.1.9\n", zone_records("home.arpa", 1)),
        )
        .unwrap();
        let pass = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(pass.applied.is_empty(), "{pass:?}");
    });
    // The line names the refusal, and not the problem of the hook, which can quote a value of
    // a file that the server read. The pass gives the problem back.
    assert!(refused.contains("an edit was refused"), "{refused}");
    assert!(!refused.contains("refused for a test"), "{refused}");
    assert!(!refused.contains("serial did not move"), "{refused}");
    fail.store(false, std::sync::atomic::Ordering::SeqCst);
    // The watcher does not take a refused edit again, so another edit at the same serial.
    let taken = logged(|| {
        std::fs::write(
            home.join("records.zone"),
            format!("{}new IN A 192.168.1.10\n", zone_records("home.arpa", 1)),
        )
        .unwrap();
        assert_eq!(
            reconciler
                .reconcile(UnixSeconds::new(400))
                .unwrap()
                .applied
                .len(),
            1
        );
    });
    assert!(taken.contains("serial did not move"), "{taken}");
}

/// One freeze is logged once in the process, at the info level: by the reconciler of the
/// start, and not again by the one of the watcher, nor by a later pass. A file of the zone
/// that is not text waits with the rest, and is not logged as a file that is not text.
#[test]
fn a_freeze_is_logged_once_in_the_process() {
    let (_dir, manager, start, home) = frozen_beside_thawed();
    std::fs::write(home.join("records.zone"), [0xff, 0xfe, 0x00]).unwrap();
    std::fs::write(home.join("binary.zone"), [0xff, 0x00]).unwrap();
    let first = logged(|| {
        let done = start.reconcile(UnixSeconds::new(300)).unwrap();
        assert_eq!(done.waiting, [home_arpa()]);
    });
    assert!(
        first.contains("INFO") && first.contains("wait for its thaw"),
        "{first}"
    );
    assert!(!first.contains("not text"), "{first}");
    let watcher = Reconciler::new(Arc::clone(&manager));
    let later = logged(|| {
        assert_eq!(
            watcher.reconcile(UnixSeconds::new(400)).unwrap().waiting,
            [home_arpa()]
        );
        assert_eq!(
            start.reconcile(UnixSeconds::new(500)).unwrap().waiting,
            [home_arpa()]
        );
    });
    assert!(!later.contains("wait for its thaw"), "{later}");
}

/// After a replay, the frozen state that it published says which files wait, so a pass and a
/// projection read no journal. Before one, a pass reads the journal of each zone whose files
/// differ once.
#[test]
fn a_pass_after_the_replay_reads_no_journal() {
    let (_dir, manager, reconciler, home) = frozen_beside_thawed();
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    let reads = || crate::command::JOURNAL_READS.with(std::cell::Cell::get);
    let before = reads();
    for now in [300, 400, 500] {
        assert_eq!(
            reconciler.reconcile(UnixSeconds::new(now)).unwrap().waiting,
            [home_arpa()]
        );
    }
    api_edit(&manager, "api-1", 600);
    assert_eq!(reads(), before, "no journal read");

    let roots = manager.roots().clone();
    drop(manager);
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let reconciler = Reconciler::new(Arc::clone(&manager));
    let before = reads();
    for now in [700, 800] {
        assert_eq!(
            reconciler.reconcile(UnixSeconds::new(now)).unwrap().waiting,
            [home_arpa()]
        );
    }
    assert_eq!(reads(), before + 2, "one read for each pass");
}

/// After a replay, a journal that goes does not thaw the zone: its files still wait, as the
/// frozen state that the replay published says, and the next start reads the journal as lost.
#[test]
fn a_journal_that_goes_keeps_the_files_waiting() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    let journal = manager
        .roots()
        .state
        .path
        .join("zones/home-arpa")
        .join(zone_store::journal::FILE);
    std::fs::rename(&journal, dir.path().join("aside.jnl")).unwrap();
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    let done = manager.reproject().unwrap();
    assert_eq!(done.frozen, [PathBuf::from("zones/home-arpa/records.zone")]);
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        zone_records("home.arpa", 2)
    );
}

/// Before the replay, a journal that does not say whether the zone is frozen holds its files:
/// one that does not read, one damaged after its freeze, one of another zone, and one whose
/// marks are out of order. The replay says what the zone is.
#[test]
fn before_the_replay_a_journal_that_does_not_say_holds_the_files() {
    let frame = |transaction: zone::journal::Transaction| {
        let mut bytes = Vec::new();
        transaction.write(&mut bytes).unwrap();
        bytes
    };
    /// What a case does to the journal of the frozen zone.
    type Damage<'a> = &'a dyn Fn(&Path, &ConfigManager);
    let cases: [(&str, Damage<'_>); 4] = [
        ("does not read", &|journal, _| {
            std::fs::remove_file(journal).unwrap();
            std::fs::create_dir(journal).unwrap();
        }),
        ("damaged", &|journal, _| {
            let mut bytes = std::fs::read(journal).unwrap();
            let mut damaged = frame(zone::journal::Transaction::freeze(
                9,
                dns_proto::Serial::new(1),
                0,
                [0; 16],
            ));
            let last = damaged.len() - 1;
            damaged[last] ^= 1;
            bytes.extend_from_slice(&damaged);
            std::fs::write(journal, bytes).unwrap();
        }),
        ("another zone", &|journal, manager| {
            manager
                .zones()
                .freeze(
                    &ZoneId::new("lab-arpa").unwrap(),
                    CommandId::new("freeze-lab").unwrap(),
                    (
                        ChangeOrigin::Api {
                            user: "test".into(),
                        },
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(260),
                )
                .unwrap();
            let lab = journal
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("lab-arpa")
                .join(zone_store::journal::FILE);
            std::fs::copy(lab, journal).unwrap();
        }),
        ("out of order", &|journal, _| {
            let mut bytes = std::fs::read(journal).unwrap();
            let reading = zone::journal::read(&bytes).unwrap();
            let (last, _) = reading.transactions.last().unwrap();
            bytes.extend_from_slice(&frame(zone::journal::Transaction::freeze(
                last.sequence + 1,
                last.serial_after,
                0,
                [0; 16],
            )));
            std::fs::write(journal, bytes).unwrap();
        }),
    ];
    for (case, damage) in cases {
        let (_dir, manager, _reconciler, home) = frozen_beside_thawed();
        let journal = manager
            .roots()
            .state
            .path
            .join("zones/home-arpa")
            .join(zone_store::journal::FILE);
        damage(&journal, &manager);
        let roots = manager.roots().clone();
        drop(manager);
        let manager = Arc::new(ConfigManager::open(&roots).unwrap());
        assert!(
            matches!(manager.files_held(&home_arpa()), Held::Unread(_)),
            "{case}"
        );
        let reconciler = Reconciler::new(Arc::clone(&manager));
        std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.is_empty(), "{case}: {done:?}");
        assert_eq!(done.waiting, [home_arpa()], "{case}");
    }
}

/// With no record of what this server wrote, the projection after a generation writes none
/// either while a file of a frozen zone differs. A record built then would name the file
/// deleted by hand as never written, and the next pass would put it back as this server's own
/// unfinished work.
#[test]
fn no_record_is_built_while_a_frozen_zone_waits() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    std::fs::remove_file(manager.roots().state.path.join(crate::projected::FILE)).unwrap();
    std::fs::remove_file(home.join("records.zone")).unwrap();
    api_edit(&manager, "api-1", 300);
    assert!(Record::read(&manager.roots().state.path).usable().is_none());
    reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert!(!home.join("records.zone").exists(), "the deletion stays");
    drop(dir);
}

/// A file of a frozen zone deleted by hand waits for the thaw too, and the revision keeps it.
#[test]
fn a_deletion_in_a_frozen_zone_waits_for_its_thaw() {
    let (_dir, manager, reconciler, home) = frozen_beside_thawed();
    let revision = manager.generations().current().unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    assert_eq!(manager.generations().current().unwrap(), revision);
}

/// A pass of a manager that has not replayed, as the pass at the start before the replay,
/// reads the freeze from the journal, and makes no command of a frozen zone either.
#[test]
fn a_pass_before_the_replay_reads_the_freeze_from_the_journal() {
    let (dir, manager, _reconciler, home) = frozen_beside_thawed();
    let revision = manager.generations().current().unwrap();
    let roots = manager.roots().clone();
    drop(manager);
    let manager = Arc::new(ConfigManager::open(&roots).unwrap());
    let reconciler = Reconciler::new(Arc::clone(&manager));
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.waiting, [home_arpa()]);
    assert_eq!(manager.generations().current().unwrap(), revision);
    drop(dir);
}

/// A file somebody deletes becomes a revision without it.
#[test]
fn a_deleted_file_is_picked_up() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    let notes = config(&dir).join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    std::fs::remove_file(notes.join("example.md")).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();

    assert_eq!(done.applied.len(), 1, "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    assert!(
        !manager
            .generations()
            .directory(revision)
            .join("notes/example.md")
            .exists()
    );
}

/// What this server wrote and did not finish writing is put back, not
/// turned into a command. Otherwise the server would keep undoing itself.
#[test]
fn this_servers_own_unfinished_work_is_not_read_as_an_edit() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    // What an interrupted projection leaves: older text, and a record
    // saying this server wrote it.
    let target = config(&dir).join("server.toml");
    std::fs::write(&target, "# older\n").unwrap();
    let mut record = record(&manager);
    record.set(Path::new("server.toml"), b"# older\n");
    record.write(&manager.roots().state.path).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert!(
        done.applied.is_empty(),
        "it made a command out of its own work"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1)),
        "a revision was made from stale text"
    );
}

/// What a pass makes of the config root against the digests of what is running, in the order
/// of the paths: an edit and a new file with their text, a file gone, and nothing for a file
/// that is what is running. A file that holds what this server last wrote is its own unfinished
/// work, and so is a running file that is gone and that the record does not name, which the
/// projection puts back.
#[test]
fn a_pass_compares_the_config_root_with_the_digests_of_what_is_running() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let write = |name: &str, text: &str| std::fs::write(root.join(name), text).unwrap();
    write("server.toml", "# running\n");
    write("blocking.toml", "# edited\n");
    write("clients.toml", "# new\n");
    write("node.toml", "# ours\n");
    let running: Digests = [
        ("server.toml", "# running\n"),
        ("blocking.toml", "# before\n"),
        ("gone.toml", "# deleted by a person\n"),
        ("lost.toml", "# never projected\n"),
        ("node.toml", "# older\n"),
    ]
    .into_iter()
    .map(|(path, text)| (PathBuf::from(path), digest_of(text.as_bytes())))
    .collect();
    let mut record = Projection::default();
    record.set(Path::new("node.toml"), b"# ours\n");
    record.set(Path::new("gone.toml"), b"# deleted by a person\n");
    let (_state, manager, _reconciler) = setup();
    let mut waiting = Waiting::new(&manager, &running, Revision::new(1));
    let found = changes(
        root,
        &running,
        &record,
        &crate::command::BoundWrites::default(),
        &mut waiting,
        &std::collections::BTreeSet::new,
        (&pending::Pending::default(), &|_: &Path, _: &[u8; 32]| {
            false
        }),
    )
    .unwrap();
    let described: Vec<(&str, String, String)> = found
        .changes
        .iter()
        .map(|change| match change {
            Change::Edited(path, text) => ("edited", path.display().to_string(), text.clone()),
            Change::Added(path, text) => ("added", path.display().to_string(), text.clone()),
            Change::Removed(path) => ("removed", path.display().to_string(), String::new()),
            Change::EditedBytes(path, _) | Change::AddedBytes(path, _) => {
                ("bytes", path.display().to_string(), String::new())
            }
        })
        .collect();
    let expected = [
        ("edited", "blocking.toml", "# edited\n"),
        ("added", "clients.toml", "# new\n"),
        ("removed", "gone.toml", ""),
    ]
    .map(|(kind, path, text)| (kind, String::from(path), String::from(text)));
    assert_eq!(described, expected);
    assert_eq!(
        found.stale,
        [PathBuf::from("lost.toml"), PathBuf::from("node.toml")]
    );
}

/// Editor droppings are not configuration.
#[test]
fn editor_droppings_are_ignored() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    for name in [".server.toml.swp", "server.toml~", ".#server.toml"] {
        std::fs::write(config(&dir).join(name), "not configuration\n").unwrap();
    }

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// Two files edited together become two commands and two revisions. A batch
/// boundary would be an accident of when the editor finished, and a failure
/// in one file would reject the other.
#[test]
fn two_edits_become_two_revisions() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "# one\n").unwrap();
    std::fs::write(config(&dir).join("node.toml"), "# two\n").unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 2, "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3))
    );
}

/// One bad file does not stop a good one in the same pass.
#[test]
fn a_refused_edit_does_not_stop_the_next_file() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "forwarders = \n").unwrap();
    std::fs::write(config(&dir).join("node.toml"), "# fine\n").unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert_eq!(done.refused.len(), 1, "{done:?}");
}

/// Nothing running means nothing to compare against, and the config root is
/// what the first command will be built from anyway.
#[test]
fn nothing_happens_before_the_first_revision() {
    let (dir, manager, reconciler) = setup();
    std::fs::write(config(&dir).join("server.toml"), "# edited early\n").unwrap();

    assert!(
        reconciler
            .reconcile(UnixSeconds::new(100))
            .unwrap()
            .is_empty()
    );
    assert_eq!(manager.generations().current().unwrap(), None);
}

/// Saving A, then B, then A again applies all three.
///
/// With the identifier taken from the content alone, the third save had the
/// identifier of the first, so it answered "already applied" and never
/// applied: the generation stayed at B while the disk said A, and every
/// pass afterwards saw a difference it would never act on. Found by review.
#[test]
fn saving_the_same_content_again_later_is_a_new_edit() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let target = config(&dir).join("server.toml");

    for text in ["# A\n", "# B\n", "# A\n"] {
        std::fs::write(&target, text).unwrap();
        reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    }

    let revision = manager.generations().current().unwrap().unwrap();
    assert_eq!(revision, 4, "one of the three saves was not applied");
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(Revision::new(4))
                .join("server.toml")
        )
        .unwrap(),
        "# A\n",
        "the running configuration is not what the disk says"
    );

    // And a pass over an unchanged file still does nothing.
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(300))
            .unwrap()
            .is_empty()
    );
}

/// An editor's lock file does not stop the pass.
///
/// Emacs writes `.#name` as a **symbolic link**, and the reader refuses a
/// symbolic link. Refusing it before checking whether the name is ignored
/// stopped every pass over the configuration for as long as a file was open
/// in an editor. Found by review.
#[cfg(unix)]
#[test]
fn an_editors_lock_file_does_not_stop_the_pass() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    // What emacs leaves while a file is open.
    std::os::unix::fs::symlink(
        "dfisenko@host.12345:1700000000",
        config(&dir).join(".#server.toml"),
    )
    .unwrap();

    // An unrelated edit still goes through.
    std::fs::write(config(&dir).join("node.toml"), "# edited\n").unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert_eq!(
        done.applied.len(),
        1,
        "the lock file stopped the pass: {done:?}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// What this server wrote and did not finish writing is put back, rather
/// than noticed and left until the next command. Found by review.
#[test]
fn unfinished_work_is_put_back_by_the_pass() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    // What an interrupted projection leaves.
    let target = config(&dir).join("server.toml");
    std::fs::write(&target, "# older\n").unwrap();
    let mut record = record(&manager);
    record.set(Path::new("server.toml"), b"# older\n");
    record.write(&manager.roots().state.path).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert!(
        done.applied.is_empty(),
        "it made a command out of its own work"
    );
    assert_eq!(
        done.restored,
        vec![PathBuf::from("server.toml")],
        "it noticed and did nothing"
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "# the beginning\n",
        "the config root was left holding text nothing is running"
    );
}

/// A refused deletion is undone from the running generation, with the
/// operator's own content.
///
/// Falling through to the shipped default replaced their settings and the
/// next pass then imported those as an edit, so the configuration was gone
/// two passes after somebody deleted one file. Found by review.
#[test]
fn a_refused_deletion_is_put_back_from_what_is_running() {
    let (dir, manager, reconciler) = setup();

    // The operator's own settings, not the shipped ones.
    let mine = "forwarders = [\"9.9.9.9\"]\n";
    std::fs::write(config(&dir).join("server.toml"), mine).unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );

    // Somebody deletes a file the server cannot start without.
    std::fs::remove_file(config(&dir).join("server.toml")).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert_eq!(done.refused.len(), 1, "the deletion was applied: {done:?}");
    assert_eq!(
        std::fs::read_to_string(config(&dir).join("server.toml")).unwrap(),
        mine,
        "it came back as the shipped default rather than what was running"
    );

    // And the next pass makes no revision out of what it just put back.
    let again = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(again.applied.is_empty(), "{again:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A refused edit keeps the person's text, so they can fix it. Only a
/// deletion is undone.
#[test]
fn a_refused_edit_keeps_the_text_that_was_refused() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "forwarders = \n").unwrap();
    reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert_eq!(
        std::fs::read_to_string(config(&dir).join("server.toml")).unwrap(),
        "forwarders = \n",
        "it overwrote the text somebody was about to fix"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A config root that does not validate is refused, and correcting it is a
/// new attempt rather than the refusal it got the first time.
#[test]
fn adoption_can_be_retried_after_it_was_refused() {
    let (dir, manager, _) = setup();
    std::fs::write(config(&dir).join("server.toml"), "forwarders = ").unwrap();

    manager
        .adopt(UnixSeconds::new(100))
        .expect_err("it does not parse");
    assert_eq!(manager.generations().current().unwrap(), None);

    std::fs::write(config(&dir).join("server.toml"), "# fixed\n").unwrap();
    assert_eq!(
        manager.adopt(UnixSeconds::new(200)).unwrap(),
        Some(Revision::new(2)),
        "a corrected config root was refused with the first refusal"
    );
}

/// Only the paths whose own deletion was refused come back.
///
/// Restoring every missing file whenever anything was refused put back a
/// file deleted **after** the pass read the directory, so a deletion that
/// was never judged was silently reversed. The window is between the read
/// and the restore, which a single thread cannot arrange, so this asks the
/// restore directly what it will and will not touch. Found by review.
#[test]
fn only_the_paths_whose_deletion_was_refused_come_back() {
    let (dir, manager, _) = setup();

    let notes = config(&dir).join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();

    // Both are gone from the config root and both are still running.
    std::fs::remove_file(config(&dir).join("server.toml")).unwrap();
    std::fs::remove_file(notes.join("example.md")).unwrap();

    // Only one of them was refused, so only that one comes back.
    let restored = manager
        .restore_missing(&[PathBuf::from("server.toml")])
        .unwrap();

    assert_eq!(restored.written, vec![PathBuf::from("server.toml")]);
    assert!(restored.damaged.is_empty());
    assert!(config(&dir).join("server.toml").is_file());
    assert!(
        !notes.join("example.md").exists(),
        "a deletion nobody judged was undone"
    );

    // And asking for nothing does nothing.
    assert!(manager.restore_missing(&[]).unwrap().is_empty());
}

/// Take the record away, which is what losing the state file looks like.
fn lose_the_record(manager: &ConfigManager) {
    std::fs::remove_file(manager.roots().state.path.join(crate::projected::FILE)).unwrap();
    assert!(
        Record::read(&manager.roots().state.path).usable().is_none(),
        "the record is still there"
    );
}

/// With the record lost and the config root exactly what is running, the
/// record is rebuilt and the pass carries on.
///
/// Nothing in the config root differs from what the server has, so nothing
/// in it is anybody's edit and nothing is guessed. This is the ordinary way
/// a lost record heals, and it has to work, or the refusal below would be
/// permanent for anybody whose state file went missing.
#[test]
fn a_lost_record_is_rebuilt_when_the_config_root_is_what_is_running() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    lose_the_record(&manager);

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert!(done.is_empty(), "{done:?}");
    assert_eq!(done.unjudged, None, "it refused a config root that agrees");
    assert!(
        record(&manager).matches(Path::new("server.toml"), Some(b"# the beginning\n")),
        "the record was not rebuilt"
    );

    // And the next edit goes through, because the record is back.
    std::fs::write(config(&dir).join("server.toml"), "# after the rebuild\n").unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(300))
            .unwrap()
            .applied
            .len(),
        1
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );
}

/// The pass compares the config root with the recorded manifest of what is running, not with
/// the files of the generation. A generation file damaged on disk, with the config root holding
/// the same damaged bytes, is then an edit, and the command that it makes is refused because
/// the running revision does not verify. A fresh hash of the generation would have called the
/// damaged bytes what is running, and said nothing.
#[test]
fn a_damaged_generation_file_is_not_what_is_running() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let damaged = "# damaged on disk\n";
    let generation = manager
        .generations()
        .directory(Revision::new(1))
        .join("server.toml");
    set_writable(&generation);
    std::fs::write(&generation, damaged).unwrap();
    std::fs::write(config(&dir).join("server.toml"), damaged).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied, [], "{done:?}");
    let [(_, reason)] = done.refused.as_slice() else {
        panic!("one refused edit: {done:?}");
    };
    assert!(
        reason.contains("does not match what was recorded"),
        "{reason}"
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A damaged generation file is not put back into the config root. Where the record names the
/// bytes in the config root and the running copy is damaged, the projection would write the
/// damaged copy there on every pass, and nothing said so. The pass puts back nothing, reports
/// the file, and the next command meets the damage in the check of the revision it builds on.
/// That holds where the config root and the record hold the damaged bytes already, and where
/// they hold other bytes, which the damaged copy would have replaced.
#[test]
fn a_damaged_generation_file_is_not_put_back() {
    for root_holds in ["# damaged on disk\n", "# written by this server\n"] {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        let generation = manager
            .generations()
            .directory(Revision::new(1))
            .join("server.toml");
        set_writable(&generation);
        std::fs::write(&generation, "# damaged on disk\n").unwrap();
        let file = config(&dir).join("server.toml");
        std::fs::write(&file, root_holds).unwrap();
        let mut kept = record(&manager);
        kept.set(Path::new("server.toml"), root_holds.as_bytes());
        kept.write(&manager.roots().state.path).unwrap();

        let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
        assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
        assert_eq!(done.restored, Vec::<PathBuf>::new(), "{root_holds:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), root_holds);

        std::fs::write(&file, "# an edit\n").unwrap();
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        let [(_, reason)] = done.refused.as_slice() else {
            panic!("one refused edit: {done:?}");
        };
        assert!(
            reason.contains("does not match what was recorded"),
            "{reason}"
        );
    }
}

/// A file deleted from the config root, whose deletion is refused, is not put back from a
/// damaged generation. Review found the put-back reading the running copy and writing it with
/// no look at the manifest, so the damaged bytes came back as if they were what is running.
#[test]
fn a_refused_deletion_is_not_put_back_from_a_damaged_generation() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let generation = manager
        .generations()
        .directory(Revision::new(1))
        .join("server.toml");
    set_writable(&generation);
    std::fs::write(&generation, "# damaged on disk\n").unwrap();
    let file = config(&dir).join("server.toml");
    std::fs::remove_file(&file).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.refused.len(), 1, "the deletion was applied: {done:?}");
    assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
    assert_eq!(done.restored, Vec::<PathBuf>::new(), "{done:?}");
    assert!(!file.exists(), "it put back the damaged copy");
}

/// Leave `server.toml` in the config root as this server wrote it before revision 1, so the
/// next pass puts back what revision 1 holds.
fn leave_unfinished(dir: &tempfile::TempDir, manager: &ConfigManager) -> PathBuf {
    let file = config(dir).join("server.toml");
    std::fs::write(&file, "# written by this server\n").unwrap();
    let mut kept = record(manager);
    kept.set(Path::new("server.toml"), b"# written by this server\n");
    kept.write(&manager.roots().state.path).unwrap();
    file
}

/// The projection reads a generation file only for a file that it writes. A person's edit
/// stands over a damaged copy here, and the pass leaves the edit for its command, so the
/// damaged copy is not read and the pass does not call the file damaged. The other file still
/// comes back: only a damaged file is held back, not the whole pass.
#[test]
fn an_edit_over_a_damaged_generation_file_is_left_and_the_rest_comes_back() {
    let (dir, manager, reconciler) = setup();
    let notes = config(&dir).join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let file = leave_unfinished(&dir, &manager);
    let generation = manager
        .generations()
        .directory(Revision::new(1))
        .join("notes/example.md");
    set_writable(&generation);
    std::fs::write(&generation, "# damaged on disk\n").unwrap();
    std::fs::write(notes.join("example.md"), "# my edit\n").unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.damaged, Vec::<PathBuf>::new(), "{done:?}");
    assert_eq!(done.restored, [PathBuf::from("server.toml")], "{done:?}");
    assert_ne!(
        std::fs::read_to_string(&file).unwrap(),
        "# written by this server\n"
    );
    assert_eq!(
        std::fs::read_to_string(notes.join("example.md")).unwrap(),
        "# my edit\n",
        "it wrote over the edit"
    );
}

/// A link in place of a generation file is not followed. Its target holds what was recorded
/// for the file, so a read through the link would pass the digest and write the target into
/// the config root, wherever the link points.
#[test]
fn a_link_in_place_of_a_generation_file_is_not_followed() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let file = leave_unfinished(&dir, &manager);
    let target = dir.path().join("elsewhere.toml");
    std::fs::write(&target, "# the beginning\n").unwrap();
    let generation = manager
        .generations()
        .directory(Revision::new(1))
        .join("server.toml");
    std::fs::remove_file(&generation).unwrap();
    std::os::unix::fs::symlink(&target, &generation).unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
    assert_eq!(done.restored, Vec::<PathBuf>::new(), "{done:?}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "# written by this server\n",
        "it wrote what the link points at"
    );
}

/// A pipe in place of a generation file does not hold the pass. An open that waits for a
/// writer would wait forever, holding the lock of the config manager. The pass runs on a thread
/// of its own here so that a wait fails the test rather than hanging it.
#[test]
fn a_pipe_in_place_of_a_generation_file_does_not_hold_the_pass() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let file = leave_unfinished(&dir, &manager);
    let generation = manager
        .generations()
        .directory(Revision::new(1))
        .join("server.toml");
    std::fs::remove_file(&generation).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&generation)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");

    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _ = send.send(reconciler.reconcile(UnixSeconds::new(200)));
    });
    let done = match receive.recv_timeout(Duration::from_secs(10)) {
        Ok(done) => done,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            // A writer lets the waiting open go, so the worker ends and is joined.
            let _ = std::fs::OpenOptions::new().write(true).open(&generation);
            let _ = worker.join();
            panic!("the pass waited on the pipe");
        }
        // No answer and no wait: the worker panicked, so its panic is the failure.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(worker.join().expect_err("the worker panicked"))
        }
    };
    worker.join().expect("the worker answered and ended");
    let done = done.unwrap();
    assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "# written by this server\n"
    );
}

/// A damaged file is logged once per revision, not on every pass, and every pass still reports
/// it. The pass runs every few seconds, and review found the same line logged on each one.
#[test]
fn a_damaged_file_is_logged_once_per_revision() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    leave_unfinished(&dir, &manager);
    let generation = manager
        .generations()
        .directory(Revision::new(1))
        .join("server.toml");
    set_writable(&generation);
    std::fs::write(&generation, "# damaged on disk\n").unwrap();

    for now in [200, 300] {
        let done = reconciler.reconcile(UnixSeconds::new(now)).unwrap();
        assert_eq!(done.damaged, [PathBuf::from("server.toml")], "{done:?}");
    }
    let damaged = [(
        PathBuf::from("server.toml"),
        settings::error::Logged::new(String::new()),
    )];
    assert_eq!(
        reconciler.first_seen(1, &damaged),
        Vec::<&(PathBuf, settings::error::Logged)>::new(),
        "the passes did not note it as logged"
    );
    assert_eq!(
        reconciler.first_seen(2, &damaged).len(),
        1,
        "another revision is another damage"
    );

    // A pass over revision 1 forgets what was logged for revision 2.
    reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    let logged = reconciler.logged.lock().unwrap();
    assert!(
        logged.iter().all(|(revision, _)| *revision == 1),
        "it kept the damage of another revision: {logged:?}"
    );
}

/// Make a file of a generation writable, as damage would find it.
fn set_writable(path: &Path) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions).unwrap();
}

/// With the record lost and the config root differing, the pass judges
/// nothing at all.
///
/// The difference is either a save somebody made or text this server wrote
/// and did not finish writing. Nothing on disk tells those apart, and the
/// two want opposite treatment. The first version guessed "somebody's
/// edit", which imported this server's own older text and moved the running
/// configuration backwards with an audit row saying a person did it. Found
/// by review.
#[test]
fn a_lost_record_judges_nothing_while_the_config_root_differs() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let target = config(&dir).join("server.toml");

    // What an interrupted projection leaves behind, with no record to say
    // that this server wrote it.
    std::fs::write(&target, "# older, and this server wrote it\n").unwrap();
    lose_the_record(&manager);

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.unjudged, Some(Unjudged::NoRecord), "{done:?}");
    assert!(done.applied.is_empty(), "{done:?}");
    assert!(done.restored.is_empty(), "{done:?}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1)),
        "the running configuration moved on a guess"
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "# older, and this server wrote it\n",
        "the config root was written over on a guess"
    );
}

/// A deletion is not judged either, while the record is lost.
///
/// It reads exactly like a file whose projection never wrote it, and the
/// answers are opposite: import the deletion, or put the file back. This
/// used to import it, which is right for a deletion somebody made and wrong
/// for the other case, and nothing here can tell which it is.
#[test]
fn a_deletion_is_not_judged_while_the_record_is_lost() {
    let (dir, manager, reconciler) = setup();

    let notes = config(&dir).join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    std::fs::write(notes.join("example.md"), "# a note\n").unwrap();
    manager.adopt(UnixSeconds::new(100)).unwrap();
    lose_the_record(&manager);

    std::fs::remove_file(notes.join("example.md")).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();

    assert_eq!(done.unjudged, Some(Unjudged::NoRecord), "{done:?}");
    let revision = manager.generations().current().unwrap().unwrap();
    assert!(
        manager
            .files_of(revision)
            .unwrap()
            .contains_key(&PathBuf::from("notes/example.md")),
        "the deletion was applied on a guess"
    );
    assert!(
        !notes.join("example.md").exists(),
        "the file was put back on a guess"
    );
}

/// A record that is there and will not parse refuses the same way, and says
/// which of the two it is.
///
/// Absent and unusable are different states. A fresh record written over an
/// unusable one throws away whatever it held, so the two are told apart
/// rather than both read as "nothing was ever written".
#[test]
fn an_unusable_record_says_so_rather_than_reading_as_empty() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);

    std::fs::write(config(&dir).join("server.toml"), "# somebody typed this\n").unwrap();
    std::fs::write(
        manager.roots().state.path.join(crate::projected::FILE),
        "files = ",
    )
    .unwrap();

    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    let Some(Unjudged::RecordUnusable(problem)) = &done.unjudged else {
        panic!("an unusable record was not reported as one: {done:?}");
    };
    assert!(problem.contains(crate::projected::FILE), "{problem}");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1))
    );
}

/// A record whose value is of the wrong type is named by its file and its line in the
/// lines of the pass, in both forms of the log, and the value stays out, though the
/// message of the parser quotes it. Break: the text of the error kept
/// in `Unjudged::RecordUnusable`.
#[test]
fn an_unusable_record_is_logged_with_no_value_of_it() {
    let text = "files = \"hunter2-files\"\n";
    let parsed = toml::from_str::<crate::projected::Projection>(text).unwrap_err();
    assert!(parsed.to_string().contains("hunter2"), "{parsed}");
    for json in [false, true] {
        let (dir, manager, reconciler) = setup();
        first_revision(&manager);
        std::fs::write(config(&dir).join("server.toml"), "# somebody typed this\n").unwrap();
        std::fs::write(
            manager.roots().state.path.join(crate::projected::FILE),
            text,
        )
        .unwrap();
        let mut done = None;
        let said = logged_as(json, || {
            done = Some(reconciler.reconcile(UnixSeconds::new(200)).unwrap())
        });
        let Some(Unjudged::RecordUnusable(problem)) = &done.unwrap().unjudged else {
            panic!("an unusable record was not reported as one");
        };
        assert!(problem.contains("line 1"), "{problem}");
        assert!(!problem.contains("hunter2"), "{problem}");
        assert!(
            said.contains("the record of what this server wrote cannot be read"),
            "{said}"
        );
        assert!(said.contains(crate::projected::FILE), "{said}");
        assert!(!said.contains("hunter2"), "{json}: {said}");
    }
}

/// One command puts the two in step and the record comes back with it.
///
/// This is what ends the refusal. The projection that follows a command
/// writes the running generation over the config root, keeping a copy of
/// anything it overwrites, and afterwards the config root holds exactly what
/// is running. A record saying so guesses at nothing.
#[test]
fn a_command_rebuilds_the_record_and_ends_the_refusal() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let target = config(&dir).join("server.toml");

    std::fs::write(&target, "# of unknown origin\n").unwrap();
    lose_the_record(&manager);
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .unjudged
            .is_some()
    );

    // A command through the write path, which is what the API and the
    // command-line interface send.
    manager
        .submit(
            Command {
                id: CommandId::new("api").unwrap(),
                origin: ChangeOrigin::Api {
                    user: "test".into(),
                },
                authority: tadoru_core::rights::Authority::Socket,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from("node.toml"),
                    content: "# through the api\n".into(),
                },
            },
            UnixSeconds::new(300),
        )
        .unwrap();

    // The text of unknown origin was kept rather than dropped.
    let rescued = dir.path().join("state").join("overwritten");
    assert!(rescued.is_dir(), "no copy was kept");

    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert_eq!(done.unjudged, None, "the refusal outlived the command");
    assert!(
        record(&manager).matches(Path::new("node.toml"), Some(b"# through the api\n")),
        "the record was not rebuilt"
    );
}

/// The whole thing, with real events: start it, save a file, and wait for a
/// revision to appear.
#[test]
fn a_running_watcher_picks_up_a_save() {
    let (dir, manager, _) = setup();
    first_revision(&manager);

    let watcher = Watcher::start(Arc::clone(&manager), || UnixSeconds::new(100));
    std::fs::write(config(&dir).join("server.toml"), "# saved while watching\n").unwrap();
    wait_for(&manager, 2);
    drop(watcher);

    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2)),
        "the watcher did not notice a save"
    );
    assert!(
        RECONCILE_EVERY > WAIT_FOR_THE_WATCHER,
        "the timer could have done it"
    );
}

/// An edit made while nothing was running is caught by the pass at startup.
#[test]
fn an_edit_made_while_stopped_is_caught_when_it_starts() {
    let (dir, manager, _) = setup();
    first_revision(&manager);

    // Nothing is watching. Somebody edits.
    std::fs::write(config(&dir).join("server.toml"), "# typed while down\n").unwrap();

    let watcher = Watcher::start(Arc::clone(&manager), || UnixSeconds::new(200));
    wait_for(&manager, 2);
    drop(watcher);

    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2)),
        "the pass at startup did not catch it"
    );
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(Revision::new(2))
                .join("server.toml")
        )
        .unwrap(),
        "# typed while down\n"
    );
}

/// A file written in two halves settles into one revision holding the
/// whole of it, rather than one holding half.
///
/// The wait before the two writes is what makes this measure the quiet
/// period. The pass at startup has no quiet period, deliberately: it runs
/// before anything reads the configuration, so an edit made while the
/// server was stopped is a revision by the time the server loads it. That
/// pass raced the two writes below and read the first of them, so the test
/// failed on a race it was never written to measure.
///
/// So the pass is given an edit of its own to apply, and the two writes
/// wait for it to finish. Finished means the revision is running **and**
/// the record names what was projected for this file: the record is written
/// as each file lands, so past that point the projection of that revision
/// cannot write over `server.toml` again.
///
/// There is no sleep between the two writes. What is being measured is two
/// writes inside one quiet period, and a sleep only widens the window in
/// which this thread can be held off past that period, which would make the
/// test flaky rather than realistic. Found by review.
#[test]
fn a_file_written_in_two_halves_settles() {
    let (dir, manager, _) = setup();
    first_revision(&manager);
    let target = config(&dir).join("server.toml");
    let before = "# before it started\n";

    std::fs::write(&target, before).unwrap();
    let watcher = Watcher::start(Arc::clone(&manager), || UnixSeconds::new(100));
    wait_until("the pass at startup to apply the edit it was given", || {
        manager.generations().current().unwrap() == Some(Revision::new(2))
            && record(&manager).matches(Path::new("server.toml"), Some(before.as_bytes()))
    });

    // Two writes inside the quiet period, which is what an editor that
    // truncates and rewrites in place looks like.
    std::fs::write(&target, "# half").unwrap();
    std::fs::write(&target, "# the whole of it\n").unwrap();
    wait_for(&manager, 3);
    drop(watcher);

    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(3)),
        "the two writes became more than one revision"
    );
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(Revision::new(3))
                .join("server.toml")
        )
        .unwrap(),
        "# the whole of it\n",
        "it settled on half a file"
    );
}

/// Half a file read by one pass is not the end of it: the rest arrives with
/// the next pass.
///
/// The pass at startup has no quiet period, so this is the sequence an
/// editor that truncates and rewrites in place produces there. Review said
/// the behaviour was untested rather than absent, and that was right. This
/// is the half that converges. `command.rs` covers the other half, where the
/// projection writes over the second save and keeps a copy of it.
///
/// The reconciler is synchronous, so the two passes are ordered here rather
/// than raced.
#[test]
fn a_half_read_by_one_pass_is_finished_by_the_next() {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let target = config(&dir).join("server.toml");

    // The editor has truncated the file and written half of it. A pass runs
    // at that moment, which is what a start does.
    std::fs::write(&target, "# half").unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        1
    );
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(2))
    );

    // The editor finishes, and the next pass takes the whole of it.
    std::fs::write(&target, "# the whole of it\n").unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(300))
            .unwrap()
            .applied
            .len(),
        1
    );
    assert_eq!(
        std::fs::read_to_string(
            manager
                .generations()
                .directory(Revision::new(3))
                .join("server.toml")
        )
        .unwrap(),
        "# the whole of it\n",
        "the rest of the file never became the configuration"
    );
}

/// Stopping it stops it, and does not leave a thread behind.
#[test]
fn dropping_the_watcher_stops_it() {
    let (dir, manager, _) = setup();
    first_revision(&manager);

    let watcher = Watcher::start(Arc::clone(&manager), || UnixSeconds::new(100));
    std::thread::sleep(Duration::from_millis(50));
    drop(watcher);

    // Nothing after this makes a revision.
    std::fs::write(config(&dir).join("server.toml"), "# after it stopped\n").unwrap();
    std::thread::sleep(QUIET * 3);
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(Revision::new(1)),
        "it kept working after being dropped"
    );
}

/// The identifier follows the content **and** the revision that is
/// running. Content alone made a save of A after a save of B look like the
/// first save of A, so it was answered "already applied" and never applied.
///
/// The watcher derives it with `command_id`, which the command line uses as
/// well under its own prefix. This is where the property is pinned, because
/// this is the submitter that depends on it.
#[test]
fn the_identifier_follows_the_content_and_the_revision() {
    let replace = |name: &str, content: &str| Payload::ReplaceFile {
        path: PathBuf::from(name),
        content: content.into(),
    };
    let id = |revision: u64, name: &str, content: &str| {
        crate::command::command_id("fs", &replace(name, content), Revision::new(revision))
    };

    assert_eq!(
        id(1, "server.toml", "a"),
        id(1, "server.toml", "a"),
        "the same edit at the same revision is not the same command"
    );
    assert_ne!(
        id(1, "server.toml", "a"),
        id(1, "server.toml", "b"),
        "two edits share one command"
    );
    assert_ne!(
        id(1, "server.toml", "a"),
        id(2, "server.toml", "a"),
        "the same content at two revisions shares one command, so saving \
             A then B then A would never apply the second A"
    );
    assert_ne!(
        id(1, "server.toml", "a"),
        id(1, "node.toml", "a"),
        "two files share one command"
    );
    assert_ne!(
        crate::command::command_id("fs", &replace("server.toml", "a"), Revision::new(1)),
        crate::command::command_id("cli", &replace("server.toml", "a"), Revision::new(1)),
        "two submitters share one command"
    );
}

/// A list in Latin-1: `café.example`, with the byte 0xe9, which is not UTF-8.
const LATIN: &[u8] = b"caf\xe9.example\n";

/// A manager with a first revision whose `blocking.toml` is `blocking`.
fn reading(blocking: &str) -> (tempfile::TempDir, Arc<ConfigManager>, Reconciler) {
    let (dir, manager, reconciler) = setup();
    first_revision(&manager);
    let command = Command {
        id: CommandId::new("blocking").unwrap(),
        origin: ChangeOrigin::Api {
            user: "test".into(),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: Payload::ReplaceFile {
            path: PathBuf::from("blocking.toml"),
            content: blocking.into(),
        },
    };
    manager.submit(command, UnixSeconds::new(150)).unwrap();
    (dir, manager, reconciler)
}

/// A `blocking.toml` of one source `home` that reads `path`.
fn source(path: &str) -> String {
    format!("[[source]]\nid = \"home\"\npath = \"{path}\"\n")
}

/// The bytes of the file at `path` of the running revision.
fn running_file(manager: &ConfigManager, path: &str) -> Option<Vec<u8>> {
    let revision = manager.generations().current().unwrap().unwrap();
    manager.file_of(revision, Path::new(path)).unwrap()
}

/// A list added by hand after the first revision, with a byte that is not UTF-8, enters a
/// revision where the running source names it, byte for byte, with its digest. An edit of it
/// enters too, and the next pass finds nothing.
#[test]
fn a_list_that_is_not_text_enters_a_revision_where_a_source_names_it() {
    let (dir, manager, reconciler) = reading(&source("blocklists/latin.txt"));
    let list = config(&dir).join("blocklists/latin.txt");
    std::fs::create_dir_all(list.parent().unwrap()).unwrap();
    std::fs::write(&list, LATIN).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 1, "{:?}", done.refused);
    assert_eq!(
        running_file(&manager, "blocklists/latin.txt").unwrap(),
        LATIN
    );
    let revision = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(revision).unwrap();
    // The SHA-256 of `LATIN`, written out.
    let written: [u8; 32] = [
        0xd4, 0xe9, 0x48, 0x1c, 0xf7, 0x53, 0x2f, 0xb0, 0x3b, 0xf8, 0x52, 0x6c, 0x4c, 0xfd, 0xee,
        0x6b, 0xef, 0xc6, 0x6e, 0xa0, 0x0b, 0x25, 0x5d, 0x9e, 0xf5, 0x3b, 0x69, 0xa7, 0xab, 0x08,
        0x52, 0x2e,
    ];
    assert_eq!(snapshot.blocking.sources()[0].list_digest(), Some(written));

    let edited = b"caf\xe9.example\nb\xe4d.example\n";
    std::fs::write(&list, edited).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert_eq!(done.applied.len(), 1, "{:?}", done.refused);
    assert_eq!(
        running_file(&manager, "blocklists/latin.txt").unwrap(),
        edited
    );
    assert_eq!(
        std::fs::read(&list).unwrap(),
        edited,
        "the checkout as written"
    );
    assert!(
        reconciler
            .reconcile(UnixSeconds::new(400))
            .unwrap()
            .applied
            .is_empty()
    );
}

/// One pass that adds the source, as `./blocklists/latin.txt`, and its list: the change of
/// `blocking.toml` that the walk found names the list, so both enter, in the order of the paths.
/// The commands keep the order of their paths: the first revision of the pass holds the source
/// and no list.
#[test]
fn a_source_and_its_list_that_is_not_text_enter_in_one_pass() {
    let (dir, manager, reconciler) = reading("");
    std::fs::write(
        config(&dir).join("blocking.toml"),
        source("./blocklists/latin.txt"),
    )
    .unwrap();
    std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
    std::fs::write(config(&dir).join("blocklists/latin.txt"), LATIN).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
    assert_eq!(done.applied.len(), 2, "{:?}", done.refused);
    assert_eq!(
        running_file(&manager, "blocklists/latin.txt").unwrap(),
        LATIN
    );
    let revision = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(revision).unwrap();
    assert!(snapshot.blocking.sources()[0].list_digest().is_some());
    let first = revision.value() - 1;
    assert_eq!(
        manager
            .file_of(Revision::new(first), Path::new("blocking.toml"))
            .unwrap(),
        Some(source("./blocklists/latin.txt").into_bytes())
    );
    assert_eq!(
        manager
            .file_of(Revision::new(first), Path::new("blocklists/latin.txt"))
            .unwrap(),
        None
    );
}

/// A file that is not text and that no source names stays out, with its warning: a picture,
/// and a file under `blocklists/` that no source reads.
#[test]
fn a_file_that_is_not_text_and_no_source_names_is_left_alone() {
    let (dir, manager, reconciler) = reading(&source("blocklists/latin.txt"));
    std::fs::create_dir_all(config(&dir).join("notes")).unwrap();
    std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
    std::fs::write(config(&dir).join("notes/picture.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    std::fs::write(config(&dir).join("blocklists/other.bin"), b"\xff\xfe").unwrap();
    let said = logged(|| {
        let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
        assert!(done.applied.is_empty(), "{:?}", done.applied);
    });
    for file in ["notes/picture.png", "blocklists/other.bin"] {
        assert!(said.contains(file), "{said}");
        assert_eq!(running_file(&manager, file), None, "{file}");
    }
    assert!(
        said.contains("a new file is not text and no path source names it, so it is left alone"),
        "{said}"
    );
}

/// The running source names `blocklists/p.txt`. One pass edits the list with bytes that are
/// not UTF-8, and replaces `blocking.toml` with TOML that its check refuses and that names `p`
/// no longer. The list still enters. So does it where the `blocking.toml` of the
/// checkout does not read as TOML at all.
#[test]
fn a_refused_blocking_toml_does_not_hide_a_list_that_the_running_source_reads() {
    for refused in [
        "[[source]]\nid = \"q\"\npath = \"blocklists/q.txt\"\n\
             [[source]]\nid = \"q\"\npath = \"blocklists/q.txt\"\n",
        "[[source\n",
    ] {
        let (dir, manager, reconciler) = reading(&source("blocklists/p.txt"));
        std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
        std::fs::write(config(&dir).join("blocklists/p.txt"), b"ads.example\n").unwrap();
        assert_eq!(
            reconciler
                .reconcile(UnixSeconds::new(200))
                .unwrap()
                .applied
                .len(),
            1
        );
        std::fs::write(config(&dir).join("blocking.toml"), refused).unwrap();
        std::fs::write(config(&dir).join("blocklists/p.txt"), LATIN).unwrap();
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert_eq!(done.refused.len(), 1, "{refused}: {:?}", done.refused);
        assert_eq!(done.applied.len(), 1, "{refused}");
        assert_eq!(running_file(&manager, "blocklists/p.txt").unwrap(), LATIN);
        assert_eq!(
            running_file(&manager, "blocking.toml").unwrap(),
            source("blocklists/p.txt").as_bytes()
        );
        // The refused text stays for the person to fix.
        assert_eq!(
            std::fs::read_to_string(config(&dir).join("blocking.toml")).unwrap(),
            refused
        );
        assert_eq!(rescued(&dir), 0, "{refused}");
    }
}

/// A rename of a list that changes its case alone, with its source, in one pass, cannot
/// complete: each of its two commands meets the other spelling and is refused as a name in
/// another case. Neither spelling is lost: the revision keeps the old one, and the config root
/// the new one.
#[test]
fn a_rename_of_a_list_in_case_alone_with_its_source_is_refused_whole() {
    let (dir, manager, reconciler) = reading(&source("blocklists/latin.txt"));
    let root = config(&dir);
    std::fs::create_dir_all(root.join("blocklists")).unwrap();
    std::fs::write(root.join("blocklists/latin.txt"), LATIN).unwrap();
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        1
    );
    std::fs::rename(
        root.join("blocklists/latin.txt"),
        root.join("blocklists/Latin.txt"),
    )
    .unwrap();
    std::fs::write(root.join("blocking.toml"), source("blocklists/Latin.txt")).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
    assert!(done.applied.is_empty(), "{:?}", done.applied);
    assert_eq!(done.refused.len(), 2, "{:?}", done.refused);
    for (_, why) in &done.refused {
        assert!(why.contains("a name in another case"), "{why}");
    }
    assert_eq!(
        running_file(&manager, "blocklists/latin.txt").unwrap(),
        LATIN
    );
    assert_eq!(
        std::fs::read(root.join("blocklists/Latin.txt")).unwrap(),
        LATIN
    );
}

/// The running source names a file of a zone, which takes no bytes. One pass writes it with a
/// byte that is not UTF-8 and makes a good edit of a second zone: the second edit applies, the
/// file of the first zone stays as it runs, and the log keeps the warning of a file read as
/// text.
#[test]
fn a_source_that_names_a_zone_file_holds_back_no_edit_of_another_zone() {
    let (dir, manager, reconciler) = reading(&source("zones/home-arpa/records.zone"));
    let home = write_zone(&dir, "home-arpa", "home.arpa");
    let lab = write_zone(&dir, "lab-arpa", "lab.arpa");
    assert_eq!(
        reconciler
            .reconcile(UnixSeconds::new(200))
            .unwrap()
            .applied
            .len(),
        1
    );
    std::fs::write(home.join("records.zone"), b"@ IN TXT caf\xe9\n").unwrap();
    std::fs::write(lab.join("records.zone"), zone_records("lab.arpa", 2)).unwrap();
    let said = logged(|| {
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.refused.is_empty(), "{:?}", done.refused);
        assert_eq!(done.applied.len(), 1, "{:?}", done.applied);
    });
    assert!(
        said.contains("an edited file is not text, so it is left alone")
            && said.contains("zones/home-arpa/records.zone"),
        "{said}"
    );
    assert_eq!(
        running_file(&manager, "zones/home-arpa/records.zone").unwrap(),
        zone_records("home.arpa", 1).as_bytes()
    );
    assert_eq!(
        running_file(&manager, "zones/lab-arpa/records.zone").unwrap(),
        zone_records("lab.arpa", 2).as_bytes()
    );
}

/// One save with a source whose path is `blocklists/Latin.txt` and the file
/// `blocklists/latin.txt`, not text: the exact match stays, so the file is left alone, and the
/// log says that a source names it in another case, with both spellings.
#[test]
fn a_list_that_a_source_names_in_another_case_is_said_on_its_own() {
    let (dir, manager, reconciler) = reading("");
    std::fs::write(
        config(&dir).join("blocking.toml"),
        source("blocklists/Latin.txt"),
    )
    .unwrap();
    std::fs::create_dir_all(config(&dir).join("blocklists")).unwrap();
    std::fs::write(config(&dir).join("blocklists/latin.txt"), LATIN).unwrap();
    let said = logged(|| {
        let done = reconciler.reconcile(UnixSeconds::new(200)).unwrap();
        assert_eq!(
            done.applied.len(),
            1,
            "the blocking.toml alone: {:?}",
            done.refused
        );
    });
    assert!(
        said.contains("a path source names it in another case")
            && said.contains("blocklists/latin.txt")
            && said.contains("blocklists/Latin.txt"),
        "{said}"
    );
    assert!(!said.contains("no path source names it"), "{said}");
    assert_eq!(running_file(&manager, "blocklists/latin.txt"), None);
}

mod frozen;
