//! The readers of a journal beside the restore, over a place of the journal that is not read: a
//! named pipe, a link or a socket. The start and the check of a generation stop the zone, the
//! journal commands `cut`, `remake` and `settle-freeze` refuse it, and a hand edit is refused, each
//! in the words of the place and its way out, and none of them waits on the pipe.

use super::*;

/// How long a reader may take before the test calls it a hang. Each one takes well under a second
/// where nothing waits.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// What stands at the place of the journal.
#[derive(Clone, Copy, Debug)]
enum Place {
    Pipe,
    Link,
    Socket,
}

const PLACES: [Place; 3] = [Place::Pipe, Place::Link, Place::Socket];

/// A journal command on `example-test` by a manager with the server stopped, and its refusal.
type Run = fn(&ConfigManager) -> Option<JournalCommandError>;

/// Put `place` at the journal of `example-test` in `dir`, in place of the journal. The link leads
/// to a copy of `bytes`, a journal of the zone that reads. The socket stays bound while the
/// listener that comes back lives.
fn put(
    dir: &tempfile::TempDir,
    place: Place,
    bytes: &[u8],
) -> Option<std::os::unix::net::UnixListener> {
    let path = journal(dir);
    let _ = std::fs::remove_file(&path);
    match place {
        Place::Pipe => {
            let made = std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
            None
        }
        Place::Link => {
            let target = dir.path().join("a-journal");
            std::fs::write(&target, bytes).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            None
        }
        Place::Socket => Some(std::os::unix::net::UnixListener::bind(&path).unwrap()),
    }
}

/// The journal itself back in its place.
fn put_back(dir: &tempfile::TempDir, bytes: &[u8]) {
    std::fs::remove_file(journal(dir)).unwrap();
    std::fs::write(journal(dir), bytes).unwrap();
}

/// The words of `place` at the journal of `dir`, with its way out.
fn words(dir: &tempfile::TempDir, place: Place) -> String {
    let why = match place {
        Place::Pipe | Place::Socket => {
            "is not a regular file, such as a named pipe, a socket or a device, so it is not read"
        }
        Place::Link => {
            "is a symbolic link, which is not followed: a journal is a file that this server \
             writes in its place"
        }
    };
    format!(
        "{} {why}. Put the journal file itself in that place. Where what stands there is no \
         journal of this node, move it away",
        journal(dir).display()
    )
}

/// The refusal of a journal command over `place` at the journal of `dir`.
fn command_words(dir: &tempfile::TempDir, place: Place) -> String {
    format!(
        "the journal of zone example-test is not read: {}",
        words(dir, place)
    )
    .replacen(
        ". Put the journal",
        ". A journal command reads only a regular file, through no link. Put the journal",
        1,
    )
}

/// `run` on a thread of its own, and its answer, or a failure of the test where it does not answer
/// within [`DEADLINE`]: a reader that waits for the writer of a pipe never answers.
fn within_deadline<T: Send + 'static>(what: &str, run: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(run());
    });
    answer
        .recv_timeout(DEADLINE)
        .unwrap_or_else(|_| panic!("{what} answers, rather than wait for ever"))
}

/// A zone of three updates whose manager is gone, as a stopped server leaves it, and the octets of
/// its journal.
fn three_updates() -> (tempfile::TempDir, Vec<u8>) {
    let (dir, manager, _live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    (dir, bytes)
}

/// The start stops a zone whose journal stands at a pipe, a link or a socket, with the words of the
/// place and its way out as its reason, and serves no record of the journal; the check of a
/// generation, which writes nothing, stops it for the same reason. Neither waits on the pipe. The
/// control: the journal back in its place, the start replays it.
/// Break run: the first reading of the start by its path, and the pipe waits past the deadline. The
/// writer of the start by its path is not seen here, since the first reading refuses the place
/// before it: the tests of the writer in `zone-store` hold it.
#[test]
fn the_start_stops_a_zone_whose_journal_place_is_not_read() {
    let (dir, bytes) = three_updates();
    let dir = Arc::new(dir);
    for place in PLACES {
        let _socket = put(&dir, place, &bytes);
        let at = Arc::clone(&dir);
        let (stops, served) = within_deadline("the start", move || {
            let (_manager, live, replayed) = restarted(&at);
            (replayed.stopped, serves(&live, "h0"))
        });
        assert_eq!(stops, [(example_test(), words(&dir, place))], "{place:?}");
        assert!(!served, "{place:?}: a stopped zone serves no update");
        let at = Arc::clone(&dir);
        let checked = within_deadline("the check of a generation", move || {
            let manager = stopped(&at);
            let running = manager.generations.current().unwrap().unwrap();
            let unserved = manager.snapshot_of(running).unwrap();
            let (_, replayed) = manager
                .replay_journals_as(unserved, ReadFor::Generation)
                .unwrap();
            replayed.stopped
        });
        assert_eq!(checked, stops, "{place:?}: the check of a generation");
        put_back(&dir, &bytes);
    }
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "h2"), "the control: the journal replays");
}

/// `tadoru zone journal cut`, `remake` and `settle-freeze` over a pipe, a link or a socket at the
/// journal refuse the zone at once, in the words of the place and its way out, and none of them
/// names another journal command. The control: over the journal itself, none of them is refused for
/// its place.
/// Break run: the read of a journal command by its path, and the pipe waits past the deadline and
/// the link is read as the journal.
#[test]
fn each_journal_command_refuses_a_place_that_is_not_read() {
    let (dir, bytes) = three_updates();
    let dir = Arc::new(dir);
    let commands: [(&str, Run); 3] = [
        ("cut", |manager| {
            manager.stopped().decide_cut(&example_test(), None).err()
        }),
        ("remake", |manager| {
            manager.stopped().decide_remake(&example_test()).err()
        }),
        ("settle-freeze", |manager| {
            manager
                .stopped()
                .decide_statement(
                    &example_test(),
                    crate::command::Stated::NotFrozen,
                    UnixSeconds::new(500),
                )
                .err()
        }),
    ];
    for place in PLACES {
        let _socket = put(&dir, place, &bytes);
        for (name, run) in commands {
            let at = Arc::clone(&dir);
            let refused = within_deadline(name, move || run(&stopped(&at)));
            match refused {
                Some(JournalCommandError::Refused(said)) => {
                    assert_eq!(said, command_words(&dir, place), "{name}, {place:?}");
                    assert!(!said.contains("tadoru zone journal"), "{name}: {said}");
                }
                other => panic!("{name}, {place:?}: {other:?}"),
            }
        }
        put_back(&dir, &bytes);
    }
    for (name, run) in commands {
        if let Some(refused) = run(&stopped(&dir)) {
            assert!(
                !refused.to_string().contains("is not read"),
                "{name}, the control: {refused}"
            );
        }
    }
}

/// A cut decided over a damaged journal, whose place then turns into a pipe, a link or a socket,
/// is refused at its make, before it copies a frame, in the words of the place, and does not wait
/// on the pipe. The control: the journal back in its place, the same cut is made.
/// Break run: the read of the make of a cut by its path, and the pipe waits past the deadline and
/// the link reads as the journal that the cut decided.
#[cfg(debug_assertions)]
#[test]
fn a_cut_whose_place_turns_after_its_decision_is_refused_at_its_make() {
    let (dir, _) = three("damaged");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let dir = Arc::new(dir);
    let origin = tadoru_core::ChangeOrigin::Api {
        user: "operator".into(),
    };
    let made = |manager: &ConfigManager, cut| {
        let id = id("cut-1");
        let command = state::JournalCommand {
            id: &id,
            origin: &origin,
            by: &tadoru_core::Acting::server(),
            summary: "zone journal cut example-test",
            now: UnixSeconds::new(500),
        };
        manager.stopped().make_cut(cut, &command)
    };
    for place in PLACES {
        let CutDecision::Cut(cut) = stopped(&dir)
            .stopped()
            .decide_cut(&example_test(), None)
            .unwrap()
        else {
            panic!("{place:?}: a cut is decided");
        };
        let _socket = put(&dir, place, &bytes);
        let at = Arc::clone(&dir);
        let origin = origin.clone();
        let refused = within_deadline("the make of a cut", move || {
            let id = id("cut-1");
            let command = state::JournalCommand {
                id: &id,
                origin: &origin,
                by: &tadoru_core::Acting::server(),
                summary: "zone journal cut example-test",
                now: UnixSeconds::new(500),
            };
            stopped(&at).stopped().make_cut(cut, &command).err()
        });
        match refused {
            Some(JournalCommandError::Refused(said)) => {
                assert_eq!(said, command_words(&dir, place), "{place:?}");
            }
            other => panic!("{place:?}: {other:?}"),
        }
        assert_eq!(cut_rows(&dir), 0, "{place:?}: no row of a cut");
        put_back(&dir, &bytes);
    }
    let CutDecision::Cut(cut) = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), None)
        .unwrap()
    else {
        panic!("the control: a cut is decided");
    };
    made(&stopped(&dir), cut).expect("the control: the cut is made");
}

/// A hand edit of a zone whose journal stands at a pipe, a link or a socket after the replay is
/// refused in the words of the place and its way out: by the read of what its journal holds where
/// the zone serves and the place turned after the replay, and by the read of its freeze where the
/// start stopped the zone for the place. Neither waits on the pipe. The control: over the journal
/// itself, the edit is refused for its update policy alone.
/// Breaks run: the read of what the journal holds by its path, and the pipe waits past the
/// deadline; the read of the freeze by its path, and the pipe waits past the deadline.
#[test]
fn a_hand_edit_over_a_place_that_is_not_read_is_refused_in_its_words() {
    let edit = || {
        crate::command::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        )
    };
    for place in PLACES {
        let (dir, manager, live) = serving();
        for n in 0..3 {
            update_n(&manager, n, 200);
        }
        let bytes = std::fs::read(journal(&dir)).unwrap();
        let _socket = put(&dir, place, &bytes);
        let serving = within_deadline("a hand edit of a zone that serves", move || {
            let refused = refused_edit(&manager, "edit-1", edit());
            drop((manager, live));
            refused
        });
        assert!(
            serving.contains(&format!(
                "zone example-test takes no hand edit: its journal is not read, so nothing says \
                 whether it holds changes that its files lack: {}",
                words(&dir, place)
            )),
            "{place:?}: {serving}"
        );
        let dir = Arc::new(dir);
        let at = Arc::clone(&dir);
        let held = within_deadline("a hand edit of a stopped zone", move || {
            let (manager, _live, replayed) = restarted(&at);
            assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
            refused_edit(&manager, "edit-2", edit())
        });
        // The stop of the start gives the words of the place, once.
        assert!(
            held.contains(&format!(
                "zone example-test is stopped ({}), so it takes no hand edit",
                words(&dir, place)
            )),
            "{place:?}: {held}"
        );
        assert_eq!(
            held.matches(&words(&dir, place)).count(),
            1,
            "{place:?}: {held}"
        );
        put_back(&dir, &bytes);
        let (manager, _live, replayed) = restarted(&dir);
        assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
        let control = refused_edit(&manager, "edit-3", edit());
        assert!(
            control.contains("freeze the zone first: tadoru zone freeze example-test"),
            "{place:?}, the control: {control}"
        );
        assert!(!control.contains("is not read"), "the control: {control}");
    }
}

/// The words of a link at `path`, where a directory of the state root belongs, with its way out.
#[cfg(debug_assertions)]
fn directory_link_words(path: &std::path::Path) -> String {
    format!(
        "{} is a symbolic link, which is not followed: it must be a directory of the state root. \
         That place must be a directory of the state root: put the directory itself there",
        path.display()
    )
}

/// A link at the folder of a zone, or at `zones`, with no journal behind it: an update of the
/// running server makes no journal through it, so no `updates.jnl.new`, no row of a journal and no
/// file lands at the target of the link, and the start stops the zone in the words of the link
/// rather than read the journal as missing. The control: the folder itself back, an update makes
/// the journal.
/// Breaks run: decide that the journal is missing by its path alone, and the start serves the zone
/// at its files; drop the check of the place before the first journal, and the update is refused
/// by the make of the folder, in words that do not name the link.
// The rows of the ledger are read through a seam that builds with debug assertions.
#[cfg(debug_assertions)]
#[test]
fn a_linked_folder_with_no_journal_makes_none_and_stops_the_zone() {
    for case in ["zone folder", "zones"] {
        let (dir, manager, live) = serving();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        std::fs::create_dir_all(&zones).unwrap();
        let (linked, target) = match case {
            "zone folder" => (
                zones.join("example-test"),
                dir.path().join("elsewhere-zone"),
            ),
            _ => (zones.clone(), dir.path().join("elsewhere-zones")),
        };
        if linked.exists() {
            std::fs::rename(&linked, &target).unwrap();
        } else {
            std::fs::create_dir(&target).unwrap();
        }
        std::os::unix::fs::symlink(&target, &linked).unwrap();
        let before: Vec<_> = walk(&target);
        let journals = |manager: &ConfigManager| -> i64 {
            manager
                .control
                .lock_for_tests()
                .query_row("SELECT count(*) FROM journals", [], |row| row.get(0))
                .unwrap()
        };
        let failed = manager
            .zones()
            .submit_update(command("linked", add("h1", 1)), UnixSeconds::new(200))
            .expect_err("the writer follows no link");
        let failed = format!("{failed:?}");
        assert!(failed.contains("is a symbolic link"), "{case}: {failed}");
        assert_eq!(walk(&target), before, "{case}: nothing through the link");
        assert_eq!(journals(&manager), 0, "{case}: no row of a journal");
        drop((manager, live));
        let dir = Arc::new(dir);
        let at = Arc::clone(&dir);
        let stops = within_deadline("the start", move || restarted(&at).2.stopped);
        assert_eq!(
            stops,
            [(example_test(), directory_link_words(&linked))],
            "{case}"
        );
        std::fs::remove_file(&linked).unwrap();
        std::fs::rename(&target, &linked).unwrap();
        let (manager, _live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{case}: {:?}",
            replayed.stopped
        );
        update_n(&manager, 1, 300);
        assert!(
            journal(&dir).is_file(),
            "{case}, the control: the journal is made"
        );
    }
}

/// Every name under `root`, with no link followed, sorted.
#[cfg(debug_assertions)]
fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                todo.push(path.clone());
            }
            found.push(path);
        }
    }
    found.sort();
    found
}

/// The refusal of a journal command names the rule of a regular file only where the place is a
/// link or no regular file: a link at a directory names the directory, and a failure of the file
/// system names the failure, each with its own way out.
#[test]
fn each_refusal_of_a_journal_command_says_its_own_rule() {
    use zone_store::journal::held::Unread;
    let id = example_test();
    let journal = std::path::PathBuf::from("/state/zones/example-test/updates.jnl");
    let folder = std::path::PathBuf::from("/state/zones/example-test");
    let said = |unread: Unread| match JournalCommandError::of_place(&id, &unread) {
        JournalCommandError::Refused(said) => ("refused", said),
        JournalCommandError::Unreadable(said) => ("unreadable", said),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        said(Unread::DirectoryLink(folder)),
        (
            "refused",
            "the journal of zone example-test is not read: /state/zones/example-test is a symbolic \
             link, which is not followed: it must be a directory of the state root. That place \
             must be a directory of the state root: put the directory itself there"
                .to_string()
        )
    );
    assert_eq!(
        said(Unread::Io {
            path: journal.clone(),
            source: std::io::Error::other("no"),
        }),
        (
            "unreadable",
            "the journal of zone example-test is not read: /state/zones/example-test/updates.jnl \
             cannot be read: no. Run it as the user of the server, or fix the permissions of that \
             place"
                .to_string()
        )
    );
    assert_eq!(
        said(Unread::NotRegular(journal)),
        (
            "refused",
            "the journal of zone example-test is not read: /state/zones/example-test/updates.jnl \
             is not a regular file, such as a named pipe, a socket or a device, so it is not read. \
             A journal command reads only a regular file, through no link. Put the journal file \
             itself in that place. Where what stands there is no journal of this node, move it \
             away"
                .to_string()
        )
    );
}
