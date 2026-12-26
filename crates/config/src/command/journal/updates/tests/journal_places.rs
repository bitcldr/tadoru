//! A place of the journal of a zone that cannot be read: a named pipe or a link. The files of the
//! zone wait on it, a thaw of a restore is not held by it, and no read waits on the pipe. A long
//! journal reads, since a journal has no bound of its own.

use super::*;

/// How long a read may take before the test calls it a hang.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// What stands at the place of the journal.
#[derive(Clone, Copy, Debug)]
enum Place {
    Pipe,
    Link,
}

/// Put `place` at the journal of `example-test` in `dir`, in place of the journal.
fn put(dir: &tempfile::TempDir, place: Place) {
    let path = journal(dir);
    let _ = std::fs::remove_file(&path);
    match place {
        Place::Pipe => {
            let made = std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
        }
        Place::Link => {
            let target = dir.path().join("a-journal");
            std::fs::write(&target, b"TADORUJ1").unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
        }
    }
}

/// The words of `place` after the path of the journal.
fn why(place: Place) -> &'static str {
    match place {
        Place::Pipe => {
            "is not a regular file, such as a named pipe, a socket or a device, so it is not read"
        }
        Place::Link => {
            "is a symbolic link, which is not followed: a journal is a file that this server \
             writes in its place"
        }
    }
}

/// `run` over a manager of the state root of `dir` opened on a thread of its own, as a command
/// that runs before any replay opens it, and its answer, or a failure of the test where it does not
/// answer within [`DEADLINE`].
fn within_deadline<T: Send + 'static>(
    dir: &tempfile::TempDir,
    run: impl FnOnce(&ConfigManager) -> T + Send + 'static,
) -> T {
    let roots = crate::command::tests::roots_of(dir);
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let manager = ConfigManager::open(&roots).unwrap();
        let _ = send.send(run(&manager));
    });
    answer
        .recv_timeout(DEADLINE)
        .expect("the read answers, rather than wait for ever")
}

/// Before a replay, a pipe or a link at the journal of a zone holds its files, with the place and
/// why it is not read, and the read does not wait on the pipe. The control: the journal back in
/// its place frees them.
/// Breaks run: read the journal by its path, and the pipe waits past the deadline and the link
/// reads its target.
#[test]
fn a_place_that_cannot_be_read_holds_the_files_of_its_zone() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    for place in [Place::Pipe, Place::Link] {
        put(&dir, place);
        let held = within_deadline(&dir, |manager| manager.files_held(&example_test()));
        let expected = format!(
            "the journal cannot be read: {} {}",
            journal(&dir).display(),
            why(place)
        );
        assert_eq!(held, crate::command::Held::Unread(expected), "{place:?}");
        std::fs::remove_file(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
        let held = within_deadline(&dir, |manager| manager.files_held(&example_test()));
        assert_eq!(held, crate::command::Held::Free, "{place:?}, the control");
    }
}

/// A thaw that waits for the start, over a journal whose place cannot be read, is a thaw that no
/// start appends, for the check of a restore, and the read does not wait on the pipe. The
/// control: over the journal itself, a journal of three hundred updates and more than 64 KiB, the
/// start appends it after the freeze.
/// Breaks run: read the journal by its path, and the pipe waits past the deadline; a bound of
/// 64 KiB on the held read, and the long journal holds no thaw that a start appends.
#[test]
fn a_waiting_thaw_over_a_place_that_cannot_be_read_is_not_appended() {
    let (dir, manager, _live) = serving();
    for n in 0..300 {
        update_n(&manager, n, 200);
    }
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    assert!(bytes.len() > 64 * 1024, "{}", bytes.len());
    let unheld = move |manager: &ConfigManager| {
        manager
            .stopped()
            .unheld_thaws_of(revision, manager)
            .unwrap()
    };
    assert_eq!(
        within_deadline(&dir, unheld),
        [(example_test(), crate::UnheldThaw::Appended(frozen.sequence))],
        "the control"
    );
    for place in [Place::Pipe, Place::Link] {
        put(&dir, place);
        assert_eq!(
            within_deadline(&dir, unheld),
            [(example_test(), crate::UnheldThaw::Never)],
            "{place:?}"
        );
        std::fs::remove_file(journal(&dir)).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
    }
}
