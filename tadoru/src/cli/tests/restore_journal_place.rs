//! `tadoru restore` over a place of a journal of the state root that cannot be read: a named pipe,
//! a link or a socket. Such a place can hold a freeze, so the run with `--yes` is refused before
//! its mark, and before every other check that reads a journal, and its dry run names that refusal
//! alone. Neither waits on the place while it holds the claim of the state root.

use std::time::Duration;

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore_reporting;

/// How long a restore may take before the test calls it a hang. A restore of these tests takes
/// well under a second where nothing waits.
const DEADLINE: Duration = Duration::from_secs(120);

/// What stands at the place of the journal.
#[derive(Clone, Copy, Debug)]
enum Place {
    Pipe,
    Link,
    Socket,
}

/// The words that say why the place is not read, after its path.
fn why(place: Place) -> &'static str {
    match place {
        Place::Pipe | Place::Socket => {
            "is not a regular file, such as a named pipe, a socket or a device, so it is not read"
        }
        Place::Link => {
            "is a symbolic link, which is not followed: a journal is a file that this server \
             writes in its place"
        }
    }
}

/// The refusal of the run with `--yes` over `place` at `path`.
fn refusal(path: &Path, place: Place) -> String {
    format!(
        "a journal here cannot be judged: {} {}. A restore reads each journal of the state root \
         to see whether it ends in a freeze, and it reads only a regular file, through no link. \
         Put the journal file itself in that place. Where what stands there is no journal of this \
         node, move it away. Then restore",
        path.display(),
        why(place)
    )
}

/// Put `place` at `path`, in place of what stands there. The socket stays bound while the listener
/// that `put` gives back lives.
fn put(dir: &Path, path: &Path, place: Place) -> Option<std::os::unix::net::UnixListener> {
    let _ = std::fs::remove_file(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    match place {
        Place::Pipe => {
            let made = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
            None
        }
        Place::Link => {
            let target = dir.join("a-journal");
            std::fs::write(&target, b"TADORUJ1").unwrap();
            std::os::unix::fs::symlink(&target, path).unwrap();
            None
        }
        Place::Socket => Some(std::os::unix::net::UnixListener::bind(path).unwrap()),
    }
}

/// A restore of `archive` over `roots`, the dry run or the run with `--yes`, on a thread of its own:
/// its answer and its report, or a failure of the test where it does not end within [`DEADLINE`].
/// A refusal because another process holds the lock of the state root is run again for up to 2
/// seconds ([`crate::cli::tests::retried`]).
fn restored(roots: &Roots, archive: &Path, yes: bool) -> (Result<(), String>, String) {
    let (roots, archive) = (roots.clone(), archive.to_path_buf());
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Run again while a forked child of another test holds the lock for a moment.
        let mut report = Vec::new();
        let ended = crate::cli::tests::retried(|| {
            report.clear();
            restore_reporting(&roots, &archive, None, yes, "0.1.0", &mut report)
        });
        let _ = send.send((ended, String::from_utf8_lossy(&report).into_owned()));
    });
    answer
        .recv_timeout(DEADLINE)
        .unwrap_or_else(|_| panic!("the restore with yes {yes} ends, rather than wait for ever"))
}

/// The dry run of `archive` over `roots` and the run with `--yes`, over a place that refuses with
/// `refusal`: the dry run names it as its one refusal, and the run with `--yes` gives it before its
/// mark, and changes no pointer or file of the config root. No line names a way out of another
/// check, such as a command of the journal or a thaw.
fn refused_with(roots: &Roots, archive: &Path, refusal: &str, case: &str) {
    let (ended, said) = restored(roots, archive, false);
    ended.unwrap_or_else(|error| panic!("{case}: {error}"));
    assert!(
        said.lines()
            .any(|line| line == format!("with --yes, this restore is refused: {refusal}")),
        "{case}: {said}"
    );
    assert_eq!(
        said.matches("this restore is refused").count(),
        1,
        "{case}: {said}"
    );
    let current = std::fs::read(roots.state.path.join("generations/current")).unwrap();
    let files = digests_under(&roots.config.path);
    let (ended, _) = restored(roots, archive, true);
    let error = ended.unwrap_err();
    assert_eq!(error, refusal, "{case}");
    for other in [
        "tadoru zone journal",
        "tadoru zone thaw",
        "Start the server first",
    ] {
        assert!(!error.contains(other), "{case}: {error}");
        assert!(!said.contains(other), "{case}: {said}");
    }
    assert!(!marked(roots), "{case}: refused before its mark");
    assert_eq!(
        std::fs::read(roots.state.path.join("generations/current")).unwrap(),
        current,
        "{case}"
    );
    assert_eq!(digests_under(&roots.config.path), files, "{case}");
}

/// A named pipe, a link or a socket at the place of the journal of a zone that neither the running
/// revision nor the archive holds refuses the restore, with the place, why it is not read and the
/// way out. The control: with the place empty, the run with `--yes` goes on.
/// Breaks run: skip the check of the places, and each restore goes on; pass over a place that does
/// not read in `frozen_zones`, and each goes on; drop the look before the open and `O_NONBLOCK`,
/// and both runs wait on the pipe past the deadline; drop `O_NOFOLLOW`, and the link reads as no
/// journal of its zone, and the restore goes on.
#[test]
fn a_place_of_a_journal_that_cannot_be_read_refuses_the_restore() {
    for place in [Place::Pipe, Place::Link, Place::Socket] {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
        let archive = dir.path().join("node.tar.gz");
        backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
        let path = roots.state.path.join("zones/lab-arpa/updates.jnl");
        let _socket = put(dir.path(), &path, place);
        refused_with(
            &roots,
            &archive,
            &refusal(&path, place),
            &format!("{place:?}"),
        );

        std::fs::remove_file(&path).unwrap();
        let (ended, _) = restored(&roots, &archive, true);
        ended.unwrap_or_else(|error| panic!("{place:?}, the control: {error}"));
    }
}

/// A named pipe at the journal of a zone that the serial witness holds a row for refuses the
/// restore with the place and its way out, before the check of the frozen journals against the
/// witness, whose way out names `tadoru zone journal cut`, a command that reads the journal by its
/// path. The control: with the place empty, the run with `--yes` goes on.
/// Breaks run: skip the check of the places, and the refusal of the witness, with its commands of
/// the journal, comes first; read the journal of that check by its path as well, and both runs
/// wait on the pipe past the deadline.
#[test]
fn a_pipe_at_a_witnessed_journal_refuses_the_restore_with_the_place() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let path = roots.state.path.join("zones/home-arpa/updates.jnl");
    put(dir.path(), &path, Place::Pipe);
    refused_with(&roots, &archive, &refusal(&path, Place::Pipe), "witnessed");

    std::fs::remove_file(&path).unwrap();
    let (ended, _) = restored(&roots, &archive, true);
    ended.unwrap_or_else(|error| panic!("the control: {error}"));
}

/// A regular file where the directory of a zone that the serial witness holds a row for belongs
/// refuses the restore with that place and the way out of a directory, before the check of the
/// frozen journals against the witness, whose way out names commands of the journal. The control:
/// with the file gone, the run with `--yes` goes on.
/// Break: pass over a place that is no directory in `frozen_zones`, and the refusal of the witness,
/// with its commands of the journal, comes first.
#[test]
fn a_file_at_a_witnessed_zone_folder_refuses_the_restore_with_the_place() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let folder = roots.state.path.join("zones/home-arpa");
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(folder.parent().unwrap()).unwrap();
    std::fs::write(&folder, b"not a folder").unwrap();
    let refusal = format!(
        "a journal here cannot be judged: {} is not a directory. A restore reads each journal of \
         the state root to see whether it ends in a freeze, and it reads only a regular file, \
         through no link. That place must be a directory of the state root: put the directory \
         itself there. Then restore",
        folder.display()
    );
    refused_with(&roots, &archive, &refusal, "a file at the folder");

    std::fs::remove_file(&folder).unwrap();
    let (ended, _) = restored(&roots, &archive, true);
    ended.unwrap_or_else(|error| panic!("the control: {error}"));
}

/// A named pipe at the journal of a zone whose thaw the revision of the archive records, which the
/// restore otherwise refuses with "Start the server first", refuses it with the place and its way
/// out instead: a start reads that journal too.
/// Breaks run: skip the check of the places, and the refusal of the thaw comes first.
#[cfg(debug_assertions)]
#[test]
fn a_pipe_under_a_thaw_of_the_archive_refuses_the_restore_with_the_place() {
    use super::restore_frozen::{ArchiveAt, Kind, orphan_or_waiting};
    let (_dir, roots, archive) = orphan_or_waiting(Kind::Waiting, ArchiveAt::Last);
    let path = roots.state.path.join("zones/home-arpa/updates.jnl");
    let elsewhere = tempfile::tempdir().unwrap();
    put(elsewhere.path(), &path, Place::Pipe);
    refused_with(&roots, &archive, &refusal(&path, Place::Pipe), "thaw");
}

/// Whether the state root of `roots` holds the mark of an unfinished restore.
fn marked(roots: &Roots) -> bool {
    state::backup::unfinished(&roots.state.path)
}
