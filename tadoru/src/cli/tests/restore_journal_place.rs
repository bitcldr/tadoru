//! `tadoru restore` over a place of a journal of the state root that cannot be read: a named pipe,
//! a link, or a file past the bound of a journal. Such a place can hold a freeze, so the run with
//! `--yes` is refused before its mark, and its dry run says so, and neither waits on the place
//! while it holds the claim of the state root.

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
    PastTheBound,
}

/// The words that say why the place is not read, after its path.
fn why(place: Place) -> &'static str {
    match place {
        Place::Pipe => {
            "is not a regular file, such as a named pipe, a socket or a device, so it is not read"
        }
        Place::Link => {
            "is a symbolic link, which is not followed: a journal is a file that this server \
             writes in its place"
        }
        Place::PastTheBound => {
            "holds more than 1073741824 bytes, the most that is read of a journal"
        }
    }
}

/// The refusal of the run with `--yes`, after the path and the words of [`why`].
const WAY_OUT: &str = ". A restore reads each journal of the state root to see whether it ends \
                       in a freeze, and it reads only a regular file within the bound of a \
                       journal, through no link. Put the journal file itself in that place, or \
                       move away what stands there where it is no journal";

/// A node that imported `home-arpa`, with an archive of it, and `place` at the journal of the
/// zone `lab-arpa`, which neither the running revision nor the archive holds. The link points at a
/// file outside the state root.
fn node(place: Place) -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let directory = roots.state.path.join("zones/lab-arpa");
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("updates.jnl");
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
        Place::PastTheBound => {
            let file = std::fs::File::create(&path).unwrap();
            // Sparse, so the test takes no gibibyte of the disk, and a read of it would take one
            // of memory.
            file.set_len(1_073_741_825).unwrap();
        }
    }
    (dir, roots, archive, path)
}

/// A restore of `archive` over `roots`, the dry run or the run with `--yes`, on a thread of its own:
/// its answer and its report, or a failure of the test where it does not end within [`DEADLINE`].
fn restored(roots: &Roots, archive: &Path, yes: bool) -> (Result<(), String>, String) {
    let (roots, archive) = (roots.clone(), archive.to_path_buf());
    let (send, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut report = Vec::new();
        let ended = restore_reporting(&roots, &archive, None, yes, "0.1.0", &mut report);
        let _ = send.send((ended, String::from_utf8_lossy(&report).into_owned()));
    });
    answer
        .recv_timeout(DEADLINE)
        .unwrap_or_else(|_| panic!("the restore with yes {yes} ends, rather than wait for ever"))
}

/// A named pipe, a link or a file past the bound at the place of a journal refuses the run with
/// `--yes` before its mark, with the place and why it is not read, and changes no pointer or file of
/// the config root; the dry run names the same refusal and goes on. Neither waits on the pipe. The
/// control: with the place empty, the run with `--yes` goes on.
/// Breaks run: drop `O_NONBLOCK`, and both wait on the pipe past the deadline; drop the check of
/// the kind, and the pipe reads as no journal and the restore goes on; drop `O_NOFOLLOW`, and the
/// link reads as no journal of its zone and the restore goes on; drop the bound, and the sparse
/// file reads as no journal and the restore goes on; pass over a place that does not read in
/// `frozen_zones`, and each goes on.
#[test]
fn a_place_of_a_journal_that_cannot_be_read_refuses_the_restore() {
    for place in [Place::Pipe, Place::Link, Place::PastTheBound] {
        let (_dir, roots, archive, path) = node(place);
        let refusal = format!(
            "a journal here cannot be judged: {} {}{WAY_OUT}",
            path.display(),
            why(place)
        );

        let (ended, said) = restored(&roots, &archive, false);
        ended.unwrap_or_else(|error| panic!("{place:?}: {error}"));
        assert!(
            said.lines()
                .any(|line| line == format!("with --yes, this restore is refused: {refusal}")),
            "{place:?}: {said}"
        );

        let current = std::fs::read(roots.state.path.join("generations/current")).unwrap();
        let files = digests_under(&roots.config.path);
        let (ended, _) = restored(&roots, &archive, true);
        assert_eq!(ended, Err(refusal), "{place:?}");
        assert!(!marked(&roots), "{place:?}: refused before its mark");
        assert_eq!(
            std::fs::read(roots.state.path.join("generations/current")).unwrap(),
            current,
            "{place:?}"
        );
        assert_eq!(digests_under(&roots.config.path), files, "{place:?}");

        std::fs::remove_file(&path).unwrap();
        let (ended, _) = restored(&roots, &archive, true);
        ended.unwrap_or_else(|error| panic!("{place:?}, the control: {error}"));
    }
}

/// Whether the state root of `roots` holds the mark of an unfinished restore.
fn marked(roots: &Roots) -> bool {
    state::backup::unfinished(&roots.state.path)
}

/// A named pipe at the journal of a zone that the serial witness holds a row for refuses the run
/// with `--yes` at the check of the frozen journals against the witness, which names the pipe, and
/// the dry run names the same refusal. Neither waits on the pipe. The control: with the place
/// empty, the run with `--yes` goes on.
/// Break: read the journal of that check by its path, and both wait on the pipe past the deadline.
#[test]
fn a_pipe_at_a_witnessed_journal_refuses_the_restore_without_a_wait() {
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    super::witness_commands::a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    let path = roots.state.path.join("zones/home-arpa/updates.jnl");
    std::fs::create_dir_all(roots.state.path.join("zones/home-arpa")).unwrap();
    let _ = std::fs::remove_file(&path);
    let made = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");
    let words = format!(
        "the journal of zone home-arpa here does not say whether the zone is frozen ({} {})",
        path.display(),
        why(Place::Pipe)
    );

    let (ended, said) = restored(&roots, &archive, false);
    ended.unwrap();
    assert!(said.contains(&words), "{said}");
    let (ended, _) = restored(&roots, &archive, true);
    let refusal = ended.unwrap_err();
    assert!(refusal.contains(&words), "{refusal}");
    assert!(!marked(&roots), "refused before its mark");

    std::fs::remove_file(&path).unwrap();
    let (ended, _) = restored(&roots, &archive, true);
    ended.unwrap_or_else(|error| panic!("the control: {error}"));
}
