//! The serial witness of `tadoru restore` over every kind of archive and of node: the restore
//! decides the witness before its mark, and the first publication of the state file already holds
//! that decision, so a run again after a stop there ends where one run ends.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::restore_witness::empty_roots;
use super::witness_commands::a_start;
use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::RESTORE_STOPS_AT;
use crate::cli::restore::{restore, restore_reporting};

/// What an archive carries of the state file: the accounts, the copy of the witness, and the mark
/// `witness_since` of its ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Archive {
    /// A node that no start took: no state file and no mark, so neither the accounts nor a copy.
    Bare,
    /// A node whose state file went after a start: the mark alone.
    FileGone,
    /// A node whose state file the step made, with a part `serials` that no start of the witness
    /// took: the accounts and the copy of a part with no row, and no mark.
    Unwitnessed,
    /// A node that started: the accounts, the copy and the mark.
    Started,
    /// A node that started, whose part does not read: the accounts and the mark, and no copy.
    Unread,
    /// The same with no mark: the accounts alone.
    UnreadUnmarked,
}

impl Archive {
    const EVERY: [Self; 6] = [
        Self::Bare,
        Self::FileGone,
        Self::Unwitnessed,
        Self::Started,
        Self::Unread,
        Self::UnreadUnmarked,
    ];

    fn copy(self) -> bool {
        matches!(self, Self::Unwitnessed | Self::Started)
    }

    fn marked(self) -> bool {
        matches!(self, Self::FileGone | Self::Started | Self::Unread)
    }
}

/// The node that the restore runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Node {
    /// An empty data directory, as a new machine.
    New,
    /// An empty data directory with a lone `state.sqlite-wal`: a state file stood, and is gone.
    Orphan,
    /// A node that started, whose part reads.
    Valid,
    /// A node that started, whose part does not read.
    Damaged,
}

/// Make the part `serials` of the state file of `roots` one that does not read: its row of the
/// lineage goes, with the server stopped.
fn damage(roots: &Roots) {
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DELETE FROM store")
        .unwrap();
}

/// An archive of `kind`, with the zone `home.arpa`, under `dir`.
fn archive_of(kind: Archive, dir: &Path) -> PathBuf {
    let (source, roots) = adopted_with_zone(ZONE);
    match kind {
        Archive::Bare => {}
        Archive::Unwitnessed => state::testing::state_file(&roots.state.path).unwrap(),
        Archive::FileGone | Archive::Started | Archive::Unread | Archive::UnreadUnmarked => {
            a_start(&roots);
        }
    }
    match kind {
        Archive::FileGone => {
            std::fs::remove_file(roots.state.path.join(state::STATE_FILE)).unwrap();
        }
        Archive::Unread => damage(&roots),
        Archive::UnreadUnmarked => {
            damage(&roots);
            rusqlite::Connection::open(roots.state.path.join(state::control::FILE))
                .unwrap()
                .execute("DELETE FROM witness_since", [])
                .unwrap();
        }
        _ => {}
    }
    let archive = dir.join(format!("{kind:?}.tar.gz"));
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    drop(source);
    archive
}

/// A node of `kind` under a new directory.
fn node_of(kind: Node) -> (tempfile::TempDir, Roots) {
    match kind {
        Node::New | Node::Orphan => {
            let dir = tempfile::tempdir().unwrap();
            let roots = empty_roots(dir.path());
            if kind == Node::Orphan {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&roots.state.path)
                    .unwrap();
                std::fs::write(
                    roots.state.path.join(format!("{}-wal", state::STATE_FILE)),
                    b"a log of a file that went",
                )
                .unwrap();
            }
            (dir, roots)
        }
        Node::Valid | Node::Damaged => {
            let (dir, roots) = adopted_with_zone(ZONE);
            a_start(&roots);
            if kind == Node::Damaged {
                damage(&roots);
            }
            (dir, roots)
        }
    }
}

/// Whether the part `serials` of `roots` holds the mark of a lost history, or `None` where no part
/// stands, as a reader with no write reads it.
fn part_of(roots: &Roots) -> Option<bool> {
    match state::SerialWitness::look(&roots.state.path).unwrap() {
        state::WitnessLook::Absent => None,
        state::WitnessLook::Store { file, .. } => Some(file.history_lost.is_some()),
        other => panic!("{other:?}"),
    }
}

/// What the restore of `archive` onto `node` leaves, by the table of the decision: the part of a
/// node that reads stays, with no mark of a loss. A node whose witness is lost, or that had none
/// and takes a copy or a mark, gets the part with the mark of a lost history. A node with none, and
/// an archive with neither a copy nor a mark, gets no part.
fn expected(archive: Archive, node: Node) -> Option<bool> {
    match node {
        Node::Valid => Some(false),
        Node::Damaged | Node::Orphan => Some(true),
        Node::New => (archive.copy() || archive.marked()).then_some(true),
    }
}

/// A restore of `archive` onto `roots` with `--yes`, and its report.
fn reported(roots: &Roots, archive: &Path) -> String {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, true, "0.1.0", &mut report).unwrap();
    String::from_utf8(report).unwrap()
}

/// Each archive onto each node ends with the part of the table of the decision, in one run and in
/// a run that stops after the first publication of the state file and runs again. The stop already
/// holds that part. A node with no witness of its own says so, and an archive that gives it no
/// witness says that the next start is a first start. Breaks: make the part plain in the first make
/// of `restore_parts`, and each new node holds no mark. Run the steps of the part in place where no
/// part is made, and a new node over an archive with the accounts alone holds a plain part. Read a
/// lone side file as no witness where no mark stands, and the node with an orphan log gets no part.
#[test]
fn each_archive_onto_each_node_ends_with_the_decided_witness_and_a_run_again_too() {
    let archives = tempfile::tempdir().unwrap();
    let made: Vec<(Archive, PathBuf)> = Archive::EVERY
        .iter()
        .map(|&kind| (kind, archive_of(kind, archives.path())))
        .collect();
    for (kind, archive) in &made {
        for node in [Node::New, Node::Orphan, Node::Valid, Node::Damaged] {
            let case = format!("{kind:?} onto {node:?}");
            let want = expected(*kind, node);

            let (_dir, roots) = node_of(node);
            let said = reported(&roots, archive);
            assert_eq!(part_of(&roots), want, "{case}: {said}");
            match (node, want) {
                (Node::New, Some(_)) => assert!(
                    said.contains("this node had no serial witness of its own"),
                    "{case}: {said}"
                ),
                (Node::New, None) => assert!(
                    said.contains("the next start is a first start"),
                    "{case}: {said}"
                ),
                (Node::Valid, _) => assert!(
                    !said.contains("of this node was lost") && !said.contains("of its own"),
                    "{case}: {said}"
                ),
                _ => assert!(said.contains("lost"), "{case}: {said}"),
            }

            let (_dir, roots) = node_of(node);
            RESTORE_STOPS_AT.with(|at| at.set(Some("after the accounts")));
            let stopped = restore(&roots, archive, None, true, "0.1.0");
            RESTORE_STOPS_AT.with(|at| at.set(None));
            assert!(stopped.is_err(), "{case}: the restore stopped");
            assert_eq!(part_of(&roots), want, "{case}: after the stop");
            restore(&roots, archive, None, true, "0.1.0").unwrap();
            assert_eq!(part_of(&roots), want, "{case}: after the run again");
        }
    }
}

/// The serial and the state of the row of `home.arpa` in the witness of `roots`, read with no
/// write.
fn row_of_home(roots: &Roots) -> Option<(dns_proto::Serial, state::WitnessState)> {
    let state::WitnessLook::Store { rows, .. } =
        state::SerialWitness::look(&roots.state.path).unwrap()
    else {
        return None;
    };
    rows.rows
        .iter()
        .find(|row| row.apex == b"\x04home\x04arpa\x00")
        .map(|row| (row.serial, row.state))
}

/// A node with the zone `home.arpa` that started, and an archive of it.
fn started_and_archived() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted_with_zone(ZONE);
    a_start(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    (dir, roots, archive)
}

/// A salvage of a start, here of a file whose table `times` is gone, that a stop cut short after it
/// moved the file aside, leaves its marker and no state file, and its new file holds the witness
/// whole. The run of a restore finishes that publication before it reads the witness, so the part
/// of the node stays with its row, and with no mark of a loss. The dry run reads the copy of the
/// file that the finish would publish, and says no loss either. Break: read the witness before the
/// finish, and the run takes it for lost.
// The stop of a publication is a hook of a build with debug assertions alone.
#[cfg(debug_assertions)]
#[test]
fn a_restore_finishes_a_publication_of_a_start_before_it_reads_the_witness() {
    let (_dir, roots, archive) = started_and_archived();
    let root = &roots.state.path;
    let row = row_of_home(&roots).expect("the row of the start");
    rusqlite::Connection::open(root.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DROP TABLE times")
        .unwrap();
    state::publish::stop_after_the_move_of_the_file();
    state::state_file::open_at_start(root, &mut |_| {}).unwrap_err();
    assert!(root.join(state::publish::MARKER).exists());
    assert!(!root.join(state::STATE_FILE).exists());

    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let previewed = String::from_utf8(report).unwrap();
    assert!(!previewed.contains("is lost"), "{previewed}");
    assert!(!previewed.contains("of its own"), "{previewed}");
    assert!(
        root.join(state::publish::MARKER).exists(),
        "the dry run finishes nothing"
    );

    let said = reported(&roots, &archive);
    assert!(!root.join(state::publish::MARKER).exists());
    assert_eq!(part_of(&roots), Some(false), "{said}");
    assert_eq!(row_of_home(&roots), Some(row), "{said}");
    assert!(!said.contains("of this node was lost"), "{said}");
}

/// A restore whose own publication, the new file with the accounts of the archive, a stop cut short
/// after it moved the file of the node aside: the run again finishes that publication first, and
/// then reads the part that it holds, the witness of the node copied whole. So the part stays with
/// its row and no mark of a loss. The control: the run with no stop ends the same. Break: read the
/// witness before the finish, and the run again takes it for lost.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_after_a_stop_inside_the_publication_of_the_restore_keeps_the_witness() {
    for stop in [true, false] {
        let (_dir, roots, archive) = started_and_archived();
        let root = &roots.state.path;
        let row = row_of_home(&roots).expect("the row of the start");
        if stop {
            state::publish::stop_after_the_move_of_the_file();
            let stopped = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
            assert!(
                stopped.contains("the test stops the publication here"),
                "{stopped}"
            );
            assert!(root.join(state::publish::MARKER).exists());
            assert!(!root.join(state::STATE_FILE).exists());
        }
        let said = reported(&roots, &archive);
        assert!(!root.join(state::publish::MARKER).exists(), "{stop}");
        assert_eq!(part_of(&roots), Some(false), "{stop}: {said}");
        assert_eq!(row_of_home(&roots), Some(row), "{stop}: {said}");
        assert!(!said.contains("of this node was lost"), "{stop}: {said}");
    }
}
