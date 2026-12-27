//! The serial witness of `tadoru restore` over every kind of archive and of node: the restore
//! decides the witness before its mark, and the first publication of the state file already holds
//! that decision, so a run again after a stop there ends where one run ends.

#[cfg(debug_assertions)]
use super::restore_witness::empty_roots;
use super::witness_commands::a_start;
use super::*;
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::restore::RESTORE_STOPS_AT;
#[cfg(debug_assertions)]
use crate::cli::restore::restore;
#[cfg(debug_assertions)]
use crate::cli::restore::restore_reporting;

/// What an archive carries of the state file: the accounts, the copy of the witness, and the mark
/// `witness_since` of its ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(debug_assertions)]
enum Archive {
    /// A node that no start took: a ledger with no mark, and no copy.
    Bare,
    /// A node whose witness went after a start: the ledger with its mark, and no copy.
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

#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
enum Node {
    /// An empty data directory, as a new machine.
    New,
    /// An empty data directory with a lone `state.sqlite-wal`: a state file stood, and is gone.
    Orphan,
    /// A node whose state file holds no part `serials`, as a file of an earlier build, and whose
    /// ledger holds no mark: no witness existed here.
    NoPart,
    /// A node that started, whose part reads.
    Valid,
    /// A node that started, whose part does not read.
    Damaged,
}

/// Make the part `serials` of the state file of `roots` one that does not read: its row of the
/// lineage goes, with the server stopped.
#[cfg(debug_assertions)]
fn damage(roots: &Roots) {
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DELETE FROM store")
        .unwrap();
}

/// An archive of `kind`, with the zone `home.arpa`, under `dir`.
#[cfg(debug_assertions)]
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
        Archive::FileGone => state::testing::witness_dropped(&roots.state.path).unwrap(),
        Archive::Unread => damage(&roots),
        Archive::UnreadUnmarked => {
            damage(&roots);
            rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
                .unwrap()
                .execute("DELETE FROM witness_since", [])
                .unwrap();
        }
        _ => {}
    }
    let archive = dir.join(format!("{kind:?}.tar.gz"));
    match kind {
        // `tadoru backup` copies the witness wherever its part stands, and an older build wrote
        // the archives of a root with no state file with the ledger alone.
        Archive::Bare | Archive::FileGone => archive_with_no_witness(&roots, &archive),
        _ => drop(backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap()),
    }
    drop(source);
    archive
}

/// A node of `kind` under a new directory.
#[cfg(debug_assertions)]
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
        Node::NoPart => {
            let (dir, roots) = adopted_with_zone(ZONE);
            config::make_roots(&roots).unwrap();
            state::testing::state_file(&roots.state.path).unwrap();
            without_the_part(&roots);
            assert!(matches!(
                state::SerialWitness::look(&roots.state.path).unwrap(),
                state::WitnessLook::Absent
            ));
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
#[cfg(debug_assertions)]
fn expected(archive: Archive, node: Node) -> Option<bool> {
    match node {
        Node::Valid => Some(false),
        Node::Damaged | Node::Orphan => Some(true),
        Node::New | Node::NoPart => (archive.copy() || archive.marked()).then_some(true),
    }
}

/// A restore of `archive` onto `roots` with `--yes`, and its report.
#[cfg(debug_assertions)]
fn reported(roots: &Roots, archive: &Path) -> String {
    let mut report = Vec::new();
    restore_reporting(roots, archive, None, true, "0.1.0", &mut report).unwrap();
    String::from_utf8(report).unwrap()
}

/// Each archive onto each node ends with the part of the table of the decision, in one run and in
/// a run that stops after the first publication of the state file and runs again. The stop already
/// holds that part. A node with no witness of its own says so, and an archive that gives it no
/// witness says that the next start is a first start. Breaks: make the part plain in the build of
/// the restore, and each new node holds no mark. Run the steps of the part in place where no
/// part is made, and a node whose file holds no part, over an archive with neither a copy nor a
/// mark, holds a plain part. Read a lone side file as no witness where no mark stands, and the run
/// onto the node with an orphan log refuses after its files, since it left no state file beside
/// that log. The run merges the copy of an archive that holds a row, and its report says so. Skip
/// the merge of the copy where the part holds no mark of a loss, and the run onto the node whose
/// part reads says no merge.
#[cfg(debug_assertions)]
#[test]
fn each_archive_onto_each_node_ends_with_the_decided_witness_and_a_run_again_too() {
    let archives = tempfile::tempdir().unwrap();
    let made: Vec<(Archive, PathBuf)> = Archive::EVERY
        .iter()
        .map(|&kind| (kind, archive_of(kind, archives.path())))
        .collect();
    for (kind, archive) in &made {
        for node in [
            Node::New,
            Node::Orphan,
            Node::NoPart,
            Node::Valid,
            Node::Damaged,
        ] {
            let case = format!("{kind:?} onto {node:?}");
            let want = expected(*kind, node);

            let (_dir, roots) = node_of(node);
            let said = reported(&roots, archive);
            assert_eq!(part_of(&roots), want, "{case}: {said}");
            match (node, want) {
                (Node::New | Node::NoPart, Some(_)) => assert!(
                    said.contains("this node had no serial witness of its own"),
                    "{case}: {said}"
                ),
                (Node::New | Node::NoPart, None) => assert!(
                    said.contains("the next start is a first start"),
                    "{case}: {said}"
                ),
                (Node::Valid, _) => assert!(
                    !said.contains("of this node was lost") && !said.contains("of its own"),
                    "{case}: {said}"
                ),
                _ => assert!(said.contains("lost"), "{case}: {said}"),
            }
            // The merge of the copy: its one row comes in fenced where the restore makes the part
            // again, and it changes nothing in the part of a node that reads, where the report of
            // the run still counts it.
            let merged = match node {
                Node::Valid => "1 of the rows of the copy change nothing here",
                _ => "home.arpa.: a new row from the copy, first 1, serial 1, fenced",
            };
            assert_eq!(
                said.contains(merged),
                *kind == Archive::Started,
                "{case}: {said}"
            );

            let (_dir, roots) = node_of(node);
            RESTORE_STOPS_AT.with(|at| at.set(Some("after the publication")));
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
/// its row and no mark of a loss. The report says that the old file already went aside, since
/// nothing moves at the finish. The control: the run with no stop ends the same, and says no
/// finish. Breaks: read the witness before the finish, and the run again takes it for lost. Name
/// the moves of the finish alone, and the line names nothing before "went aside".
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
        let finished = "is finished: the old state file already went aside to";
        assert_eq!(said.contains(finished), stop, "{said}");
    }
}

/// A restore onto an empty state root that a stop cuts short inside its publication, where no old
/// state file stood to move aside: the run again finishes that publication, and its report says
/// that the new file is at the name of the state file and that no old state file stood, never that
/// an old one went aside. Break: drop the look at the name aside, and the line says that the old
/// file already went aside.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_onto_an_empty_root_says_that_no_old_state_file_stood() {
    let (_dir, _roots, archive) = started_and_archived();
    let (_node, roots) = node_of(Node::New);
    // The stop after the sync of the marker in place, before the rename, so the finish puts the
    // new file at the name. The act that moves the old file is skipped, since none stands.
    state::publish::stop_after_act(4);
    let stopped = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        stopped.contains("the test stops the publication here"),
        "{stopped}"
    );
    assert!(roots.state.path.join(state::publish::MARKER).exists());
    let said = reported(&roots, &archive);
    assert!(!said.contains("already went aside"), "{said}");
    assert!(
        said.contains(
            "is finished: the new file is now at the name of the state file, and no old state \
             file stood"
        ),
        "{said}"
    );
    assert!(!roots.state.path.join(state::publish::MARKER).exists());
}

/// Drop the part `serials` from the state file of `roots` by hand, as a file of an earlier build
/// held none.
fn without_the_part(roots: &Roots) {
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute_batch(
            "BEGIN; DROP TABLE store; DROP TABLE witness; DROP TABLE applied; \
             DROP TABLE quarantine; DROP TABLE uncovered; \
             DELETE FROM schema_parts WHERE part = 'serials'; COMMIT;",
        )
        .unwrap();
}

/// The plan before the mark, the lines of the preview and the act after the mark agree where the
/// witness comes back with the mark in a new file: a file that holds the part no more where the
/// preflight read it as kept, and a part with no mark where the decision is a loss. Each is a
/// salvage of the witness, the preview says that the witness comes back with the mark, and the
/// build of the restore makes the part with the mark in the new file: with no row where the file
/// holds no part, and with the rows of the part that reads where the decision is a loss. Breaks:
/// plan either in place, say the line of damaged times for a salvage of the witness, or make the
/// part of a loss again with no row.
#[test]
fn a_witness_that_comes_back_with_the_mark_is_planned_said_and_done_so() {
    use state::state_file::{RestoreWitness, StateFilePlan, WitnessRestored};
    for lost in [false, true] {
        let (_dir, roots, archive) = started_and_archived();
        let root = &roots.state.path;
        let (witness, words) = match lost {
            true => (
                RestoreWitness::Lost {
                    at: tadoru_core::UnixSeconds::new(1_791_374_400),
                },
                "the part does not hold the mark yet",
            ),
            false => {
                without_the_part(&roots);
                (RestoreWitness::Kept, "the state file holds it no more")
            }
        };
        let pinned = state::backup::PinnedRoot::open(root).unwrap();
        let planned = state::testing::restore_plan(&pinned, false, witness).unwrap();
        assert_eq!(planned.finishing, None, "{lost}");
        let StateFilePlan::Salvage {
            file,
            problem,
            of_witness: true,
        } = &planned.plan
        else {
            panic!("{lost}: {planned:?}");
        };
        assert_eq!(file, &root.join(state::STATE_FILE), "{lost}");
        assert!(problem.contains(words), "{lost}: {problem}");
        let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
        let lines =
            crate::cli::restore_lines::deletion_lines(&staged, root, Some(&planned)).unwrap();
        assert_eq!(
            lines.last().unwrap(),
            &format!(
                "the serial witness in {} comes back with the mark of a lost history ({problem}), \
                 so a new state file with that witness and no time of records in it takes its \
                 place, and the old one goes aside",
                file.display()
            ),
            "{lost}: {lines:#?}"
        );
        drop(staged);
        drop(pinned);

        let restored = state::testing::restored_in_place(root, None, witness, false).unwrap();
        assert!(
            matches!(restored.witness, WitnessRestored::Marked { .. }),
            "{lost}: {:?}",
            restored.witness
        );
        assert_eq!(part_of(&roots), Some(true), "{lost}");
        let kept = lost.then_some((dns_proto::Serial::new(1), state::WitnessState::Served));
        assert_eq!(row_of_home(&roots), kept, "{lost}");
    }
}

/// A salvage of a start that a stop cut short after it moved the file aside, whose new file then
/// has a damaged shared page, here the schema on page 1 after the header: the preview reads the
/// new file before the finish, and the preflight of the run reads it at the name of the state file
/// after the finish. Where the archive puts its accounts in place, both plan the same act, so the
/// run says no line of another act, and the preview names the new file, never the copy that it
/// read. Where the accounts of the node stay, both refuse, each naming the file that it read.
/// Break: name the copy in the words of a loss, as the preview did, and the case with the accounts
/// of the archive fails.
#[cfg(debug_assertions)]
#[test]
fn a_waiting_publication_whose_new_file_has_a_damaged_shared_page_plans_one_act() {
    let at = 1_791_374_400;
    for accounts in [false, true] {
        let (_dir, roots, _archive) = started_and_archived();
        let root = &roots.state.path;
        rusqlite::Connection::open(root.join(state::STATE_FILE))
            .unwrap()
            .execute_batch("DROP TABLE times")
            .unwrap();
        state::publish::stop_after_the_move_of_the_file();
        state::state_file::open_at_start(root, &mut |_| {}).unwrap_err();
        let new = root.join(state::publish::NEW_FILE);
        let mut bytes = std::fs::read(&new).unwrap();
        for byte in &mut bytes[100..4096] {
            *byte = 0x5a;
        }
        std::fs::write(&new, &bytes).unwrap();

        let pinned = state::backup::PinnedRoot::open(root).unwrap();
        let staging = tempfile::tempdir().unwrap();
        let decide =
            |here: &state::WitnessHere| config::decided_here(here, false, UnixSeconds::new(at));
        let early =
            state::state_file::restore_preview(&pinned, accounts, staging.path(), true, &decide);
        let held = state::auth_lock::AuthLock::take_waiting(root, || {}).unwrap();
        state::state_file::restore_finish(&pinned, &held).unwrap();
        let witness = state::state_file::RestoreWitness::Lost {
            at: tadoru_core::UnixSeconds::new(at),
        };
        let after = state::testing::restore_plan(&pinned, accounts, witness);
        drop(held);
        match (early, after) {
            (Ok((early, here)), Ok(after)) => {
                assert!(accounts);
                let state::WitnessHere::Lost { problem } = &here else {
                    panic!("{here:?}");
                };
                assert!(
                    problem.contains(&new.display().to_string())
                        && !problem.contains(state::state_file::SCRATCH_PREFIX),
                    "{problem}"
                );
                assert!(early.finishing.is_some(), "{early:?}");
                assert!(after.finishing.is_none(), "{after:?}");
                assert!(early.plan.same_act(&after.plan), "{early:?} {after:?}");
            }
            (Err(early), Err(after)) => {
                assert!(!accounts);
                let (early, after) = (early.to_string(), after.to_string());
                assert!(
                    early.contains(&new.display().to_string())
                        && !early.contains(state::state_file::SCRATCH_PREFIX),
                    "{early}"
                );
                assert!(
                    after.contains(&root.join(state::STATE_FILE).display().to_string()),
                    "{after}"
                );
            }
            other => panic!("{accounts}: {other:?}"),
        }
    }
}

/// Serve `home.arpa` signed in the witness of `roots`, by a decision that is settled, and leave a
/// second decision about it owed.
#[cfg(debug_assertions)]
fn signed_with_an_open_decision(roots: &Roots) {
    let store = state::testing::witness(&roots.state.path).unwrap();
    let now = tadoru_core::UnixSeconds::new(1_791_374_400);
    let rows = store.read_all().unwrap();
    let stands = rows
        .rows
        .iter()
        .find(|row| row.apex == b"\x04home\x04arpa\x00")
        .expect("the row of the start");
    let next = dns_proto::Serial::new(stands.serial.value() + 1);
    let base = |serial, digest| {
        Some(state::BaseRow {
            serial,
            digest,
            digest_version: stands.digest_version,
        })
    };
    let signed = state::SigningTarget {
        rollover: None,
        apex: stands.apex.clone(),
        zone_id: Some(String::from("home")),
        base: base(stands.serial, stands.digest),
        row: state::TargetRow::Signed(state::NewRow {
            serial: next,
            digest: [9; 32],
            digest_version: stands.digest_version,
            expire: 3_600,
        }),
        fact: state::SignedFact::Set,
        ends_hold: None,
        source: Some([1; 32]),
        key_before: None,
        key_after: Some([2; 32]),
        frames: None,
        permission: None,
        end: None,
        key_note: None,
        retired_name: None,
    };
    let goes = state::SigningTarget {
        base: base(next, Some([9; 32])),
        row: state::TargetRow::Stays,
        fact: state::SignedFact::End,
        source: None,
        key_before: Some([2; 32]),
        key_after: None,
        permission: Some(state::Permission::asked([3; 16])),
        ..signed.clone()
    };
    // The revision that the generation replaces.
    let before = state::SigningBasis {
        active: Some(1),
        ..state::SigningBasis::default()
    };
    for (command, kind, target) in [
        ("signs", state::DecisionKind::Keys, signed),
        (
            "leaves",
            state::DecisionKind::Generation {
                revision: 2,
                before: Some(1),
            },
            goes,
        ),
    ] {
        let new = state::NewDecision {
            command: tadoru_core::CommandId::new(command).unwrap(),
            kind,
            targets: vec![target],
        };
        store.decide(&new, &before, now).unwrap();
        if command == "signs" {
            store
                .settle(
                    &new.command,
                    std::slice::from_ref(&stands.apex),
                    &before,
                    now,
                )
                .unwrap();
        }
    }
}

/// The dry run of `tadoru restore` and its run say the same of a zone that this node served signed
/// and of a decision that is open: the zone is held and the decision ends. This holds for an
/// archive with a copy of the witness and for one with none, and the part holds it after the run.
/// Break: run the step of the signing only where the archive carries a copy.
#[cfg(debug_assertions)]
#[test]
fn a_restore_holds_a_signed_zone_and_ends_its_decision_as_its_dry_run_says() {
    let archives = tempfile::tempdir().unwrap();
    for kind in [Archive::Started, Archive::UnreadUnmarked, Archive::FileGone] {
        let archive = archive_of(kind, archives.path());
        let (_dir, roots) = node_of(Node::Valid);
        signed_with_an_open_decision(&roots);
        let mut said = Vec::new();
        restore_reporting(&roots, &archive, None, false, "0.1.0", &mut said).unwrap();
        let plan = String::from_utf8(said).unwrap();
        for line in [
            "home.arpa.: the zone will be held and answers SERVFAIL",
            "the open decision leaves of this node about signing will end",
        ] {
            assert!(plan.contains(line), "{kind:?}: {plan}");
        }
        let before = state::testing::witness(&roots.state.path)
            .unwrap()
            .read_all()
            .unwrap()
            .signing;
        assert!(before.holds.is_empty(), "{kind:?}: the dry run held a zone");

        let said = reported(&roots, &archive);
        for line in [
            "home.arpa.: the zone is held and answers SERVFAIL",
            "the open decision leaves of this node about signing ended",
        ] {
            assert!(said.contains(line), "{kind:?}: {said}");
        }
        let after = state::testing::witness(&roots.state.path)
            .unwrap()
            .read_all()
            .unwrap()
            .signing;
        assert_eq!(after.holds.len(), 1, "{kind:?}");
        assert_eq!(after.holds[0].restore, after.last_restore, "{kind:?}");
        assert!(after.last_restore.is_some(), "{kind:?}");
        assert_eq!(after.lost.is_some(), !kind.copy(), "{kind:?}");
        assert!(
            after.decisions.iter().all(|head| head.end.is_some()),
            "{kind:?}: {:?}",
            after.decisions
        );
    }
}

/// A generation that the node ran when a restore ended its decision counts as made, also where the
/// restore stops at any step from its mark on and a run again finishes it. One
/// that the node did not run counts as not made. Under a mark of an older build, which does not name
/// the pointer of the node, nothing says it. Break: a run again reads the pointer of now.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_knows_which_revision_the_node_ran() {
    let archives = tempfile::tempdir().unwrap();
    let archive = archive_of(Archive::Started, archives.path());
    let placed = "before the publication";
    for (step, ran, older_mark, made) in [
        ("after the mark", "2", false, Some(true)),
        ("before the files", "2", false, Some(true)),
        (placed, "2", false, Some(true)),
        ("after the publication", "2", false, Some(true)),
        ("after the adoption", "2", false, Some(true)),
        ("after the sync of the pointer", "2", false, Some(true)),
        (placed, "1", false, Some(false)),
        (placed, "2", true, None),
    ] {
        let (_dir, roots) = node_of(Node::Valid);
        signed_with_an_open_decision(&roots);
        if ran == "2" {
            let manager = ConfigManager::open(&roots).unwrap();
            assert_eq!(blocking_revision(&manager, "second", false, 150), 2);
        }
        let pointer = roots.state.path.join("generations/current");
        assert_eq!(std::fs::read_to_string(&pointer).unwrap().trim(), ran);
        RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped =
            restore_reporting(&roots, &archive, None, true, "0.1.0", &mut std::io::sink());
        RESTORE_STOPS_AT.with(|at| at.set(None));
        let stopped = stopped.unwrap_err();
        assert!(stopped.contains("a test stopped"), "{step}: {stopped}");
        if step == placed {
            assert_eq!(std::fs::read_to_string(&pointer).unwrap().trim(), "1");
        }
        let mark = roots.state.path.join(state::backup::UNFINISHED);
        let text = std::fs::read_to_string(&mark).unwrap();
        let line = format!("node pointer: revision {ran}\n");
        assert!(text.contains(&line), "{text}");
        if older_mark {
            std::fs::write(&mark, text.replacen(&line, "", 1)).unwrap();
        }

        reported(&roots, &archive);
        let after = state::testing::witness(&roots.state.path)
            .unwrap()
            .read_all()
            .unwrap()
            .signing;
        let head = after
            .decisions
            .iter()
            .find(|head| head.command.as_str() == "leaves")
            .unwrap();
        assert_eq!(
            head.end.as_ref().unwrap().made,
            made,
            "{step} {ran} {older_mark}"
        );
    }
}
