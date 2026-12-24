//! The list of the redactions inside the mark of a restore: what a first run and a run again say,
//! and what each writes in its mark, by the mark that stands and by whether the run places the tree
//! of the query log. A list beside a mark of an older form moves into the mark, and goes only after
//! the new mark is durable. A process that dies at a cut of the mark loses no list.

use super::restore_tree::{
    Cut, a_node_after_its_backup, as_an_older_mark, cut_at, every_line_in, holds_its_list, list_of,
    restored,
};
use super::*;
use crate::cli::archive::backup;
use state::backup::{MarkList, PinnedRoot, kept_list};

/// The words of a list that a run said word for word, as its first run read it.
const KEPT: &str = "a restore of this archive started here, and its list of the redactions of this \
                    node, kept in";

/// The list that the mark of the state root of `roots` holds, where it is of the fourth form.
fn held(roots: &Roots) -> Option<MarkList> {
    let pinned = PinnedRoot::open(&roots.state.path).unwrap();
    state::backup::Mark::read(&pinned)
        .unwrap()
        .and_then(|mark| mark.list().cloned())
}

/// The mark of `archive` written again in the fourth form with `list`, as another run would have
/// left it.
fn rewritten(roots: &Roots, archive: &Path, list: &MarkList) {
    let pinned = PinnedRoot::open(&roots.state.path).unwrap();
    let node = state::backup::marked_node_witness(&pinned)
        .unwrap()
        .unwrap();
    let manifest = state::backup::manifest_of(archive).unwrap();
    state::backup::mark_unfinished_holding(&pinned, archive, (&manifest, &[]), node, list).unwrap();
}

/// The fingerprint of `archive`.
fn fingerprint_of(archive: &Path) -> String {
    state::backup::fingerprint(&state::backup::manifest_of(archive).unwrap())
}

/// A first run that places the tree reads the redactions here and keeps the lines in its mark,
/// with the fingerprint of its own archive, and writes no file of a list. Cut before its mark, it
/// leaves no mark and no list, and the next run reads again. A run again says the list word for
/// word. Breaks: keep the list file of today too; keep the list in the mark of no run.
#[test]
fn a_first_run_keeps_its_fresh_read_in_its_mark() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Step("after the preflight"));
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!list_of(&roots).exists());
    let said = cut_at(&roots, &archive, &Cut::Files);
    every_line_in(&said);
    assert!(holds_its_list(&roots));
    let Some(MarkList::By { compared, list }) = held(&roots) else {
        panic!("the mark holds no list");
    };
    assert_eq!(compared, fingerprint_of(&archive));
    assert!(matches!(
        kept_list::parse(&list),
        Ok(kept_list::Kept::Lines(_))
    ));
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap();
    assert!(said.contains(KEPT), "{said}");
    every_line_in(&said);
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A first run that places no tree, and each run again of it, holds `none`.
#[test]
fn a_run_that_places_no_tree_holds_none() {
    let (dir, roots, _archive) = a_node_after_its_backup();
    let archive = dir.path().join("no-tree.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    assert_eq!(held(&roots), Some(MarkList::None));
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    assert_eq!(held(&roots), Some(MarkList::None));
    restored(&roots, &archive, true).0.unwrap();
}

/// A list that the mark holds as judged against another archive is said with its marks of an equal
/// record taken out, between the lines that say that the restore before may have started to
/// replace the query log, and the mark of the run carries the list on as it was. A run that places
/// no tree carries it on too. Breaks: say a list of another archive word for word; carry the list
/// with the fingerprint of this run.
#[test]
fn a_list_judged_against_another_archive_is_said_stripped_and_carried_on() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    let Some(MarkList::By { list, .. }) = held(&roots) else {
        panic!("the mark holds no list");
    };
    let other = MarkList::By {
        compared: "0".repeat(64),
        list,
    };
    rewritten(&roots, &archive, &other);
    let said = cut_at(&roots, &archive, &Cut::Files);
    assert!(
        said.contains("it may have started to replace the query log"),
        "{said}"
    );
    assert!(
        !said.contains(", an equal record is in the archive"),
        "{said}"
    );
    assert!(!said.contains(KEPT), "{said}");
    assert!(
        said.contains("These are the records of redactions of this node from before"),
        "{said}"
    );
    assert_eq!(held(&roots), Some(other));
}

/// A list that a person gave up stays given up in each mark after it, with its words. A mark that
/// holds no list takes a fresh read where the run now places the tree, and keeps it with the
/// fingerprint of this run: the rewrite stores what the run chose, not the old value. Breaks: carry
/// the old value at the rewrite; take `none` for a list that a run read.
#[test]
fn the_mark_of_a_run_again_holds_what_the_run_chose() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    rewritten(&roots, &archive, &MarkList::GivenUp);
    let said = cut_at(&roots, &archive, &Cut::Files);
    assert!(said.contains("a person gave up the list"), "{said}");
    assert_eq!(held(&roots), Some(MarkList::GivenUp));
    // A mark that holds none, where no file is placed yet: the query log here is still this
    // node's, so a fresh read says every record.
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    rewritten(&roots, &archive, &MarkList::None);
    let said = cut_at(&roots, &archive, &Cut::Step("after the mark"));
    every_line_in(&said);
    let Some(MarkList::By { compared, .. }) = held(&roots) else {
        panic!("the run again kept no fresh read: {:?}", held(&roots));
    };
    assert_eq!(compared, fingerprint_of(&archive));
}

/// A run again under a mark of the older form, with its list beside it, says that list, writes it
/// into its mark byte for byte, and removes the file. Where that list stands and does not read, a
/// run that places no tree leaves the mark in the older form with the list beside it, as today;
/// after a person writes an empty file there, the next mark says `given up`. Breaks: take a list
/// that does not read for one given up; leave the file beside the new mark.
#[test]
fn a_mark_of_the_older_form_moves_its_list_into_the_new_mark() {
    let (dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    let first = as_an_older_mark(&roots, &archive);
    let said = cut_at(&roots, &archive, &Cut::Files);
    assert!(said.contains(KEPT), "{said}");
    assert!(holds_its_list(&roots));
    let Some(MarkList::By { list, .. }) = held(&roots) else {
        panic!("no list in the mark");
    };
    assert_eq!(list, first);
    restored(&roots, &archive, true).0.unwrap();

    // An archive with no tree, under an older mark whose list does not read.
    let archive = dir.path().join("no-tree.tar.gz");
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let pinned = PinnedRoot::open(&roots.state.path).unwrap();
    let manifest = state::backup::manifest_of(&archive).unwrap();
    state::backup::mark_unfinished(&pinned, &archive, &manifest, &[], state::NodeMark::Unknown)
        .unwrap();
    std::fs::write(list_of(&roots), b"not a list").unwrap();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let mark = state::backup::unfinished_path(&roots.state.path);
    assert!(
        std::fs::read_to_string(&mark)
            .unwrap()
            .starts_with(&fingerprint_of(&archive)),
        "the mark left its older form"
    );
    assert_eq!(std::fs::read(list_of(&roots)).unwrap(), b"not a list");
    std::fs::write(list_of(&roots), b"").unwrap();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    assert_eq!(held(&roots), Some(MarkList::GivenUp));
    assert!(!list_of(&roots).exists());
}

/// A list of an older form beside a mark of the fourth form goes only after the sync of the new
/// mark of the run worked, and stays where that sync fails. Breaks: remove a leftover when a run
/// starts; remove it before the sync of the mark.
#[cfg(debug_assertions)]
#[test]
fn a_list_beside_the_mark_goes_only_after_the_new_mark_is_durable() {
    use state::backup::kept_list::stops_of_the_mark;
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    std::fs::write(list_of(&roots), b"tadoru-kept-redactions-1\nleft\n").unwrap();
    stops_of_the_mark::recording(true);
    cut_at(&roots, &archive, &Cut::Files);
    let events = stops_of_the_mark::events();
    stops_of_the_mark::recording(false);
    let synced = events.iter().position(|event| *event == "the mark synced");
    let removed = events.iter().position(|event| *event == "the list removed");
    assert!(
        synced.is_some() && removed.is_some() && synced < removed,
        "{events:?}"
    );
    assert!(!list_of(&roots).exists());

    std::fs::write(list_of(&roots), b"tadoru-kept-redactions-1\nleft\n").unwrap();
    stops_of_the_mark::fail_the_sync(true);
    let (ran, _) = restored(&roots, &archive, true);
    stops_of_the_mark::fail_the_sync(false);
    assert!(ran.is_err());
    assert!(list_of(&roots).exists(), "a failed sync removed the list");
}

/// The environment of the child of [`a_death_at_each_cut_of_the_mark_loses_no_list`]: the folder of
/// its roots, and its archive.
const CHILD_ROOT: &str = "TADORU_TEST_MARK_CHILD_ROOT";
const CHILD_ARCHIVE: &str = "TADORU_TEST_MARK_CHILD_ARCHIVE";

/// A run of the restore in a child process of this test, which ends itself at `step` with no unwind
/// and no clean-up, as a crash there would.
fn died_at(dir: &Path, archive: &Path, step: &str) {
    let ended = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "cli::tests::restore_mark_list::a_death_at_each_cut_of_the_mark_loses_no_list",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ROOT, dir)
        .env(CHILD_ARCHIVE, archive)
        .env("TADORU_TEST_RESTORE_ABORT", step)
        .output()
        .unwrap();
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(ended.status.signal(), Some(6), "{step}: {ended:?}");
    assert!(
        String::from_utf8_lossy(&ended.stderr).contains(&format!("reached {step}")),
        "{step}: {ended:?}"
    );
}

/// A process that dies at each cut of the mark loses no list: after the rename of the new mark and
/// before its sync, after the sync and before the removal of the list of the older form, and after
/// the removal of the mark at the end and before its sync. Each run again says the first list, or,
/// where the mark is gone, runs as a first run, and ends with no mark and no list.
#[cfg(debug_assertions)]
#[test]
fn a_death_at_each_cut_of_the_mark_loses_no_list() {
    if let (Ok(dir), Ok(archive)) = (std::env::var(CHILD_ROOT), std::env::var(CHILD_ARCHIVE)) {
        let dir = PathBuf::from(dir);
        let decided = |name: &str| Decided {
            path: dir.join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        let _ = restored(&roots, Path::new(&archive), true);
        panic!("the child did not end at its step");
    }
    for step in ["mark:renamed", "mark:written", "finished:unlinked"] {
        let (dir, roots, archive) = a_node_after_its_backup();
        cut_at(&roots, &archive, &Cut::Files);
        let first = as_an_older_mark(&roots, &archive);
        died_at(dir.path(), &archive, step);
        match step {
            "finished:unlinked" => {
                // The run moved the list into its mark, then placed every file, and died after the
                // removal of that mark: no mark and no list stand, and the start runs.
                assert!(!state::backup::unfinished(&roots.state.path), "{step}");
                assert!(!list_of(&roots).exists(), "{step}");
                drop(crate::claim_state(&roots).unwrap());
            }
            _ => {
                assert!(state::backup::unfinished(&roots.state.path), "{step}");
                assert_eq!(
                    std::fs::read(list_of(&roots)).unwrap(),
                    first,
                    "{step}: the list of the older form went before the sync"
                );
                let Some(MarkList::By { list, .. }) = held(&roots) else {
                    panic!("{step}: no list in the new mark");
                };
                assert_eq!(list, first, "{step}");
                let (ran, said) = restored(&roots, &archive, true);
                ran.unwrap();
                assert!(said.contains(KEPT), "{step}: {said}");
                every_line_in(&said);
                assert!(!state::backup::unfinished(&roots.state.path), "{step}");
                assert!(!list_of(&roots).exists(), "{step}");
            }
        }
    }
}
