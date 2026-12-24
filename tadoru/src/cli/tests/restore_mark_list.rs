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

/// A process that dies at each cut of the mark loses no list: after the sync of the temporary and
/// before its rename, after the rename and before its sync, after the sync and before the removal of
/// the list of the older form, and after the removal of the mark at the end and before its sync.
/// Each run again says the first list, or, where the mark is gone, runs as a first run, and ends
/// with no mark and no list. Break: write the mark in place, which the cut before the rename
/// shows.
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
    // A first run that dies after the sync of its temporary and before its rename leaves no mark,
    // and the temporary goes at the next start.
    let (dir, roots, archive) = a_node_after_its_backup();
    died_at(dir.path(), &archive, "mark:partial");
    assert!(!state::backup::unfinished(&roots.state.path));
    let partial = roots.state.path.join("restore-unfinished.partial");
    assert!(
        partial.exists(),
        "the temporary of the mark is gone before its rename"
    );
    drop(crate::claim_state(&roots).unwrap());
    assert!(
        !partial.exists(),
        "the start left the temporary of the mark"
    );
    for step in [
        "mark:partial",
        "mark:renamed",
        "mark:written",
        "finished:unlinked",
    ] {
        let (dir, roots, archive) = a_node_after_its_backup();
        cut_at(&roots, &archive, &Cut::Files);
        let first = as_an_older_mark(&roots, &archive);
        let mark = state::backup::unfinished_path(&roots.state.path);
        let older = std::fs::read(&mark).unwrap();
        died_at(dir.path(), &archive, step);
        match step {
            "mark:partial" => {
                // The older mark and its list keep their bytes, and a run again says the list.
                assert_eq!(std::fs::read(&mark).unwrap(), older, "{step}");
                assert_eq!(std::fs::read(list_of(&roots)).unwrap(), first, "{step}");
                let (ran, said) = restored(&roots, &archive, true);
                ran.unwrap();
                assert!(said.contains(KEPT), "{step}: {said}");
                every_line_in(&said);
                assert!(!state::backup::unfinished(&roots.state.path), "{step}");
            }
            "finished:unlinked" => {
                // The run moved the list into its mark, then placed every file, and died after the
                // removal of that mark: no mark and no list stand. The start runs, and a run of the
                // same archive again runs as a first run and ends.
                assert!(!state::backup::unfinished(&roots.state.path), "{step}");
                assert!(!list_of(&roots).exists(), "{step}");
                drop(crate::claim_state(&roots).unwrap());
                restored(&roots, &archive, true).0.unwrap();
                assert!(!state::backup::unfinished(&roots.state.path), "{step}");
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

/// The record `telemetry.place` of the state root of `roots`, made unreadable, so the plan of the
/// query log leaves the tree out, and the bytes that it held.
fn place_broken(roots: &Roots) -> Option<Vec<u8>> {
    let place = roots.state.path.join("telemetry.place");
    let before = std::fs::read(&place).ok();
    std::fs::write(&place, b"not a place").unwrap();
    before
}

/// The record `telemetry.place` of `roots` put back as [`place_broken`] found it.
fn place_back(roots: &Roots, before: Option<Vec<u8>>) {
    let place = roots.state.path.join("telemetry.place");
    match before {
        Some(bytes) => std::fs::write(&place, bytes).unwrap(),
        None => std::fs::remove_file(&place).unwrap(),
    }
}

/// A run that places no tree carries the list that the mark holds on, and `given up` too.
#[test]
fn a_run_with_no_tree_carries_the_list_and_given_up() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let held_then = held(&roots);
    assert!(
        matches!(held_then, Some(MarkList::By { .. })),
        "{held_then:?}"
    );
    let before = place_broken(&roots);
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    assert_eq!(held(&roots), held_then);
    rewritten(&roots, &archive, &MarkList::GivenUp);
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    assert_eq!(held(&roots), Some(MarkList::GivenUp));
    place_back(&roots, before);
}

/// A mark of an older form whose archive carries a tree, with its list lost, stays of the older
/// form at a run that places no tree, so the loss is never taken for no list. Once the record of
/// the place reads again, a run that places the tree refuses with the way out of today: an empty
/// file at the list. Break: take the missing list for none.
#[test]
fn a_lost_list_of_an_older_mark_never_becomes_none() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    // The first run places the tree before its stop.
    cut_at(&roots, &archive, &Cut::Files);
    as_an_older_mark(&roots, &archive);
    std::fs::remove_file(list_of(&roots)).unwrap();
    let before = place_broken(&roots);
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let mark = state::backup::unfinished_path(&roots.state.path);
    assert!(
        std::fs::read_to_string(&mark)
            .unwrap()
            .starts_with(&fingerprint_of(&archive)),
        "the mark left its older form"
    );
    place_back(&roots, before);
    let refused = restored(&roots, &archive, true).0.unwrap_err();
    assert!(refused.contains("write an empty file"), "{refused}");
    assert!(state::backup::unfinished(&roots.state.path));
}

/// The bytes of a list of an older form go into the new mark as they stand, a carriage return in a
/// line too, and each run again says the same list. Break: carry the lines read in place of the
/// bytes.
#[test]
fn a_list_of_an_older_form_moves_byte_for_byte() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let first = as_an_older_mark(&roots, &archive);
    let text = String::from_utf8(first).unwrap();
    let at = text.find("\n- ").unwrap() + 3;
    let with_return = format!("{}\r{}", &text[..at], &text[at..]).into_bytes();
    std::fs::write(list_of(&roots), &with_return).unwrap();
    let said_first = cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let Some(MarkList::By { list, .. }) = held(&roots) else {
        panic!("no list in the mark");
    };
    assert_eq!(list, with_return);
    let said_again = cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let list_of_said = |said: &str| {
        said.lines()
            .skip_while(|line| !line.starts_with(KEPT))
            .skip(1)
            .take_while(|line| !line.starts_with("this archive carries"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(list_of_said(&said_first), list_of_said(&said_again));
    assert!(said_again.contains('\r'), "{said_again}");
}

/// A run again reads the mark once.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_reads_the_mark_once() {
    use state::backup::kept_list::stops_of_the_mark;
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    stops_of_the_mark::recording(true);
    cut_at(&roots, &archive, &Cut::Step("after the mark"));
    let reads = stops_of_the_mark::events()
        .iter()
        .filter(|event| **event == "the mark read")
        .count();
    stops_of_the_mark::recording(false);
    assert_eq!(reads, 1);
}

/// A list beside the mark that cannot go at the end leaves a restore that finished, with a warning
/// that names the list and says it stays, not an error that the mark could not be cleared.
#[test]
fn a_list_that_stays_at_the_end_is_a_warning() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    std::fs::create_dir(list_of(&roots)).unwrap();
    std::fs::write(list_of(&roots).join("inside"), b"a file").unwrap();
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    let path = list_of(&roots).display().to_string();
    assert!(
        said.contains("warning: the restore finished, and the list of the redactions")
            && said.contains("was not removed, or its removal may not be durable")
            && said.contains(&path),
        "{said}"
    );
    assert!(!said.contains("could not be cleared"), "{said}");
}

/// A report that fails at each write that holds `fails_at`.
struct FailsAt(&'static str, String);

impl std::io::Write for FailsAt {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(bytes);
        if text.contains(self.0) {
            return Err(std::io::Error::other("the report broke"));
        }
        self.1.push_str(&text);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Once the mark is gone for good, a report that fails at the warning of the end changes no exit
/// status: the restore finished. Break: pass on the error of the write of the warning.
#[test]
fn a_report_that_fails_at_the_end_changes_no_exit_status() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    std::fs::create_dir(list_of(&roots)).unwrap();
    std::fs::write(list_of(&roots).join("inside"), b"a file").unwrap();
    let mut report = FailsAt("warning: the restore finished", String::new());
    let ran =
        crate::cli::restore::restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report);
    ran.unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// A run again with no tree, under an older mark with no list beside it that reads while its
/// archive carries the tree, finishes with a warning that no saved list is at hand and that an
/// earlier run may have placed the files: where the list is lost after a run placed the tree, where
/// it does not read, and where no list ever stood, as an older run that placed no tree leaves it.
/// Breaks: no warning; no warning for a list that does not read.
#[test]
fn a_run_with_no_tree_over_a_lost_list_warns_at_its_end() {
    for (case, first, list) in [
        ("lost", Cut::Files, None),
        ("not a list", Cut::Files, Some(&b"not a list"[..])),
        ("never made", Cut::Step("after the mark"), None),
    ] {
        let (_dir, roots, archive) = a_node_after_its_backup();
        let before = match first {
            Cut::Files => None,
            _ => Some(place_broken(&roots)),
        };
        cut_at(&roots, &archive, &first);
        match before {
            // A run that placed the tree holds a list, which the older mark carries beside it.
            None => drop(as_an_older_mark(&roots, &archive)),
            // A run that placed no tree holds none, and an older build wrote no list file then.
            Some(_) => {
                let pinned = PinnedRoot::open(&roots.state.path).unwrap();
                let node = state::backup::marked_node_witness(&pinned)
                    .unwrap()
                    .unwrap();
                let manifest = state::backup::manifest_of(&archive).unwrap();
                state::backup::mark_unfinished(&pinned, &archive, &manifest, &[], node).unwrap();
            }
        }
        match list {
            Some(bytes) => std::fs::write(list_of(&roots), bytes).unwrap(),
            None if list_of(&roots).exists() => std::fs::remove_file(list_of(&roots)).unwrap(),
            None => {}
        }
        let before = before.unwrap_or_else(|| place_broken(&roots));
        let (ran, said) = restored(&roots, &archive, true);
        place_back(&roots, before);
        ran.unwrap();
        assert!(!state::backup::unfinished(&roots.state.path), "{case}");
        assert!(!list_of(&roots).exists(), "{case}");
        assert!(
            said.contains(
                "No saved list of the redactions of this node is available, or the one beside \
                 the mark does not read. An earlier run of it may have placed the files of the \
                 query log, and if it did,"
            ),
            "{case}: {said}"
        );
    }
}

/// A run with --yes removes a temporary of the mark under its claim before its checks of room: it is
/// gone already when the archive stages, and the mark and the list of an older form stay. Break:
/// no removal on the way of a restore.
#[cfg(debug_assertions)]
#[test]
fn a_run_removes_the_temporary_of_the_mark_before_its_room_check() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    let first = as_an_older_mark(&roots, &archive);
    let mark = state::backup::unfinished_path(&roots.state.path);
    let older = std::fs::read(&mark).unwrap();
    let partial = roots.state.path.join("restore-unfinished.partial");
    std::fs::write(&partial, b"a cut mark").unwrap();
    let seen = std::rc::Rc::new(std::cell::Cell::new(None));
    let told = std::rc::Rc::clone(&seen);
    let at = partial.clone();
    crate::cli::restore::STAGE_IN_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_: &Path| told.set(Some(at.exists()))));
    });
    cut_at(&roots, &archive, &Cut::Step("after the preflight"));
    crate::cli::restore::STAGE_IN_HOOK.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(seen.get(), Some(false), "the temporary stood at the stage");
    assert_eq!(std::fs::read(&mark).unwrap(), older);
    assert_eq!(std::fs::read(list_of(&roots)).unwrap(), first);
}
