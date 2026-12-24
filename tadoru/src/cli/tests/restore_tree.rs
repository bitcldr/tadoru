//! The tree of the query log, `telemetry/`, in `tadoru backup` and `tadoru restore`: the lines of a
//! backup as each event happens, while it still waits.

use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::cli::archive::{backup, backup_reporting};

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(30);

/// What a report sends, chunk by chunk, so a test reads it while the command runs.
struct Told(mpsc::Sender<Vec<u8>>);

impl std::io::Write for Told {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.send(bytes.to_vec());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A folder at `path` with the mode `mode`, whatever the umask.
fn folder(path: &Path, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    path.to_path_buf()
}

/// The query log of `roots` with a tree of a month file and a segment, and its `rollups.lock`,
/// which the answer names.
pub(super) fn a_tree(roots: &Roots) -> PathBuf {
    // The file of the query log of an older build, as an upgrade leaves it: plain bytes, since no
    // build opens it.
    std::fs::write(
        roots.state.path.join(query_log::FILE),
        b"the query log of an older build",
    )
    .unwrap();
    let tree = folder(&roots.state.path.join(query_log::backup::TREE), 0o700);
    folder(&tree.join("rollups"), 0o700);
    folder(&tree.join("log/2026/12/11"), 0o700);
    std::fs::write(tree.join("rollups/2026-12.rollup"), b"a month").unwrap();
    std::fs::write(tree.join("log/2026/12/11/001.seg"), b"a segment").unwrap();
    query_log::backup::make_lock(&tree).unwrap();
    tree.join(query_log::backup::ROLLUPS_LOCK)
}

/// While a writer of the query log holds `rollups.lock`, the report of the backup already holds
/// the stale folder that it kept with its test, the line of its staging folder with the path, and
/// the wait for the month files. The staging folder stands while the backup waits, and goes at
/// its end. Breaks: no try of the lock before the hold of the cut, so no wait line comes; or the
/// lines of the staging after the success alone, so none comes while the backup waits.
#[test]
fn a_backup_says_its_staging_and_its_wait_while_it_waits() {
    let (dir, roots) = adopted();
    let lock = a_tree(&roots);
    let kept = folder(&dir.path().join(".tadoru-backup-kept"), 0o700);
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    rustix::fs::flock(&writer, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let (sent, chunks) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let backup = {
        let (roots, archive) = (roots.clone(), archive.clone());
        std::thread::spawn(move || {
            let backed =
                backup_reporting(&roots, Some(archive), true, None, "0.1.0", &mut Told(sent));
            finished.send(backed).unwrap();
        })
    };
    let wait = format!(
        "the query log writes its month files and holds {}. The backup waits for it to finish",
        lock.display()
    );
    let mut said = String::new();
    while !said.contains(&wait) {
        let chunk = chunks
            .recv_timeout(AT_MOST)
            .unwrap_or_else(|_| panic!("the report says no wait: {said}"));
        said.push_str(&String::from_utf8(chunk).unwrap());
    }
    let staged = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("the backup stages in ")?
                .strip_suffix(", which it removes when it ends")
        })
        .unwrap_or_else(|| panic!("no line of the staging before the wait: {said}"))
        .to_owned();
    assert!(
        Path::new(&staged).is_dir(),
        "the staging folder is not there while the backup waits"
    );
    assert!(
        said.contains(&format!("kept {}: it holds no claim", kept.display())),
        "{said}"
    );
    assert!(said.find("kept ").unwrap() < said.find("the backup stages in").unwrap());
    assert!(!archive.exists(), "the backup waits for the writer");
    drop(writer);
    result
        .recv_timeout(AT_MOST)
        .expect("the backup ends")
        .unwrap();
    backup.join().unwrap();
    said.extend(
        chunks
            .try_iter()
            .map(|chunk| String::from_utf8(chunk).unwrap()),
    );
    assert!(said.contains("wrote "), "{said}");
    assert!(
        said.contains("the archive carries 2 files of the tree of the query log"),
        "{said}"
    );
    assert_eq!(said.matches(&wait).count(), 1, "{said}");
    assert!(!Path::new(&staged).exists(), "the staging folder stayed");
    assert!(kept.exists());
}

/// A folder of the archive that the group can write is no place to stage: the report says why, with
/// the part that failed, that the backup stages in `TMPDIR`, and where it writes the partial
/// archive. Only the archive stays in the folder.
#[test]
fn a_backup_says_why_it_stages_in_tmpdir() {
    let (dir, roots) = adopted();
    a_tree(&roots);
    let shared = folder(&dir.path().join("shared"), 0o770);
    let mut report = Vec::new();
    backup_reporting(
        &roots,
        Some(shared.join("archive.tar.gz")),
        true,
        None,
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let said = String::from_utf8(report).unwrap();
    let fell_back = format!(
        "the backup does not stage beside the archive, because {} is not safe: group or other can \
         write it",
        shared.display()
    );
    assert!(said.contains(&fell_back), "{said}");
    assert!(said.contains(". It stages in TMPDIR"), "{said}");
    assert!(
        said.contains(&format!(
            "the backup writes the archive as {}/.tadoru-archive-",
            shared.display()
        )),
        "{said}"
    );
    let names: Vec<_> = std::fs::read_dir(&shared)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["archive.tar.gz"]);
}

/// The part of the query log of `roots`, in its state file, with the records `records` of
/// redactions added: each its time, its column and who asked, as the first request of a job of
/// its own, whose id is one past the highest id in the part.
fn recorded(roots: &Roots, records: &[(i64, &str, &str)]) {
    let connection = rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE)).unwrap();
    for (at, column, who) in records {
        connection
            .execute(
                "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who) \
                 VALUES ((SELECT coalesce(max(job), 0) + 1 FROM query_log_redactions), 0, ?1, ?2, \
                 3, ?3)",
                rusqlite::params![at, column, who],
            )
            .unwrap();
    }
}

/// The job file of the tree of `roots`, with `count` requests, each for `client` but the 25th,
/// which purges `name`.
fn pending(roots: &Roots, count: u32) {
    pending_in(&roots.state.path.join(query_log::backup::TREE), count);
}

/// The job file of [`pending`] in the tree `tree`.
fn pending_in(tree: &Path, count: u32) {
    let request = |number: u32| query_log::backup::PendingRequest {
        who: format!("asker-{number}"),
        at: 1_765_000_000_000 + i64::from(number),
        number,
        column: match number {
            25 => query_log::Column::Name,
            _ => query_log::Column::Client,
        },
        purge: number == 25,
    };
    let job = query_log::backup::PendingJob {
        id: 7,
        requests: (1..=count).map(request).collect(),
        next: None,
    };
    query_log::testing::write_job(tree, &job, 1_765_000_000_000);
}

/// A node with a tree, its archive with the part of the query log holding one record of `a`, and
/// after the backup 30 more records here, every one for `client` but the 25th, for `name`, with the
/// record of `a` again, and a job of 30 requests.
pub(super) fn a_node_after_its_backup() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    a_tree(&roots);
    recorded(&roots, &[(1_000, "client", "a")]);
    let archive = dir.path().join("archive.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    let mut records = vec![(1_000, "client", "a")];
    for n in 1..=30 {
        records.push((
            2_000 + n,
            match n {
                25 => "name",
                _ => "client",
            },
            "b",
        ));
    }
    recorded(&roots, &records);
    pending(&roots, 30);
    (dir, roots, archive)
}

/// The files of the tree here, by their paths, with their bytes.
fn tree_here(roots: &Roots) -> Vec<(PathBuf, Vec<u8>)> {
    let tree = roots.state.path.join(query_log::backup::TREE);
    let mut found = Vec::new();
    let mut waiting = vec![tree.clone()];
    while let Some(next) = waiting.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                waiting.push(path);
            } else if !path.ends_with(state::STATE_FILE) {
                found.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// A report that fails at its first write that holds `fails_at`, or at its first flush after it.
struct Fails {
    said: String,
    fails_at: &'static str,
    at_flush: bool,
}

impl std::io::Write for Fails {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.said.push_str(&String::from_utf8_lossy(bytes));
        match !self.at_flush && self.said.contains(self.fails_at) {
            true => Err(std::io::Error::other("the report broke")),
            false => Ok(bytes.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.at_flush && self.said.contains(self.fails_at) {
            true => Err(std::io::Error::other("the report broke at its flush")),
            false => Ok(()),
        }
    }
}

/// Run `tadoru restore` of `archive`, with `--yes` where `yes`, and give what it said.
pub(super) fn restored(roots: &Roots, archive: &Path, yes: bool) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let ran =
        crate::cli::restore::restore_reporting(roots, archive, None, yes, "0.1.0", &mut report);
    (ran, String::from_utf8(report).unwrap())
}

/// The lines of the records and the requests of [`a_node_after_its_backup`] in `said`, each once.
pub(super) fn every_line_in(said: &str) {
    assert!(
        said.contains("the archive carries the tree of the query log"),
        "{said}"
    );
    assert_eq!(
        said.matches(", asked by b, purge not recorded").count(),
        30,
        "{said}"
    );
    assert!(
        said.contains(" name, 3 rows, asked by b, purge not recorded"),
        "{said}"
    );
    assert_eq!(
        said.matches(", asked by a, purge not recorded").count(),
        2,
        "{said}"
    );
    assert_eq!(
        said.matches(", an equal record is in the archive").count(),
        1,
        "{said}"
    );
    assert_eq!(
        said.matches("purge no, asked by asker-").count(),
        29,
        "{said}"
    );
    assert!(
        said.contains(" name, purge yes, asked by asker-25"),
        "{said}"
    );
    assert!(
        said.contains("This node has a pending redaction job"),
        "{said}"
    );
    assert!(
        said.contains("Run these redactions again after the restore."),
        "{said}"
    );
}

/// `tadoru restore` of an archive with a tree: the preview gives the line of the tree with its
/// counts and the whole list of the redactions of this node, with no clock and no cap, each record
/// that an equal one of the archive matches marked once, and changes nothing. The run with --yes
/// says the whole list again before its mark, and puts the tree of the archive in place. The
/// files of the tree that it replaces are one line with their count in the report, not a line
/// each in the list of the files. Breaks: a line for each file of the tree, so the count line is
/// gone; the list in the preview only; a cap of 20 lines.
#[test]
fn a_restore_of_a_tree_lists_the_redactions_before_it_replaces_them() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    let before = tree_here(&roots);
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    every_line_in(&said);
    let tree = roots.state.path.join(query_log::backup::TREE);
    assert!(
        said.contains(&format!(
            "this replaces 2 files of the tree of the query log in {}",
            tree.display()
        )),
        "{said}"
    );
    assert_eq!(tree_here(&roots), before);
    assert!(!state::backup::kept_list::path(&roots.state.path).exists());
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap();
    every_line_in(&said);
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!state::backup::kept_list::path(&roots.state.path).exists());
    let job = roots
        .state
        .path
        .join(query_log::backup::TREE)
        .join(crate::cli::restore_query_log::JOB_FILE);
    assert!(!job.exists(), "the job of this node stayed");
}

/// A run with --yes whose report fails in the list of the redactions, or at the flush after it,
/// stops before its mark: no mark stands, no kept list stays, and no file of the tree here
/// changed. Break: the mark before the report of the list.
#[test]
fn a_report_that_fails_in_the_list_stops_the_restore_before_its_mark() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    let before = tree_here(&roots);
    for at_flush in [false, true] {
        let mut report = Fails {
            said: String::new(),
            fails_at: "Run these redactions again",
            at_flush,
        };
        let refused = crate::cli::restore::restore_reporting(
            &roots,
            &archive,
            None,
            true,
            "0.1.0",
            &mut report,
        )
        .unwrap_err();
        assert!(refused.contains("the report failed"), "{refused}");
        assert!(!state::backup::unfinished(&roots.state.path), "{at_flush}");
        assert!(!state::backup::kept_list::path(&roots.state.path).exists());
        assert_eq!(tree_here(&roots), before, "{at_flush}");
    }
}

/// A stale staging folder of a restore in the state root: a preview names it and keeps it, a run
/// with --yes removes it before it stages, and so does the start of the server, under its claim.
/// Breaks: a preview that removes it; no removal at the start.
#[test]
fn a_stale_staging_of_a_restore_goes_at_a_run_and_at_a_start() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    let stale = roots.state.path.join(".restore-stage-0000000000000001");
    let made = || {
        std::fs::create_dir_all(stale.join("state")).unwrap();
        std::fs::write(stale.join("state/x"), b"left").unwrap();
    };
    made();
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(
        said.contains(&format!(
            "with --yes, the restore removes {}",
            stale.display()
        )),
        "{said}"
    );
    assert!(stale.exists());
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap();
    assert!(
        said.contains(&format!("removed {}", stale.display())),
        "{said}"
    );
    assert!(!stale.exists());
    made();
    drop(crate::claim_state(&roots).unwrap());
    assert!(!stale.exists(), "the start left the stale staging");
}

/// Stop a run with --yes of `archive` at a cut: a stop of the files at the first segment of the
/// tree, a step of the restore, or a step of the kept list.
/// The kept list of the state root of `roots`.
#[cfg(debug_assertions)]
pub(super) fn list_of(roots: &Roots) -> PathBuf {
    state::backup::kept_list::path(&roots.state.path)
}

#[cfg(debug_assertions)]
pub(super) enum Cut {
    Files,
    Step(&'static str),
    List(&'static str),
    /// The publication, after it placed its marker and before its first move.
    Publication,
}

#[cfg(debug_assertions)]
pub(super) fn cut_at(roots: &Roots, archive: &Path, cut: &Cut) -> String {
    let segment = PathBuf::from("telemetry/log/2026/12/11/001.seg");
    match cut {
        Cut::Files => {
            state::backup::stops::stop_at(Some((segment, state::backup::stops::Side::After)))
        }
        Cut::Step(step) => crate::cli::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step))),
        Cut::List(step) => state::backup::kept_list::stops::stop_at(Some(step)),
        Cut::Publication => state::publish::stop_after_the_marker(),
    }
    let (ran, said) = restored(roots, archive, true);
    state::backup::stops::stop_at(None);
    crate::cli::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    state::backup::kept_list::stops::stop_at(None);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("a test stopped the restore")
            || refused.contains("the test stops the publication here"),
        "{refused}"
    );
    said
}

/// Whether the mark in the state root of `roots` is of the form that holds its list, with a list
/// that a run read, and no kept list of an older form stands beside it.
#[cfg(debug_assertions)]
pub(super) fn holds_its_list(roots: &Roots) -> bool {
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let held = state::backup::Mark::read(&pinned).unwrap();
    !list_of(roots).exists()
        && matches!(
            held.as_ref().and_then(state::backup::Mark::list),
            Some(state::backup::MarkList::By { .. })
        )
}

/// The mark of `archive` in the state root of `roots`, written again in the form of the build
/// before the mark held its list, with that list beside it in the file of that form: the node that
/// such a build stopped.
#[cfg(debug_assertions)]
pub(super) fn as_an_older_mark(roots: &Roots, archive: &Path) -> Vec<u8> {
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let held = state::backup::Mark::read(&pinned).unwrap().unwrap();
    let Some(state::backup::MarkList::By { list, .. }) = held.list().cloned() else {
        panic!("the mark holds no list: {held:?}");
    };
    let node = state::backup::marked_node_witness(&pinned)
        .unwrap()
        .unwrap();
    let manifest = state::backup::manifest_of(archive).unwrap();
    state::backup::mark_unfinished(&pinned, archive, &manifest, &[], node).unwrap();
    std::fs::write(list_of(roots), &list).unwrap();
    list
}

/// A run again after each cut of a run with --yes. Past the mark, after the files of the tree, with
/// the marker of the publication that stands, and after the publication, the run again prints the
/// list that the mark holds, not the target, which is then the part of the archive. Before the
/// mark, it reads the target again. After the removal of the mark, a list of an older form left
/// beside it goes at the next start, and at a run with --yes. Each run
/// again ends with no mark and no list. Breaks: read the target again past the mark; no list in
/// the mark where the marker of the publication stands.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_after_each_cut_says_the_same_list() {
    use state::backup::kept_list::stops;
    let kept = "a restore of this archive started here, and its list of the redactions of this \
                node, kept in";
    for (cut, again_keeps) in [
        (Cut::Files, true),
        (Cut::Publication, true),
        (Cut::Step("after the publication"), true),
        (Cut::Step("after the preflight"), false),
        (Cut::List(stops::MARK_GONE), false),
        (Cut::List(stops::LIST_GONE), false),
    ] {
        let (_dir, roots, archive) = a_node_after_its_backup();
        if let Cut::List(stops::MARK_GONE) = cut {
            // A cut between the removal of the mark and that of the lists beside it, with a list
            // of an older form left there.
            cut_at(&roots, &archive, &cut);
            let list = list_of(&roots);
            assert!(!state::backup::unfinished(&roots.state.path));
            std::fs::write(&list, b"tadoru-kept-redactions-1\nleft\n").unwrap();
            drop(crate::claim_state(&roots).unwrap());
            assert!(!list.exists(), "the start left a list with no mark");
            // The same cut, then a run with --yes in place of the start.
            let (_dir, roots, archive) = a_node_after_its_backup();
            cut_at(&roots, &archive, &cut);
            std::fs::write(list_of(&roots), b"tadoru-kept-redactions-1\nleft\n").unwrap();
            let (ran, said) = restored(&roots, &archive, true);
            ran.unwrap();
            assert!(!said.contains(kept), "{said}");
            assert!(!state::backup::unfinished(&roots.state.path));
            assert!(
                !list_of(&roots).exists(),
                "the run left a list with no mark"
            );
            continue;
        }
        cut_at(&roots, &archive, &cut);
        if let Cut::Publication = cut {
            let pending = state::publish::pending_report(&roots.state.path).unwrap();
            assert!(pending.is_some(), "the marker of the publication went");
        }
        assert_eq!(holds_its_list(&roots), again_keeps);
        let (ran, said) = restored(&roots, &archive, true);
        ran.unwrap();
        assert_eq!(said.contains(kept), again_keeps, "{said}");
        if !matches!(cut, Cut::List(stops::LIST_GONE)) {
            every_line_in(&said);
        }
        assert!(!state::backup::unfinished(&roots.state.path));
        assert!(!list_of(&roots).exists());
    }
}

/// Where the mark of this archive is of the older form and its kept list beside it is missing, or
/// does not read, a run again refuses before any change and names the list, and a preview says
/// what --yes refuses. Only a file of no bytes, which a person writes, is the way out: the run then
/// warns that values of unknown redactions can come back, and ends. A run again that meets a
/// refusal of its own keeps the mark, which it writes again in the form that holds the list, and
/// the next one prints the first list. Breaks: take a missing list as an empty one; take a list
/// that does not read for the way out.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_with_no_list_that_reads_refuses_until_a_person_empties_it() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    let first = as_an_older_mark(&roots, &archive);
    let list = list_of(&roots);
    // A refusal of the run again past its mark: the mark holds the list now, and the file of the
    // older form is gone.
    crate::cli::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the mark")));
    let (ran, _) = restored(&roots, &archive, true);
    crate::cli::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(ran.is_err());
    assert!(state::backup::unfinished(&roots.state.path));
    assert!(holds_its_list(&roots));
    // The mark of the older form again, with the same list.
    assert_eq!(as_an_older_mark(&roots, &archive), first);
    let before = tree_here(&roots);
    for planted in [None, Some(&b"no list"[..])] {
        match planted {
            None => std::fs::remove_file(&list).unwrap(),
            Some(bytes) => std::fs::write(&list, bytes).unwrap(),
        }
        let (ran, said) = restored(&roots, &archive, false);
        ran.unwrap();
        assert!(
            said.contains("with --yes, a restore of this archive started here"),
            "{said}"
        );
        let refused = restored(&roots, &archive, true).0.unwrap_err();
        assert!(
            refused.contains(&list.display().to_string())
                && refused.contains("write an empty file"),
            "{refused}"
        );
        assert!(state::backup::unfinished(&roots.state.path));
        assert_eq!(tree_here(&roots), before);
    }
    std::fs::write(&list, b"").unwrap();
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap();
    assert!(
        said.contains("So values of unknown redactions can come back"),
        "{said}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!list.exists());
}

/// The words of the node that wrote an archive: this node by the name of this host, another node
/// by its name, and an archive of no node. The name of this host is the one that a manifest holds,
/// which a host with no name or with white space in it does not write. Break: say this node for
/// another node.
#[test]
fn the_list_names_the_node_that_wrote_the_archive() {
    use crate::cli::restore_query_log::written_by;
    if let Some(here) = state::backup::staging::claimed_host() {
        assert_eq!(written_by(Some(&here)), "this node");
    }
    assert_eq!(written_by(Some("another-node")), "another-node");
    assert_eq!(written_by(None), "the node that wrote this archive");
}

/// A node whose newest segment ends in half of a frame, as a backup catches a frame while it is
/// written: the preview says that the restored server cuts that torn tail at its start. The record
/// written after the backup is in the list with no mark. Break: list nothing where the archive
/// holds no equal record.
#[test]
fn the_preview_names_a_torn_tail_of_the_newest_segment() {
    let (dir, roots) = adopted();
    a_tree(&roots);
    let tree = roots.state.path.join(query_log::backup::TREE);
    std::fs::remove_dir_all(tree.join("log")).unwrap();
    let file = query_log::testing::write_starts(&roots.state.path, 1_765_400_000_000);
    let length = std::fs::metadata(&file).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(length - 3)
        .unwrap();
    let archive = dir.path().join("archive.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    recorded(&roots, &[(5_000, "name", "c")]);
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(
        said.contains(" name, 3 rows, asked by c, purge not recorded\n"),
        "{said}"
    );
    assert!(!said.contains("No record carries the mark"), "{said}");
    assert!(
        said.contains("1 segment, 1 month file and 0 job files"),
        "{said}"
    );
    assert!(
        said.contains("the archive carries the part of the query log"),
        "{said}"
    );
    assert!(
        said.contains("the newest segment of the archive ends in a torn tail"),
        "{said}"
    );
}

/// A preview onto the empty state root of a new machine: no tree and no part stand, so the list
/// says that no redaction of this node comes back, and warns of no read that failed. Break: the
/// warning of a part that does not read.
#[test]
fn a_preview_onto_an_empty_state_root_has_no_redaction_to_bring_back() {
    let (_dir, _roots, archive) = a_node_after_its_backup();
    let other = tempfile::tempdir().unwrap();
    let new = super::restore_witness::empty_roots(other.path());
    let (ran, said) = restored(&new, &archive, false);
    ran.unwrap();
    assert!(
        said.contains("This node holds no query log, so no redaction of it comes back."),
        "{said}"
    );
    assert!(!said.contains("cannot be read"), "{said}");
    assert!(!new.state.path.join(query_log::backup::TREE).exists());
}

/// A target in memory mode, whose job file is in the tree of its runtime root, and whose tree in
/// the state root holds nothing: the preview lists
/// the requests of that job, and says that the restored server does not run it. Break: read the
/// job file of the target in the state root only.
#[test]
fn the_list_names_the_job_of_a_target_in_memory_mode() {
    use std::os::unix::fs::MetadataExt as _;
    let (_dir, roots, archive) = a_node_after_its_backup();
    let tree = roots.state.path.join(query_log::backup::TREE);
    for gone in ["log", "rollups"] {
        std::fs::remove_dir_all(tree.join(gone)).unwrap();
    }
    std::fs::remove_file(tree.join(crate::cli::restore_query_log::JOB_FILE)).unwrap();
    // The store of the log before the tree, which a log in memory does not leave.
    for side in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(roots.state.path.join(format!("{}{side}", query_log::FILE)));
    }
    let id = query_log::StoreId::from_bytes([0x42; 16]);
    let memory = folder(&roots.runtime.path.join(id.directory_name()), 0o700);
    let identity = |path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        (metadata.dev(), metadata.ino())
    };
    let recorded = query_log::place_file::Recorded {
        place: query_log::Place::new(query_log::Root::Runtime, id),
        identity: identity(&memory),
        boot: None,
        runtime_root: None,
        state_root: Some(identity(&roots.state.path)),
        cleanup: None,
    };
    query_log::place_file::write(&roots.state.path, &recorded).unwrap();
    pending_in(&memory, 30);
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(
        said.contains(
            "This node has a pending redaction job, which the restored server does not run"
        ),
        "{said}"
    );
    assert_eq!(
        said.matches("purge no, asked by asker-").count(),
        29,
        "{said}"
    );
    assert!(
        said.contains(" name, purge yes, asked by asker-25"),
        "{said}"
    );
}

/// A run with --yes where the state root has room for the files of the restore, but not once the
/// new state file is built there, at `state.sqlite.restore`: the check after the build refuses
/// before the mark, says that nothing was replaced, and leaves no mark, no kept list and the tree
/// here as it was. Break: the check before the build.
#[cfg(debug_assertions)]
#[test]
fn a_restore_with_no_room_after_its_build_refuses_before_its_mark() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    let before = tree_here(&roots);
    let state_file = std::fs::read(roots.state.path.join(state::STATE_FILE)).unwrap();
    // The new state file of the build waits at its name for the publication.
    let built = |root: &Path| {
        root.join(state::publish::RESTORE_FILE)
            .exists()
            .then_some(0)
    };
    state::backup::staging::free_room::set(Some(Box::new(built)));
    let (ran, said) = restored(&roots, &archive, true);
    state::backup::staging::free_room::set(None);
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("this restore is refused: ")
            && refused.contains("has 0 bytes free, and the restore, with the files that it puts")
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    every_line_in(&said);
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!list_of(&roots).exists());
    assert_eq!(tree_here(&roots), before);
    assert_eq!(
        std::fs::read(roots.state.path.join(state::STATE_FILE)).unwrap(),
        state_file
    );
}

/// A preview onto a state root with too little room for the files of the restore: it says what
/// --yes would refuse, with the free room, and ends with no error, no mark, no kept list and the
/// tree here as it was. Break: no check of the room in the preview.
#[cfg(debug_assertions)]
#[test]
fn a_preview_says_that_the_room_before_the_mark_would_refuse() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    let before = tree_here(&roots);
    state::backup::staging::free_room::set(Some(Box::new(|_| Some(0))));
    let (ran, said) = restored(&roots, &archive, false);
    state::backup::staging::free_room::set(None);
    ran.unwrap();
    assert!(!said.contains("Run it again with --yes"), "{said}");
    assert!(
        said.contains("with --yes, this restore is refused: ")
            && said.contains(
                "has 0 bytes free, and the restore, with the files that it puts in place, needs"
            ),
        "{said}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!list_of(&roots).exists());
    assert_eq!(tree_here(&roots), before);
}

/// The part of the query log in the state file of `roots`, read by hand: its reserved end and the
/// job, the request and who asked of each record. None where the file holds no part.
#[cfg(debug_assertions)]
fn part_here(roots: &Roots) -> Option<state::testing::QueryLogRows> {
    state::testing::query_log_read(&roots.state.path.join(state::STATE_FILE)).unwrap()
}

/// The bytes of the state file of `roots` and of its `-wal`, where one stands.
#[cfg(debug_assertions)]
fn state_file_bytes(roots: &Roots) -> Vec<Option<Vec<u8>>> {
    ["", "-wal"]
        .iter()
        .map(|side| {
            std::fs::read(
                roots
                    .state
                    .path
                    .join(format!("{}{side}", state::STATE_FILE)),
            )
            .ok()
        })
        .collect()
}

/// A node whose part of the query log holds the reserved end `1 << 20` and one record of `a`, with
/// a tree where `tree`, and its archive, with the query log where `telemetry`. After the backup,
/// the part here holds the reserved end `1 << 22` and a record of `b` too.
#[cfg(debug_assertions)]
fn a_node_with_its_part(tree: bool, telemetry: bool) -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    if tree {
        a_tree(&roots);
    }
    state::testing::query_log_logged(&roots.state.path, 1 << 20, &[(1, 0, "a")]).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    backup(&roots, Some(archive.clone()), telemetry, None, "0.1.0").unwrap();
    state::testing::query_log_logged(&roots.state.path, 1 << 22, &[(2, 0, "b")]).unwrap();
    (dir, roots, archive)
}

/// The part of [`a_node_with_its_part`] as the archive holds it, and as the node holds it after
/// the backup.
#[cfg(debug_assertions)]
fn of_the_archive() -> Option<state::testing::QueryLogRows> {
    Some((Some(1 << 20), vec![(1, 0, String::from("a"))]))
}

#[cfg(debug_assertions)]
fn of_the_node() -> Option<state::testing::QueryLogRows> {
    Some((
        Some(1 << 22),
        vec![(1, 0, String::from("a")), (2, 0, String::from("b"))],
    ))
}

/// 21 and 21c: a restore that places the tree of the archive takes the part of the archive, its
/// reserved end and its records, in the run with --yes and in the build of the dry run. The part of
/// the node does not read, so a build that copied it would refuse, and the dry run changes no
/// byte of the state file. Breaks: the source `Node`; wire the source into the run alone.
#[cfg(debug_assertions)]
#[test]
fn a_restore_of_the_tree_takes_the_part_of_the_archive() {
    let (_dir, roots, archive) = a_node_with_its_part(true, true);
    state::testing::query_log_page_damaged(&roots.state.path).unwrap();
    let before = state_file_bytes(&roots);
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(!said.contains("this restore is refused"), "{said}");
    assert!(
        said.contains("the archive carries the part of the query log"),
        "{said}"
    );
    assert_eq!(state_file_bytes(&roots), before);
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert_eq!(part_here(&roots), of_the_archive());
}

/// 21b and 21c: an archive with a tree and no part, as a backup of a part that did not read writes
/// it: the part comes back empty, the report says why, and the dry run builds it so too. Breaks:
/// the source `Node`, which refuses on the part of the node; wire the source into the run alone.
#[cfg(debug_assertions)]
#[test]
fn a_restore_of_a_tree_with_no_part_makes_it_empty_with_the_line() {
    let (dir, roots) = adopted();
    a_tree(&roots);
    state::testing::query_log_logged(&roots.state.path, 1 << 20, &[(1, 0, "a")]).unwrap();
    state::testing::query_log_page_damaged(&roots.state.path).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    assert_eq!(staged.query_log_part(), None);
    drop(staged);
    let empty = "the archive carries no part of the query log, so it comes back empty";
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(said.contains(empty), "{said}");
    assert!(!said.contains("this restore is refused"), "{said}");
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(said.contains(empty), "{said}");
    assert_eq!(part_here(&roots), Some((None, Vec::new())));
}

/// 22: a restore of an archive with no query log keeps the part of the node, with what it wrote
/// after the backup. Break: take the part empty, as for an archive with a tree and no part.
#[cfg(debug_assertions)]
#[test]
fn a_restore_that_leaves_the_query_log_keeps_the_part_of_the_node() {
    let (_dir, roots, archive) = a_node_with_its_part(false, false);
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert_eq!(part_here(&roots), of_the_node());
}

/// 22b: a backup beside the store of the query log of before and no tree carries neither, and
/// places no tree, so the restore keeps the part of the node. Break: key the source on the plan of
/// the place of the log.
#[cfg(debug_assertions)]
#[test]
fn an_archive_with_the_store_of_today_alone_keeps_the_part_of_the_node() {
    let (dir, roots) = adopted();
    std::fs::write(
        roots.state.path.join(query_log::FILE),
        b"the query log of an older build",
    )
    .unwrap();
    state::testing::query_log_logged(&roots.state.path, 1 << 20, &[(1, 0, "a")]).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    assert!(
        !staged
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new(query_log::FILE))
    );
    assert!(!staged.places_tree());
    drop(staged);
    state::testing::query_log_logged(&roots.state.path, 1 << 22, &[(2, 0, "b")]).unwrap();
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert_eq!(part_here(&roots), of_the_node());
}

/// 22c: a restore with no tree onto a node of four parts, stopped before its first start of this
/// build: the dry run says no refusal, and the run with --yes publishes a file with the part at
/// its steps, empty. Break: a check of the rows with no gate on the version, which refuses.
#[cfg(debug_assertions)]
#[test]
fn a_restore_with_no_tree_onto_a_node_of_four_parts_ends_with_the_part() {
    let (_dir, roots, archive) = a_node_with_its_part(false, false);
    state::testing::query_log_dropped(&roots.state.path).unwrap();
    assert_eq!(part_here(&roots), None);
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(!said.contains("this restore is refused"), "{said}");
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert_eq!(part_here(&roots), Some((None, Vec::new())));
}

/// 23: a restore with no tree keeps the part of the node, so a part of the node that does not read
/// refuses the run and the dry run before the mark, with the words of a part that does not read,
/// and no byte of the state file changes. The accounts and the ledger of the file copy, so the
/// words say to start the server once, which salvages it, and the advice ends: after that start,
/// the same archive restores, with the part of the node empty. Breaks: make the part empty in its
/// place; advise a move of the file by hand.
#[cfg(debug_assertions)]
#[test]
fn a_kept_part_of_the_node_that_does_not_read_refuses_before_the_mark() {
    let (_dir, roots, archive) = a_node_with_its_part(false, false);
    state::testing::query_log_page_damaged(&roots.state.path).unwrap();
    let before = state_file_bytes(&roots);
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(
        said.contains("with --yes, this restore is refused")
            && said.contains("the part query_log does not read"),
        "{said}"
    );
    let refused = restored(&roots, &archive, true).0.unwrap_err();
    assert!(
        refused.contains("the part query_log does not read")
            && refused.contains(
                "Start the server once, which salvages the file and makes the part again, then \
                 run the same archive again"
            )
            && refused.contains("Nothing was replaced"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(state_file_bytes(&roots), before);

    drop(state::state_file::open_at_start(&roots.state.path, &mut |_| {}).unwrap());
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert_eq!(part_here(&roots), Some((None, Vec::new())));
}

/// 23d: a damaged schema on page 1 of the node file, which no start salvages: a restore that
/// places the tree of the archive takes the part of the query log from the archive, or makes it
/// empty where the archive carries the tree and no part, so it makes a new state file and the old
/// one goes aside, in place of the refusal of a restore with no tree
/// (`a_damaged_shared_page_refuses_a_restore_that_keeps_the_part_of_the_query_log`). Break: the
/// source `Node` for a restore that places the tree.
#[cfg(debug_assertions)]
#[test]
fn a_damaged_shared_page_gets_a_new_file_from_a_restore_of_the_tree() {
    for with_part in [true, false] {
        let (dir, roots) = adopted();
        a_tree(&roots);
        state::testing::query_log_logged(&roots.state.path, 1 << 20, &[(1, 0, "a")]).unwrap();
        if !with_part {
            state::testing::query_log_dropped(&roots.state.path).unwrap();
        }
        let archive = dir.path().join("archive.tar.gz");
        backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
        let file = roots.state.path.join(state::STATE_FILE);
        let mut bytes = std::fs::read(&file).unwrap();
        for byte in &mut bytes[100..4096] {
            *byte = 0x5a;
        }
        std::fs::write(&file, &bytes).unwrap();
        let (ran, said) = restored(&roots, &archive, false);
        ran.unwrap();
        assert!(
            !said.contains("this restore is refused"),
            "{with_part}: {said}"
        );
        let (ran, said) = restored(&roots, &archive, true);
        ran.unwrap_or_else(|error| panic!("{with_part}: {error}\n{said}"));
        assert!(
            roots.state.path.join("state.sqlite.replaced").exists(),
            "{with_part}"
        );
        let expected = match with_part {
            true => of_the_archive(),
            false => Some((None, Vec::new())),
        };
        assert_eq!(part_here(&roots), expected, "{with_part}");
    }
}

/// 25: a run again after a cut of a run with --yes, in the files of the tree under the mark or
/// with the marker of the publication standing, takes the part of the archive again: the source
/// comes from the staging, not from the file that stands. Break: the source from the file that
/// stands.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_after_a_crash_takes_the_part_of_the_archive_again() {
    for cut in [Cut::Files, Cut::Publication] {
        let (_dir, roots, archive) = a_node_with_its_part(true, true);
        cut_at(&roots, &archive, &cut);
        let (ran, said) = restored(&roots, &archive, true);
        ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
        assert_eq!(part_here(&roots), of_the_archive());
        assert!(!state::backup::unfinished(&roots.state.path));
    }
}

/// 26b: a node with a state file and no tree is no new machine: the list names the records of its
/// part, not that it holds no query log, and where its part does not read, the list says that
/// values of unknown redactions can come back. Break: the test of a new machine on the tree alone,
/// which says that no redaction comes back from a part that does not read.
#[cfg(debug_assertions)]
#[test]
fn a_node_with_a_state_file_and_no_tree_is_not_a_new_machine() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    std::fs::remove_dir_all(roots.state.path.join(query_log::backup::TREE)).unwrap();
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(!said.contains("This node holds no query log"), "{said}");
    assert_eq!(
        said.matches(", asked by b, purge not recorded").count(),
        30,
        "{said}"
    );
    state::testing::query_log_page_damaged(&roots.state.path).unwrap();
    let (ran, said) = restored(&roots, &archive, false);
    ran.unwrap();
    assert!(!said.contains("This node holds no query log"), "{said}");
    assert!(
        said.contains("The redactions of this node cannot be read")
            && said.contains("values of unknown redactions can come back"),
        "{said}"
    );
}
