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
fn a_tree(roots: &Roots) -> PathBuf {
    drop(
        query_log::TelemetryStore::open(&roots.state.path, query_log::Retention::default())
            .unwrap(),
    );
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

/// The part of the query log of `roots`, `telemetry/state.sqlite`, with the records `records` of
/// redactions added: each its time, its column and who asked, as the first request of a job of
/// its own, whose id is one past the highest id in the part.
fn recorded(roots: &Roots, records: &[(i64, &str, &str)]) {
    let part = roots
        .state
        .path
        .join(query_log::backup::TREE)
        .join(state::STATE_FILE);
    let connection = rusqlite::Connection::open(part).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS query_log_redactions (id INTEGER PRIMARY KEY, job \
             INTEGER NOT NULL, request INTEGER NOT NULL, at INTEGER NOT NULL, column_name TEXT \
             NOT NULL, rows INTEGER NOT NULL, who TEXT, deleted TEXT, UNIQUE (job, request, \
             column_name))",
        )
        .unwrap();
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
    let request = |number: u32| query_log::frame::Request {
        who: format!("asker-{number}"),
        at: 1_765_000_000_000 + i64::from(number),
        number,
        column: match number {
            25 => query_log::Column::Name,
            _ => query_log::Column::Client,
        },
        purge: number == 25,
    };
    let job = query_log::frame::Job {
        id: 7,
        started_at: 1_765_000_000_000,
        requests: (1..=count).map(request).collect(),
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: None,
    };
    let bytes = query_log::frame::write(0, &query_log::frame::Body::Job(Box::new(job))).unwrap();
    std::fs::write(tree.join(crate::cli::restore_query_log::JOB_FILE), bytes).unwrap();
}

/// A node with a tree, its archive with the part of the tree holding one record of `a`, and after
/// the backup 30 more records here, every one for `client` but the 25th, for `name`, with the
/// record of `a` again, and a job of 30 requests.
fn a_node_after_its_backup() -> (tempfile::TempDir, Roots, PathBuf) {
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
fn restored(roots: &Roots, archive: &Path, yes: bool) -> (Result<(), String>, String) {
    let mut report = Vec::new();
    let ran =
        crate::cli::restore::restore_reporting(roots, archive, None, yes, "0.1.0", &mut report);
    (ran, String::from_utf8(report).unwrap())
}

/// The lines of the records and the requests of [`a_node_after_its_backup`] in `said`, each once.
fn every_line_in(said: &str) {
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
            "this replaces 3 files of the tree of the query log in {}",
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
fn list_of(roots: &Roots) -> PathBuf {
    state::backup::kept_list::path(&roots.state.path)
}

#[cfg(debug_assertions)]
enum Cut {
    Files,
    Step(&'static str),
    List(&'static str),
    /// The publication, after it placed its marker and before its first move.
    Publication,
}

#[cfg(debug_assertions)]
fn cut_at(roots: &Roots, archive: &Path, cut: &Cut) -> String {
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

/// A run again after each cut of a run with --yes. Past the mark, after the files of the tree, with
/// the marker of the publication that stands, and after the publication, the run again prints the
/// kept list, not the target, which is then the part of the archive. Before the rename of the list
/// and before the mark, it reads the target again and keeps the same list. After the removal of
/// the mark and before that of the list, the next start removes the list, and so does a run with
/// --yes. Each run again ends with no mark and no list. Breaks: read the target again past the
/// mark; no kept list where the marker of the publication stands; remove the list before the mark.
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
        (Cut::List(stops::BEFORE_RENAME), false),
        (Cut::Step("after the preflight"), false),
        (Cut::List(stops::MARK_GONE), false),
        (Cut::List(stops::LIST_GONE), false),
    ] {
        let (_dir, roots, archive) = a_node_after_its_backup();
        cut_at(&roots, &archive, &cut);
        if let Cut::Publication = cut {
            let pending = state::publish::pending_report(&roots.state.path).unwrap();
            assert!(pending.is_some(), "the marker of the publication went");
        }
        let list = state::backup::kept_list::path(&roots.state.path);
        if let Cut::List(stops::MARK_GONE) = cut {
            assert!(!state::backup::unfinished(&roots.state.path));
            assert!(list.exists(), "the list went before the mark");
            drop(crate::claim_state(&roots).unwrap());
            assert!(!list.exists(), "the start left a list with no mark");
            // The same cut, then a run with --yes in place of the start.
            let (_dir, roots, archive) = a_node_after_its_backup();
            cut_at(&roots, &archive, &cut);
            assert!(list_of(&roots).exists(), "the list went before the mark");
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
        assert_eq!(list.exists(), again_keeps);
        let (ran, said) = restored(&roots, &archive, true);
        ran.unwrap();
        assert_eq!(said.contains(kept), again_keeps, "{said}");
        if !matches!(cut, Cut::List(stops::LIST_GONE)) {
            every_line_in(&said);
        }
        assert!(!state::backup::unfinished(&roots.state.path));
        assert!(!list.exists());
    }
}

/// Where the mark of this archive stands and its kept list is missing, or does not read, a run
/// again refuses before any change and names the list, and a preview says what --yes refuses.
/// Only a file of no bytes, which a person writes, is the way out: the run then warns that values
/// of unknown redactions can come back, and ends. A run again that meets a refusal of its own
/// keeps the mark and the bytes of the list, and the next one prints the first list. Breaks: take a
/// missing list as an empty one; remove the list in the clean-up of an error of a run again; take
/// a list that does not read for the way out.
#[cfg(debug_assertions)]
#[test]
fn a_run_again_with_no_list_that_reads_refuses_until_a_person_empties_it() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Files);
    let list = state::backup::kept_list::path(&roots.state.path);
    let first = std::fs::read(&list).unwrap();
    // A refusal of the run again: the mark and the list stand as they were.
    crate::cli::restore::RESTORE_STOPS_AT.with(|at| at.set(Some("after the preflight")));
    let (ran, _) = restored(&roots, &archive, true);
    crate::cli::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
    assert!(ran.is_err());
    assert!(state::backup::unfinished(&roots.state.path));
    assert_eq!(std::fs::read(&list).unwrap(), first);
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
/// written: the preview says that the restored server cuts that torn tail at its start. The archive
/// holds no part, so the list holds each record here with no mark, and says why. Break: list
/// nothing where the part of the archive does not read.
#[test]
fn the_preview_names_a_torn_tail_of_the_newest_segment() {
    let (dir, roots) = adopted();
    a_tree(&roots);
    let tree = roots.state.path.join(query_log::backup::TREE);
    std::fs::remove_dir_all(tree.join("log")).unwrap();
    let out: std::sync::Arc<dyn query_log::KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as query_log::Hold)));
    let made =
        query_log::durable::Tree::make(&roots.state.path, query_log::backup::TREE, out).unwrap();
    let now = 1_765_400_000_000;
    let mut segment = query_log::segment::open_next(&made, [7; 16], 1, now, 1 << 20).unwrap();
    segment.append_start(1, now).unwrap();
    segment.append_start(1, now + 1).unwrap();
    drop(segment);
    let file = std::fs::read_dir(tree.join("log/2025/12/10"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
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
    assert!(
        said.contains(
            "No record carries the mark of an equal one in the archive: the archive holds no \
             part of the query log."
        ),
        "{said}"
    );
    assert!(
        said.contains("1 segment, 1 month file, 0 job files and 0 parts"),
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
/// the state root holds the part alone: the preview lists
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
