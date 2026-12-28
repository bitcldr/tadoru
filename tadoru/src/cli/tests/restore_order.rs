//! The order of what a restore writes to its report, against the steps at which a test can stop
//! it, and the order of its refusals before the mark where more than one holds. The tests of each
//! step and of each refusal alone are in the other files of the restore. These hold the order of
//! all of them, so a change of structure of the restore keeps it.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{restore, restore_reporting};

/// A report that the test reads while the restore still writes it.
#[derive(Clone, Default)]
struct Shared(Rc<RefCell<Vec<u8>>>);

impl std::io::Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Shared {
    /// The lines written so far.
    fn lines(&self) -> usize {
        self.0
            .borrow()
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
    }

    /// The text written so far, with the directory of the test named `<dir>`, and the time of the
    /// archive named `<time>`.
    fn text(&self, dir: &Path) -> String {
        let text = String::from_utf8(self.0.borrow().clone())
            .unwrap()
            .replace(&dir.display().to_string(), "<dir>");
        // The time of the archive, such as `2026-11-27 10:45:12 UTC`.
        let before = "the archive was finished at ";
        match text.split_once(before) {
            Some((head, tail)) => format!("{head}{before}<time>{}", &tail[23..]),
            None => text,
        }
    }
}

/// A node that imported `home-arpa` and served it through one start, with a query log and
/// blocking turned off by `blocking.toml`, and an archive of it with its query log. After the
/// backup `telemetry.place` is damaged, so the plan of the query log leaves the log of the archive
/// out and says so. Where `stub` says, the node runs the stub `corp` too, turned off in the archive
/// and on after it, over a trace of a journal, so a restore with `--yes` refuses for it before its
/// mark. So a restore writes lines to its report at several of its steps.
fn archived_with(stub: bool) -> (tempfile::TempDir, Roots, PathBuf) {
    use super::restore_unjudged::{STUB, corp_trace, stub_enabled, submitted_as};
    let (dir, roots) = adopted();
    let file = zone_file(&dir, "home.zone", ZONE);
    import_zone(&roots, "home-arpa", Some("home.arpa"), &file).unwrap();
    applied(&roots, "enabled = false\n");
    super::witness_commands::a_start(&roots);
    super::restore_tree::a_tree(&roots);
    if stub {
        let made = config::Payload::CreateFile {
            path: PathBuf::from("zones/corp/zone.toml"),
            content: STUB.to_owned(),
        };
        submitted_as(&roots, "stub", made);
        stub_enabled(&roots, "off", false);
    }
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    if stub {
        stub_enabled(&roots, "on", true);
        corp_trace(&roots);
    }
    std::fs::write(roots.state.path.join("telemetry.place"), b"damaged\n").unwrap();
    (dir, roots, archive)
}

/// [`archived_with`] with no stub.
fn archived() -> (tempfile::TempDir, Roots, PathBuf) {
    archived_with(false)
}

/// A restore of a fresh [`archived`], a dry run or with `--yes`, that copies the number of lines of
/// its report when it reaches `step`. Gives that number, where it reached the step, and the whole
/// report.
fn reached(step: &'static str, yes: bool) -> (Option<usize>, String) {
    let (dir, roots, archive) = archived();
    let report = Shared::default();
    let seen = Rc::new(RefCell::new(None));
    let (at, copy) = (Rc::clone(&seen), report.clone());
    let run: Box<dyn FnMut()> = Box::new(move || *at.borrow_mut() = Some(copy.lines()));
    super::super::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = Some((step, run)));
    let done = restore_reporting(&roots, &archive, None, yes, "0.1.0", &mut report.clone());
    super::super::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
    done.unwrap_or_else(|error| panic!("{step}: {error}"));
    let lines = *seen.borrow();
    (lines, report.text(dir.path()))
}

/// The line of the plan of the query log of [`archived`], whose `telemetry.place` does not read.
const QUERY_LOG_LEFT_OUT: &str = "telemetry.place is damaged: a line is not a key and a value, so \
                                  where the query log is cannot be known, and the restore leaves \
                                  the query log here as it is, and the query log of the archive is \
                                  left out";

/// The report of a dry run of [`archived`], word for word.
const DRY_RUN: &[&str] = &[
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    QUERY_LOG_LEFT_OUT,
    "and it writes <dir>/config from the restored configuration",
    "1 of the rows of the copy change nothing here",
    "a new state file with the accounts of the archive, the serial witness of \
     <dir>/state/state.sqlite and no time in it takes its place, and the old one goes aside",
    "the archive was finished at <time>. What was revoked or changed after that, or while the \
     backup ran, has to be done again for each part that comes from the archive:",
    "the configuration comes from the archive, so each setting is the old one",
    "the ledger comes from the archive, so the history of the changes since then is gone",
    "the accounts come from the archive, and each session ends:",
    "  an account that was turned off since is on again, with its tokens. Turn it off again",
    "  an account that was removed since is back, and one that was made since is gone",
    "  a token that was revoked since works again. Revoke it again",
    "  a password that was changed since is the old one. Change it again",
    "  a second factor that was removed since is back with its old seed, and one that was added since is gone",
    "  a recovery code that was used since works again. Each person with a second factor makes new codes",
    "  a role, a right or a membership that was taken away since is back. Take it away again",
    "  the history of the accounts and of the sessions since then is gone",
    "  `tadoru accounts` changes an account before the server starts",
    "nothing was replaced. Run it again with --yes to do it",
];

/// The report of a restore of [`archived`] with `--yes`, word for word.
const RUN: &[&str] = &[
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "and it writes <dir>/config from the restored configuration",
    "1 of the rows of the copy change nothing here",
    QUERY_LOG_LEFT_OUT,
    "warning: this revision turns blocking off for every client with the setting enabled = false of \
     blocking.toml, and the server warns of it again at its next start",
    "the archive was finished at <time>. What was revoked or changed after that, or while the \
     backup ran, has to be done again for each part that comes from the archive:",
    "the configuration comes from the archive, so each setting is the old one",
    "the ledger comes from the archive, so the history of the changes since then is gone",
    "the accounts come from the archive, and each session ends:",
    "  an account that was turned off since is on again, with its tokens. Turn it off again",
    "  an account that was removed since is back, and one that was made since is gone",
    "  a token that was revoked since works again. Revoke it again",
    "  a password that was changed since is the old one. Change it again",
    "  a second factor that was removed since is back with its old seed, and one that was added since is gone",
    "  a recovery code that was used since works again. Each person with a second factor makes new codes",
    "  a role, a right or a membership that was taken away since is back. Take it away again",
    "  the history of the accounts and of the sessions since then is gone",
    "  `tadoru accounts` changes an account before the server starts",
];

/// Each step of a dry run and of a run with `--yes` comes after the same lines of the report: the
/// table holds, for each step, how many lines the report holds when the restore reaches it, and
/// the whole report after the restore. So a line that moves to the other side of a step, or a step
/// that moves past a line, fails it. The line of the query log comes before the step "before the
/// dry run" in the dry run, and after the mark with `--yes`. The line of the merge of the witness
/// comes after the step "before the build is placed", because the restore prints it once the
/// preflight that holds the step returns.
/// Breaks run: print the lines of the
/// query log before the preflight with `--yes`, and the step "after the preflight" sees one line
/// more; move the line of the setting off in front of the
/// step "after the adoption", and the step "after the reconcile" sees one line fewer; move the
/// lines of the merge of the witness into the build after the step "after the preflight", and it
/// sees one line fewer.
#[test]
fn each_step_of_a_restore_comes_after_the_same_lines_of_its_report() {
    let dry: [(&str, usize); 2] = [("after the claim", 0), ("before the dry run", 3)];
    let run: [(&str, usize); 13] = [
        ("after the claim", 0),
        ("before the build is placed", 2),
        ("after the preflight", 3),
        ("after the mark", 4),
        ("after the accounts", 4),
        ("before the owed lists", 4),
        ("before the files", 4),
        ("before the publication", 4),
        ("after the publication", 4),
        ("after the manager", 4),
        ("after the witness", 4),
        ("after the adoption", 4),
        ("after the reconcile", 5),
    ];
    for (yes, table, whole) in [(false, &dry[..], DRY_RUN), (true, &run[..], RUN)] {
        let mut seen = Vec::new();
        for (step, _) in table {
            let (lines, report) = reached(step, yes);
            assert_eq!(report.lines().collect::<Vec<_>>(), whole, "{yes} {step}");
            seen.push((*step, lines));
        }
        let expected: Vec<(&str, Option<usize>)> = table
            .iter()
            .map(|(step, lines)| (*step, Some(*lines)))
            .collect();
        assert_eq!(seen, expected, "{yes}");
    }
}

/// Each step of a dry run and of a run with `--yes` comes right after the step before it: for each
/// two steps that follow each other, a restore that runs a hook at the first and stops at the
/// second has run the hook. So the whole sequence of the steps holds, and two steps that swap fail
/// it even where they come after the same lines of the report, as "after the accounts" and "before
/// the owed lists" do. Break run: move the step "after the accounts" after the delete of the owed
/// lists, and the pair "after the accounts", "before the owed lists" fails.
#[test]
fn each_step_of_a_restore_comes_in_its_order() {
    let dry = ["after the claim", "before the dry run"];
    let run = [
        "after the claim",
        "before the build is placed",
        "after the preflight",
        "after the mark",
        "after the accounts",
        "before the owed lists",
        "before the files",
        "before the publication",
        "after the publication",
        "after the manager",
        "after the witness",
        "after the adoption",
        "after the reconcile",
    ];
    for (yes, steps) in [(false, &dry[..]), (true, &run[..])] {
        for pair in steps.windows(2) {
            let (first, then) = (pair[0], pair[1]);
            let (_dir, roots, archive) = archived();
            let hit = Rc::new(RefCell::new(false));
            let at = Rc::clone(&hit);
            let run: Box<dyn FnMut()> = Box::new(move || *at.borrow_mut() = true);
            super::super::restore::RESTORE_RUNS_AT
                .with(|runs| *runs.borrow_mut() = Some((first, run)));
            super::super::restore::RESTORE_STOPS_AT.with(|stop| stop.set(Some(then)));
            let done =
                restore_reporting(&roots, &archive, None, yes, "0.1.0", &mut std::io::sink());
            super::super::restore::RESTORE_STOPS_AT.with(|stop| stop.set(None));
            super::super::restore::RESTORE_RUNS_AT.with(|runs| *runs.borrow_mut() = None);
            let stopped = done.expect_err("the restore stops at the second step");
            assert_eq!(
                stopped,
                format!("a test stopped the restore {then}"),
                "{yes} {then}"
            );
            assert!(*hit.borrow(), "{yes}: \"{first}\" comes before \"{then}\"");
        }
    }
}

/// A restore with `--yes` that a stub zone refuses before its mark, and one whose mark cannot be
/// written, write the report up to the line of the config root, then the lines of the merge into
/// the build where the preflight reached it, and no line of the plan of the query log, which a run
/// prints only once its mark stands. The control is the run of the test
/// above, whose report holds that line. Breaks run: print the lines of the query log before the
/// preflight, and the run that the stub refuses holds the line; print them before the mark is
/// written, and the run whose mark fails holds it.
#[test]
fn a_restore_refused_before_its_mark_prints_no_line_of_the_query_log() {
    let before_the_mark = [
        "this archive carries no MAC, so nothing checked that its files are as they were written",
        "and it writes <dir>/config from the restored configuration",
        "1 of the rows of the copy change nothing here",
    ];
    for case in ["a stub", "no mark"] {
        // The stub refuses in the preflight, before the merge into the build.
        let before_the_mark = match case {
            "a stub" => &before_the_mark[..2],
            _ => &before_the_mark[..],
        };
        let (dir, roots, archive) = archived_with(case == "a stub");
        if case == "no mark" {
            // A directory at the temporary of the mark, made after the run removed a leftover
            // temporary at its start, so the write of the mark fails.
            let partial = roots
                .state
                .path
                .join(Path::new(state::backup::UNFINISHED).with_extension("partial"));
            let mut made = Some(partial);
            let run: Box<dyn FnMut()> = Box::new(move || {
                if let Some(partial) = made.take() {
                    std::fs::create_dir(partial).unwrap();
                }
            });
            crate::cli::restore::RESTORE_RUNS_AT
                .with(|at| *at.borrow_mut() = Some(("after the preflight", run)));
        }
        let report = Shared::default();
        let refused = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report.clone())
            .unwrap_err();
        crate::cli::restore::RESTORE_RUNS_AT.with(|at| *at.borrow_mut() = None);
        let said = report.text(dir.path());
        assert_eq!(
            said.lines().collect::<Vec<_>>(),
            before_the_mark,
            "{case}: {refused}"
        );
        match case {
            "a stub" => assert!(refused.starts_with("zone corp is a stub zone"), "{refused}"),
            _ => assert!(refused.contains("leftover mark"), "{refused}"),
        }
    }
}

/// One obstacle in the state root that refuses a restore before its mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Obstacle {
    /// A directory at `telemetry.place.new`, which the plan of the query log refuses.
    QueryLogPlace,
    /// A link in a directory of the generations that the sweep removes.
    Sweep,
    /// `state.sqlite` here, which holds the ledger, a link.
    LedgerLink,
    /// A directory at `state.sqlite-journal`, a side file of the state file.
    Times,
    /// A directory at `pending-lists.toml`.
    Pending,
}

/// The obstacles, in the order in which the dry run names them in its report.
const OBSTACLES: [Obstacle; 5] = [
    Obstacle::QueryLogPlace,
    Obstacle::Sweep,
    Obstacle::LedgerLink,
    Obstacle::Times,
    Obstacle::Pending,
];

/// The obstacles, in the order in which a restore with `--yes` refuses them. The archive carries
/// the tree of the query log, so once the place of the log plans, the list of the redactions that
/// the tree brings back reads the state file here, before the other checks. That read holds the
/// file and each of its side files, so it refuses the link at `state.sqlite` first and then the
/// directory at `state.sqlite-journal`, both before the sweep.
const REFUSED: [Obstacle; 5] = [
    Obstacle::QueryLogPlace,
    Obstacle::LedgerLink,
    Obstacle::Times,
    Obstacle::Sweep,
    Obstacle::Pending,
];

impl Obstacle {
    /// The path that the obstacle stands at, which its refusal names.
    fn path(self, roots: &Roots) -> PathBuf {
        let root = &roots.state.path;
        match self {
            Self::QueryLogPlace => root.join("telemetry.place.new"),
            Self::Sweep => root.join("generations/999/link"),
            Self::LedgerLink => root.join(state::STATE_FILE),
            Self::Times => root.join(format!("{}-journal", state::publish::FILE)),
            Self::Pending => root.join(state::backup::PENDING_LISTS),
        }
    }

    /// Put the obstacle in place, with the ledger set aside in `aside` for a link.
    fn place(self, roots: &Roots, aside: &Path) {
        let path = self.path(roots);
        match self {
            Self::Sweep => {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink("/nowhere", &path).unwrap();
            }
            Self::LedgerLink => {
                std::fs::create_dir_all(aside).unwrap();
                for side in ["", "-wal", "-shm"] {
                    let name = format!("{}{side}", state::STATE_FILE);
                    let _ = std::fs::rename(roots.state.path.join(&name), aside.join(&name));
                }
                std::os::unix::fs::symlink(aside.join(state::STATE_FILE), &path).unwrap();
            }
            Self::QueryLogPlace | Self::Times | Self::Pending => {
                let _ = std::fs::remove_file(&path);
                std::fs::create_dir(&path).unwrap();
            }
        }
    }

    /// Take the obstacle away, with the ledger put back from `aside`.
    fn remove(self, roots: &Roots, aside: &Path) {
        let path = self.path(roots);
        match self {
            Self::Sweep => std::fs::remove_dir_all(path.parent().unwrap()).unwrap(),
            Self::LedgerLink => {
                std::fs::remove_file(&path).unwrap();
                for side in ["", "-wal", "-shm"] {
                    let name = format!("{}{side}", state::STATE_FILE);
                    let _ = std::fs::rename(aside.join(&name), roots.state.path.join(&name));
                }
            }
            Self::QueryLogPlace | Self::Times | Self::Pending => {
                std::fs::remove_dir(&path).unwrap();
            }
        }
    }
}

/// With all five obstacles in the state root, a restore with `--yes` refuses with the first of
/// them in the order of [`REFUSED`], before its mark. With that one taken away, it refuses with the
/// next, and so on, and with none left the same archive restores. The dry run over all five names
/// each refusal that goes to its report, in the order of [`OBSTACLES`], and the line of the config
/// root after them. So the order of the checks before the mark holds. Break run: move the line of
/// the config root above the check of the owed lists, and the dry run names it before that
/// refusal.
#[test]
fn a_restore_names_its_refusals_in_their_order() {
    let (dir, roots) = adopted();
    drop(state::AuthStore::open(&roots.state.path).unwrap());
    super::restore_tree::a_tree(&roots);
    let archive = dir.path().join("node.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    let _ = std::fs::remove_file(roots.state.path.join("telemetry.place"));
    let aside = dir.path().join("aside");
    for obstacle in OBSTACLES {
        obstacle.place(&roots, &aside);
    }

    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    // The refusals that go to the report come before the line of the config root, and the dry run
    // of the witness after it.
    let lines: Vec<&str> = said.lines().collect();
    let config = lines
        .iter()
        .position(|line| line.starts_with("and it writes "))
        .unwrap();
    let refusals: Vec<&str> = lines[..config]
        .iter()
        .copied()
        .filter(|line| line.starts_with("with --yes, "))
        .collect();
    // The refusal of the sweep goes to the report too, so the report of the run sees each one.
    assert_eq!(refusals.len(), OBSTACLES.len(), "{said}");
    for (line, obstacle) in refusals.iter().zip(&OBSTACLES) {
        // The line of the times names the first name of the state file that is no regular file:
        // with every obstacle in place, that is the link of the ledger at `state.sqlite`.
        let named_at = match obstacle {
            Obstacle::Times => Obstacle::LedgerLink,
            other => *other,
        };
        let path = named_at.path(&roots).display().to_string();
        assert!(line.contains(&path), "{obstacle:?}: {line}\n{said}");
    }

    for (at, obstacle) in REFUSED.into_iter().enumerate() {
        let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
        let path = obstacle.path(&roots).display().to_string();
        assert!(refused.contains(&path), "{at} {obstacle:?}: {refused}");
        assert!(
            !state::backup::unfinished(&roots.state.path),
            "{obstacle:?}"
        );
        obstacle.remove(&roots, &aside);
    }
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
}
