//! What `tadoru restore` prints through the built binary, on standard output and on standard error,
//! word for word: its dry run and its run with `--yes` over an archive of a node that served a zone,
//! and the dry run over an entry that stops the sweep. The tests of the command line hold the report
//! of a restore, which is standard output in the binary. Many lines go to standard output past it,
//! so these hold the whole of both streams, and so their order.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::path::Path;
use std::process::Output;

use witness::*;

/// `text` with the directory of the test named `<dir>`, the version of this build named
/// `<version>`, and each stamp of a time, such as `20261127-104512`, named `<stamp>`.
fn plain(text: &str, dir: &Path) -> String {
    let text = text
        .replace(&dir.display().to_string(), "<dir>")
        .replace(env!("CARGO_PKG_VERSION"), "<version>");
    let chars: Vec<char> = text.chars().collect();
    let stamp = |at: usize| {
        at + 15 <= chars.len()
            && chars[at..at + 8].iter().all(char::is_ascii_digit)
            && chars[at + 8] == '-'
            && chars[at + 9..at + 15].iter().all(char::is_ascii_digit)
    };
    let mut out = String::new();
    let mut at = 0;
    while at < chars.len() {
        if stamp(at) {
            out.push_str("<stamp>");
            at += 15;
        } else {
            out.push(chars[at]);
            at += 1;
        }
    }
    out
}

/// The two streams of `output`, each as its lines, made plain.
fn streams(output: &Output, dir: &Path) -> (Vec<String>, Vec<String>) {
    let lines = |bytes: &[u8]| {
        plain(&String::from_utf8_lossy(bytes), dir)
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    (lines(&output.stdout), lines(&output.stderr))
}

/// A data directory with `lab.test` at 7 that served through one start, and an archive of it.
fn backed_up() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = a_zone_at(7);
    let (server, listen) = started(dir.path(), 1);
    assert_eq!(soa(&listen), (0, Some(7)), "{}", logged(dir.path(), 1));
    stop(server);
    let archive = dir.path().join("backup.tar.gz");
    let backed = command(
        dir.path(),
        &["backup", "--output", archive.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    (dir, archive)
}

/// What the dry run prints on standard output, word for word.
const DRY_RUN: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/control.sqlite",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/zones/lab-test/records.zone",
    "  <dir>/state/generations/1/zones/lab-test/zone.toml",
    "  <dir>/state/generations/current",
    "nothing here will be deleted",
    "a new state file with the accounts of the archive, the serial witness of \
     <dir>/state/state.sqlite and no time in it takes its place, and the old one goes aside",
    "it puts the accounts of the archive in place of those in <dir>/state/state.sqlite, and ends \
     the sessions of the archive",
    "and it writes <dir>/config from the restored configuration",
    "1 of the rows of the copy change nothing here",
    "nothing was replaced. Run it again with --yes to do it",
];

/// What the run with `--yes` prints on standard output, word for word. The reads of the part
/// `serials` of the file here before it goes aside leave its `-wal` and its `-shm`, which go aside
/// with it.
const RUN: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/control.sqlite",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/zones/lab-test/records.zone",
    "  <dir>/state/generations/1/zones/lab-test/zone.toml",
    "  <dir>/state/generations/current",
    "nothing here will be deleted",
    "a new state file with the accounts of the archive, the serial witness of \
     <dir>/state/state.sqlite and no time in it takes its place, and the old one goes aside",
    "it puts the accounts of the archive in place of those in <dir>/state/state.sqlite, and ends \
     the sessions of the archive",
    "and it writes <dir>/config from the restored configuration",
    "1 of the rows of the copy change nothing here",
    "a new state file with the accounts of the archive, the serial witness of the node and no \
     time in it took the place of the one here, which went aside to <dir>/state/state.sqlite.damaged-wal, \
     <dir>/state/state.sqlite.damaged-shm, <dir>/state/state.sqlite.damaged",
    "<dir>/state/state.sqlite.damaged-wal, <dir>/state/state.sqlite.damaged-shm, \
     <dir>/state/state.sqlite.damaged still hold the accounts, the password hashes and the \
     sessions that this restore replaced: delete them once the restore checks out",
    "the accounts of the archive took the place of those here, and its sessions ended, \
     because a session is one node's",
    "restored 8 files",
    "1 of the rows of the copy change nothing here",
    "the restored configuration is revision 2, recorded as restore:<stamp>",
];

/// The dry run and the run with `--yes` print these lines in this order on each stream, and the run
/// ends with the mark gone. The run prints the lines of the preflight of the witness before the
/// files, the count of the files, then the lines of the merge. Breaks run: move the line of the
/// files restored below the step "after the merge", and it comes after the line of the merge; print
/// the lines of the deletions before those of the replacements in the dry run.
#[test]
fn a_restore_prints_the_same_lines_in_the_same_order() {
    let (dir, archive) = backed_up();
    let path = archive.to_str().expect("a path");
    let dry = command(dir.path(), &["restore", path]);
    assert!(dry.status.success(), "{}", said(&dry));
    let run = command(dir.path(), &["restore", path, "--yes"]);
    assert!(run.status.success(), "{}", said(&run));
    let ((dry_out, dry_err), (run_out, run_err)) =
        (streams(&dry, dir.path()), streams(&run, dir.path()));
    assert_eq!(
        (dry_out, dry_err, run_out, run_err),
        (lines(DRY_RUN), vec![], lines(RUN), vec![]),
    );
    assert!(!state::backup::unfinished(&dir.path().join("state")));
}

/// `lines` as owned lines, to compare.
fn lines(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_owned()).collect()
}

/// What the dry run over a link in a directory that the sweep removes prints on standard output.
const BLOCKED: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/control.sqlite",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/zones/lab-test/records.zone",
    "  <dir>/state/generations/1/zones/lab-test/zone.toml",
    "  <dir>/state/generations/current",
    "this removes 1 directory, including:",
    "  <dir>/state/generations/999",
    "a new state file with the accounts of the archive, the serial witness of \
     <dir>/state/state.sqlite and no time in it takes its place, and the old one goes aside",
    "it puts the accounts of the archive in place of those in <dir>/state/state.sqlite, and ends \
     the sessions of the archive",
    "this cannot remove 1 entry that is neither a file nor a directory, including:",
    "  <dir>/state/generations/999/link",
    "with --yes, the restore cannot remove the directories that hold \
     <dir>/state/generations/999/link, because a restore follows no link and removes only files \
     and directories. Remove it by hand, then run the same archive again",
    "and it writes <dir>/config from the restored configuration",
    "1 of the rows of the copy change nothing here",
    "nothing was replaced. Run it again with --yes to do it",
];

/// What the run with `--yes` over that link prints on standard output.
const BLOCKED_RUN: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/control.sqlite",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/zones/lab-test/records.zone",
    "  <dir>/state/generations/1/zones/lab-test/zone.toml",
    "  <dir>/state/generations/current",
    "this removes 1 directory, including:",
    "  <dir>/state/generations/999",
    "a new state file with the accounts of the archive, the serial witness of \
     <dir>/state/state.sqlite and no time in it takes its place, and the old one goes aside",
    "it puts the accounts of the archive in place of those in <dir>/state/state.sqlite, and ends \
     the sessions of the archive",
];

/// What the run with `--yes` over that link prints on standard error.
const REFUSED: &[&str] = &[
    "tadoru: the restore cannot remove the directories that hold <dir>/state/generations/999/link, \
     because a restore follows no link and removes only files and directories. Remove it by hand, \
     then run the same archive again",
];

/// The dry run over a link in a directory of the generations that the sweep removes names the link
/// and the refusal of `--yes` on standard output, after the lines of what goes, and `--yes` refuses
/// with the same words on standard error, after the same lines of the plan and before its mark. The
/// control is the test above, with no link. Break: print the refusal of the dry run before the line
/// that names the link.
#[test]
fn a_dry_run_over_a_blocker_of_the_sweep_prints_it_in_its_place() {
    let (dir, archive) = backed_up();
    let going = dir.path().join("state/generations/999");
    std::fs::create_dir_all(&going).expect("a directory of the generations");
    std::os::unix::fs::symlink("/nowhere", going.join("link")).expect("a link");
    let path = archive.to_str().expect("a path");
    let dry = command(dir.path(), &["restore", path]);
    assert!(dry.status.success(), "{}", said(&dry));
    let run = command(dir.path(), &["restore", path, "--yes"]);
    assert!(!run.status.success(), "{}", said(&run));
    let ((dry_out, dry_err), (run_out, run_err)) =
        (streams(&dry, dir.path()), streams(&run, dir.path()));
    assert_eq!(
        (dry_out, dry_err, run_out, run_err),
        (lines(BLOCKED), vec![], lines(BLOCKED_RUN), lines(REFUSED)),
    );
    assert!(!state::backup::unfinished(&dir.path().join("state")));
}

/// What the dry run over the link and a directory at `state.sqlite-journal` prints on
/// standard output. The serial witness is a part of the state file, so the refusal of the times
/// stops its dry run too, and no line of a merge comes.
const TWO_BLOCKED: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/control.sqlite",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/zones/lab-test/records.zone",
    "  <dir>/state/generations/1/zones/lab-test/zone.toml",
    "  <dir>/state/generations/current",
    "this removes 1 directory, including:",
    "  <dir>/state/generations/999",
    "it puts the accounts of the archive in place of those in <dir>/state/state.sqlite, and ends \
     the sessions of the archive",
    "this cannot remove 1 entry that is neither a file nor a directory, including:",
    "  <dir>/state/generations/999/link",
    "with --yes, the restore cannot remove the directories that hold \
     <dir>/state/generations/999/link, because a restore follows no link and removes only files \
     and directories. Remove it by hand, then run the same archive again",
    "the times of records cannot be emptied beside 1 entry that is no regular file, including:",
    "  <dir>/state/state.sqlite-journal",
    "with --yes, the restore cannot empty the times of records in the state file, because \
     <dir>/state/state.sqlite-journal is no regular file. A restore opens the state file and its \
     side files with no link followed, and moves nothing at their names. Move it away by hand, \
     then run the same archive again",
    "and it writes <dir>/config from the restored configuration",
    "nothing was replaced. Run it again with --yes to do it",
];

/// The dry run over a link that stops the sweep and a directory at a name of the times of records,
/// whose refusal goes to the report, prints both where the plan names them: the line of the sweep
/// on standard output, then the lines of the times in the report, which is standard output too, then
/// the line of the config root. The control is the test above, with the link alone. The directory
/// at a side file stops the check of the empty, so no line says what the empty does: the refusal
/// says why. Break: print the refusal of the times before the line of what the sweep cannot remove.
#[test]
fn a_dry_run_over_two_blockers_prints_them_in_the_order_of_the_plan() {
    let (dir, archive) = backed_up();
    let going = dir.path().join("state/generations/999");
    std::fs::create_dir_all(&going).expect("a directory of the generations");
    std::os::unix::fs::symlink("/nowhere", going.join("link")).expect("a link");
    std::fs::create_dir(dir.path().join("state/state.sqlite-journal"))
        .expect("a directory at a name of the times of records");
    let path = archive.to_str().expect("a path");
    let dry = command(dir.path(), &["restore", path]);
    assert!(dry.status.success(), "{}", said(&dry));
    let (out, err) = streams(&dry, dir.path());
    assert_eq!((out, err), (lines(TWO_BLOCKED), vec![]));
}
