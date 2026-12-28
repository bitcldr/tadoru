//! What `tadoru restore` prints through the built binary, on standard output and on standard error,
//! word for word: its dry run and its run with `--yes` over an archive of a node that served a zone,
//! and the dry run over an entry that stops the sweep. The tests of the command line hold the report
//! of a restore, which is standard output in the binary. Many lines go to standard output past it,
//! so these hold the whole of both streams, and so their order.

// A restore runs on Linux alone today: elsewhere its setup check refuses every root.
#![cfg(target_os = "linux")]
// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::path::Path;
use std::process::Output;

use witness::*;

/// `text` with the directory of the test named `<dir>`, the version of this build named
/// `<version>`, the time of the archive named `<time>`, and each stamp of a time, such as
/// `20261127-104512`, named `<stamp>`.
fn plain(text: &str, dir: &Path) -> String {
    let text = text
        .replace(&dir.display().to_string(), "<dir>")
        .replace(env!("CARGO_PKG_VERSION"), "<version>");
    // The time of the archive, such as `2026-11-27 10:45:12 UTC`.
    let before = "the archive was finished at ";
    let text = match text.split_once(before) {
        Some((head, tail)) => format!("{head}{before}<time>{}", &tail[23..]),
        None => text,
    };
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
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/sign-in.toml",
    "  <dir>/state/generations/1/zones/lab-test/records.zone",
    "  <dir>/state/generations/1/zones/lab-test/zone.toml",
    "  <dir>/state/generations/current",
    "nothing here will be deleted",
    "it puts the accounts of the archive in place of those in <dir>/state/state.sqlite, and ends \
     the sessions of the archive",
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

/// What the run with `--yes` prints on standard output, word for word. The restore reads the file
/// here only through copies, so it goes aside with no side file.
const RUN: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/sign-in.toml",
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
    "1 of the rows of the copy change nothing here",
    "restored 8 files",
    "a new state file with the accounts of the archive, the serial witness of the node, and no \
     time of records took the place of the one here",
    "the accounts of the archive took the place of those here, and its sessions ended, \
     because a session is one node's",
    "the state file here went aside to <dir>/state/state.sqlite.replaced, which still holds the \
     accounts, the password hashes and the sessions that this restore replaced: delete it once \
     the restore checks out",
    "the restored configuration is revision 2, recorded as restore:<stamp>",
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

/// The dry run and the run with `--yes` print these lines in this order on each stream, and the run
/// ends with the mark gone. The run prints the lines of the preflight of the witness and of its
/// merge into the build before the files, then the count of the files, then the lines of the
/// publication. Breaks run: print the lines of the merge after the files, and they come after the
/// line of the files; print the lines of the deletions before those of the replacements in the dry
/// run.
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
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/sign-in.toml",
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
    "nothing was replaced. The run with --yes is refused, as the lines above say",
];

/// What the run with `--yes` over that link prints on standard output.
const BLOCKED_RUN: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/sign-in.toml",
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
/// standard output. The ledger is a part of the state file, so the check of the names of the
/// ledger names the directory first. The serial witness is a part of the state file too, so the
/// refusal of the times stops its dry run, and no line of a merge comes.
const TWO_BLOCKED: &[&str] = &[
    "<dir>/backup.tar.gz holds revision 1, written by version <version>",
    "this archive carries no MAC, so nothing checked that its files are as they were written",
    "this replaces 8 files, including:",
    "  <dir>/state/generations/1/blocking.toml",
    "  <dir>/state/generations/1/clients.toml",
    "  <dir>/state/generations/1/node.toml",
    "  <dir>/state/generations/1/server.toml",
    "  <dir>/state/generations/1/sign-in.toml",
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
    "with --yes, <dir>/state/state.sqlite-journal is not a regular file, so it is no part of a \
     ledger that a restore can keep or replace. Nothing was replaced. Move it away, and run the \
     restore again",
    "the state file cannot be replaced beside 1 entry that is no regular file, including:",
    "  <dir>/state/state.sqlite-journal",
    "with --yes, the restore cannot replace the state file, because \
     <dir>/state/state.sqlite-journal is no regular file. A restore opens the state file and its \
     side files with no link followed, and moves nothing at their names. Move it away by hand, \
     then run the same archive again",
    "and it writes <dir>/config from the restored configuration",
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
    "nothing was replaced. The run with --yes is refused, as the lines above say",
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

/// The built binary takes `--leave-out-clashing-revisions`: `--help` names it, and a preview with
/// it over an archive whose older revision holds two spellings of a directory names the revision
/// that it leaves out, where the same preview with no flag refuses and names the flag. Break: the
/// flag not passed from the command line to the restore.
#[cfg(debug_assertions)]
#[test]
fn the_binary_takes_the_flag_that_leaves_out_a_clashing_revision() {
    let help = std::process::Command::new(BINARY)
        .args(["restore", "--help"])
        .output()
        .expect("the help runs");
    let help = String::from_utf8_lossy(&help.stdout).into_owned();
    assert!(help.contains("--leave-out-clashing-revisions"), "{help}");

    let (dir, archive) = backed_up();
    let crafted = dir.path().join("crafted.tar.gz");
    state::backup::older_archive::rewritten(&archive, &crafted, None, |state, manifest| {
        let entry = manifest.entries[0].clone();
        for name in ["Notes/a.md", "notes/b.md"] {
            let path = std::path::PathBuf::from(format!("generations/9/{name}"));
            std::fs::create_dir_all(state.join(&path).parent().expect("a parent")).expect("a dir");
            std::fs::write(state.join(&path), "a note\n").expect("a file");
            let mut added = entry.clone();
            added.path = path;
            added.encrypted = false;
            manifest.entries.push(added);
        }
    });
    let path = crafted.to_str().expect("a path");
    let refused = command(dir.path(), &["restore", path]);
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("--leave-out-clashing-revisions"),
        "{}",
        said(&refused)
    );
    // The node's own copy of revision 9, which the restore removes since the archive leaves it out:
    // a file that the archive does not hold, and one at a path of the left-out revision that it
    // holds, which the archive does not carry for that.
    let own = dir.path().join("state/generations/9");
    std::fs::create_dir_all(own.join("Notes")).expect("a directory");
    std::fs::write(own.join("server.toml"), "max_retries = 4\n").expect("a file");
    std::fs::write(own.join("Notes/a.md"), "the node's note\n").expect("a file");
    let previewed = command(
        dir.path(),
        &["restore", path, "--leave-out-clashing-revisions"],
    );
    let listed = String::from_utf8_lossy(&previewed.stdout).into_owned();
    let deleted = listed
        .split_once("this deletes")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    for file in [own.join("server.toml"), own.join("Notes/a.md")] {
        assert!(
            deleted.contains(&file.display().to_string()),
            "the preview lists no removal of {} of the node's own revision 9: {listed}",
            file.display()
        );
    }
    assert!(previewed.status.success(), "{}", said(&previewed));
    assert!(
        said(&previewed).contains("revision 9 of this archive is left out"),
        "{}",
        said(&previewed)
    );
}

/// The dry run and the run with `--yes` both print the line of a signed version that stays, once,
/// after the lines of what goes, and the file keeps its octets. A `signed.next` beside it is among
/// what goes. Break: leave the lines of the kept versions out of what the command prints.
#[test]
fn a_restore_prints_the_signed_version_that_stays() {
    let (dir, archive) = backed_up();
    let zone = dir.path().join("state/zones/lab-test");
    std::fs::create_dir_all(&zone).expect("a directory");
    let signed = zone.join("signed.zone");
    std::fs::write(&signed, "a signed version").expect("a file");
    std::fs::write(zone.join("signed.next"), "a next version").expect("a file");
    let path = archive.to_str().expect("a path");
    let said_so = "<dir>/state/zones/lab-test/signed.zone stays. It is a signed version of its \
                   zone, and this restore does not serve it: only the end of the hold of the zone can";
    for words in [vec!["restore", path], vec!["restore", path, "--yes"]] {
        let ran = command(dir.path(), &words);
        assert!(ran.status.success(), "{}", said(&ran));
        let (out, _) = streams(&ran, dir.path());
        let at = |line: &str| out.iter().position(|said| said == line);
        let kept = at(said_so).expect("the line of the kept version");
        let goes = at("  <dir>/state/zones/lab-test/signed.next").expect("the line of what goes");
        assert!(goes < kept, "{out:#?}");
        assert_eq!(out.iter().filter(|line| *line == said_so).count(), 1);
    }
    assert_eq!(std::fs::read(&signed).expect("a file"), b"a signed version");
    assert!(!zone.join("signed.next").exists());
}
