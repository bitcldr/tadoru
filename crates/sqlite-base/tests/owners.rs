//! Who opens each SQLite store, and who gets a raw connection.
//!
//! The open of this crate hands out a raw `rusqlite::Connection`. Each store has one owner, the
//! crate whose type opens it for writes: `state` owns the ledger file of an older build, and
//! `query-log` owns `telemetry.sqlite`. The parts `auth`, `control`, `record_times`, `serials` and
//! `query_log` of the state file are opened by their owner types alone. The backup, the restore, the rewrite
//! and the open of the state file at a start reach every store as an administrator. And no
//! production path of either crate hands a connection to another crate.
//!
//! The test reads the sources of the two crates as text, with the code of the tests left out, and
//! holds two lists to them. Where it cannot resolve a form, it refuses the form rather than let it
//! through.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The only items that hand out a connection: four hooks and fixtures of the tests, each behind
/// the feature `test-support` and debug assertions, each in the crate that owns its store. By the
/// file and the item: the lock of the command log and of the serial witness, an older ledger for
/// the tests of a restore, and a held read of the query log, for a restore and for a table that no
/// reader of the log shows.
const EXPOSED: [(&str, &str); 4] = [
    ("crates/state/src/control.rs", "lock_for_tests"),
    ("crates/state/src/control.rs", "open_through"),
    ("crates/state/src/witness.rs", "lock_for_tests"),
    ("crates/query-log/src/lib.rs", "hold_read"),
];

/// Who may open a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// The crate that owns the store, in the module of the store.
    Owner(&'static str),
    /// The backup, the restore or the rewrite of `state`, which reach every store, and the fixture
    /// of a state file of the tests of the query log.
    Administrator,
    /// A database in memory, which is no store: each open of the function is
    /// `Connection::open_in_memory`.
    InMemory,
    /// The open of a part of the one state file, by the name of the part (`Part::name`), from the
    /// module of that part ([`PART_MODULES`]). It opens a part of a file that stands with
    /// `open_part`, and never makes the file or migrates a part: those two are the work of an
    /// administrator ([`ADMINISTRATORS`]).
    Part(&'static str),
}

/// The files that may be an administrator: the backup, the restore and the rewrite of `state`, the
/// attach of the source of a copy, and the open of the state file at a start. An administrator may
/// take a raw connection apart (the authorizer, the online backup) and may name the state file.
/// Each entry is the start of the path of an `Administrator` row of `SITES`, and a test fails on an
/// entry that no row uses.
///
/// The fixture of a state file of the tests and the benches of the query log, behind the feature
/// `test-support`, makes the file with the part, as the step of a start does. The copy of the tree
/// of the query log in a backup tells the name of the state file in the tree, where an earlier
/// build kept the part, and opens nothing by it.
///
/// The hooks of the tests of the ledger, behind the feature `test-support` and debug assertions,
/// set an authorizer that fails each statement that names a table that a test lost, in place of a
/// rename of the table, which the check of the ledger at its open refuses. They open nothing.
///
/// The copy of the ledger of the node for the preflight of a restore names the state file of the
/// node, which it copies. The give-back of the space of a rebuild of the ledger reads two pragmas
/// that the guard of the part denies, so it takes the guard off and puts it back.
const ADMINISTRATORS: [&str; 9] = [
    "crates/state/src/backup",
    "crates/state/src/rewrite",
    "crates/state/src/part_copy/attach.rs",
    "crates/query-log/src/testing.rs",
    "crates/query-log/src/backup.rs",
    "crates/state/src/state_file",
    "crates/state/src/control/test_hooks.rs",
    "crates/state/src/control/node_copy.rs",
    "crates/state/src/control/record_changes/rebuild.rs",
];

/// The files of the administrators that may make the state file (`part::make`), open it as an
/// administrator (`open_administrator`) or run the steps of a part (`migrate_part`): the fixture
/// of a state file of the tests of the query log, and the open of the state file at a start. The
/// test fails on an entry that holds no such function.
const MAKERS: [&str; 2] = [
    "crates/query-log/src/testing.rs",
    "crates/state/src/state_file",
];

/// The module of each part of the one state file whose owner type opens it with `open_part`: the
/// function of a `Part` row of that part is in a file of the module. A part adds one row here, and
/// takes its name out of [`NOT_OPENED_YET`], when its owner type opens it.
const PART_MODULES: [(&str, &str); 5] = [
    ("auth", "crates/state/src/auth"),
    ("control", "crates/state/src/control"),
    ("serials", "crates/state/src/witness"),
    ("record_times", "crates/state/src/record_times"),
    ("query_log", "crates/query-log/src/part.rs"),
];

/// The parts whose owner type opens no part of the one file yet, so they have no row of
/// [`PART_MODULES`]. Each of them is one of `Part::ALL`.
const NOT_OPENED_YET: [&str; 0] = [];

/// The names that no file but an administrator may import from `sqlite_base::part` by name, and no
/// import may rename, because a bare call of each is then no `part::` path to find.
const PART_ITEMS: [&str; 6] = [
    "make",
    "migrate_part",
    "open_administrator",
    "open_part",
    "open_part_made",
    "open_part_read_only",
];

/// The names that the publication gives its staged files: the new file of a start and of a
/// restore. Each names the state file, so they are held like `part::FILE`.
const STAGED_NAMES: [&str; 3] = ["NEW_FILE", "RESTORE_FILE", "new_file"];

/// The one call of `restore` that is no SQLite: the saved settings of a connection, put back by
/// `copy`. By the file and the function.
const SETTINGS_RESTORE: (&str, &str) = ("crates/state/src/part_copy.rs", "copy");

/// The files that may import the name of the state file (`FILE`) alone: the publication moves the
/// file by its name, and holds no connection while it does. Every other file writes `part::FILE`,
/// so the scan finds it.
const FILE_NAMERS: [&str; 1] = ["crates/state/src/publish"];

/// Whether `file` is in `module`: the file `<module>.rs` or a file below `<module>/`, so the
/// module `auth` does not take `auth_lock.rs`. A module that ends in `.rs` is that one file, and a
/// module that ends in a slash is a directory.
fn in_module(file: &str, module: &str) -> bool {
    if module.ends_with(".rs") {
        file == module
    } else if module.ends_with('/') {
        file.starts_with(module)
    } else {
        file == format!("{module}.rs") || file.starts_with(&format!("{module}/"))
    }
}

/// Each production site that opens a connection, by its file, the function that holds it, and
/// why it may. A site that is not here fails, and so does a row that matches no site.
const SITES: &[(&str, &str, Role)] = &[
    (
        "crates/state/src/auth.rs",
        "open_waiting",
        Role::Part("auth"),
    ),
    // The part `control`, the ledger: its open by its owner type, and its open to read alone.
    (
        "crates/state/src/control.rs",
        "opened",
        Role::Part("control"),
    ),
    (
        "crates/state/src/control.rs",
        "open_read_only",
        Role::Part("control"),
    ),
    // The copy of the ledger of the node for the preflight of a restore: the copy of the state
    // file of the node and its recovery in a folder of the restore, which name the file, and the
    // read alone of that copy.
    (
        "crates/state/src/control/node_copy.rs",
        "node_copy",
        Role::Administrator,
    ),
    (
        "crates/state/src/control/node_copy.rs",
        "copied",
        Role::Administrator,
    ),
    (
        "crates/state/src/control/node_copy.rs",
        "read_alone",
        Role::Administrator,
    ),
    // The give-back of the space of a rebuild of the ledger, with the guard of the part off.
    (
        "crates/state/src/control/record_changes/rebuild.rs",
        "give_back",
        Role::Administrator,
    ),
    // The place of the ledger of a test while the step of the state file runs: a database in
    // memory, so the process holds no connection to the file that a salvage moves aside.
    (
        "crates/state/src/control/reopen.rs",
        "place",
        Role::InMemory,
    ),
    // The first part of the one state file that its owner type opens.
    (
        "crates/state/src/record_times.rs",
        "open",
        Role::Part("record_times"),
    ),
    // The part `serials`, the serial witness: its open by its owner type, and the look of a reader
    // that writes no page.
    ("crates/state/src/witness.rs", "open", Role::Part("serials")),
    (
        "crates/state/src/witness/start.rs",
        "look",
        Role::Part("serials"),
    ),
    // The backup: the online backup of each database and of the part of the query log, and the
    // name of the state file in a warning.
    ("crates/state/src/backup.rs", "packed", Role::Administrator),
    // The old copy of the tree of the query log at a restore that moves the log from memory: each
    // file under `telemetry/` but the part, its side files and its make, which it names to keep.
    (
        "crates/state/src/backup/query_log.rs",
        "old_tree_files",
        Role::Administrator,
    ),
    // A hook of the tests behind `test-support` and debug assertions: the authorizer of a table
    // that a test of the ledger lost. It opens nothing, and only a test build holds it.
    (
        "crates/state/src/control/test_hooks.rs",
        "authorize",
        Role::Administrator,
    ),
    (
        "crates/state/src/control/test_hooks.rs",
        "lift",
        Role::Administrator,
    ),
    (
        "crates/state/src/rewrite.rs",
        "untouched",
        Role::Administrator,
    ),
    (
        "crates/state/src/rewrite/hold.rs",
        "rewrite_spec",
        Role::Administrator,
    ),
    // The open of the state file at a start: its make, its check, its salvage, and the check before
    // the mark of a restore, each of which names the file.
    (
        "crates/state/src/state_file.rs",
        "open_at_start",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/restore_check.rs",
        "planned",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/restore_check.rs",
        "preview_here",
        Role::Administrator,
    ),
    // The name of the state file for the words and the tests of other crates, and its path for
    // the words of an owner type of a part.
    (
        "crates/state/src/state_file.rs",
        "a site outside any function",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file.rs",
        "file_in",
        Role::Administrator,
    ),
    // The part `query_log` in a new file: its steps, in a salvage and in the build of a restore,
    // and the name of the file of the part of an earlier build in the tree of the log, which a
    // start warns of and never opens.
    (
        "crates/state/src/state_file/query_log.rs",
        "steps",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/query_log.rs",
        "older_part",
        Role::Administrator,
    ),
    // The part `query_log` in an archive: its snapshot by a backup, and the checked copies of the
    // redaction report of a restore.
    (
        "crates/state/src/state_file/query_log.rs",
        "query_log_snapshot",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/query_log.rs",
        "query_log_scratch",
        Role::Administrator,
    ),
    // The entry of the part of the query log of an earlier build, in its tree, which the check of an
    // archive refuses.
    (
        "crates/state/src/backup/parts.rs",
        "older_query_log_part",
        Role::Administrator,
    ),
    // The part `serials` in an archive: its snapshot by a backup, the scratch state file of a copy
    // or of the preview of a restore, and the steps of the copy of an older build.
    (
        "crates/state/src/state_file/serials.rs",
        "witness_snapshot",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/serials.rs",
        "scratch_witness",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/serials.rs",
        "steps",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/restore_check.rs",
        "copied",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/restore_check.rs",
        "path",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/restore_check.rs",
        "words",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file.rs",
        "salvage",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file.rs",
        "fresh",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file.rs",
        "copied_accounts",
        Role::Administrator,
    ),
    // The ledger of a new state file at a start, made by its steps, and the look of the root for a
    // first start, which names the file.
    (
        "crates/state/src/state_file.rs",
        "made_ledger",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file.rs",
        "shows_a_first_start",
        Role::Administrator,
    ),
    // The first snapshot of a backup, which copies `auth` and `control` from one read, the scratch
    // ledger of a copy, and the steps of a ledger of an older build in a file of its own.
    (
        "crates/state/src/state_file/ledger.rs",
        "first_snapshot",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/ledger.rs",
        "scratch_ledger",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/ledger.rs",
        "stepped",
        Role::Administrator,
    ),
    // The part `auth` in an archive: its check before the mark of a restore. And the copy of the
    // accounts of the node that a salvage runs, checked by a restore before its mark.
    (
        "crates/state/src/state_file/accounts.rs",
        "accounts_can_restore",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/restore_check.rs",
        "accounts_copy",
        Role::Administrator,
    ),
    // The build of the state file of a restore, before its mark: the copy of the node file and its
    // recovery in the folder of the build, the make of the build and the copy of each part into it,
    // its check, its fold and its rename to the name of the new file of a restore, and the name of
    // its state file in its folder.
    (
        "crates/state/src/state_file/build.rs",
        "node_copied",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/build.rs",
        "parts",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/build.rs",
        "restore_build",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/build.rs",
        "restore_built",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/build.rs",
        "file",
        Role::Administrator,
    ),
    // The join of the staged ledger to the build.
    (
        "crates/state/src/state_file/build.rs",
        "ledger_joined",
        Role::Administrator,
    ),
    // The check of the build whether a start salvages the node file: its accounts and its ledger
    // copied into a scratch state file beside the build.
    (
        "crates/state/src/state_file/build.rs",
        "salvaged",
        Role::Administrator,
    ),
    // The fixtures of the tests of other crates: a table of the part `auth` broken, and the write
    // lock of the file held, each on a connection of its own to the state file, the store of a
    // command on a file that a start made first, and the new state file of a restore put in place
    // by its build.
    (
        "crates/state/src/state_file/testing.rs",
        "restored_in_place",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "break_table",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "command_store",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "witness",
        Role::Administrator,
    ),
    // The fixtures of the ledger in the state file: the file of a test with the ledger, with the
    // ledger at given steps, with every part but `serials`, with the part `serials` dropped, and a
    // ledger file of an older build.
    (
        "crates/state/src/state_file/testing.rs",
        "control",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "ledger_through",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "ledger_with",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "state_file_made",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "witness_dropped",
        Role::Administrator,
    ),
    // The rows of the part `query_log` by hand, for the tests of a backup and a restore.
    (
        "crates/state/src/state_file/testing.rs",
        "query_log_logged",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "query_log_read",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "query_log_page_damaged",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "query_log_dropped",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "older_ledger_file",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "ledger_version_read_only",
        Role::Administrator,
    ),
    // A fixture of the tests: the file of the accounts of an older build, which the rewrite takes.
    (
        "crates/state/src/auth/older.rs",
        "older_accounts_file",
        Role::Owner("accounts file of an older build"),
    ),
    (
        "crates/state/src/state_file/testing.rs",
        "hold_writes",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/check.rs",
        "parts",
        Role::Administrator,
    ),
    (
        "crates/state/src/state_file/check.rs",
        "checked",
        Role::Administrator,
    ),
    // The read of each part with no write that refuses a part past the build before any writer.
    (
        "crates/state/src/state_file/check.rs",
        "later_refused",
        Role::Administrator,
    ),
    // The backup and the restore name the state file, whose times a restore empties and which no
    // archive holds.
    (
        "crates/state/src/backup.rs",
        "state_file_names",
        Role::Administrator,
    ),
    (
        "crates/state/src/backup.rs",
        "reserved",
        Role::Administrator,
    ),
    // The rewrite names the state file, its store, and the files of a publication that block it.
    (
        "crates/state/src/rewrite/stores.rs",
        "file",
        Role::Administrator,
    ),
    (
        "crates/state/src/rewrite/stores.rs",
        "spec",
        Role::Administrator,
    ),
    // The reference of a part that the copy of a part builds in memory: no store.
    (
        "crates/state/src/part_copy/schema.rs",
        "reference",
        Role::InMemory,
    ),
    // The attach of the source of a copy of a part, to read alone.
    (
        "crates/state/src/part_copy/attach.rs",
        "attach",
        Role::Administrator,
    ),
    (
        "crates/query-log/src/lib.rs",
        "write_old_log",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "open",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/writer/opening.rs",
        "open_in_thread",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "settle",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "alter_log",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/lib.rs",
        "hold_read",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/open.rs",
        "open_committing_with",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/open.rs",
        "open_committing_within",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/open.rs",
        "open",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/gate.rs",
        "version",
        Role::Owner("telemetry.sqlite"),
    ),
    (
        "crates/query-log/src/mount.rs",
        "read_only",
        Role::Owner("telemetry.sqlite"),
    ),
    // The open of the part of the query log in the state file, which the step of a start made.
    (
        "crates/query-log/src/part.rs",
        "start",
        Role::Part("query_log"),
    ),
    // The read of the redaction records of the part, read only, for the list of a restore and for
    // the take-up of a job.
    (
        "crates/query-log/src/part.rs",
        "read_redactions",
        Role::Part("query_log"),
    ),
    // The name of a file of the state file at the top of the tree of the query log, where an
    // earlier build kept the part, which the copy of the tree of a backup leaves out.
    (
        "crates/query-log/src/backup.rs",
        "is_older_part",
        Role::Administrator,
    ),
    // The fixture of a state file of the tests and the benches, behind `test-support`: the file
    // with the part, as the step of a start makes it.
    (
        "crates/query-log/src/testing.rs",
        "state_file",
        Role::Administrator,
    ),
    // The probe of the move aside of a damaged query log: a connection that folds the write-ahead
    // log in and closes, so the start can tell whether another process holds the file.
    (
        "crates/query-log/src/damage.rs",
        "unheld",
        Role::Owner("telemetry.sqlite"),
    ),
    // A fixture of the tests behind `test-support` and debug assertions: a whole query log at
    // version 19, which the damage of the tests then writes over.
    (
        "crates/query-log/src/testing.rs",
        "whole_at_nineteen",
        Role::Owner("telemetry.sqlite"),
    ),
];

/// The module of each store: the files whose path starts so may own it.
const MODULES: [(&str, &str); 3] = [
    ("accounts file of an older build", "crates/state/src/auth"),
    ("ledger file of an older build", "crates/state/src/control"),
    ("telemetry.sqlite", "crates/query-log/src/"),
];

/// The calls that open a SQLite connection: those of `rusqlite`, and the open functions of this
/// crate. An attach of a database in the text of a statement opens one too ([`attaches`]).
const OPENS: [&str; 13] = [
    "Connection::open",
    "open_as(",
    "open_versioned(",
    "open_committing_with(",
    "open_committing_within(",
    "online_backup(",
    "open::open(",
    "open_part(",
    "open_part_read_only(",
    "open_part_made(",
    "part::make(",
    "migrate_part(",
    "open_administrator(",
];

/// The offsets in `text` of each word `attach`, in any case, that a white space follows inside a
/// string literal: the attach of a database in the text of a statement, such as `ATTACH ?1 AS out`
/// or `attach database ?1 as x`. Comments, char literals and raw strings are read as Rust reads
/// them, so a quote in a comment does not start a literal.
fn attaches(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    // An escape of a white space in a literal that is not raw, `\n`, `\t` or `\r`, stands for one.
    let escaped = |raw: bool, text: &str| {
        !raw && ["\\n", "\\t", "\\r"]
            .iter()
            .any(|escape| text.starts_with(escape) || text.ends_with(escape))
    };
    let scan = |from: usize, to: usize, raw: bool, found: &mut Vec<usize>| {
        let literal = text[from..to].to_ascii_lowercase();
        for (offset, _) in literal.match_indices("attach") {
            let (head, tail) = (&literal[..offset], &literal[offset + 6..]);
            let before = head.chars().next_back();
            let word = before.is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
                || (head.len() >= 2 && escaped(raw, &head[head.len() - 2..]));
            let space = tail.chars().next().is_some_and(char::is_whitespace)
                || escaped(raw, tail.get(..2).unwrap_or(""));
            if word && space {
                found.push(from + offset);
            }
        }
    };
    while at < bytes.len() {
        match bytes[at] {
            b'/' if bytes.get(at + 1) == Some(&b'/') => {
                at = text[at..]
                    .find('\n')
                    .map_or(bytes.len(), |end| at + end + 1);
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                at = text[at + 2..]
                    .find("*/")
                    .map_or(bytes.len(), |end| at + 2 + end + 2);
            }
            b'\'' => {
                // A char literal, such as '"' or '\'', or the quote of a lifetime.
                at = match (bytes.get(at + 1), bytes.get(at + 2), bytes.get(at + 3)) {
                    (Some(b'\\'), _, _) => text[at + 2..]
                        .find('\'')
                        .map_or(bytes.len(), |end| at + 2 + end + 1),
                    (Some(_), Some(b'\''), _) => at + 3,
                    _ => at + 1,
                };
            }
            b'r' if matches!(bytes.get(at + 1), Some(b'"' | b'#'))
                && (at == 0
                    || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_')) =>
            {
                let hashes = bytes[at + 1..].iter().take_while(|b| **b == b'#').count();
                let open = at + 1 + hashes;
                if bytes.get(open) != Some(&b'"') {
                    at += 1;
                    continue;
                }
                let close = format!("\"{}", "#".repeat(hashes));
                let end = text[open + 1..]
                    .find(&close)
                    .map_or(bytes.len(), |end| open + 1 + end);
                scan(open + 1, end, true, &mut found);
                at = end + close.len();
            }
            b'"' => {
                let mut end = at + 1;
                while end < bytes.len() && bytes[end] != b'"' {
                    end += if bytes[end] == b'\\' { 2 } else { 1 };
                }
                let end = end.min(bytes.len());
                scan(at + 1, end, false, &mut found);
                at = end + 1;
            }
            _ => at += 1,
        }
    }
    found
}

/// The offsets in `text` of each call of [`OPENS`] and of each attach of [`attaches`].
fn opens(text: &str) -> Vec<usize> {
    let mut found: Vec<usize> = OPENS
        .iter()
        .flat_map(|call| text.match_indices(call).map(|(at, _)| at))
        .chain(attaches(text))
        .collect();
    found.sort_unstable();
    found
}

/// The byte after the bracket that closes the one at `open`, or the end of `text`.
fn after_closing(text: &str, open: usize, opening: u8, closing: u8) -> usize {
    let mut depth = 0usize;
    for (at, byte) in text.bytes().enumerate().skip(open) {
        if byte == opening {
            depth += 1;
        } else if byte == closing {
            depth -= 1;
            if depth == 0 {
                return at + 1;
            }
        }
    }
    text.len()
}

/// The start of each attribute of a test, built from parts so that a scan of the sources for
/// attributes does not take them for one.
fn test_attributes() -> [String; 2] {
    [
        concat!("#[", "cfg", "(test)]").to_owned(),
        concat!("#[", "cfg", "(all(test,").to_owned(),
    ]
}

/// The byte ranges of the items behind an attribute of a test: a module, a function, an `impl`, a
/// type. An attribute on a statement or a field marks no item.
fn test_items(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for pattern in test_attributes() {
        for (start, _) in text.match_indices(&pattern) {
            let mut at = after_closing(text, start + 1, b'[', b']');
            loop {
                let rest = &text[at..];
                let trimmed = rest.trim_start();
                at += rest.len() - trimmed.len();
                if trimmed.starts_with("#[") {
                    at = after_closing(text, at + 1, b'[', b']');
                } else if trimmed.starts_with("//") {
                    at += trimmed.find('\n').map_or(trimmed.len(), |end| end + 1);
                } else {
                    break;
                }
            }
            let mut item = &text[at..];
            if item.starts_with("pub(") {
                item = item.split_once(") ").map_or(item, |(_, rest)| rest);
            }
            item = item.strip_prefix("pub ").unwrap_or(item);
            let is_item = ["mod ", "fn ", "impl", "struct ", "enum ", "const fn "]
                .iter()
                .any(|keyword| item.starts_with(keyword));
            if !is_item {
                continue;
            }
            let Some(body) = text[at..].find(['{', ';']).map(|offset| at + offset) else {
                continue;
            };
            let end = match text.as_bytes()[body] {
                b';' => body + 1,
                _ => after_closing(text, body, b'{', b'}'),
            };
            ranges.push((start, end));
        }
    }
    ranges
}

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The production files of `state` and `query-log`, by their path under the repository, with
/// their text. A file of tests by its name, and a module that its parent declares behind an
/// attribute of a test, are left out.
fn production_files() -> Vec<(String, String)> {
    let mut all = Vec::new();
    for base in ["crates/state/src", "crates/query-log/src"] {
        let mut walk = vec![root().join(base)];
        while let Some(directory) = walk.pop() {
            for entry in std::fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    all.push(path);
                }
            }
        }
    }
    let mut test_modules = BTreeSet::new();
    for path in &all {
        let text = std::fs::read_to_string(path).unwrap();
        let children = match path.file_name().unwrap().to_str().unwrap() {
            "lib.rs" | "mod.rs" => path.parent().unwrap().to_path_buf(),
            _ => path.with_extension(""),
        };
        for (start, end) in test_items(&text) {
            let item = &text[start..end];
            if let Some(name) = item
                .split_whitespace()
                .skip_while(|word| *word != "mod")
                .nth(1)
                .and_then(|name| name.strip_suffix(';'))
            {
                test_modules.insert(children.join(name));
            }
        }
    }
    let mut files = Vec::new();
    for path in all {
        let name = path.file_name().unwrap().to_string_lossy();
        let is_test = name.ends_with("_tests.rs")
            || name == "tests.rs"
            || path.components().any(|part| part.as_os_str() == "tests")
            || test_modules
                .iter()
                .any(|module| path.with_extension("") == *module || path.starts_with(module));
        if is_test {
            continue;
        }
        let shown = path
            .strip_prefix(root())
            .unwrap()
            .display()
            .to_string()
            .replace('\\', "/");
        files.push((shown, std::fs::read_to_string(&path).unwrap()));
    }
    files.sort();
    files
}

/// The names under which `text` knows `Connection`: the name, and each alias of a `use`.
fn connection_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::from(["Connection".to_owned()]);
    for (at, _) in text.match_indices("Connection as ") {
        let alias: String = text[at + "Connection as ".len()..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !alias.is_empty() {
            names.insert(alias);
        }
    }
    names
}

/// Whether `signature` names one of `names` as a whole word.
fn names_one(signature: &str, names: &BTreeSet<String>) -> bool {
    names.iter().any(|name| {
        signature.match_indices(name.as_str()).any(|(at, _)| {
            let before = signature[..at].chars().next_back();
            let after = signature[at + name.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    })
}

/// The items of `text` outside the tests that hand out a connection, by their name: a `pub`
/// function whose return or callback names one, a `pub` field, type, static or constant of one,
/// a `pub use` of one, and a `pub use` with a glob in a file that knows the type, which the scan
/// cannot resolve.
fn exposures(text: &str) -> Vec<String> {
    let names = connection_names(text);
    let tests = test_items(text);
    let mut found = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        if tests.iter().any(|(from, to)| (*from..*to).contains(&start)) {
            continue;
        }
        let trimmed = line.trim_start();
        let Some(item) = trimmed.strip_prefix("pub ") else {
            continue;
        };
        let at = start + (line.len() - trimmed.len());
        // A function, a type, a static, a constant and a re-export run to their body or their end.
        // A field ends with its line.
        let whole = ["fn ", "use ", "type ", "static ", "const ", "struct "]
            .iter()
            .any(|word| item.starts_with(word));
        let end = match whole {
            true => text[at..]
                .find(['{', ';'])
                .map_or(text.len(), |offset| at + offset),
            false => start + line.len(),
        };
        let signature = &text[at..end];
        if let Some(rest) = item.strip_prefix("fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let returned = signature.split_once("->").map_or("", |(_, ret)| ret);
            let callback = ["Fn(", "FnMut(", "FnOnce("]
                .iter()
                .filter_map(|word| signature.find(word))
                .any(|from| names_one(&signature[from..], &names));
            if names_one(returned, &names) || callback {
                found.push(name);
            }
        } else if item.starts_with("use ") {
            let known = names.iter().any(|name| text.contains(name.as_str()));
            if signature.contains('*') && known {
                found.push(String::from("a glob re-export"));
            } else if names_one(signature, &names) {
                found.push(String::from("a re-export"));
            }
        } else if let Some(rest) = item.strip_prefix("struct ") {
            // A tuple struct hands out what a `pub` field of it holds. A private field keeps it.
            let fields = rest.split_once('(').map_or("", |(_, fields)| fields);
            let open = fields
                .split(',')
                .any(|field| field.trim_start().starts_with("pub ") && names_one(field, &names));
            if open {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                found.push(name);
            }
        } else if names_one(signature, &names) {
            let name: String = item
                .trim_start_matches("type ")
                .trim_start_matches("static ")
                .trim_start_matches("const ")
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            found.push(name);
        }
    }
    found
}

/// Whether `function` of `text` opens something, and each of its opens is
/// `Connection::open_in_memory`.
fn opens_in_memory_alone(text: &str, function: &str) -> bool {
    let Some(start) = text.find(&format!("fn {function}(")) else {
        return false;
    };
    let Some(open) = text[start..].find('{').map(|offset| start + offset) else {
        return false;
    };
    let body = &text[open..after_closing(text, open, b'{', b'}')];
    let opens = opens(body);
    !opens.is_empty()
        && opens
            .iter()
            .all(|at| body[*at..].starts_with("Connection::open_in_memory("))
}

/// The sites of `text` outside the tests that open a connection, by the function that holds each.
fn opening_sites(text: &str) -> Vec<String> {
    let tests = test_items(text);
    let mut found = Vec::new();
    {
        for at in opens(text) {
            if tests.iter().any(|(from, to)| (*from..*to).contains(&at)) {
                continue;
            }
            let line_start = text[..at].rfind('\n').map_or(0, |end| end + 1);
            let line = text[line_start..]
                .lines()
                .next()
                .unwrap_or_default()
                .trim_start();
            // A comment, and the definition of a function of that name, open nothing.
            if line.starts_with("//") || line.contains("fn ") {
                continue;
            }
            let Some(function) = text[..at].rmatch_indices("fn ").find_map(|(start, _)| {
                let name: String = text[start + 3..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                (!name.is_empty()).then_some(name)
            }) else {
                found.push(String::from("a site outside any function"));
                continue;
            };
            found.push(function);
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Only the four hooks of the tests hand out a connection, and each is found. Break: give
/// `ControlStore` a `pub fn connection(&self) -> &Connection`, and this fails.
#[test]
fn only_the_hooks_of_the_tests_hand_out_a_connection() {
    let mut problems = Vec::new();
    let mut matched = vec![false; EXPOSED.len()];
    for (path, text) in production_files() {
        for item in exposures(&text) {
            match EXPOSED
                .iter()
                .position(|(file, name)| path == *file && item == *name)
            {
                Some(index) => matched[index] = true,
                None => problems.push(format!("{path}: {item} hands out a connection")),
            }
        }
    }
    for (index, (file, name)) in EXPOSED.iter().enumerate() {
        if !matched[index] {
            problems.push(format!("{file}: {name} is listed and not found"));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The fault of the row `(file, function, role)` of `SITES`, if the role does not fit the file:
/// an owner outside the module of its store, a part outside the module of its part or of a part
/// that the table does not know, and an administrator that is none of [`ADMINISTRATORS`].
fn role_problem(file: &str, function: &str, role: Role) -> Option<String> {
    match role {
        Role::Owner(store) => {
            let Some((_, module)) = MODULES.iter().find(|(name, _)| *name == store) else {
                return Some(format!(
                    "{file}: {function} opens {store}, which MODULES does not list"
                ));
            };
            (!in_module(file, module))
                .then(|| format!("{file}: {function} opens {store} outside {module}"))
        }
        Role::Part(part) => match PART_MODULES.iter().find(|(name, _)| *name == part) {
            None => Some(format!(
                "{file}: {function} opens the part {part}, which PART_MODULES does not list"
            )),
            Some((_, module)) => (!in_module(file, module))
                .then(|| format!("{file}: {function} opens the part {part} outside {module}")),
        },
        Role::Administrator => {
            (!ADMINISTRATORS.iter().any(|admin| in_module(file, admin))).then(|| {
                format!(
                    "{file}: {function} is no backup, no restore, no rewrite, no attach of the \
                     source of a copy and no open of the state file at a start"
                )
            })
        }
        Role::InMemory => None,
    }
}

/// `text` with each comment and the text of each literal replaced by spaces, newlines and the
/// length in bytes kept, so an offset of the result is an offset of `text`. With `keep_strings`
/// the text of a string literal stays.
fn blank(text: &str, keep_strings: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let pad = |out: &mut String, c: char| {
        if c == '\n' {
            out.push('\n');
        } else {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        }
    };
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        let next = chars.get(at + 1).copied();
        if c == '/' && next == Some('/') {
            while at < chars.len() && chars[at] != '\n' {
                pad(&mut out, chars[at]);
                at += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while at < chars.len() {
                if chars[at] == '/' && chars.get(at + 1) == Some(&'*') {
                    depth += 1;
                    pad(&mut out, '/');
                    pad(&mut out, '*');
                    at += 2;
                } else if chars[at] == '*' && chars.get(at + 1) == Some(&'/') {
                    depth -= 1;
                    pad(&mut out, '*');
                    pad(&mut out, '/');
                    at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    pad(&mut out, chars[at]);
                    at += 1;
                }
            }
        } else if c == 'r'
            && (at == 0 || !ident(chars[at - 1]))
            && matches!(next, Some('"' | '#'))
            && {
                let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
                chars.get(at + 1 + hashes) == Some(&'"')
            }
        {
            let hashes = chars[at + 1..].iter().take_while(|c| **c == '#').count();
            let close: Vec<char> = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            out.push('r');
            out.extend(std::iter::repeat_n('#', hashes));
            out.push('"');
            at += 2 + hashes;
            while at < chars.len() && chars[at..].iter().take(close.len()).ne(close.iter()) {
                if keep_strings {
                    out.push(chars[at]);
                } else {
                    pad(&mut out, chars[at]);
                }
                at += 1;
            }
            out.push_str(&close.iter().collect::<String>());
            at += close.len();
        } else if c == '"' {
            out.push('"');
            at += 1;
            while at < chars.len() && chars[at] != '"' {
                let step = if chars[at] == '\\' { 2 } else { 1 };
                for c in chars[at..(at + step).min(chars.len())].iter() {
                    if keep_strings {
                        out.push(*c);
                    } else {
                        pad(&mut out, *c);
                    }
                }
                at += step;
            }
            out.push('"');
            at += 1;
        } else if c == '\'' && (next == Some('\\') || chars.get(at + 2) == Some(&'\'')) {
            let end = chars[at + 2..]
                .iter()
                .position(|c| *c == '\'')
                .map_or(chars.len(), |end| at + 2 + end + 1);
            for c in &chars[at..end.min(chars.len())] {
                pad(&mut out, *c);
            }
            at = end;
        } else {
            out.push(c);
            at += 1;
        }
    }
    out
}

/// The offsets in `code` of each call of `needle` that is no definition and lies outside
/// `tests`. A needle that starts with a letter must start a word.
fn calls_of(code: &str, tests: &[(usize, usize)], needle: &str) -> Vec<usize> {
    code.match_indices(needle)
        .map(|(at, _)| at)
        .filter(|at| {
            let before = &code[..*at];
            let word = needle.starts_with(|c: char| c.is_alphabetic());
            let whole = !needle.ends_with(|c: char| c.is_alphanumeric() || c == '_')
                || !code[*at + needle.len()..]
                    .starts_with(|c: char| c.is_alphanumeric() || c == '_');
            whole
                && !(word && before.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
                && !before.trim_end().ends_with("fn")
                && !tests.iter().any(|(from, to)| (*from..*to).contains(at))
        })
        .collect()
}

/// The name of the function that holds the byte `at` of `code`, or a note that none does.
fn function_at(code: &str, at: usize) -> String {
    code[..at]
        .rmatch_indices("fn ")
        .find_map(|(start, _)| {
            let name: String = code[start + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .unwrap_or_else(|| String::from("a site outside any function"))
}

/// The tokens of a `use` tree: words, `::`, and the marks `{ } , *`.
fn use_tokens(tree: &str) -> Vec<String> {
    let chars: Vec<char> = tree.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        if c.is_alphanumeric() || c == '_' {
            let start = at;
            while at < chars.len() && (chars[at].is_alphanumeric() || chars[at] == '_') {
                at += 1;
            }
            found.push(chars[start..at].iter().collect());
        } else if c == ':' && chars.get(at + 1) == Some(&':') {
            found.push("::".to_owned());
            at += 2;
        } else {
            if "{},*".contains(c) {
                found.push(c.to_string());
            }
            at += 1;
        }
    }
    found
}

/// The paths of the use tree in `tokens` from `at`, braces expanded, each with the name after its
/// `as`, below `prefix`.
fn use_paths(
    tokens: &[String],
    at: &mut usize,
    prefix: &[String],
) -> Vec<(Vec<String>, Option<String>)> {
    let mut path = prefix.to_vec();
    while let Some(token) = tokens.get(*at) {
        match token.as_str() {
            "," | "}" => break,
            "::" => *at += 1,
            "*" => {
                *at += 1;
                path.push("*".to_owned());
                return vec![(path, None)];
            }
            "{" => {
                *at += 1;
                let mut found = Vec::new();
                loop {
                    found.extend(use_paths(tokens, at, &path));
                    match tokens.get(*at).map(String::as_str) {
                        Some(",") => *at += 1,
                        Some("}") => {
                            *at += 1;
                            break;
                        }
                        _ => break,
                    }
                    if tokens.get(*at).map(String::as_str) == Some("}") {
                        *at += 1;
                        break;
                    }
                }
                return found;
            }
            "as" => {
                *at += 1;
                let alias = tokens.get(*at).cloned();
                *at += 1;
                return vec![(path, alias)];
            }
            word => {
                path.push(word.to_owned());
                *at += 1;
            }
        }
    }
    vec![(path, None)]
}

/// The faults of the `use` items of `code` that are rooted at `sqlite_base`, braces expanded: a
/// rename with `as` of the crate, of `part` or of an item of it, a name of [`PART_ITEMS`] imported
/// alone, and a glob of `part`. Each hides a call that the scans read as `part::name(`.
fn import_problems(file: &str, code: &str) -> Vec<String> {
    let mut bad = Vec::new();
    for (at, _) in code.match_indices("use ") {
        if code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let statement = code[at + 4..].split(';').next().unwrap_or_default();
        let tokens = use_tokens(statement);
        let mut position = 0;
        let mut paths = Vec::new();
        while position < tokens.len() {
            paths.extend(use_paths(&tokens, &mut position, &[]));
            position += 1;
        }
        let namer = FILE_NAMERS.iter().any(|namer| in_module(file, namer));
        for (path, alias) in paths {
            let shown = path.join("::");
            let last = path.last().map(String::as_str).unwrap_or_default();
            // `part` or `publish` before the last segment, whatever the root: a re-export, a chained
            // import and `use sqlite_base::part;` then `use part::make;` all end so.
            let below = |name: &str| {
                path.iter()
                    .position(|word| word == name)
                    .is_some_and(|at| at + 1 < path.len())
            };
            let is = |name: &str| path.iter().any(|word| word == name);
            let crate_renamed = path.first().map(String::as_str) == Some("sqlite_base")
                && (path.len() == 1 || last == "self");
            let raw_renamed = matches!(last, "Backup" | "Connection")
                && (file.starts_with("crates/state/") || file.starts_with("crates/query-log/"));
            if alias.is_some()
                && (crate_renamed || raw_renamed || is("part") || (is("publish") && !namer))
            {
                bad.push(format!(
                    "renames `{shown}` with `as`, which hides its calls"
                ));
            } else if below("part") && PART_ITEMS.contains(&last) {
                bad.push(format!(
                    "imports `{shown}` as a single name. Call `part::{last}`"
                ));
            } else if below("part") && last == "FILE" && !namer {
                bad.push(format!(
                    "imports `{shown}` as a single name. Write `part::FILE`"
                ));
            } else if below("publish") && STAGED_NAMES.contains(&last) && !namer {
                bad.push(format!(
                    "imports `{shown}` as a single name, which names the state file"
                ));
            } else if (below("part") || (below("publish") && !namer)) && last == "*" {
                bad.push(format!(
                    "imports `{shown}` with a glob, which hides its calls"
                ));
            }
        }
    }
    bad
}

/// The `Part::Name` arguments of the call whose name starts at `at`, as the names of the parts, or
/// the reason that one cannot be read.
fn part_arguments(code: &str, at: usize, name: &str) -> Vec<Result<String, String>> {
    let open = at
        + name.len()
        + (code[at + name.len()..].len() - code[at + name.len()..].trim_start().len());
    if code.as_bytes().get(open) != Some(&b'(') {
        return vec![Err("it is used as a value, not called".to_owned())];
    }
    let end = after_closing(code, open, b'(', b')');
    let arguments = &code[open..end];
    let found: Vec<Result<String, String>> = arguments
        .match_indices("Part::")
        .map(|(position, _)| {
            let word: String = arguments[position + 6..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            sqlite_base::part::Part::ALL
                .iter()
                .find(|part| format!("{part:?}") == word)
                .map(|part| part.name().to_owned())
                .ok_or(format!("the part `{word}` is none"))
        })
        .collect();
    if found.is_empty() {
        vec![Err("its part is not written as `Part::Name`".to_owned())]
    } else {
        found
    }
}

/// The offsets in `code` that take a raw connection apart, outside `tests`, with a name for each: the
/// authorizer, an online backup or restore, the handle of SQLite, and `Backup::new`. A method is
/// found after a dot or after `Connection::` (so the method used as a function too), followed by a
/// call or a turbofish. Every `restore` counts, except the one call that is no SQLite: `restore` of
/// the saved settings in `copy` of `part_copy.rs`. `handle` counts after an `unsafe` of its
/// function. `Backup` counts before `::new` and `::new_with_names`.
fn raw_uses(file: &str, code: &str, tests: &[(usize, usize)]) -> Vec<(usize, &'static str)> {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let mut found = Vec::new();
    for name in ["authorizer", "backup", "restore", "handle"] {
        for (at, _) in code.match_indices(name) {
            let before = &code[..at];
            let after = &code[at + name.len()..];
            let reached = before.trim_end().ends_with('.') || before.ends_with("Connection::");
            let rest = after.trim_start();
            if before.ends_with(word)
                || after.starts_with(word)
                || !reached
                || !(rest.starts_with('(') || rest.starts_with("::<"))
                || tests.iter().any(|(from, to)| (*from..*to).contains(&at))
            {
                continue;
            }
            let held = match name {
                "restore" => {
                    !(file == SETTINGS_RESTORE.0 && function_at(code, at) == SETTINGS_RESTORE.1)
                }
                "handle" => {
                    let start = before.rfind("fn ").unwrap_or(0);
                    before[start..].contains("unsafe")
                }
                _ => true,
            };
            if held {
                found.push((at, name));
            }
        }
    }
    for needle in ["Backup::new", "Backup::new_with_names"] {
        found.extend(
            calls_of(code, tests, needle)
                .into_iter()
                .map(|at| (at, needle)),
        );
    }
    found
}

/// The entries of `makers` that no file of `found` (the files with a function that names
/// `part::make`, `migrate_part` or `open_administrator`) is in, so the list grants no right that no
/// code uses.
fn maker_problems(makers: &[&str], found: &[String]) -> Vec<String> {
    makers
        .iter()
        .filter(|entry| !found.iter().any(|file| in_module(file, entry)))
        .map(|entry| {
            format!(
                "{entry} is in MAKERS and no function of it names part::make, migrate_part or \
                 open_administrator"
            )
        })
        .collect()
}

/// What [`site_problems`] finds: the faults, the functions that a scan found, and the functions that
/// call `part::make` or `migrate_part`.
type SiteScan = (Vec<String>, BTreeSet<String>, BTreeSet<String>);

/// What the scans of the one state file find in the file `file` with text `text`: the faults, the
/// functions of the file that a scan found (so a row of `SITES` for each of them is used), against
/// the rows `sites`. The rules:
/// - A function that calls `open_part` is a `Part` row, and each `Part::Name` that it passes is the
///   part of its row. A `Part` row calls `open_part`.
/// - A function that names `part::make` or `migrate_part`, called or used as a value, is an
///   administrator row in a file of `makers`.
/// - A function that takes a raw connection apart ([`raw_uses`]), or names the state file
///   (`part::FILE`, a staged name of the publication, or a string that starts with its name) is an
///   administrator row. A file of [`FILE_NAMERS`] is the publication, and names its files freely.
/// - The imports follow [`import_problems`].
fn site_problems(
    file: &str,
    text: &str,
    sites: &[(&str, &str, Role)],
    makers: &[&str],
) -> SiteScan {
    let code = blank(text, false);
    let with_strings = blank(text, true);
    let tests = test_items(text);
    let role_of = |function: &str| {
        sites
            .iter()
            .find(|(path, name, _)| *path == file && *name == function)
            .map(|(_, _, role)| *role)
    };
    let mut bad = Vec::new();
    let mut seen = BTreeSet::new();
    let mut opens_part = BTreeSet::new();
    let mut made = BTreeSet::new();
    // The open of a part, as a writer or as a reader that writes no page: either is the open of
    // that part, and only a `Part` row of it may hold one. An administrator may also read each
    // part with no write, as the check of the state file at a start does.
    for needle in ["open_part", "open_part_read_only", "open_part_made"] {
        for at in calls_of(&code, &tests, needle) {
            let function = function_at(&code, at);
            seen.insert(function.clone());
            opens_part.insert(function.clone());
            match role_of(&function) {
                Some(Role::Administrator) if needle == "open_part_read_only" => {}
                Some(Role::Part(part)) => {
                    for argument in part_arguments(&code, at, needle) {
                        match argument {
                            Ok(name) if name == part => {}
                            Ok(name) => bad.push(format!(
                                "{file}: {function} opens the part {name}, and its row says {part}"
                            )),
                            Err(reason) => {
                                bad.push(format!("{file}: {function} calls {needle}, and {reason}"))
                            }
                        }
                    }
                }
                _ => bad.push(format!(
                    "{file}: {function} calls {needle} and is no `Part` row of SITES"
                )),
            }
        }
    }
    for (path, name, role) in sites {
        if *path == file && matches!(role, Role::Part(_)) && !opens_part.contains(*name) {
            bad.push(format!(
                "{file}: {name} is a `Part` row and calls no open_part"
            ));
        }
    }
    for needle in ["part::make", "migrate_part", "open_administrator"] {
        for at in calls_of(&code, &tests, needle) {
            let function = function_at(&code, at);
            seen.insert(function.clone());
            made.insert(function.clone());
            let held = role_of(&function) == Some(Role::Administrator)
                && makers.iter().any(|maker| in_module(file, maker));
            if !held {
                bad.push(format!(
                    "{file}: {function} names {needle} and is no administrator row of a file of \
                     MAKERS"
                ));
            }
        }
    }
    let namer = FILE_NAMERS.iter().any(|namer| in_module(file, namer));
    let mut uses: Vec<(usize, String, &str)> = raw_uses(file, &code, &tests)
        .into_iter()
        .map(|(at, name)| (at, name.to_owned(), "takes a raw connection apart with"))
        .collect();
    if !namer {
        for needle in [
            "part::FILE",
            "publish::NEW_FILE",
            "publish::RESTORE_FILE",
            "RESTORE_FILE",
            ".new_file",
            "::new_file(",
        ] {
            uses.extend(
                calls_of(&code, &tests, needle)
                    .into_iter()
                    .map(|at| (at, needle.to_owned(), "names the state file with")),
            );
        }
        uses.extend(
            calls_of(&with_strings, &tests, "\"state.sqlite")
                .into_iter()
                .map(|at| {
                    (
                        at,
                        "a string that starts with state.sqlite".to_owned(),
                        "names the state file with",
                    )
                }),
        );
    }
    for (at, needle, what) in uses {
        let function = function_at(&code, at);
        seen.insert(function.clone());
        if role_of(&function) != Some(Role::Administrator) {
            bad.push(format!(
                "{file}: {function} {what} `{needle}` and is no administrator row of SITES"
            ));
        }
    }
    bad.extend(
        import_problems(file, &code)
            .into_iter()
            .map(|line| format!("{file}: {line}")),
    );
    bad.sort();
    bad.dedup();
    (bad, seen, made)
}

/// Each site that opens a connection is a row of `SITES`, each row matches a site, and an owner
/// opens only from the module of its store. Break: a `Connection::open` of the ledger file of an older build in
/// `state::witness`, and this fails.
#[test]
fn each_store_is_opened_by_its_owner_or_an_administrator() {
    let mut problems = Vec::new();
    let mut matched = vec![false; SITES.len()];
    let mut makers_found: Vec<String> = Vec::new();
    let mut mark = |path: &str, function: &str| {
        if let Some(index) = SITES
            .iter()
            .position(|(file, name, _)| path == *file && function == *name)
        {
            matched[index] = true;
            true
        } else {
            false
        }
    };
    for (path, text) in production_files() {
        for function in opening_sites(&text) {
            if !mark(&path, &function) {
                problems.push(format!(
                    "{path}: {function} opens a store and is not listed"
                ));
            }
        }
        let (found, seen, made) = site_problems(&path, &text, SITES, &MAKERS);
        problems.extend(found);
        for function in seen {
            mark(&path, &function);
        }
        if !made.is_empty() {
            makers_found.push(path.clone());
        }
    }
    for (index, (file, function, role)) in SITES.iter().enumerate() {
        if !matched[index] {
            problems.push(format!("{file}: {function} is listed and opens nothing"));
        }
        problems.extend(role_problem(file, function, *role));
        if *role == Role::InMemory {
            let text = std::fs::read_to_string(root().join(file)).unwrap();
            if !opens_in_memory_alone(&text, function) {
                problems.push(format!(
                    "{file}: {function} opens more than a database in memory"
                ));
            }
        }
    }
    problems.extend(maker_problems(&MAKERS, &makers_found));
    for list in [&ADMINISTRATORS[..], &MAKERS[..]] {
        for entry in list {
            if !SITES
                .iter()
                .any(|(file, _, role)| *role == Role::Administrator && in_module(file, entry))
            {
                problems.push(format!(
                    "{entry} is listed and no administrator row uses it"
                ));
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A row of a database in memory holds only a function whose every open is one in memory. Break:
/// take any open for one in memory, and a function that opens a file passes as one.
#[test]
fn a_database_in_memory_is_held_to_its_open() {
    let memory = "fn reference() -> R {\n    let c = Connection::open_in_memory()?;\n}\n";
    assert!(opens_in_memory_alone(memory, "reference"));
    let file = "fn reference() -> R {\n    let c = Connection::open(path)?;\n}\n";
    assert!(!opens_in_memory_alone(file, "reference"));
    let both = "fn reference() {\n    Connection::open_in_memory();\n    Connection::open(p);\n}\n";
    assert!(!opens_in_memory_alone(both, "reference"));
    for attach in [
        "c.execute(\"ATTACH DATABASE ?1 AS x\")",
        "c.execute(\"ATTACH ?1 AS out\")",
        "c.execute(\"attach database ?1 as x\")",
        "c.execute_batch(r#\"attach\t'x' AS y\"#)",
    ] {
        let text =
            format!("fn reference() {{\n    Connection::open_in_memory();\n    {attach};\n}}\n");
        assert!(!opens_in_memory_alone(&text, "reference"), "{attach}");
    }
    assert!(!opens_in_memory_alone("fn other() {}\n", "reference"));
}

/// The scans find each form that the rules forbid, and leave alone the hooks behind their gate,
/// a parameter of a connection, and the code of the tests. The fixtures write the attribute of a
/// test as `CFG`, for the reason of [`test_attributes`].
#[test]
fn the_scans_find_each_forbidden_form() {
    let fixture = |text: &str| text.replace("CFG", "cfg");
    for exposing in [
        "impl S {\n    pub fn connection(&self) -> &Connection {\n        &self.c\n    }\n}\n",
        "use rusqlite::Connection as Db;\npub fn db(&self) -> &Db {\n    &self.c\n}\n",
        "use rusqlite::{Connection as Raw, params};\npub struct S {\n    pub raw: Raw,\n}\n",
        "use rusqlite::Connection;\npub use inner::*;\n",
        "pub fn with(&self, f: impl Fn(&Connection)) {\n    f(&self.c)\n}\n",
        "pub type Held = std::sync::MutexGuard<'static, Connection>;\n",
        "pub struct Open(pub Connection);\n",
        "#[CFG(any(test, all(debug_assertions, feature = \"test-support\")))]\n\
         pub fn lock_for_tests(&self) -> &Connection {\n    &self.c\n}\n",
    ] {
        assert!(!exposures(&fixture(exposing)).is_empty(), "{exposing}");
    }
    for harmless in [
        "pub fn count(connection: &Connection) -> u64 {\n    0\n}\n",
        "pub(crate) fn connection(&self) -> &Connection {\n    &self.c\n}\n",
        "#[CFG(test)]\nmod tests {\n    pub fn c() -> Connection {\n        todo()\n    }\n}\n",
        "pub use inner::*;\n",
        "pub struct Held<'a>(std::sync::MutexGuard<'a, Connection>);\n",
    ] {
        assert!(exposures(&fixture(harmless)).is_empty(), "{harmless}");
    }

    let second_writer = "fn record(root: &Path) {\n    \
                         let c = Connection::open(root.join(\"telemetry.sqlite\"));\n}\n";
    assert_eq!(opening_sites(second_writer), vec!["record".to_owned()]);
    let direct =
        "fn peek(path: &Path) {\n    let c = rusqlite::Connection::open_with_flags(path, f);\n}\n";
    assert_eq!(opening_sites(direct), vec!["peek".to_owned()]);
    let through_a_variable = "fn make(root: &Path, name: &str) {\n    let file = root.join(name);\n    \
                              open_as(&file, Durability::Relaxed, Freed::Left, M);\n}\n";
    assert_eq!(opening_sites(through_a_variable), vec!["make".to_owned()]);
    let in_a_test = fixture(
        "#[CFG(test)]\nmod tests {\n    fn t() {\n        Connection::open(\"x\");\n    }\n}\n",
    );
    assert!(opening_sites(&in_a_test).is_empty());
    let a_definition = "pub fn open_as(path: &Path) -> Connection {\n    todo()\n}\n";
    assert!(opening_sites(a_definition).is_empty());
    for attach in [
        "\"ATTACH ?1 AS out\"",
        "\"attach database ?1 as x\"",
        "\"SELECT 1;\\nAttach\\t?1 AS x\"",
        "r\"ATTACH ?1 AS x\"",
    ] {
        let text = format!("fn copy(c: &Connection) {{\n    c.execute({attach}, []);\n}}\n");
        assert_eq!(opening_sites(&text), vec!["copy".to_owned()], "{attach}");
    }
    for harmless in [
        "// an \"ATTACH ?1 AS x\" in a comment\n",
        "let q = \"attached rows\";\n",
        "let q = \"reattach x\";\n",
        "let c = '\"'; let d = \"x\"; // ATTACH ?1 AS y\n",
        "let n = attach_source;\n",
    ] {
        let text = format!("fn copy() {{\n    {harmless}}}\n");
        assert!(opening_sites(&text).is_empty(), "{harmless}");
    }
    // A site of a function that the table does not list fails the table: the second writer of
    // the query log in the module of the witness.
    assert!(
        !SITES
            .iter()
            .any(|(file, name, _)| *file == "crates/state/src/witness.rs" && *name == "record")
    );
}

/// Each part is in `PART_MODULES` or in `NOT_OPENED_YET`, once, and the row of each site that opens
/// a part names a part that exists.
#[test]
fn each_part_has_one_module() {
    let mut named: Vec<&str> = PART_MODULES.iter().map(|(name, _)| *name).collect();
    named.extend(NOT_OPENED_YET);
    named.sort_unstable();
    let mut parts: Vec<&str> = sqlite_base::part::Part::ALL
        .iter()
        .map(|part| part.name())
        .collect();
    parts.sort_unstable();
    assert_eq!(
        named, parts,
        "PART_MODULES and NOT_OPENED_YET differ from Part::ALL"
    );
    for (_, _, role) in SITES {
        if let Role::Part(name) = role {
            assert!(
                parts.contains(name),
                "a site opens the part {name}, which is none"
            );
        }
    }
}

/// The part of the query log opens the state file that the step of a start made, and never makes
/// it: against the real rows, its open and its read pass, and a make in its module, an open of the
/// part outside it, an open of another part, and a name of the state file in it each fail. Breaks:
/// keep `crates/query-log/src/part.rs` in `MAKERS` or `ADMINISTRATORS`; no needle `open_part_made`.
#[test]
fn the_part_of_the_query_log_opens_its_part_alone() {
    let part = "crates/query-log/src/part.rs";
    let scan = |file: &str, text: &str| site_problems(file, text, SITES, &MAKERS).0;
    let open =
        "fn start(r: &Path) {\n    part::open_part_made(r, part::Part::QueryLog, M, B);\n}\n";
    let read = "fn read_redactions(r: &Path) {\n    \
        part::open_part_read_only(r, part::Part::QueryLog, M);\n}\n";
    assert_eq!(scan(part, &format!("{open}{read}")), Vec::<String>::new());
    let fails = |file: &str, text: &str, reason: &str| {
        let found = scan(file, text);
        assert!(
            found.iter().any(|line| line.contains(reason)),
            "{file}: {text}: {found:?}"
        );
    };
    fails(
        part,
        &format!("{open}fn make(p: &Path) {{\n    part::make(p);\n}}\n"),
        "make names part::make and is no administrator row of a file of MAKERS",
    );
    fails(
        part,
        &format!("{open}fn steps(c: &C, p: &Path) {{\n    part::migrate_part(c, p, P, M);\n}}\n"),
        "steps names migrate_part",
    );
    fails(
        "crates/query-log/src/flow/begin.rs",
        "fn begin(r: &Path) {\n    part::open_part_made(r, part::Part::QueryLog, M, B);\n}\n",
        "begin calls open_part_made and is no `Part` row of SITES",
    );
    fails(
        part,
        "fn start(r: &Path) {\n    part::open_part_made(r, part::Part::Auth, M, B);\n}\n",
        "start opens the part auth, and its row says query_log",
    );
    fails(
        part,
        "fn start(r: &Path) {\n    part::open_part_made(r, part::Part::QueryLog, M, B);\n    \
         r.join(part::FILE);\n}\n",
        "start names the state file with `part::FILE`",
    );
    fails(
        part,
        "use sqlite_base::part::open_part_made;\nfn start(r: &Path) {\n    \
         part::open_part_made(r, part::Part::QueryLog, M, B);\n}\n",
        "open_part_made",
    );
}

/// The rules of the parts of the one state file fail on a site that breaks them, and pass on one
/// that keeps them. Breaks: a part opened outside its module, and in a sibling file of the module;
/// a part that the table does not know; an administrator outside the list; a call of `part::make`
/// or `migrate_part` outside a maker; the wrong part in the right module; `open_part` under an
/// owner row, under no row, and a `Part` row that does not call it; a raw connection taken apart;
/// the state file named by a path, by its name and by an owner; every form of import that hides a
/// call.
#[test]
fn a_site_that_breaks_a_rule_of_the_parts_fails() {
    let found = |file: &str, role| role_problem(file, "open", role);
    assert!(found("crates/state/src/auth.rs", Role::Part("auth")).is_none());
    assert!(found("crates/state/src/auth/steps.rs", Role::Part("auth")).is_none());
    assert!(
        found("crates/state/src/auth_lock.rs", Role::Part("auth"))
            .is_some_and(|line| line.contains("outside"))
    );
    assert!(
        found(
            "crates/state/src/auth_lock.rs",
            Role::Owner("accounts file of an older build")
        )
        .is_some_and(|line| line.contains("outside"))
    );
    assert!(
        found("crates/state/src/control.rs", Role::Part("auth"))
            .is_some_and(|line| line.contains("opens the part auth outside"))
    );
    assert!(found("crates/state/src/witness.rs", Role::Part("serials")).is_none());
    assert!(
        found("crates/state/src/auth.rs", Role::Part("nothing"))
            .is_some_and(|line| line.contains("does not list"))
    );
    assert!(found("crates/state/src/backup.rs", Role::Administrator).is_none());
    assert!(
        found("crates/state/src/publish/recovery.rs", Role::Administrator)
            .is_some_and(|line| line.contains("no backup"))
    );
    assert!(
        found("crates/state/src/auth.rs", Role::Administrator)
            .is_some_and(|line| line.contains("no backup"))
    );
    assert!(
        found(
            "crates/state/src/witness.rs",
            Role::Owner("ledger file of an older build")
        )
        .is_some_and(|line| line.contains("outside"))
    );
    assert!(in_module(
        "crates/state/src/part_copy/attach.rs",
        "crates/state/src/part_copy/attach.rs"
    ));
    assert!(!in_module(
        "crates/state/src/part_copy/attach_more.rs",
        "crates/state/src/part_copy/attach.rs"
    ));
    assert!(in_module(
        "crates/query-log/src/part.rs",
        "crates/query-log/src/"
    ));

    let rows: &[(&str, &str, Role)] = &[
        ("crates/state/src/auth.rs", "open", Role::Part("auth")),
        (
            "crates/state/src/auth.rs",
            "old",
            Role::Owner("accounts file of an older build"),
        ),
        ("crates/state/src/backup.rs", "copy", Role::Administrator),
        ("crates/state/src/rewrite.rs", "start", Role::Administrator),
        (
            "crates/state/src/part_copy/attach.rs",
            "attach",
            Role::Administrator,
        ),
    ];
    let makers = ["crates/state/src/backup", "crates/state/src/rewrite"];
    let fails = |file: &str, text: &str, reason: &str| {
        let (found, _, _) = site_problems(file, text, rows, &makers);
        assert!(
            found.iter().any(|line| line.contains(reason)),
            "{file}: {text}: {found:?}"
        );
    };
    let passes = |file: &str, text: &str| {
        let (found, _, _) = site_problems(file, text, rows, &makers);
        assert!(found.is_empty(), "{file}: {text}: {found:?}");
    };
    let auth = "crates/state/src/auth.rs";
    // A file of the module with no row, for the rules that need none.
    let other = "crates/state/src/auth/steps.rs";
    // `open_part` and the part of the row.
    passes(
        auth,
        "fn open(r: &Path) {\n    part::open_part(r, Part::Auth, M, Busy::Handled);\n}\n",
    );
    fails(
        auth,
        "fn open(r: &Path) {\n    part::open_part(r, Part::Control, M, Busy::Handled);\n}\n",
        "opens the part control, and its row says auth",
    );
    fails(
        auth,
        "fn open(r: &Path, p: Part) {\n    part::open_part(r, p, M, Busy::Handled);\n}\n",
        "not written as `Part::Name`",
    );
    fails(
        auth,
        "fn old(r: &Path) {\n    part::open_part(r, Part::Auth, M, Busy::Handled);\n}\n",
        "no `Part` row",
    );
    fails(
        auth,
        "fn other(r: &Path) {\n    part::open_part(r, Part::Auth, M, Busy::Handled);\n}\n",
        "no `Part` row",
    );
    fails(
        auth,
        "fn open(r: &Path) {\n    let a = 1;\n}\n",
        "calls no open_part",
    );
    // `open_part_read_only`, the open of a part by a reader that writes no page, under the same
    // rules: a `Part` row of the part, and no open where no row stands.
    passes(
        auth,
        "fn open(r: &Path) {\n    part::open_part_read_only(r, Part::Auth, M);\n}\n",
    );
    fails(
        auth,
        "fn look(r: &Path) {\n    part::open_part_read_only(r, Part::Auth, M);\n}\n",
        "calls open_part_read_only and is no `Part` row",
    );
    fails(
        auth,
        "fn old(r: &Path) {\n    part::open_part_read_only(r, Part::Auth, M);\n}\n",
        "calls open_part_read_only and is no `Part` row",
    );
    fails(
        auth,
        "fn open(r: &Path) {\n    part::open_part_read_only(r, Part::Control, M);\n}\n",
        "opens the part control, and its row says auth",
    );
    fails(
        other,
        "use sqlite_base::part::open_part_read_only;\n",
        "as a single name",
    );
    // An administrator reads each part with no write, and opens no part as a writer.
    let reads = "fn copy(r: &Path, p: Part) {\n    part::open_part_read_only(r, p, M);\n}\n";
    passes("crates/state/src/backup.rs", reads);
    fails(
        "crates/state/src/backup.rs",
        &reads.replace("open_part_read_only(r, p, M)", "open_part(r, p, M, B)"),
        "calls open_part and is no `Part` row",
    );
    passes(
        auth,
        "fn open(r: &Path) {\n    // part::open_part(r, Part::Control)\n    part::open_part(r, Part::Auth, M, B);\n}\n",
    );
    // `part::make` and `migrate_part`.
    let makes = "fn copy(path: &Path) {\n    let c = part::make(path);\n}\n";
    passes("crates/state/src/backup.rs", makes);
    fails(
        "crates/state/src/part_copy/attach.rs",
        &makes.replace("copy", "attach"),
        "MAKERS",
    );
    fails(auth, &makes.replace("copy", "old"), "MAKERS");
    // `open_administrator`, which opens the file with no authorizer, as `part::make` does.
    let administers = "fn copy(root: &Path) {\n    let c = part::open_administrator(root);\n}\n";
    passes("crates/state/src/backup.rs", administers);
    fails(auth, &administers.replace("copy", "old"), "MAKERS");
    fails(
        "crates/state/src/part_copy/attach.rs",
        &administers.replace("copy", "attach"),
        "MAKERS",
    );
    fails(
        auth,
        "use sqlite_base::part::open_administrator;\n",
        "as a single name",
    );
    fails(
        "crates/state/src/rewrite.rs",
        "fn other(c: &Connection) {\n    migrate_part(c, p, part, m);\n}\n",
        "no administrator row",
    );
    passes(
        "crates/state/src/rewrite.rs",
        "fn start(c: &Connection) {\n    sqlite_base::part::migrate_part(c, p, part, m);\n}\n",
    );
    // A raw connection, and the state file.
    for raw in [
        "c.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)",
        "c.authorizer(Some(allow))",
        "source.backup(&mut out)",
        "Backup::new(&a, &mut b)",
        "Backup::new_with_names(&a, MAIN_DB, &mut b, MAIN_DB)",
        "rusqlite::backup::Backup::new_with_names(&a, MAIN_DB, &mut b, \"main\")",
        "c.restore(\"main\", path, None::<fn(Progress)>)",
        "rusqlite::backup::Backup::new(&a, &mut b)",
        "c.authorizer::<fn(AuthContext<'_>) -> Authorization>(None)",
        "Connection::authorizer(&c, None::<fn(AuthContext<'_>) -> Authorization>)",
        "Connection::backup(&c, MAIN_DB, path, None)",
        "c.restore(MAIN_DB, path, None::<fn(Progress)>)",
        "Connection::restore(&c, MAIN_DB, path, None::<fn(Progress)>)",
        "unsafe { c.handle() }",
    ] {
        let text = format!("fn old(c: &Connection) {{\n    {raw};\n}}\n");
        fails(auth, &text, "takes a raw connection apart");
        passes("crates/state/src/backup.rs", &text.replace("old", "copy"));
    }
    // The same words on a value that is no raw connection pass.
    passes(
        other,
        "fn old(root: &Path) {\n    let h = root.handle();\n}\n",
    );
    for staged in [
        "Connection::open(root.join(state::publish::NEW_FILE))",
        "Connection::open(root.join(publish::RESTORE_FILE))",
        "Connection::open(root.join(RESTORE_FILE))",
        "Connection::open(root.join(kind.new_file()))",
        "Connection::open(root.join(Kind::new_file(&kind)))",
        "Connection::open(root.join(\"state.sqlite.new\"))",
        "Connection::open(root.join(\"state.sqlite.restore\"))",
    ] {
        let text = format!("fn old(root: &Path) {{\n    let c = {staged};\n}}\n");
        fails(auth, &text, "names the state file");
        passes("crates/state/src/backup.rs", &text.replace("old", "copy"));
        passes("crates/state/src/publish/recovery.rs", &text);
    }
    for staged in [
        "use crate::publish::NEW_FILE;",
        "use crate::publish::{RESTORE_FILE, Kind};",
        "use crate::publish::Kind::new_file;",
    ] {
        fails(other, &format!("{staged}\n"), "state file");
    }
    for glob in ["use crate::publish::*;", "use crate::publish::Kind::*;"] {
        fails(other, &format!("{glob}\n"), "with a glob");
    }
    fails(other, "use crate::publish as p;\n", "with `as`");
    for renamed in [
        "use rusqlite::backup::Backup as Copy;",
        "use rusqlite::{Connection as Db, Result};",
        "use rusqlite::Connection as Db;",
    ] {
        for file in [other, "crates/query-log/src/open.rs"] {
            fails(file, &format!("{renamed}\n"), "with `as`");
        }
    }
    fails(
        other,
        "use rusqlite::backup::Backup as Copy;\nfn old() {\n    Copy::new(&a, &mut b);\n}\n",
        "with `as`",
    );
    passes(other, "use rusqlite::{Connection, backup::Backup};\n");
    passes("crates/state/src/publish.rs", "use crate::publish::*;\n");
    passes(
        "crates/state/src/part_copy.rs",
        "fn copy() {\n    let r = saved.restore(connection);\n}\n",
    );
    fails(
        "crates/state/src/part_copy.rs",
        "fn other() {\n    let r = saved.restore(connection);\n}\n",
        "takes a raw connection apart",
    );
    passes(other, "use crate::publish::{AtStart, Kind};\n");
    passes(
        "crates/state/src/publish/recovery.rs",
        "use super::{NEW_FILE, RESTORE_FILE};\n",
    );
    // A function used as a value, and the maker rule with no maker.
    for value in [
        "let f = part::make;",
        "let f = migrate_part;",
        "c.map(part::make)",
        "let f = sqlite_base::part::migrate_part;",
    ] {
        let text = format!("fn old() {{\n    {value}\n}}\n");
        fails(auth, &text, "names");
        fails("crates/state/src/part_copy/attach.rs", &text, "MAKERS");
    }
    fails(
        auth,
        "fn open() {\n    let f = part::open_part;\n}\n",
        "used as a value",
    );
    let (found, _, made) = site_problems(
        "crates/state/src/backup.rs",
        "fn copy(p: &Path) {\n    part::make(p);\n}\n",
        rows,
        &[],
    );
    assert!(
        found.iter().any(|line| line.contains("MAKERS")),
        "{found:?}"
    );
    assert!(made.contains("copy"));
    let files = vec!["crates/state/src/backup.rs".to_owned()];
    assert!(maker_problems(&["crates/state/src/backup"], &files).is_empty());
    assert!(maker_problems(&[], &files).is_empty());
    assert!(maker_problems(&["crates/state/src/rewrite"], &files)[0].contains("is in MAKERS"));
    assert!(maker_problems(&["crates/state/src/backup"], &[])[0].contains("is in MAKERS"));
    let named = "fn old(root: &Path) {\n    let c = Connection::open(root.join(part::FILE));\n}\n";
    fails(auth, named, "names the state file");
    passes("crates/state/src/backup.rs", &named.replace("old", "copy"));
    fails(
        auth,
        "fn old(root: &Path) {\n    let c = Connection::open(root.join(\"state.sqlite\"));\n}\n",
        "names the state file",
    );
    passes(
        other,
        "fn old(root: &Path) {\n    // part::FILE and \"state.sqlite\" in a comment\n    let n = \"state.sqlitex\";\n}\n",
    );
    passes(
        other,
        &"#[CFG(test)]\nmod tests {\n    fn t() {\n        part::make(p);\n        c.authorizer(None);\n    }\n}\n"
            .replace("CFG", "cfg"),
    );
    // The imports, grouped and renamed.
    for hidden in [
        "use sqlite_base::part::make;",
        "use sqlite_base::part::{Busy, make};",
        "use sqlite_base::{part::make, open};",
        "use sqlite_base::{open, part::{self, Busy, make}};",
        "use sqlite_base::part::{self as p};",
        "use sqlite_base::part as p;",
        "use sqlite_base::{part as p, open};",
        "use sqlite_base::part::migrate_part as steps;",
        "use sqlite_base::part::{open_part as op, Part};",
        "use sqlite_base::part::open_part;",
        "use sqlite_base::part::*;",
        "use sqlite_base as sb;",
        "use sqlite_base::{self as sb};",
        "use sqlite_base::part;\nuse part::make;",
        "use sqlite_base::part;\nuse part::{open_part, Part};",
        "use crate::part::make;",
        "use crate::part::{migrate_part};",
        "use other::part::make;",
        "use other::{part::make};",
        "use super::part::open_part as op;",
        "pub use sqlite_base::part::{migrate_part};",
    ] {
        let (problems, _, _) = site_problems(other, &format!("{hidden}\n"), rows, &makers);
        assert!(
            problems.iter().any(|line| line.contains("as`")
                || line.contains("single name")
                || line.contains("glob")),
            "{hidden}: {problems:?}"
        );
    }
    for harmless in [
        "use sqlite_base::part::{self, Busy, Part};",
        "use sqlite_base::part::{Busy, Part, SCHEMA_PARTS};",
        "use sqlite_base::{open, part};",
        "use sqlite_base::open::Migration;",
        "use other::parts::make;",
        "/// use sqlite_base::part::make;",
    ] {
        passes(other, &format!("{harmless}\n"));
    }
    passes(
        "crates/state/src/publish.rs",
        "use sqlite_base::part::{FILE, Part};\n",
    );
    fails(
        other,
        "use sqlite_base::part::{FILE, Part};\n",
        "Write `part::FILE`",
    );
    // The table of today holds each rule.
    for (file, function, role) in SITES {
        assert!(
            role_problem(file, function, *role).is_none(),
            "{file}: {function}"
        );
    }
}
