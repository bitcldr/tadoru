//! The part `auth` in the state file: its copy whole by a salvage, its refusal where it does not
//! copy, and its place in a restore, from an archive or kept.

use crate::Vouch;
use std::path::Path;

use rusqlite::Connection;
use sqlite_base::part::{FILE, Part};
use tadoru_core::{Role, UnixSeconds};

use super::*;
use crate::Session;
use crate::state_file::testing::{break_table, command_store, state_file};

/// The verifier of the accounts of these tests.
const VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$held";

/// Make the account `name` with a session of its own, `<name>-session`, in the state file of
/// `root`, which a start made.
pub(super) fn with_a_session(root: &Path, name: &str) {
    let store = command_store(root).unwrap();
    let account = store
        .create_account(
            name,
            Role::Admin,
            None,
            Some(VERIFIER),
            Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    let session = Session {
        id: format!("{name}-session"),
        verifier: format!("{name}-verifier"),
        account: account.id,
        csrf: format!("{name}-csrf"),
        created_at: UnixSeconds::new(100),
        expires_at: UnixSeconds::new(i64::MAX),
    };
    assert!(
        store
            .start_session(
                &session,
                &store.account(&session.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
}

/// The names of the accounts of the state file of `root`, and whether the session of each stands.
fn accounts_of(root: &Path) -> Vec<(String, bool)> {
    let store = AuthStore::open(root).unwrap();
    store
        .accounts()
        .unwrap()
        .into_iter()
        .map(|account| {
            let session = store.session(&format!("{}-session", account.name)).unwrap();
            (account.name, session.is_some())
        })
        .collect()
}

/// Drop the table of the times of the state file of `root`, so the part `record_times` does not
/// read and the next start salvages the file.
fn damage_times(root: &Path) {
    Connection::open(root.join(FILE))
        .unwrap()
        .execute_batch("DROP TABLE times")
        .unwrap();
}

/// The bytes of each name of `root`, by name. A read of the file in WAL mode can leave an empty
/// `-wal` and a `-shm`, which hold no row, so those are left out.
fn files_of(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let bytes = std::fs::read(entry.path()).unwrap_or_default();
            (name, bytes)
        })
        .filter(|(name, bytes)| {
            !name.ends_with("-shm") && !(name.ends_with("-wal") && bytes.is_empty())
        })
        .collect();
    files.sort();
    files
}

/// The copy of the part that a backup takes of the state file of `root`, in `directory`.
fn snapshot(root: &Path, directory: &Path) -> std::path::PathBuf {
    accounts_snapshot(root, directory)
        .unwrap()
        .expect("a state file stands")
}

/// Build the state file of a restore with the accounts `accounts` over the state root `root`, and
/// put it in place, as a restore does.
fn restored(root: &Path, accounts: Option<&Path>) -> Result<Built, StateFileError> {
    // The decision of a preflight: the part of a file that stands stays, and a root with no file
    // has no witness.
    let witness = match root.join(FILE).exists() {
        true => crate::state_file::RestoreWitness::Kept,
        false => crate::state_file::RestoreWitness::Unmade,
    };
    crate::state_file::testing::restored_in_place(root, accounts, witness, false)
}

/// A salvage of a file whose times do not read copies the accounts whole into the new file, their
/// sessions with them, since they are this node's. Break: make the part `auth` of the new file of
/// a salvage empty, and alice is gone.
#[test]
fn a_salvage_copies_the_accounts_whole() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    damage_times(root.path());
    let mut opened = open_at_start(root.path(), &mut |_| {}).unwrap();
    assert!(matches!(
        opened.record_times().unwrap().found,
        crate::record_times::TimesFound::Damaged { .. }
    ));
    drop(opened);
    assert_eq!(accounts_of(root.path()), [(String::from("alice"), true)]);
}

/// A salvage whose accounts do not copy whole, here with no table `tokens`, refuses with the part
/// named, and changes no file: the damaged file stays as it is, and no new file stays. Break: make
/// the part `auth` of the new file by its steps in place of the copy, and the salvage passes.
#[test]
fn a_salvage_over_accounts_that_do_not_copy_refuses_and_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    damage_times(root.path());
    break_table(root.path(), "tokens").unwrap();
    let before = files_of(root.path());
    let refused = open_at_start(root.path(), &mut |_| {}).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Auth,
                ..
            }
        ),
        "{refused}"
    );
    assert!(
        refused.to_string().contains("Restore an archive"),
        "{refused}"
    );
    assert_eq!(files_of(root.path()), before);
}

/// An account that is off, its mark and its resting token go with the accounts through a backup and a
/// restore, through a rewrite and through a salvage. Break: a copy of the part that leaves out a new column.
#[test]
fn an_account_that_is_off_stays_off_in_a_copy() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let by = tadoru_core::Acting::cli("test", "test");
    let store = command_store(root.path()).unwrap();
    let bob = store
        .create_account(
            "bob",
            Role::Viewer,
            None,
            Some(VERIFIER),
            Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();
    let token = crate::Token {
        id: String::from("t-1"),
        verifier: String::from("hashed"),
        kind: crate::TokenKind::Api,
        label: None,
        account: Some(bob.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    store.put_token(&token, &by, UnixSeconds::new(100)).unwrap();
    let off = crate::Change {
        disabled: Some(true),
        ..crate::Change::default()
    };
    store
        .change_account(&bob.id, &off, Vouch::Host, &by, UnixSeconds::new(200))
        .unwrap();
    let bob = store.account(&bob.id).unwrap().unwrap();
    assert_eq!(bob.disabled_at, Some(UnixSeconds::new(200)));
    drop(store);
    let same = |root: &Path, what: &str| {
        let store = AuthStore::open(root).unwrap();
        assert_eq!(store.account(&bob.id).unwrap().unwrap(), bob, "{what}");
        assert!(store.token("t-1").unwrap().is_some(), "{what}");
        assert!(
            store
                .token_in_use("t-1", UnixSeconds::new(200), |_| true)
                .unwrap()
                .is_none(),
            "{what}"
        );
    };

    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    let other = tempfile::tempdir().unwrap();
    state_file(other.path()).unwrap();
    restored(other.path(), Some(&part)).unwrap();
    same(other.path(), "a restore");

    let held = crate::rewrite::Root::open(other.path()).unwrap().unwrap();
    let store = crate::rewrite::Store::State;
    let look = crate::rewrite::look(&held, store).unwrap().unwrap();
    crate::rewrite::rewrite(&held, store, &look).unwrap();
    same(other.path(), "a rewrite");

    damage_times(root.path());
    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
    same(root.path(), "a salvage");
}

/// Take the tables of the logins from outside out of the state file of `root`, which leaves the one of version 9.
pub(super) fn as_version_9(root: &Path) {
    Connection::open(root.join(FILE))
        .unwrap()
        .execute_batch(
            "DROP TABLE outside_members; DROP TABLE group_map; DROP TABLE outside_identities;
             DROP TABLE sign_in_state;
             UPDATE schema_parts SET version = 9 WHERE part = 'auth';",
        )
        .unwrap();
}

/// Take the tables of the second factors out of the state file of `root`, which leaves the one of version 8.
pub(super) fn as_version_8(root: &Path) {
    as_version_9(root);
    Connection::open(root.join(FILE))
        .unwrap()
        .execute_batch(
            "DROP TABLE recovery_codes; DROP TABLE second_factors;
             UPDATE schema_parts SET version = 8 WHERE part = 'auth';",
        )
        .unwrap();
}

/// Make the state file of `root` the one of a build of version 7: its sessions have no time of a last use.
fn as_version_7(root: &Path) {
    as_version_8(root);
    Connection::open(root.join(FILE))
        .unwrap()
        .execute_batch(
            "ALTER TABLE sessions DROP COLUMN last_used_at;
             UPDATE schema_parts SET version = 7 WHERE part = 'auth';",
        )
        .unwrap();
}

/// Make the state file of `root` the one of a build of version 6: with no switch and no mark of an account.
pub(super) fn as_version_6(root: &Path) {
    as_version_7(root);
    Connection::open(root.join(FILE))
        .unwrap()
        .execute_batch(
            "ALTER TABLE accounts DROP COLUMN disabled_at;
             ALTER TABLE accounts DROP COLUMN mark;
             ALTER TABLE sessions DROP COLUMN client;
             ALTER TABLE sessions DROP COLUMN agent;
             ALTER TABLE sessions DROP COLUMN through;
             ALTER TABLE sessions DROP COLUMN identity;
             ALTER TABLE sessions DROP COLUMN confirmed_at;
             ALTER TABLE tokens DROP COLUMN made_by;
             ALTER TABLE tokens DROP COLUMN last_used_at;
             UPDATE schema_parts SET version = 6 WHERE part = 'auth';",
        )
        .unwrap();
}

/// The part of a build from before an account could be off comes through a start and through a restore: each
/// account is on, with a mark of its own. Break: leave the last migration out of the list of the part.
#[test]
fn accounts_of_before_the_switch_come_with_a_mark() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    with_a_session(root.path(), "bob");
    as_version_6(root.path());
    // Without the store, whose open would run the migration too.
    let whole = |root: &Path, what: &str| {
        let version: u32 = Connection::open(root.join(FILE))
            .unwrap()
            .query_row(
                "SELECT version FROM schema_parts WHERE part = 'auth'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(version, crate::auth::newest(), "{what}");
        let accounts = AuthStore::open(root).unwrap().accounts().unwrap();
        assert_eq!(accounts.len(), 2, "{what}");
        assert!(
            accounts.iter().all(|account| account.disabled_at.is_none()),
            "{what}"
        );
        let none = crate::AccountMark::from_store([0; 16]);
        assert!(
            accounts.iter().all(|account| account.mark != none),
            "{what}"
        );
        assert_ne!(accounts[0].mark, accounts[1].mark, "{what}");
    };

    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    let other = tempfile::tempdir().unwrap();
    state_file(other.path()).unwrap();
    restored(other.path(), Some(&part)).unwrap();
    whole(other.path(), "a restore");

    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
    whole(root.path(), "a start");
}

/// A restore of an archive with accounts puts them in a new file in place of the file of the node,
/// which goes aside, and ends every session of the archive. The control: the archive held alice
/// and her session. Breaks: keep the sessions of the archive, or copy the accounts of the node.
#[test]
fn a_restore_puts_the_accounts_of_the_archive_in_a_new_file_and_ends_their_sessions() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    with_a_session(root.path(), "bob");
    assert_eq!(
        accounts_of(root.path()),
        [(String::from("alice"), true), (String::from("bob"), true)]
    );
    let done = restored(root.path(), Some(&part)).unwrap();
    assert_eq!(done.accounts, AccountsRestored::Put);
    assert!(root.path().join("state.sqlite.replaced").exists());
    assert_eq!(accounts_of(root.path()), [(String::from("alice"), false)]);
}

/// A restore with the accounts of an archive reads no page of the accounts of the node: here the
/// root page of their table is bytes that are no page, in a file whose times read. The check before
/// the mark plans a new file, and the restore ends with the accounts of the archive and no session.
/// Break: copy the accounts of the node into the new file.
#[test]
fn a_restore_with_accounts_reads_no_page_of_those_of_the_node() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    with_a_session(root.path(), "bob");
    let page: u64 = Connection::open(root.path().join(FILE))
        .unwrap()
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = 'accounts'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    overwrite_page(root.path(), page);
    assert!(AuthStore::open(root.path()).unwrap().accounts().is_err());

    let pinned = PinnedRoot::open(root.path()).unwrap();
    let planned = crate::state_file::testing::restore_plan(
        &pinned,
        true,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap();
    assert!(
        matches!(planned.plan, StateFilePlan::Replaced { .. }),
        "{planned:?}"
    );
    drop(pinned);
    let done = restored(root.path(), Some(&part)).unwrap();
    assert_eq!(done.accounts, AccountsRestored::Put);
    assert_eq!(accounts_of(root.path()), [(String::from("alice"), false)]);
}

/// A restore that keeps the accounts of the node, over a file whose times do not read and whose
/// accounts a salvage cannot copy, refuses before its mark with the part named, and changes no
/// file: the salvage after the mark would refuse at each run. Break: skip the copy of the
/// accounts in the check.
#[test]
fn a_restore_that_keeps_accounts_that_no_salvage_copies_refuses_before_the_mark() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    damage_times(root.path());
    break_table(root.path(), "tokens").unwrap();
    let before = files_of(root.path());
    let pinned = PinnedRoot::open(root.path()).unwrap();
    let refused = crate::state_file::testing::restore_plan(
        &pinned,
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Auth,
                ..
            }
        ),
        "{refused}"
    );
    assert!(
        refused
            .to_string()
            .contains(&root.path().join(FILE).display().to_string()),
        "{refused}"
    );
    drop(pinned);
    assert_eq!(files_of(root.path()), before);
}

/// Overwrite page `page` of the state file of `root` with bytes that are no page.
fn overwrite_page(root: &Path, page: u64) {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let size = u64::try_from(sqlite_base::part::PAGE_SIZE).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(root.join(FILE))
        .unwrap();
    file.seek(SeekFrom::Start((page - 1) * size)).unwrap();
    file.write_all(&vec![0x5a; usize::try_from(size).unwrap()])
        .unwrap();
}

/// The state file of `root` closed, with free pages in it, the first trunk page of its free list
/// overwritten, and the root page of the accounts overwritten: the times read, and no check of
/// them reads either page.
pub(super) fn free_list_and_accounts_damaged(root: &Path) {
    let raw = Connection::open(root.join(FILE)).unwrap();
    raw.execute_batch(
        "CREATE TABLE spare (filler BLOB); \
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40) \
         INSERT INTO spare SELECT zeroblob(3000) FROM n; \
         DROP TABLE spare; PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    let free: i64 = raw
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert!(free > 0, "no free page");
    let accounts: u64 = raw
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = 'accounts'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(raw);
    let header = std::fs::read(root.join(FILE)).unwrap();
    let trunk = u64::from(u32::from_be_bytes(header[32..36].try_into().unwrap()));
    assert!(trunk > 0, "no trunk page");
    overwrite_page(root, trunk);
    overwrite_page(root, accounts);
}

/// A restore that keeps the accounts of the node, over a file whose times read but whose free list
/// and accounts are damaged, refuses before its mark with the part named, and changes no file: the
/// build of the restore copies the accounts whole, and these do not copy. Break: copy the accounts
/// only where the times do not read.
#[test]
fn a_restore_that_keeps_accounts_that_do_not_copy_refuses_over_times_that_read() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    free_list_and_accounts_damaged(root.path());
    assert!(
        crate::state_file::check::parts(
            root.path(),
            crate::state_file::check::Reach::Migrated,
            &mut |_| Ok(crate::state_file::check::NoWitness::Leave),
        )
        .is_ok_and(|checked| matches!(checked, crate::state_file::check::Checked::Whole { .. })),
        "the checks read neither page"
    );
    let before = files_of(root.path());
    let pinned = PinnedRoot::open(root.path()).unwrap();
    let refused = crate::state_file::testing::restore_plan(
        &pinned,
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Auth,
                ..
            }
        ),
        "{refused}"
    );
    drop(pinned);
    assert_eq!(files_of(root.path()), before);
}

/// A restore that keeps the accounts of the node over a page that the parts share that does not
/// read plans a new file where the accounts still copy, and the build ends with them. Break:
/// refuse the shared page where the accounts of the node stay.
#[test]
fn a_damaged_shared_page_with_accounts_that_copy_plans_a_salvage() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    // A value past the bound in a row of the parts: damage of a page that they share, which the
    // copy of the accounts does not read.
    let raw = Connection::open(root.path().join(FILE)).unwrap();
    raw.execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    raw.execute(
        "INSERT INTO schema_parts (part, version) VALUES (?1, 1)",
        ["x".repeat(17 << 20)],
    )
    .unwrap();
    drop(raw);
    let pinned = PinnedRoot::open(root.path()).unwrap();
    let planned = crate::state_file::testing::restore_plan(
        &pinned,
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap();
    assert!(
        matches!(&planned.plan, StateFilePlan::Salvage { problem, .. }
            if problem.contains("a page that the parts share does not read")),
        "{planned:?}"
    );
    drop(pinned);
    let done = restored(root.path(), None).unwrap();
    assert_eq!(done.accounts, AccountsRestored::Kept);
    assert_eq!(accounts_of(root.path()), [(String::from("alice"), true)]);
}

/// A restore puts the file of the node aside with the mode of a database, and its side files too,
/// whatever modes they had: they keep the accounts that the new file replaced. Break: move them
/// aside with their modes.
#[test]
fn a_restore_puts_the_file_aside_with_the_mode_of_a_database() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    let file = root.path().join(FILE);
    let sides = ["-wal", "-shm"].map(|side| root.path().join(format!("{FILE}{side}")));
    for side in &sides {
        std::fs::write(side, b"").unwrap();
    }
    for name in std::iter::once(&file).chain(&sides) {
        std::fs::set_permissions(name, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    restored(root.path(), Some(&part)).unwrap();
    for name in [
        "state.sqlite.replaced",
        "state.sqlite.replaced-wal",
        "state.sqlite.replaced-shm",
    ] {
        let mode = std::fs::metadata(root.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{name}");
    }
}

/// A backup of a state file that holds no part `auth` carries no accounts: its copy would hold no
/// part, which every restore refuses. Break: keep the copy of a version 0.
#[test]
fn a_snapshot_of_a_file_with_no_part_auth_carries_none() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    // The tables of the part go with their row, as in a file that a build made with no part auth.
    Connection::open(root.path().join(FILE))
        .unwrap()
        .execute_batch(
            "DROP TABLE outside_members; DROP TABLE group_map; DROP TABLE outside_identities; \
             DROP TABLE sign_in_state; DROP TABLE recovery_codes; DROP TABLE second_factors; \
             DROP TABLE session_acts; DROP TABLE zone_rights; DROP TABLE section_rights; \
             DROP TABLE group_members; \
             DROP TABLE account_groups; DROP TABLE account_changes; DROP TABLE sessions; \
             DROP TABLE tokens; DROP TABLE accounts; DELETE FROM schema_parts WHERE part = 'auth';",
        )
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    assert_eq!(
        accounts_snapshot(root.path(), directory.path()).unwrap(),
        None
    );
    assert!(!directory.path().join(ACCOUNTS_ENTRY_NAME).exists());
}

/// The log of this thread from here on, at the info level and above, kept in memory, until the
/// guard drops.
fn captured() -> (
    tracing::subscriber::DefaultGuard,
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) {
    #[derive(Clone, Default)]
    struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// A start on a state root where the file of the accounts of an older build stands warns once,
/// with the name of the file and that the accounts are made again by hand. The control: a start
/// with no such file says nothing of it. Break: no warning.
#[test]
fn a_start_beside_the_accounts_of_an_older_build_warns_once() {
    let root = tempfile::tempdir().unwrap();
    let older = root.path().join(crate::older_build::AUTH);
    let words = "this file holds the accounts of an older build";
    {
        let (_guard, log) = captured();
        state_file(root.path()).unwrap();
        let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(!text.contains(words), "{text}");
    }
    crate::auth::older::older_accounts_file(root.path()).unwrap();
    let (_guard, log) = captured();
    state_file(root.path()).unwrap();
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches(words).count(), 1, "{text}");
    assert!(text.contains(&older.display().to_string()), "{text}");
    assert!(text.contains("make each account again by hand"), "{text}");
    assert!(
        text.contains("each file that begins with its name"),
        "{text}"
    );
}

/// A restore of an archive whose accounts stay sealed keeps the accounts of the node, with their
/// sessions. Break: end the sessions where the archive carries no accounts.
#[test]
fn a_restore_without_accounts_keeps_those_of_the_node() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let done = restored(root.path(), None).unwrap();
    assert_eq!(done.accounts, AccountsRestored::Kept);
    assert_eq!(accounts_of(root.path()), [(String::from("alice"), true)]);
}

/// A restore on a state root with no state file makes one with the accounts of the archive, whose
/// sessions end. Break: copy the accounts from the node where no file stands.
#[test]
fn a_restore_with_no_state_file_makes_one_with_the_accounts() {
    let source = tempfile::tempdir().unwrap();
    state_file(source.path()).unwrap();
    with_a_session(source.path(), "alice");
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(source.path(), directory.path());

    let bare = tempfile::tempdir().unwrap();
    let done = restored(bare.path(), Some(&part)).unwrap();
    assert_eq!(done.accounts, AccountsRestored::Made);
    assert_eq!(accounts_of(bare.path()), [(String::from("alice"), false)]);
}

/// Accounts of the node that do not read refuse the check of a restore before its mark where the
/// archive keeps them, and plan a new file where it puts its own in place; the restore then makes
/// the new file with the accounts of the archive, and the old file goes aside. Breaks: refuse the
/// new file where the archive carries accounts; copy the accounts of the node there.
#[test]
fn a_restore_over_accounts_that_do_not_read_makes_a_new_file_with_those_of_the_archive() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    with_a_session(root.path(), "bob");
    break_table(root.path(), "tokens").unwrap();

    let pinned = PinnedRoot::open(root.path()).unwrap();
    let refused = crate::state_file::testing::restore_plan(
        &pinned,
        false,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Auth,
                ..
            }
        ),
        "{refused}"
    );
    let planned = crate::state_file::testing::restore_plan(
        &pinned,
        true,
        crate::state_file::RestoreWitness::Kept,
    )
    .unwrap();
    assert!(
        matches!(planned.plan, StateFilePlan::Replaced { .. }),
        "{planned:?}"
    );
    drop(pinned);

    let refused = restored(root.path(), None).unwrap_err();
    assert!(
        matches!(refused, StateFileError::PartDamaged { .. }),
        "{refused}"
    );
    let done = restored(root.path(), Some(&part)).unwrap();
    assert_eq!(done.accounts, AccountsRestored::Put);
    assert_eq!(accounts_of(root.path()), [(String::from("alice"), false)]);
    assert!(root.path().join("state.sqlite.replaced").exists());
}

/// The check before the mark refuses accounts that would not go in: a file that is no database, a
/// part with a table missing, and a database that holds no part `auth`, which no backup writes.
/// The control: the copy of a backup passes. Break: skip the check of a version 0.
#[test]
fn the_check_before_the_mark_refuses_accounts_that_would_not_go_in() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    accounts_can_restore(&part).unwrap();

    let other = tempfile::tempdir().unwrap();
    let garbage = other.path().join("garbage.sqlite");
    std::fs::write(
        &garbage,
        b"no database at all, only some bytes that are not one",
    )
    .unwrap();
    assert!(accounts_can_restore(&garbage).is_err());

    let empty = other.path().join("empty.sqlite");
    drop(part::make(&empty).unwrap());
    let refused = accounts_can_restore(&empty).unwrap_err();
    assert!(
        refused.to_string().contains("holds no part auth"),
        "{refused}"
    );

    let broken = other.path().join("broken.sqlite");
    std::fs::copy(&part, &broken).unwrap();
    Connection::open(&broken)
        .unwrap()
        .execute_batch("DROP TABLE tokens")
        .unwrap();
    let refused = accounts_can_restore(&broken).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Auth,
                ..
            }
        ),
        "{refused}"
    );
}

/// A start opens the part `auth` once, for the server. Break: let a second call open it.
#[test]
fn the_part_auth_opens_once_from_a_start() {
    let root = tempfile::tempdir().unwrap();
    let mut opened = open_at_start(root.path(), &mut |_| {}).unwrap();
    let store = opened.auth().unwrap();
    let refused = opened.auth().unwrap_err();
    assert!(
        refused.to_string().contains("opened from this start"),
        "{refused}"
    );
    drop(store);
}

/// The part of version 7 comes through a start and through a restore of its archive. A start keeps its
/// sessions, which take a last use, and a restore ends them. Break: leave the last migration out of the
/// list of the part.
#[test]
fn sessions_of_version_7_take_a_last_use() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    with_a_session(root.path(), "alice");
    as_version_7(root.path());
    let directory = tempfile::tempdir().unwrap();
    let part = snapshot(root.path(), directory.path());
    let other = tempfile::tempdir().unwrap();
    state_file(other.path()).unwrap();
    restored(other.path(), Some(&part)).unwrap();

    for (root, sessions, what) in [
        (root.path(), vec![None], "a start"),
        (other.path(), Vec::new(), "a restore"),
    ] {
        drop(open_at_start(root, &mut |_| {}).unwrap());
        let used: Vec<Option<i64>> = Connection::open(root.join(FILE))
            .unwrap()
            .prepare("SELECT last_used_at FROM sessions")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(used, sessions, "{what}");
    }
}
