//! The groups and the rights in the state file as a whole: a file and an archive of the version
//! before them, their copy by a backup, a restore and a salvage, and an archive that passes a bound.

use crate::Vouch;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use sqlite_base::part::{FILE, Part};
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;
use crate::state_file::testing::{break_table, command_store, state_file};
use crate::{
    Grants, GroupMade, Holder, MAX_GROUPS, MAX_GROUPS_OF_ACCOUNT, MAX_ZONE_RIGHTS,
    MAX_ZONES_OF_HOLDER, MemberAdded, RightsSet, WholeGroup,
};

const NOW: UnixSeconds = UnixSeconds::new(100);

/// The four tables of version 2, in an order in which they can go.
const NEW: [&str; 4] = [
    "zone_rights",
    "section_rights",
    "group_members",
    "account_groups",
];

fn by() -> Acting {
    tadoru_core::Acting::cli("test", "test")
}

fn run(root: &Path, sql: &str) {
    Connection::open(root.join(FILE))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

/// The version of the part `auth`, and which of the new tables stand, in the database `path`.
fn version_of(path: &Path) -> (u32, usize) {
    let connection = Connection::open(path).unwrap();
    let one = |sql: &str| connection.query_row(sql, [], |row| row.get(0)).unwrap();
    let version = one("SELECT version FROM schema_parts WHERE part = 'auth'");
    let names = NEW.map(|name| format!("'{name}'")).join(", ");
    let tables = one(&format!(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ({names})"
    ));
    (version, usize::try_from(tables).unwrap())
}

/// The columns of version 3 of `account_changes`.
const FACTS: [&str; 3] = ["how", "credential", "client"];

/// Make the state file of `root` the one of a build of version 2: with no facts of the actor.
fn as_version_2(root: &Path) {
    accounts_tests::as_version_6(root);
    let drops = FACTS.map(|name| format!("ALTER TABLE account_changes DROP COLUMN {name}; "));
    run(
        root,
        &format!(
            "{} ALTER TABLE account_changes DROP COLUMN was; DROP TABLE session_acts; UPDATE schema_parts SET version = 2 WHERE part = 'auth';",
            drops.concat()
        ),
    );
}

/// Make the state file of `root` the one of a build of version 1: with none of the new tables.
fn as_version_1(root: &Path) {
    as_version_2(root);
    let drops: String = NEW.map(|name| format!("DROP TABLE {name}; ")).concat();
    run(
        root,
        &format!("{drops} UPDATE schema_parts SET version = 1 WHERE part = 'auth';"),
    );
    assert_eq!(version_of(&root.join(FILE)), (1, 0));
}

/// A state root with the account `alice`, a session of it, and a group `dns` with a right of each
/// kind that alice is in.
fn root_with_a_group() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    add_a_group(root.path());
    root
}

/// The set of rights of the group `dns`.
fn rights() -> Grants {
    let zone = dns_proto::Name::from_text("home.lan").unwrap();
    Grants::new([(Section::Cache, Level::Modify)], [(zone, Level::Delete)]).unwrap()
}

fn add_a_group(root: &Path) {
    let store = command_store(root).unwrap();
    let alice = store.account_named("alice").unwrap().unwrap();
    let GroupMade::Applied(group) = store
        .create_account_group("dns", Role::Operator, Vouch::Host, &by(), NOW)
        .unwrap()
    else {
        panic!("no group");
    };
    assert_eq!(
        store
            .add_group_member(&group.id, &alice.id, Vouch::Host, &by(), NOW)
            .unwrap(),
        MemberAdded::Applied
    );
    let holder = Holder::Group(&group.id);
    let set = store
        .set_own_rights(
            holder,
            &rights(),
            &Grants::default(),
            Vouch::Host,
            &by(),
            NOW,
        )
        .unwrap();
    assert_eq!(set, RightsSet::Applied { changed: 2 });
}

fn groups_of(root: &Path) -> Vec<WholeGroup> {
    command_store(root).unwrap().account_groups().unwrap()
}

/// The one group of [`root_with_a_group`] stands whole in `root`.
fn assert_the_group(root: &Path) {
    let groups = groups_of(root);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].group.name, "dns");
    assert_eq!(groups[0].group.role, Role::Operator);
    assert_eq!(groups[0].grants, rights());
    assert_eq!(groups[0].members.len(), 1);
    let store = command_store(root).unwrap();
    let whole = store
        .account_rights(&groups[0].members[0].id, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(whole.account.name, "alice");
}

/// The copy of the part that a backup takes of `root`.
fn archive_of(root: &Path, directory: &Path) -> PathBuf {
    accounts_snapshot(root, directory).unwrap().unwrap()
}

fn restored(root: &Path, accounts: &Path) {
    let unmade = crate::state_file::RestoreWitness::Unmade;
    crate::state_file::testing::restored_in_place(root, Some(accounts), unmade, false).unwrap();
}

/// A start brings a file of version 1 up: its accounts, sessions and history stay, and groups go in.
/// Break: leave the step out of the part, or ask for the new tables before the step.
#[test]
fn a_file_of_the_version_before_is_brought_up() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    as_version_1(root.path());
    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
    assert_eq!(
        version_of(&root.path().join(FILE)),
        (crate::auth::newest(), 4)
    );
    let store = command_store(root.path()).unwrap();
    assert!(store.session("alice-session").unwrap().is_some());
    assert_eq!(store.account_changes(10).unwrap().len(), 1);
    assert!(store.account_groups().unwrap().is_empty());
    drop(store);
    add_a_group(root.path());
    assert_the_group(root.path());
}

/// An archive of version 1, as each backup before the groups, passes the check of a restore, and
/// the restored file takes groups. Break: ask for the tables of this build in the copy.
#[test]
fn an_archive_of_the_version_before_restores() {
    let old = tempfile::tempdir().unwrap();
    state_file(old.path()).unwrap();
    accounts_tests::with_a_session(old.path(), "alice");
    as_version_1(old.path());
    let directory = tempfile::tempdir().unwrap();
    let archive = archive_of(old.path(), directory.path());
    assert_eq!(version_of(&archive), (1, 0));
    accounts_can_restore(&archive).unwrap();

    let new = tempfile::tempdir().unwrap();
    restored(new.path(), &archive);
    drop(open_at_start(new.path(), &mut |_| {}).unwrap());
    assert_eq!(
        version_of(&new.path().join(FILE)),
        (crate::auth::newest(), 4)
    );
    add_a_group(new.path());
    assert_the_group(new.path());
}

/// A backup with a restore, and a salvage, keep each group with its members and its rights. Break:
/// leave one of the new tables out of the part.
#[test]
fn the_groups_live_through_a_restore_and_a_salvage() {
    let root = root_with_a_group();
    let directory = tempfile::tempdir().unwrap();
    let archive = archive_of(root.path(), directory.path());
    assert_eq!(version_of(&archive), (crate::auth::newest(), 4));
    accounts_can_restore(&archive).unwrap();
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), &archive);
    assert_the_group(new.path());

    // The times do not read, so the next start copies each other part into a new file.
    run(root.path(), "DROP TABLE times");
    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
    assert_the_group(root.path());
}

/// A step that fails in its middle leaves the file at version 1 with none of the new tables, and
/// the next start brings it up. Break: run the statements of a step outside its transaction.
#[test]
fn a_step_that_stops_in_its_middle_leaves_the_version_before() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    as_version_1(root.path());
    // The last name that the step makes is taken.
    run(
        root.path(),
        "CREATE INDEX zone_rights_by_group ON accounts (display)",
    );
    open_at_start(root.path(), &mut |_| {}).unwrap_err();
    assert_eq!(version_of(&root.path().join(FILE)), (1, 0));
    run(root.path(), "DROP INDEX zone_rights_by_group");
    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
    assert_eq!(
        version_of(&root.path().join(FILE)),
        (crate::auth::newest(), 4)
    );
}

/// A state file of version 2 that lost one of the new tables is refused at the door, by the open of
/// the part and by a start, with the table named. Break: look for the tables of version 1 alone.
#[test]
fn a_file_without_one_of_the_new_tables_is_refused() {
    for table in NEW {
        let root = tempfile::tempdir().unwrap();
        state_file(root.path()).unwrap();
        break_table(root.path(), table).unwrap();
        let refused = AuthStore::open(root.path()).unwrap_err().to_string();
        assert!(
            refused.contains(&format!("has no {table} table")),
            "{refused}"
        );
        let refused = open_at_start(root.path(), &mut |_| {}).unwrap_err();
        assert!(
            matches!(&refused, StateFileError::PartDamaged { part: Part::Auth, problem, .. }
                if problem.contains(table)),
            "{refused}"
        );
    }
}

/// An archive of version 2 with a table missing is refused, and so is one that passes a bound,
/// which its schema does not hold, or holds a group with a name that no write takes. At the bound it
/// goes in. Break: leave the bounds to the writes.
#[test]
fn an_archive_with_a_missing_table_or_past_a_bound_is_refused() {
    let root = root_with_a_group();
    let directory = tempfile::tempdir().unwrap();
    let archive = archive_of(root.path(), directory.path());
    let many = |rows: usize, insert: &str| {
        format!(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {rows})
             {insert};"
        )
    };
    let groups = |rows| {
        many(
            rows,
            "INSERT INTO account_groups SELECT 'x' || i, 'x' || i, 'limited', 1, 1 FROM n",
        )
    };
    // One group and one membership are there already.
    let members = |rows| {
        many(
            rows,
            "INSERT INTO group_members SELECT 'x' || i, (SELECT id FROM accounts) FROM n",
        )
    };
    let zones = |rows| {
        many(
            rows,
            "INSERT INTO zone_rights
             SELECT (SELECT id FROM accounts), NULL, 'z' || i || '.', 'view' FROM n",
        )
    };
    // Over a hundred new groups, so no holder is past its own bound.
    let spread = |rows| {
        let more = "DELETE FROM zone_rights;".to_owned()
            + &many(
                100,
                "INSERT INTO account_groups SELECT 's' || i, 's' || i, 'limited', 1, 1 FROM n",
            );
        more + &many(
            rows,
            "INSERT INTO zone_rights SELECT NULL, 's' || (1 + i % 100), 'z' || i || '.', 'view' FROM n",
        )
    };
    for (sql, wanted) in [
        ("DROP TABLE zone_rights".to_string(), Some("zone_rights")),
        (groups(MAX_GROUPS - 1), None),
        (groups(MAX_GROUPS), Some("257 groups")),
        (
            groups(MAX_GROUPS_OF_ACCOUNT) + &members(MAX_GROUPS_OF_ACCOUNT - 1),
            None,
        ),
        (
            groups(MAX_GROUPS_OF_ACCOUNT) + &members(MAX_GROUPS_OF_ACCOUNT),
            Some("65 groups of one account"),
        ),
        (zones(MAX_ZONES_OF_HOLDER), None),
        (zones(MAX_ZONES_OF_HOLDER + 1), Some("1001 zones")),
        (spread(MAX_ZONE_RIGHTS), None),
        (spread(MAX_ZONE_RIGHTS + 1), Some("10001 rights on zones")),
        (
            format!("UPDATE account_groups SET name = '{}'", "n".repeat(64)),
            None,
        ),
        (
            format!("UPDATE account_groups SET name = '{}'", "n".repeat(1025)),
            Some("the name of a group"),
        ),
    ] {
        let changed = directory.path().join("changed.sqlite");
        std::fs::copy(&archive, &changed).unwrap();
        Connection::open(&changed)
            .unwrap()
            .execute_batch(&sql)
            .unwrap();
        match (accounts_can_restore(&changed), wanted) {
            (Ok(()), None) => {}
            (Err(error), Some(wanted)) => {
                assert!(error.to_string().contains(wanted), "{wanted}: {error}");
            }
            (answer, wanted) => panic!("{wanted:?}: {answer:?}"),
        }
        std::fs::remove_file(&changed).unwrap();
    }
}

/// The first change that the history holds: who, by which word, credential and address.
fn first_change(root: &Path) -> crate::AccountChange {
    let store = command_store(root).unwrap();
    store.account_changes(100).unwrap().pop().unwrap()
}

/// A row of version 2 reads with empty facts and the actor that it had, after a start and after the
/// restore of an archive of that version. Break: give the new columns a default, or read an old row as
/// the server.
#[test]
fn a_row_of_the_version_before_has_no_facts() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    accounts_tests::with_a_session(root.path(), "alice");
    let before = first_change(root.path());
    assert!(before.how.is_some());
    as_version_2(root.path());
    let directory = tempfile::tempdir().unwrap();
    let archive = archive_of(root.path(), directory.path());
    assert_eq!(version_of(&archive), (2, 4));
    accounts_can_restore(&archive).unwrap();
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), &archive);
    let expected = crate::AccountChange {
        was: None,
        how: None,
        credential: None,
        client: None,
        ..before
    };
    for root in [root.path(), new.path()] {
        drop(open_at_start(root, &mut |_| {}).unwrap());
        assert_eq!(version_of(&root.join(FILE)), (crate::auth::newest(), 4));
        assert_eq!(first_change(root), expected);
    }
}

/// A backup with a restore, and a salvage, keep the facts of the actor. Break: name the columns of
/// version 2 in a copy.
#[test]
fn the_facts_live_through_a_restore_and_a_salvage() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path()).unwrap();
    let client = "192.0.2.7".parse().unwrap();
    let by = Acting::session("a-9", "keeper", "s-1", Some(client));
    command_store(root.path())
        .unwrap()
        .create_account("alice", Role::Admin, None, None, Vouch::Host, &by, NOW)
        .unwrap()
        .unwrap();
    let before = first_change(root.path());
    assert_eq!(before.how, Some(tadoru_core::WayIn::Session));
    assert_eq!(before.credential.as_deref(), Some("s-1"));
    assert_eq!(before.client, Some(client));

    let directory = tempfile::tempdir().unwrap();
    let archive = archive_of(root.path(), directory.path());
    let new = tempfile::tempdir().unwrap();
    restored(new.path(), &archive);
    assert_eq!(first_change(new.path()), before);

    run(root.path(), "DROP TABLE times");
    drop(open_at_start(root.path(), &mut |_| {}).unwrap());
    assert_eq!(first_change(root.path()), before);
}
