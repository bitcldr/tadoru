//! The groups and the rights through the store. A fault is planted with a connection of its own, as
//! a damaged file or a later build leaves it.

use std::path::Path;

use tadoru_core::rights::{Touched, Word};

use super::*;
use crate::auth::tests::{by, can_log_in, made, verifier};
use crate::auth::{Change, Changed, Removed};
use crate::state_file::testing::command_store;

const NOW: UnixSeconds = UnixSeconds::new(500);

fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = command_store(dir.path()).unwrap();
    (dir, store)
}

fn apex(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn grants(sections: &[(Section, Level)], zones: &[(&str, Level)]) -> Grants {
    Grants::new(
        sections.iter().copied(),
        zones.iter().map(|(name, level)| (apex(name), *level)),
    )
    .unwrap()
}

fn group(store: &AuthStore, name: &str, role: Role) -> AccountGroup {
    match store
        .create_account_group(name, role, Vouch::Host, &by(), NOW)
        .unwrap()
    {
        GroupMade::Applied(group) => group,
        other => panic!("{other:?}"),
    }
}

/// Give `holder` the set `new` over the set that it has.
fn give(store: &AuthStore, holder: Holder<'_>, new: &Grants) -> usize {
    let old = own(store, holder);
    match store
        .set_own_rights(holder, new, &old, Vouch::Host, &by(), NOW)
        .unwrap()
    {
        RightsSet::Applied { changed } => changed,
        other => panic!("{other:?}"),
    }
}

fn own(store: &AuthStore, holder: Holder<'_>) -> Grants {
    match holder {
        Holder::Account(id) => store.account_rights(id, NOW).unwrap().unwrap().own,
        Holder::Group(id) => {
            let mut groups = store.account_groups().unwrap().into_iter();
            groups.find(|whole| whole.group.id == id).unwrap().grants
        }
    }
}

fn join(store: &AuthStore, group: &str, account: &str) {
    assert_eq!(
        store
            .add_group_member(group, account, Vouch::Host, &by(), NOW)
            .unwrap(),
        MemberAdded::Applied
    );
}

/// Run `sql` on the state file through a connection of its own.
fn plant(root: &Path, sql: &str) {
    Connection::open(root.join(sqlite_base::part::FILE))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

/// The rows of the history, oldest first: the word, the subject by name, and the detail.
fn history(root: &Path) -> Vec<(String, String, String)> {
    let connection = Connection::open(root.join(sqlite_base::part::FILE)).unwrap();
    let mut statement = connection
        .prepare("SELECT action, name, coalesce(detail, '') FROM account_changes ORDER BY rowid")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The rows of the history after the first `known`.
fn since(root: &Path, known: usize) -> Vec<(String, String, String)> {
    history(root).split_off(known)
}

fn row(word: &str, name: &str, detail: &str) -> (String, String, String) {
    (word.into(), name.into(), detail.into())
}

/// The rights of an account are the sum of its role, its own rights, and the role and the rights of
/// each of its groups, and nothing else. Break: leave out the role of a group.
#[test]
fn an_account_has_the_sum_of_its_givers() {
    let (_dir, store) = store();
    let ada = made(&store, "ada", Role::Viewer, None);
    let bob = made(&store, "bob", Role::Viewer, None);
    let zones = group(&store, "zones", Role::Limited);
    let operators = group(&store, "operators", Role::Operator);
    give(
        &store,
        Holder::Group(&zones.id),
        &grants(&[], &[("home.lan", Level::Modify)]),
    );
    give(
        &store,
        Holder::Account(&ada.id),
        &grants(&[(Section::Cache, Level::Modify)], &[]),
    );
    join(&store, &zones.id, &ada.id);

    let zone = Touched::Zone(apex("home.lan"), Level::Modify);
    let cache = Touched::Section(Section::Cache, Level::Modify);
    let lists = Touched::Section(Section::Blocking, Level::Modify);
    let whole = store.account_rights(&ada.id, NOW).unwrap().unwrap();
    assert_eq!(whole.account.name, "ada");
    assert_eq!(whole.groups.len(), 1);
    let rights = whole.rights();
    assert!(rights.allows(&zone) && rights.allows(&cache) && !rights.allows(&lists));
    let rights = store
        .account_rights(&bob.id, NOW)
        .unwrap()
        .unwrap()
        .rights();
    assert_eq!(rights, Rights::of_role(Role::Viewer));

    join(&store, &operators.id, &ada.id);
    let rights = store
        .account_rights(&ada.id, NOW)
        .unwrap()
        .unwrap()
        .rights();
    assert!(rights.allows(&lists));
    assert_eq!(store.account_rights("nobody", NOW).unwrap(), None);
}

/// A value that this build does not know, in a group or in its rights, refuses each member and
/// gives nothing of the rest, and an account outside the group reads as before. A new account of the
/// host reads too, and the group can go, which mends its members. Break: skip the row.
#[test]
fn a_value_that_is_not_known_refuses_each_member() {
    for (fault, table) in [
        ("UPDATE account_groups SET role = 'owner'", "account_groups"),
        (
            "UPDATE section_rights SET section = 'dhcp'",
            "section_rights",
        ),
        ("UPDATE section_rights SET level = 'own'", "section_rights"),
        // `delete` is a level, and the cache does not have it.
        (
            "UPDATE section_rights SET level = 'delete'",
            "section_rights",
        ),
        ("UPDATE zone_rights SET level = 'own'", "zone_rights"),
        ("UPDATE zone_rights SET apex = 'Home.lan.'", "zone_rights"),
        ("UPDATE zone_rights SET apex = 'home.lan'", "zone_rights"),
        ("UPDATE zone_rights SET apex = 'home..lan.'", "zone_rights"),
    ] {
        let (dir, store) = store();
        let ada = made(&store, "ada", Role::Admin, Some(verifier()));
        let bob = made(&store, "bob", Role::Viewer, None);
        let broken = group(&store, "broken", Role::Limited);
        let set = grants(
            &[(Section::Cache, Level::View)],
            &[("home.lan", Level::View)],
        );
        give(&store, Holder::Group(&broken.id), &set);
        join(&store, &broken.id, &ada.id);
        plant(dir.path(), fault);

        let refused = store.account_rights(&ada.id, NOW).unwrap_err();
        assert!(
            matches!(&refused, StoreError::Unreadable { table: named, .. } if *named == table),
            "{fault}: {refused:?}"
        );
        assert!(store.account_groups().is_err(), "{fault}");
        assert!(
            store.account_rights(&bob.id, NOW).unwrap().is_some(),
            "{fault}"
        );

        // The way back on the host: an administrator with no group.
        let second = made(&store, "second", Role::Admin, Some(verifier()));
        let rights = store
            .account_rights(&second.id, NOW)
            .unwrap()
            .unwrap()
            .rights();
        assert_eq!(rights, Rights::of_role(Role::Admin), "{fault}");
        assert!(
            store
                .remove_account_group(&broken.id, Vouch::Host, &by(), NOW)
                .unwrap()
                .unwrap()
        );
        assert!(
            store.account_rights(&ada.id, NOW).unwrap().is_some(),
            "{fault}"
        );
    }
}

/// A row that the tables refuse, as a damaged file holds it, refuses each account and each group
/// that it is about, and nobody else: a member of a group that is not there, and one right for an
/// account and a group at once. Break: leave the row out, or read it for both.
#[test]
fn a_row_that_the_tables_refuse_is_never_half_an_answer() {
    for fault in [
        "INSERT INTO group_members (account_group, account) SELECT 'gone', id FROM accounts
         WHERE name = 'ada'",
        "INSERT INTO section_rights (account, account_group, section, level)
         SELECT (SELECT id FROM accounts WHERE name = 'ada'), id, 'cache', 'view'
         FROM account_groups",
        "INSERT INTO zone_rights (account, account_group, apex, level)
         SELECT (SELECT id FROM accounts WHERE name = 'ada'), id, 'home.lan.', 'view'
         FROM account_groups",
    ] {
        let (dir, store) = store();
        let ada = made(&store, "ada", Role::Viewer, None);
        let bob = made(&store, "bob", Role::Viewer, None);
        let cy = made(&store, "cy", Role::Viewer, None);
        let dns = group(&store, "dns", Role::Limited);
        join(&store, &dns.id, &cy.id);
        let off = "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;";
        plant(dir.path(), &format!("{off} {fault}"));
        let unreadable = |id: &str| {
            matches!(
                store.account_rights(id, NOW),
                Err(StoreError::Unreadable { .. })
            )
        };
        assert!(unreadable(&ada.id), "{fault}");
        // The group of the row is cy's.
        assert_eq!(unreadable(&cy.id), !fault.contains("'gone'"), "{fault}");
        assert!(
            store.account_rights(&bob.id, NOW).unwrap().is_some(),
            "{fault}"
        );
    }
}

/// A member of a group with the role `admin` administers, and is not the last administrator, also
/// with a password that can be checked. So the one account with the role of its own stays, and where
/// that one has no password, a setup token is due. Break: count the role of a group.
#[test]
fn a_group_never_makes_the_last_administrator() {
    let (_dir, store) = store();
    let ada = made(&store, "ada", Role::Admin, Some(verifier()));
    let bob = made(&store, "bob", Role::Viewer, Some(verifier()));
    let admins = group(&store, "admins", Role::Admin);
    join(&store, &admins.id, &bob.id);
    let rights = store
        .account_rights(&bob.id, NOW)
        .unwrap()
        .unwrap()
        .rights();
    assert!(rights.allows(&Touched::AdminOnly { needs: Word::Role }));

    let demoted = Change {
        role: Some(Role::Viewer),
        ..Change::default()
    };
    assert_eq!(
        store
            .change_account(&ada.id, &demoted, Vouch::Host, &by(), NOW)
            .unwrap(),
        Changed::LastAdministrator
    );
    assert_eq!(
        store
            .remove_account(&ada.id, Vouch::Host, &by(), NOW)
            .unwrap(),
        Removed::LastAdministrator
    );

    let (_dir, store) = super::tests::store();
    made(&store, "ada", Role::Admin, None);
    let bob = made(&store, "bob", Role::Viewer, Some(verifier()));
    let admins = group(&store, "admins", Role::Admin);
    join(&store, &admins.id, &bob.id);
    assert!(!can_log_in(&store));
}

/// Two administrators who demote each other: the second write starts while the first one holds the
/// file, waits for it, and is refused, because it counts in its own write. Break: count the
/// administrators before the write begins, where the first one still counts.
#[test]
fn two_administrators_cannot_demote_each_other() {
    use crate::state_file::testing::{WritePoint, at_the_next};

    let (dir, store) = store();
    let ada = made(&store, "ada", Role::Admin, Some(verifier()));
    let bob = made(&store, "bob", Role::Admin, Some(verifier()));
    let first = Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
    first
        .execute_batch(&format!(
            "BEGIN IMMEDIATE; UPDATE accounts SET role = 'operator' WHERE id = '{}'",
            bob.id
        ))
        .unwrap();
    let waited = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&waited);
    at_the_next(WritePoint::CommandBusy, move || {
        first.execute_batch("COMMIT").unwrap();
        seen.set(true);
    });
    let demoted = Change {
        role: Some(Role::Operator),
        ..Change::default()
    };
    let second = store
        .change_account(&ada.id, &demoted, Vouch::Host, &by(), NOW)
        .unwrap();
    assert!(waited.get(), "the second write never waited");
    assert_eq!(second, Changed::LastAdministrator);
    assert!(can_log_in(&store));
}

/// One read gives one moment: a write of another connection that commits in the middle of it shows
/// nowhere in its answer, and whole in the next one. Break: read with no transaction.
#[test]
fn a_read_never_mixes_two_moments() {
    let (dir, store) = store();
    let other = command_store(dir.path()).unwrap();
    let ada = made(&store, "ada", Role::Operator, None);
    let zones = group(&store, "zones", Role::Limited);
    let before = store.account_rights(&ada.id, NOW).unwrap().unwrap();
    let during = store
        .account_rights_with(&ada.id, NOW, || {
            // A thread of its own, as another request has: one thread holds one copy of the part.
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let role = Change {
                        role: Some(Role::Viewer),
                        ..Change::default()
                    };
                    other
                        .change_account(&ada.id, &role, Vouch::Host, &by(), NOW)
                        .unwrap();
                    join(&other, &zones.id, &ada.id);
                    let set = grants(&[(Section::Logs, Level::View)], &[]);
                    give(&other, Holder::Account(&ada.id), &set);
                });
            });
        })
        .unwrap()
        .unwrap();
    assert_eq!(during, before);
    let after = store.account_rights(&ada.id, NOW).unwrap().unwrap();
    assert_eq!(after.account.role, Role::Viewer);
    assert_eq!((after.groups.len(), after.own.sections().count()), (1, 1));
}

/// Each write leaves its rows of the history, with the value of before where there is one, and a
/// write that changes nothing or is refused leaves none. Break: write the row before the check.
#[test]
fn each_write_has_its_rows() {
    let (dir, store) = store();
    let root = dir.path();
    let ada = made(&store, "ada", Role::Viewer, None);
    let bea = made(&store, "bea", Role::Viewer, None);
    let known = history(root).len();
    let group = group(&store, "dns", Role::Limited);
    let id = group.id.as_str();
    join(&store, id, &ada.id);
    let first = grants(
        &[(Section::Cache, Level::View), (Section::Logs, Level::View)],
        &[("Home.LAN", Level::Modify)],
    );
    assert_eq!(give(&store, Holder::Group(id), &first), 3);
    let second = grants(
        &[(Section::Cache, Level::Modify)],
        &[("home.lan", Level::Modify), ("lab.lan", Level::Delete)],
    );
    assert_eq!(give(&store, Holder::Group(id), &second), 3);
    assert_eq!(own(&store, Holder::Group(id)), second);
    let admin = Some(Role::Admin);
    let changed = store
        .change_account_group(id, Some("names"), admin, Vouch::Host, &by(), NOW)
        .unwrap();
    assert!(matches!(changed, GroupChanged::Applied(_)));
    let one = grants(&[], &[("lab.lan", Level::View)]);
    give(&store, Holder::Account(&ada.id), &one);
    assert!(
        store
            .remove_group_member(id, &ada.id, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    join(&store, id, &ada.id);
    let before = history(root).len();

    // None of these changes anything.
    assert_eq!(give(&store, Holder::Group(id), &second), 0);
    assert_eq!(
        store
            .add_group_member(id, &ada.id, Vouch::Host, &by(), NOW)
            .unwrap(),
        MemberAdded::Already
    );
    assert!(matches!(
        store
            .change_account_group(id, Some("names"), admin, Vouch::Host, &by(), NOW)
            .unwrap(),
        GroupChanged::Applied(_)
    ));
    let missing = "0000000000000000";
    assert!(
        !store
            .remove_group_member(id, missing, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    assert!(
        !store
            .remove_account_group(missing, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    assert_eq!(
        store
            .add_group_member(missing, &ada.id, Vouch::Host, &by(), NOW)
            .unwrap(),
        MemberAdded::MissingGroup
    );
    assert_eq!(
        store
            .add_group_member(id, missing, Vouch::Host, &by(), NOW)
            .unwrap(),
        MemberAdded::MissingAccount
    );
    assert_eq!(
        store
            .create_account_group("names", Role::Limited, Vouch::Host, &by(), NOW)
            .unwrap(),
        GroupMade::NameTaken
    );
    assert_eq!(
        store
            .set_own_rights(Holder::Group(id), &first, &first, Vouch::Host, &by(), NOW)
            .unwrap(),
        RightsSet::Moved
    );
    assert_eq!(
        store
            .set_own_rights(
                Holder::Account(missing),
                &first,
                &first,
                Vouch::Host,
                &by(),
                NOW
            )
            .unwrap(),
        RightsSet::Missing
    );
    assert_eq!(own(&store, Holder::Group(id)), second);
    assert_eq!(history(root).len(), before);

    // Ada comes through a login provider too, and counts once. Bea comes from there alone.
    for (link, account) in [("l-ada", &ada.id), ("l-bea", &bea.id)] {
        let issuer = format!("https://{link}.example");
        crate::auth::hooks::put_outside_identity(&store, link, account, &issuer, None).unwrap();
        crate::auth::hooks::put_outside_group(&store, link, id).unwrap();
    }
    assert!(
        store
            .remove_account_group(id, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    let with = format!("{id} dns");
    let renamed = format!("{id} names");
    assert_eq!(
        since(root, known),
        [
            row("group-create", "dns", "limited"),
            row("member-add", "ada", &with),
            row("group-right", "dns", "section cache: none -> view"),
            row("group-right", "dns", "section logs: none -> view"),
            row("group-right", "dns", "zone home.lan.: none -> modify"),
            row("group-right", "dns", "section cache: view -> modify"),
            row("group-right", "dns", "section logs: view -> none"),
            row("group-right", "dns", "zone lab.lan.: none -> delete"),
            row("group-role", "dns", "limited -> admin"),
            row("group-rename", "dns", "names"),
            row("right", "ada", "zone lab.lan.: none -> view"),
            row("member-remove", "ada", &renamed),
            row("member-add", "ada", &renamed),
            row("group-delete", "names", "members: 2, rights: 3"),
        ]
    );
}

/// Where a later row of the history cannot be written, nothing of the write stands: no right and no
/// row before it. Break: go on after the error.
#[test]
fn a_write_that_fails_in_the_middle_leaves_nothing() {
    let (dir, store) = store();
    let ada = made(&store, "ada", Role::Viewer, None);
    let old = grants(&[(Section::Logs, Level::View)], &[]);
    give(&store, Holder::Account(&ada.id), &old);
    let known = history(dir.path()).len();
    plant(
        dir.path(),
        "CREATE TRIGGER full BEFORE INSERT ON account_changes WHEN NEW.detail LIKE 'zone b.%'
         BEGIN SELECT RAISE(ABORT, 'the disk is full, for a test'); END",
    );
    let new = grants(&[], &[("a.lan", Level::View), ("b.lan", Level::View)]);
    let failed = store.set_own_rights(
        Holder::Account(&ada.id),
        &new,
        &old,
        Vouch::Host,
        &by(),
        NOW,
    );
    let failed = failed.unwrap_err().to_string();
    assert!(failed.contains("the disk is full, for a test"), "{failed}");
    assert_eq!(own(&store, Holder::Account(&ada.id)), old);
    assert_eq!(history(dir.path()).len(), known);
}

/// A group goes with its members and its rights, and an account with its groups and its rights. A new
/// group with the same name has none of them. Break: leave out a cascade.
#[test]
fn nothing_outlives_its_holder() {
    let (dir, store) = store();
    let ada = made(&store, "ada", Role::Viewer, None);
    let bob = made(&store, "bob", Role::Viewer, None);
    let set = grants(
        &[(Section::Cache, Level::Modify)],
        &[("home.lan", Level::Delete)],
    );
    let old = group(&store, "dns", Role::Operator);
    give(&store, Holder::Group(&old.id), &set);
    join(&store, &old.id, &ada.id);
    assert!(
        store
            .remove_account_group(&old.id, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    let new = group(&store, "dns", Role::Limited);
    assert_ne!(new.id, old.id);
    let whole = store.account_groups().unwrap();
    assert_eq!(whole.len(), 1);
    assert_eq!(
        (whole[0].members.len(), &whole[0].grants),
        (0, &Grants::default())
    );
    let rights = store
        .account_rights(&ada.id, NOW)
        .unwrap()
        .unwrap()
        .rights();
    assert_eq!(rights, Rights::of_role(Role::Viewer));

    give(&store, Holder::Account(&bob.id), &set);
    join(&store, &new.id, &bob.id);
    assert!(matches!(
        store
            .remove_account(&bob.id, Vouch::Host, &by(), NOW)
            .unwrap(),
        Removed::Applied(_)
    ));
    let connection = Connection::open(dir.path().join(sqlite_base::part::FILE)).unwrap();
    for table in ["group_members", "section_rights", "zone_rights"] {
        let left = count(&connection, &format!("SELECT count(*) FROM {table}"), []).unwrap();
        assert_eq!(left, 0, "{table}");
    }
}

/// The identifier of a deleted group is not used again, so a late request that names it reaches
/// nothing. Break: ask the table of the groups alone.
#[test]
fn an_identifier_of_a_group_is_never_used_again() {
    let (_dir, store) = store();
    let old = group(&store, "dns", Role::Limited);
    assert!(
        store
            .remove_account_group(&old.id, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    let mut ids = vec!["00000000000000aa".to_string(), old.id.clone()];
    let made = store
        .create_group_as("dns", Role::Limited, Vouch::Host, &by(), NOW, || {
            ids.pop().unwrap_or_else(|| old.id.clone())
        })
        .unwrap();
    let GroupMade::Applied(new) = made else {
        panic!("{made:?}");
    };
    assert_eq!(new.id, "00000000000000aa");
    let id = old.id.clone();
    store
        .create_group_as("more", Role::Limited, Vouch::Host, &by(), NOW, || {
            id.clone()
        })
        .unwrap_err();
}

/// Each bound holds at its edge and not one past it, and the same request for a member who is there
/// is no refusal at the bound. Break: count after the insert, or before the look at the member.
#[test]
fn the_bounds_hold_at_their_edges() {
    let (dir, store) = store();
    let ada = made(&store, "ada", Role::Viewer, None);
    let mut groups = Vec::new();
    for n in 0..MAX_GROUPS {
        groups.push(group(&store, &format!("g{n}"), Role::Limited).id);
    }
    assert_eq!(
        store
            .create_account_group("more", Role::Limited, Vouch::Host, &by(), NOW)
            .unwrap(),
        GroupMade::TooMany
    );
    assert_eq!(store.account_groups().unwrap().len(), MAX_GROUPS);
    for id in &groups[..MAX_GROUPS_OF_ACCOUNT] {
        join(&store, id, &ada.id);
    }
    let added = |id: &str| {
        store
            .add_group_member(id, &ada.id, Vouch::Host, &by(), NOW)
            .unwrap()
    };
    assert_eq!(added(&groups[MAX_GROUPS_OF_ACCOUNT]), MemberAdded::TooMany);
    assert_eq!(added(&groups[0]), MemberAdded::Already);
    let whole = store.account_rights(&ada.id, NOW).unwrap().unwrap();
    assert_eq!(whole.groups.len(), MAX_GROUPS_OF_ACCOUNT);
    // A file that another hand wrote past a bound does not read.
    plant(
        dir.path(),
        &format!(
            "INSERT INTO group_members (account_group, account) VALUES ('{}', '{}')",
            groups[MAX_GROUPS_OF_ACCOUNT], ada.id
        ),
    );
    store.account_rights(&ada.id, NOW).unwrap_err();
    store.account_groups().unwrap();
    plant(
        dir.path(),
        "INSERT INTO account_groups VALUES ('more', 'more', 'limited', 1, 1)",
    );
    store.account_groups().unwrap_err();
    for id in ["more", &groups[MAX_GROUPS_OF_ACCOUNT]] {
        assert!(
            store
                .remove_account_group(id, Vouch::Host, &by(), NOW)
                .unwrap()
                .unwrap()
        );
    }

    let zones = |many: usize| {
        let names = (0..many).map(|n| (apex(&format!("z{n}.lan")), Level::View));
        Grants::new([], names)
    };
    let most = zones(MAX_ZONES_OF_HOLDER).unwrap();
    assert_eq!(
        give(&store, Holder::Account(&ada.id), &most),
        MAX_ZONES_OF_HOLDER
    );
    assert_eq!(own(&store, Holder::Account(&ada.id)), most);
    assert_eq!(
        zones(MAX_ZONES_OF_HOLDER + 1),
        Err(GrantProblem::TooManyZones(MAX_ZONES_OF_HOLDER + 1))
    );
}

/// A set names each thing once, in any case, and only levels that exist. The longest name that a
/// right takes has room in each row of its history. Break: raise the bound of the text.
#[test]
fn a_set_that_does_not_fit_is_refused() {
    assert_eq!(
        Grants::new([(Section::Cache, Level::Delete)], []),
        Err(GrantProblem::NoSuchLevel(Section::Cache, Level::Delete))
    );
    assert_eq!(
        Grants::new(
            [
                (Section::Cache, Level::View),
                (Section::Cache, Level::Modify)
            ],
            []
        ),
        Err(GrantProblem::SectionTwice(Section::Cache))
    );
    let twice = ["home.lan", "HOME.lan."].map(|name| (apex(name), Level::View));
    assert_eq!(
        Grants::new([], twice),
        Err(GrantProblem::ZoneTwice("home.lan.".into()))
    );

    // Each octet of these labels is written as `\DDD`, four bytes for one.
    let escaped = |last: usize| {
        let label = |octets: usize| "\\200".repeat(octets);
        let labels = [label(63), label(63), label(63), label(last)];
        apex(&labels.join("."))
    };
    let (mut longest, mut past) = (escaped(1), 0);
    for octets in 1..=61 {
        let name = escaped(octets);
        match apex_text(&name).len() <= MAX_APEX_TEXT {
            true => longest = name,
            false => past += 1,
        }
    }
    assert!(past > 0, "no name passes the bound");
    assert!(matches!(
        Grants::new([], [(escaped(61), Level::View)]),
        Err(GrantProblem::LongName(_))
    ));
    let (_dir, store) = store();
    let name = "n".repeat(64);
    let holder = group(&store, &name, Role::Limited);
    let holder = Holder::Group(&holder.id);
    for level in [Some(Level::Delete), Some(Level::Modify), None] {
        let set = Grants::new([], level.map(|level| (longest.clone(), level))).unwrap();
        assert_eq!(give(&store, holder, &set), 1);
    }
}

/// A text of a caller is a value and never a part of a statement, and a name of a group follows the
/// rule of the names of accounts. Break: put the name into the text of the statement.
#[test]
fn a_text_with_a_quote_is_a_value() {
    let (_dir, store) = store();
    let ada = made(&store, "ada", Role::Viewer, None);
    let quote = "' OR '1'='1";
    assert_eq!(store.account_rights(quote, NOW).unwrap(), None);
    assert!(
        !store
            .remove_account_group(quote, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    );
    let set = grants(&[], &[("o'x.lan", Level::View)]);
    give(&store, Holder::Account(&ada.id), &set);
    assert_eq!(own(&store, Holder::Account(&ada.id)), set);
    for name in [quote, "", "Dns", "d s"] {
        let made = store.create_account_group(name, Role::Limited, Vouch::Host, &by(), NOW);
        assert!(matches!(made, Err(StoreError::Refused { .. })), "{name:?}");
    }
}

/// The rights on zones of the whole server have one bound. A set that does not grow passes it, so a server
/// that another hand took past it comes back. Break: count the holder alone, or refuse a set that shrinks.
#[test]
fn the_rights_on_zones_have_one_bound_for_the_server() {
    let (dir, store) = store();
    let ada = made(&store, "ada", Role::Limited, None);
    let zones = |from: usize, many: usize| {
        let names = (from..from + many).map(|n| (apex(&format!("z{n}.lan")), Level::View));
        Grants::new([], names).unwrap()
    };
    let full = MAX_ZONE_RIGHTS / MAX_ZONES_OF_HOLDER;
    for n in 0..full {
        let id = group(&store, &format!("g{n}"), Role::Limited).id;
        let most = zones(0, MAX_ZONES_OF_HOLDER);
        assert_eq!(give(&store, Holder::Group(&id), &most), MAX_ZONES_OF_HOLDER);
    }
    let own_of = Holder::Account(&ada.id);
    let set = |new: &Grants| {
        let old = own(&store, own_of);
        store
            .set_own_rights(own_of, new, &old, Vouch::Host, &by(), NOW)
            .unwrap()
    };
    let known = history(dir.path()).len();
    assert_eq!(set(&zones(0, 1)), RightsSet::TooMany);
    assert_eq!(history(dir.path()).len(), known);
    let section = grants(&[(Section::Cache, Level::View)], &[]);
    assert_eq!(set(&section), RightsSet::Applied { changed: 1 });
    // The list of the groups stays small enough to read at the bound.
    let every = store.account_groups().unwrap();
    assert_eq!(
        every
            .iter()
            .map(|one| one.grants.zones().count())
            .sum::<usize>(),
        MAX_ZONE_RIGHTS
    );

    let two = format!(
        "INSERT INTO zone_rights (account, apex, level) VALUES ('{0}', 'a.lan.', 'view'), ('{0}', 'b.lan.', 'view')",
        ada.id
    );
    plant(dir.path(), &two);
    assert_eq!(set(&zones(0, 3)), RightsSet::TooMany);
    // One more than the bound is left, and it is one less than before.
    assert_eq!(set(&zones(0, 1)), RightsSet::Applied { changed: 4 });
}

/// A group whose role or rights do not read takes no member, because each request of the member would be
/// refused. A member can go, the group can go, and the rights of another group can change. Break: add the
/// member by the names alone, or read every group for the rights of one.
#[test]
fn a_group_that_does_not_read_takes_no_member() {
    for damage in [
        "UPDATE account_groups SET role = 'warden' WHERE id = '{id}'",
        "INSERT INTO section_rights (account_group, section, level) VALUES ('{id}', 'cellar', 'view')",
    ] {
        let (dir, store) = store();
        let ada = made(&store, "ada", Role::Viewer, None);
        let bob = made(&store, "bob", Role::Viewer, None);
        let id = group(&store, "odd", Role::Limited).id;
        let good = group(&store, "good", Role::Limited).id;
        join(&store, &id, &ada.id);
        plant(dir.path(), &damage.replace("{id}", &id));
        assert_eq!(
            store
                .add_group_member(&id, &bob.id, Vouch::Host, &by(), NOW)
                .unwrap(),
            MemberAdded::Unread,
            "{damage}"
        );
        assert!(store.account_rights(&bob.id, NOW).is_ok());
        let none = store.own_rights(Holder::Group(&good)).unwrap().unwrap();
        let some = grants(&[(Section::Cache, Level::View)], &[]);
        let set = store.set_own_rights(Holder::Group(&good), &some, &none, Vouch::Host, &by(), NOW);
        assert_eq!(set.unwrap(), RightsSet::Applied { changed: 1 });
        assert_eq!(store.own_rights(Holder::Group(&good)).unwrap(), Some(some));
        assert!(
            store
                .remove_group_member(&id, &ada.id, Vouch::Host, &by(), NOW)
                .unwrap()
                .unwrap()
        );
        assert!(store.account_rights(&ada.id, NOW).is_ok());
        assert!(
            store
                .remove_account_group(&id, Vouch::Host, &by(), NOW)
                .unwrap()
                .unwrap()
        );
    }
    let (_dir, store) = store();
    assert_eq!(store.own_rights(Holder::Group("nobody")).unwrap(), None);
}

/// A change of a group answers the group whole: the new name, its members by name and its rights, also where
/// nothing changed. Break: answer the group with no members, or in the order of the identifiers.
#[test]
fn a_change_of_a_group_gives_the_whole_group() {
    let (_dir, store) = store();
    let id = group(&store, "dns", Role::Limited).id;
    for name in ["zoe", "ada"] {
        join(&store, &id, &made(&store, name, Role::Viewer, None).id);
    }
    let some = grants(
        &[(Section::Cache, Level::View)],
        &[("home.lan", Level::View)],
    );
    give(&store, Holder::Group(&id), &some);
    for name in ["names", "names"] {
        let changed = store
            .change_account_group(&id, Some(name), None, Vouch::Host, &by(), NOW)
            .unwrap();
        let GroupChanged::Applied(whole) = changed else {
            panic!("{changed:?}");
        };
        assert_eq!(whole.group.name, "names");
        let members: Vec<&str> = whole.members.iter().map(|one| one.name.as_str()).collect();
        assert_eq!(members, ["ada", "zoe"]);
        assert_eq!(whole.grants, some);
        assert_eq!(store.account_groups().unwrap(), [*whole]);
    }
}
