//! Who changes the map of a login provider, what a change keeps, and what it leaves alone.

use std::collections::{BTreeMap, BTreeSet};

use tadoru_core::Role;
use tadoru_core::totp::{LoginCode, RecoveryCode};

use super::*;
use crate::Vouch;
use crate::auth::hooks::{put_closed_factor, put_recovery_code};
use crate::auth::in_use::tests::{proved_by, proved_with};
use crate::auth::outside::live::tests::{AWAY, HOME, Home, NOW, by};
use crate::auth::{AccountChange, Change, Changed, CodeVerdict};
use crate::state_file::testing::command_store;

fn line(remote: &str, group: &str) -> MapLine {
    MapLine {
        remote: remote.to_owned(),
        group: group.to_owned(),
    }
}

/// How many lines came and went.
fn did(set: &MapSet) -> Option<(usize, usize)> {
    match set {
        MapSet::Applied { added, removed, .. } => Some((*added, *removed)),
        _ => None,
    }
}

/// `new` as a page sends it that shows what each group gives now.
fn seen(home: &Home, new: &[MapLine]) -> BTreeMap<MapLine, bool> {
    let connection = home.store.locked();
    new.iter()
        .map(|line| (line.clone(), gives_admin(&connection, &line.group).unwrap()))
        .collect()
}

/// The person of the session `r-1` with a recovery code that is not used yet.
fn with_a_code(home: &Home) -> PersonProved {
    let root = home.root.id.as_str();
    let code = RecoveryCode::new([5; RecoveryCode::LEN]);
    put_closed_factor(&home.store, root, Some(NOW)).unwrap();
    put_recovery_code(&home.store, root, &code).unwrap();
    let verdict = home
        .store
        .check_code(root, &LoginCode::Recovery(code), None, NOW);
    let Ok(Some(CodeVerdict::Right(checked))) = verdict else {
        panic!("{verdict:?}");
    };
    proved_with("r-1", &home.root, checked)
}

/// The numbers of the lines of `issuer` by the name at the provider.
fn numbers(home: &Home, issuer: &str) -> Vec<(String, i64)> {
    let stored = lines_of(&home.store.locked(), issuer).unwrap();
    let mut numbers: Vec<_> = stored
        .into_iter()
        .map(|stored| (stored.line.remote, stored.id))
        .collect();
    numbers.sort();
    numbers
}

/// The rows of the history that name the map, the oldest first.
fn rows(home: &Home) -> Vec<(AccountAction, String, String)> {
    let mut rows: Vec<AccountChange> = home.store.account_changes(1_000).unwrap();
    rows.reverse();
    rows.into_iter()
        .filter_map(|row| match row.action {
            Some(word @ (AccountAction::GroupMap | AccountAction::GroupUnmap)) => {
                Some((word, row.name, row.detail.unwrap()))
            }
            _ => None,
        })
        .collect()
}

struct Editor<'a> {
    home: &'a Home,
    proved: PersonProved,
}

impl<'a> Editor<'a> {
    fn new(home: &'a Home) -> Self {
        home.session("r-1", &home.root, None);
        Self {
            home,
            proved: proved_by("r-1", &home.root),
        }
    }

    fn version(&self, issuer: &str) -> MapVersion {
        self.home.store.group_map(issuer).unwrap().version
    }

    fn set(&self, issuer: &str, new: &[MapLine], read: MapVersion) -> MapSet {
        let new = seen(self.home, new);
        self.home
            .store
            .set_group_map(issuer, &new, read, &self.proved, &by(), || NOW)
            .unwrap()
    }
}

/// A line that stays keeps its number and its people, one that goes takes its memberships with it, and the lines of
/// another issuer stay. Each line that came or went has one row, with the group, the issuer and the name there. The
/// same map again changes nothing and writes no row. Breaks: delete all lines and write them again, change the lines
/// of each issuer, or write no row.
#[test]
fn a_change_of_the_map_writes_the_difference_alone() {
    let home = Home::new();
    let (guests, crew) = (
        home.group("guests", Role::Limited),
        home.group("crew", Role::Admin),
    );
    home.gives("link", &guests);
    let change = Editor::new(&home);
    let away = [line("family", &guests)];
    let set = change.set(AWAY, &away, change.version(AWAY));
    assert_eq!(did(&set), Some((1, 0)));
    let (before, others) = (numbers(&home, HOME), numbers(&home, AWAY));
    let mark = |home: &Home| home.store.account(&home.ada.id).unwrap().unwrap().mark;
    let old_mark = mark(&home);
    assert_eq!(home.groups(NOW), ["family", "guests"]);

    // The helper of the tests names a line by the id of its group.
    let family = line(&home.family, &home.family);
    let new = [family, line("Crew É", &crew)];
    let set = change.set(HOME, &new, change.version(HOME));
    assert_eq!(did(&set), Some((1, 1)));
    let after = numbers(&home, HOME);
    let number = |numbers: &[(String, i64)]| {
        let found = numbers.iter().find(|(remote, _)| *remote == home.family);
        found.unwrap().1
    };
    assert_eq!((after.len(), number(&after)), (2, number(&before)));
    assert_eq!(numbers(&home, AWAY), others);
    assert_eq!(home.groups(NOW), ["family"], "a new line waits for a login");
    assert!(mark(&home) == old_mark, "a line is no change of an account");
    let read = home.store.group_map(HOME).unwrap();
    let mapped = |line: &MapLine, name: &str, gives_admin| MappedLine {
        line: line.clone(),
        name: name.to_owned(),
        gives_admin,
    };
    let wanted = [
        mapped(&new[0], "family", false),
        mapped(&new[1], "crew", true),
    ];
    assert_eq!(read.lines, wanted);
    let MapSet::Applied { map, .. } = set else {
        panic!("{set:?}");
    };
    assert_eq!(map, read, "the answer is the map that the next read gives");

    let wanted = [
        (AccountAction::GroupMap, "guests", format!("{AWAY} family")),
        (
            AccountAction::GroupUnmap,
            "guests",
            format!("{HOME} {guests}"),
        ),
        (AccountAction::GroupMap, "crew", format!("{HOME} Crew É")),
    ];
    let wanted = wanted.map(|(word, name, detail)| (word, name.to_owned(), detail));
    assert_eq!(rows(&home), wanted);
    let set = change.set(HOME, &new, change.version(HOME));
    assert_eq!(did(&set), Some((0, 0)));
    assert_eq!(rows(&home), wanted);

    let set = change.set(HOME, &[], change.version(HOME));
    assert_eq!(did(&set), Some((0, 2)));
    assert_eq!((home.groups(NOW).len(), numbers(&home, AWAY)), (0, others));
}

/// A change that stands on older lines writes nothing: after a removal, after another change with the same version,
/// and where an empty map got a line. The removed line stays away, and the proof is good for the next try. The
/// version of one issuer says nothing about another one. Breaks: no look at the version, a look before the write, or
/// a digest with a part left out.
#[test]
fn a_change_on_older_lines_writes_nothing() {
    let home = Home::new();
    let crew = home.group("crew", Role::Admin);
    let change = Editor::new(&home);
    let (first, second) = (line("one", &crew), line("two", &crew));
    let empty = change.version(AWAY);
    assert_ne!(empty, change.version(HOME));
    let applied = |set| assert!(matches!(set, MapSet::Applied { .. }), "{set:?}");
    applied(change.set(AWAY, &[first.clone(), second.clone()], empty));
    assert_eq!(change.set(AWAY, &[], empty), MapSet::Moved, "it got lines");

    let both = change.version(AWAY);
    applied(change.set(AWAY, std::slice::from_ref(&second), both));
    let left = numbers(&home, AWAY);
    let known = rows(&home).len();
    for new in [
        vec![first.clone(), second.clone()],
        vec![second.clone()],
        vec![],
    ] {
        assert_eq!(change.set(AWAY, &new, both), MapSet::Moved);
    }
    assert_eq!((numbers(&home, AWAY), rows(&home).len()), (left, known));

    // Each part of a line is in the version, and the newest change.
    let of = |issuer: &str, newest: i64, lines: &[(i64, &str, &str)]| {
        let stored: Vec<Stored> = lines
            .iter()
            .map(|(id, remote, group)| Stored {
                id: *id,
                line: line(remote, group),
                name: String::new(),
            })
            .collect();
        version_of(issuer, newest, &stored).0
    };
    let versions: BTreeSet<[u8; 32]> = [
        of("i", 3, &[]),
        of("ii", 3, &[]),
        of("i", 4, &[]),
        of("i", 3, &[(1, "ab", "c")]),
        of("i", 3, &[(2, "ab", "c")]),
        of("i", 3, &[(1, "a", "bc")]),
        of("i", 3, &[(1, "ab", "d")]),
        of("i", 3, &[(1, "ab", "c"), (2, "ab", "d")]),
        of("i", 3, &[(2, "ab", "c"), (1, "ab", "d")]),
    ]
    .into();
    assert_eq!(versions.len(), 9);
}

/// A map that another administrator changed since is not the map of before, also where its lines are the same again
/// with the same numbers: an empty map that got a line and lost it, and a highest line that went and came back. The
/// repeat of the older change writes no line and no row, and its code is good for the next try. Break: a version of
/// the lines alone.
#[test]
fn a_version_does_not_come_back_with_its_lines() {
    let home = Home::new();
    let crew = home.group("crew", Role::Admin);
    let mut change = Editor::new(&home);
    let applied = |set| assert!(matches!(set, MapSet::Applied { .. }), "{set:?}");
    let first = [line("one", &crew)];
    let empty = change.version(AWAY);
    applied(change.set(AWAY, &first, empty));
    applied(change.set(AWAY, &[], change.version(AWAY)));
    let known = rows(&home);

    let root = home.root.id.as_str();
    change.proved = with_a_code(&home);
    assert_eq!(change.set(AWAY, &first, empty), MapSet::Moved);
    assert_eq!(numbers(&home, AWAY), []);
    assert_eq!(rows(&home), known);
    assert_eq!(home.store.recovery_codes_left(root).unwrap(), 1);
    applied(change.set(AWAY, &first, change.version(AWAY)));
    assert_eq!(home.store.recovery_codes_left(root).unwrap(), 0);
    home.sql("DELETE FROM second_factors");

    change.proved = proved_by("r-1", &home.root);
    let both = [line("one", &crew), line("two", &crew)];
    applied(change.set(AWAY, &both, change.version(AWAY)));
    let (old, held) = (change.version(AWAY), numbers(&home, AWAY));
    applied(change.set(AWAY, &first, old));
    applied(change.set(AWAY, &both, change.version(AWAY)));
    assert_eq!(numbers(&home, AWAY), held, "the highest number came back");
    assert_eq!(change.set(AWAY, &[], old), MapSet::Moved);
    assert_eq!(numbers(&home, AWAY), held);
}

/// A group that was deleted is a change of the maps too, for each provider: a change that was read before writes
/// nothing, also where a new group got the id of the old one. Break: count the rows of the lines alone.
#[test]
fn a_deleted_group_ends_each_older_version() {
    for comes_back in [false, true] {
        let home = Home::new();
        let crew = home.group("crew", Role::Admin);
        let change = Editor::new(&home);
        let read = change.version(AWAY);
        let gone = home
            .store
            .remove_account_group(&crew, Vouch::Host, &by(), NOW);
        assert_eq!(gone.unwrap(), Ok(true));
        if comes_back {
            let next = home.group("next", Role::Admin);
            home.sql(&format!(
                "UPDATE account_groups SET id = '{crew}' WHERE id = '{next}'"
            ));
        }
        let set = change.set(AWAY, &[line("one", &crew)], read);
        assert_eq!((set, numbers(&home, AWAY)), (MapSet::Moved, vec![]));
        assert_eq!(rows(&home), []);
    }
}

/// The lines and their version are of one moment: a change that commits between the two reads shows in neither. So a
/// change with that version is refused. Break: read with no transaction.
#[test]
fn a_version_is_of_one_moment() {
    let home = Home::new();
    let crew = home.group("crew", Role::Admin);
    let change = Editor::new(&home);
    let other = command_store(home.store.path().parent().unwrap()).unwrap();
    let before = home.store.group_map(HOME).unwrap();
    let new = seen(&home, &[line("one", &crew)]);
    // The read holds the lock of its store, so the thread takes nothing from it.
    let empty = change.version(AWAY);
    let during = home.store.group_map_with(HOME, || {
        // A thread of its own, as another request has.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let set = other.set_group_map(AWAY, &new, empty, &change.proved, &by(), || NOW);
                assert!(matches!(set, Ok(MapSet::Applied { .. })), "{set:?}");
            });
        });
    });
    assert_eq!(during.unwrap(), before);
    assert_ne!(change.version(HOME), before.version);
    assert_eq!(change.set(HOME, &[], before.version), MapSet::Moved);
}

/// A person who is no administrator at the write, or whose session ended, changes nothing, also where the change
/// takes a line away. Break: leave the proof out of a change that removes alone.
#[test]
fn each_change_of_the_map_takes_the_proof_of_an_administrator() {
    for removes in [false, true] {
        for step in [
            "the role goes",
            "the group goes",
            "the session ends",
            "the clock is past its end",
        ] {
            let home = Home::new();
            let other = home.store.create_account(
                "keeper",
                Role::Admin,
                None,
                Some(crate::auth::tests::verifier()),
                Vouch::Host,
                &by(),
                NOW,
            );
            other.unwrap().unwrap();
            // A group that goes gives the account no new mark, so the right itself is asked for.
            let chiefs = home.group("chiefs", Role::Admin);
            if step == "the group goes" {
                home.sql("UPDATE accounts SET role = 'limited' WHERE name = 'root'");
                let store = &home.store;
                let added = store.add_group_member(&chiefs, &home.root.id, Vouch::Host, &by(), NOW);
                assert_eq!(added.unwrap(), crate::MemberAdded::Applied);
            }
            let change = Editor::new(&home);
            let new = match removes {
                true => vec![],
                false => vec![line(&home.family, &home.family), line("new", &home.family)],
            };
            let read = change.version(HOME);
            let before = numbers(&home, HOME);
            let mut now = NOW;
            match step {
                "the role goes" => {
                    let role = Some(Role::Operator);
                    let asked = Change {
                        role,
                        ..Change::default()
                    };
                    let store = &home.store;
                    let done = store.change_account(&home.root.id, &asked, Vouch::Host, &by(), NOW);
                    assert!(matches!(done, Ok(Changed::Applied { .. })));
                }
                "the group goes" => {
                    let gone = home.store.remove_group_member(
                        &chiefs,
                        &home.root.id,
                        Vouch::Host,
                        &by(),
                        NOW,
                    );
                    assert_eq!(gone.unwrap(), Ok(true));
                }
                "the session ends" => home.sql("DELETE FROM sessions"),
                _ => now = UnixSeconds::new(NOW.value() + 200 * 86_400),
            }
            let new = seen(&home, &new);
            let set = home
                .store
                .set_group_map(HOME, &new, read, &change.proved, &by(), || now);
            assert_eq!(
                set.unwrap(),
                MapSet::Refused(PasswordWrite::Moved),
                "{step}"
            );
            assert_eq!(
                (numbers(&home, HOME), rows(&home)),
                (before, vec![]),
                "{step}"
            );
        }
    }
}

/// A group that is not there, one line past the bound and a text past its column change nothing, also not the lines
/// that go. The last value of each bound lands. Breaks: keep the part of a change that came before the refusal, a
/// bound that is one off.
#[test]
fn a_map_that_does_not_fit_changes_nothing() {
    let home = Home::new();
    let change = Editor::new(&home);
    let before = numbers(&home, HOME);
    let read = change.version(HOME);
    let new = [line("a", &home.family), line("b", "gone")];
    assert_eq!(
        change.set(HOME, &new, read),
        MapSet::MissingGroup("gone".to_owned())
    );
    let many = |count: usize| -> Vec<MapLine> {
        (0..count)
            .map(|n| line(&format!("g{n}"), &home.family))
            .collect()
    };
    assert_eq!(change.set(HOME, &many(257), read), MapSet::TooMany);
    let refused = |issuer: &str, remote: &str| {
        let new = seen(&home, &[line(remote, &home.family)]);
        let set = home
            .store
            .set_group_map(issuer, &new, read, &change.proved, &by(), || NOW);
        assert!(matches!(set, Err(StoreError::Refused { .. })), "{set:?}");
    };
    refused(HOME, "");
    refused(HOME, &"é".repeat(513));
    refused("", "a");
    refused(&"i".repeat(2049), "a");
    assert_eq!((numbers(&home, HOME), rows(&home)), (before, vec![]));

    let set = change.set(HOME, &many(256), read);
    assert_eq!(did(&set), Some((256, 1)));
    let issuer = "i".repeat(2048);
    let longest = line(&"é".repeat(512), &home.family);
    let set = change.set(&issuer, &[longest], change.version(&issuer));
    assert_eq!(did(&set), Some((1, 0)));
    let detail = rows(&home).pop().unwrap().2;
    assert_eq!(detail, format!("{} {}", "i".repeat(500), "é".repeat(261)));
}

/// A line gives what its caller saw, or nothing: a group that got the role `admin` after the page was read, and one
/// that lost it, refuse the whole change, also for a line that was there before. No line comes, and the code of the
/// person is good for the next try. A role that this build does not know counts as `admin`. Breaks: leave the
/// comparison out, compare new lines alone, or compare after the code is used.
#[test]
fn a_group_that_gives_another_role_since_the_read_changes_nothing() {
    let home = Home::new();
    let crew = home.group("crew", Role::Limited);
    home.session("r-1", &home.root, None);
    let proved = with_a_code(&home);
    let set = |new: &BTreeMap<MapLine, bool>, read| {
        let store = &home.store;
        let set = store.set_group_map(HOME, new, read, &proved, &by(), || NOW);
        set.unwrap()
    };
    let role = |role| {
        let changed =
            home.store
                .change_account_group(&crew, None, Some(role), Vouch::Host, &by(), NOW);
        assert!(matches!(changed, Ok(crate::GroupChanged::Applied(_))));
    };
    let old = line(&home.family, &home.family);
    let read = || home.store.group_map(HOME).unwrap().version;

    let harmless = seen(&home, &[old.clone(), line("crew", &crew)]);
    let before = (numbers(&home, HOME), rows(&home));
    let version = read();
    role(Role::Admin);
    assert_eq!(read(), version, "a role is no change of a map");
    assert_eq!(set(&harmless, version), MapSet::Moved);
    home.sql("UPDATE account_groups SET role = 'viceroy' WHERE name = 'crew'");
    assert_eq!(set(&harmless, version), MapSet::Moved);
    // No change of the role reads that word, so the test writes it.
    home.sql("UPDATE account_groups SET role = 'operator' WHERE name = 'crew'");
    let mut feared = harmless.clone();
    feared.insert(line("crew", &crew), true);
    assert_eq!(set(&feared, version), MapSet::Moved);
    assert_eq!((numbers(&home, HOME), rows(&home)), before);
    let codes = || home.store.recovery_codes_left(&home.root.id).unwrap();
    assert_eq!(codes(), 1);

    let done = set(&harmless, version);
    assert_eq!((did(&done), codes()), (Some((1, 0)), 0));
    // The line stands now, and its group gets the role after the next read.
    role(Role::Admin);
    let kept = set(&harmless, read());
    assert_eq!(kept, MapSet::Moved, "also a line that stays");
}

/// Sixteen issuers have lines, and the seventeenth gets none, with the code still good. An issuer of the sixteen
/// changes its lines, an empty map for another one is fine, and one that lost its last line leaves its place. Break:
/// a bound that is one off, or one that counts the issuer itself.
#[test]
fn a_seventeenth_issuer_gets_no_line() {
    let home = Home::new();
    let change = Editor::new(&home);
    let one = [line("one", &home.family)];
    let issuer = |n: usize| format!("https://{n}.example");
    let set = |issuer: &str, new: &[MapLine]| change.set(issuer, new, change.version(issuer));
    // The store of the tests has a line of the first one.
    for n in 2..=MAX_ISSUERS_WITH_LINES {
        assert_eq!(did(&set(&issuer(n), &one)), Some((1, 0)), "{n}");
    }
    let known = rows(&home).len();
    assert_eq!(set(AWAY, &one), MapSet::TooManyIssuers);
    assert_eq!((numbers(&home, AWAY), rows(&home).len()), (vec![], known));
    assert_eq!(did(&set(AWAY, &[])), Some((0, 0)));
    let two = [one[0].clone(), line("two", &home.family)];
    assert_eq!(did(&set(&issuer(2), &two)), Some((1, 0)));
    assert_eq!(did(&set(&issuer(2), &[])), Some((0, 2)));
    assert_eq!(did(&set(AWAY, &one)), Some((1, 0)));
}

/// The list has each issuer with a line and the one that the caller names, each with the map that a read of it alone
/// gives. Break: leave out an issuer that has no line, or give the lines of one issuer to another.
#[test]
fn the_list_has_the_map_of_each_issuer() {
    let home = Home::new();
    let crew = home.group("crew", Role::Admin);
    let change = Editor::new(&home);
    let set = change.set(AWAY, &[line("one", &crew)], change.version(AWAY));
    assert_eq!(did(&set), Some((1, 0)));
    let alone = |issuer: &str| (issuer.to_owned(), home.store.group_map(issuer).unwrap());
    let both = BTreeMap::from([alone(HOME), alone(AWAY)]);
    assert_eq!(home.store.group_maps([]).unwrap(), both);
    assert_eq!(home.store.group_maps([HOME.to_owned()]).unwrap(), both);
    let mut three = both;
    three.extend([alone("https://new.example")]);
    let listed = home.store.group_maps(["https://new.example".to_owned()]);
    assert_eq!(listed.unwrap(), three);
}
