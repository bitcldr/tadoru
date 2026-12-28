//! Which login from outside gives a right, which session of a provider counts, and what that says about the
//! administrators.

use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;
use crate::auth::groups::MAX_GROUPS_OF_ACCOUNT;
use crate::auth::hooks::{
    count_outside, put_outside_group, put_outside_identity, put_sign_in_state,
};
use crate::auth::in_use::tests::given;
use crate::auth::session_acts::SessionAction;
use crate::auth::tests::verifier;
use crate::auth::{
    Account, AccountCredential, Asker, AuthStore, Change, Changed, NotRedeemed, ProvedBy, Replaced,
    Session, SessionsEnded, Stood, Switched, Token, TokenKind, Unproved, Vouch,
};
use crate::state_file::testing::command_store;
use crate::{GroupMade, MemberAdded};

mod tokens;

const DAY: i64 = 86_400;
const LOGIN: i64 = 1_000 * DAY;
pub(in crate::auth::outside) const NOW: UnixSeconds = UnixSeconds::new(LOGIN + DAY);
pub(in crate::auth::outside) const HOME: &str = "https://login.home.example";
pub(in crate::auth::outside) const AWAY: &str = "https://login.away.example";
pub(in crate::auth::outside) const MARK: [u8; 16] = [7; 16];

/// What a case changes in its store.
type Step<'a> = &'a dyn Fn(&Home);

pub(in crate::auth::outside) fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

/// Root, an administrator with a password, and ada, whom the provider let in at [`LOGIN`]. A group with the role
/// `operator` comes to her from the provider. All that counts is right: the switch, the issuer, the mark and the time.
pub(in crate::auth::outside) struct Home {
    _dir: tempfile::TempDir,
    pub(in crate::auth::outside) store: AuthStore,
    pub(in crate::auth::outside) root: Account,
    pub(in crate::auth::outside) ada: Account,
    pub(in crate::auth::outside) family: String,
}

impl Home {
    pub(in crate::auth::outside) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::command_store(dir.path()).unwrap();
        let account = |name, role| {
            store
                .create_account(name, role, None, Some(verifier()), Vouch::Host, &by(), NOW)
                .unwrap()
                .unwrap()
        };
        let (root, ada) = (account("root", Role::Admin), account("ada", Role::Limited));
        put_sign_in_state(&store, Some(HOME), Some(MARK), 30).unwrap();
        put_outside_identity(&store, "link", &ada.id, HOME, Some(UnixSeconds::new(LOGIN))).unwrap();
        count_outside(&store, true).unwrap();
        let mut home = Self {
            _dir: dir,
            store,
            root,
            ada,
            family: String::new(),
        };
        home.family = home.group("family", Role::Operator);
        home.gives("link", &home.family);
        home
    }

    pub(in crate::auth::outside) fn sql(&self, sql: &str) {
        self.store.locked().execute_batch(sql).unwrap();
    }

    pub(in crate::auth::outside) fn group(&self, name: &str, role: Role) -> String {
        match self
            .store
            .create_account_group(name, role, Vouch::Host, &by(), NOW)
            .unwrap()
        {
            GroupMade::Applied(group) => group.id,
            other => panic!("{other:?}"),
        }
    }

    /// The provider of `link` gives `group` to its person.
    pub(in crate::auth::outside) fn gives(&self, link: &str, group: &str) {
        put_outside_group(&self.store, link, group).unwrap();
    }

    /// The groups that give ada a right at `now`, by name.
    pub(in crate::auth::outside) fn groups(&self, now: UnixSeconds) -> Vec<String> {
        let whole = self.store.account_rights(&self.ada.id, now).unwrap();
        let groups = whole.unwrap().groups.into_iter();
        groups.map(|(group, _)| group.name).collect()
    }

    /// Start a session of `account`: of a password, or of the login at the provider with this mark and this link.
    pub(in crate::auth::outside) fn session(
        &self,
        id: &str,
        account: &Account,
        through: Option<([u8; 16], &str)>,
    ) {
        let session = Session {
            id: id.to_owned(),
            verifier: format!("v-{id}"),
            account: account.id.clone(),
            csrf: format!("c-{id}"),
            created_at: NOW,
            expires_at: UnixSeconds::new(NOW.value() + 100 * DAY),
        };
        let mark = self.store.account(&account.id).unwrap().unwrap().mark;
        let started = self.store.start_session(&session, &mark, None);
        assert!(started.unwrap().is_done());
        if let Some((mark, link)) = through {
            self.store
                .locked()
                .execute(
                    "UPDATE sessions SET through = ?2, identity = ?3 WHERE id = ?1",
                    rusqlite::params![id, mark, link],
                )
                .unwrap();
        }
    }
}

/// A login gives rights for its days and not one second more, and the clock can be five minutes behind it. Breaks:
/// the days left out, one day more, a limit that counts, no bound ahead.
#[test]
fn a_login_gives_its_groups_for_its_days() {
    let home = Home::new();
    for (now, counts) in [
        (LOGIN, true),
        (LOGIN + 29 * DAY, true),
        (LOGIN + 30 * DAY - 1, true),
        (LOGIN + 30 * DAY, false),
        (LOGIN + 31 * DAY, false),
        (LOGIN - 300, true),
        (LOGIN - 301, false),
        (i64::MAX, false),
        (i64::MIN, false),
    ] {
        let groups = home.groups(UnixSeconds::new(now));
        assert_eq!(!groups.is_empty(), counts, "{now}: {groups:?}");
    }
}

/// Each thing that a live login needs, taken away alone. Without it, ada has the group by hand and no other. Breaks:
/// each condition of the rule left out.
#[test]
fn a_login_without_one_of_its_grounds_gives_nothing() {
    let settings =
        |issuer| move |home: &Home| put_sign_in_state(&home.store, issuer, Some(MARK), 30).unwrap();
    let nothing: [(&str, Step<'_>); 6] = [
        ("the switch is off", &|home| {
            count_outside(&home.store, false).unwrap()
        }),
        ("the provider is off", &settings(None)),
        ("another issuer", &settings(Some(AWAY))),
        ("no settings", &|home| home.sql("DELETE FROM sign_in_state")),
        ("the provider said no", &|home| {
            home.sql("UPDATE outside_identities SET login_at = NULL");
        }),
        ("another kind of provider", &|home| {
            home.sql("UPDATE outside_identities SET source = 'ldap'; UPDATE group_map SET source = 'ldap'");
        }),
    ];
    for (name, change) in nothing {
        let home = Home::new();
        let garden = home.group("garden", Role::Viewer);
        let added = home
            .store
            .add_group_member(&garden, &home.ada.id, Vouch::Host, &by(), NOW)
            .unwrap();
        assert_eq!(added, MemberAdded::Applied);
        assert_eq!(home.groups(NOW), ["family", "garden"], "{name}");
        change(&home);
        assert_eq!(home.groups(NOW), ["garden"], "{name}");
    }
    // The mark is of the sessions. A person who logs in again gets no new right by it.
    let home = Home::new();
    put_sign_in_state(&home.store, Some(HOME), None, 30).unwrap();
    assert_eq!(home.groups(NOW), ["family"]);
}

/// A store counts nothing from outside when it opens, whatever its rows say. Break: a switch that starts on.
#[test]
fn a_store_that_opens_counts_no_login_from_outside() {
    let home = Home::new();
    let again = AuthStore::open(home._dir.path()).unwrap();
    let whole = again.account_rights(&home.ada.id, NOW).unwrap().unwrap();
    assert_eq!(whole.groups, []);
    assert_eq!(
        home.groups(NOW),
        ["family"],
        "the other store has its own switch"
    );
}

/// Each read of a session takes the one rule: the read of a request, its second read with the rights, the list, the
/// end by its id, and a write that a password proved. Breaks: the rule left out of one of them, and each condition of
/// the rule left out.
#[test]
fn a_session_of_a_provider_counts_only_with_its_mark_and_its_person() {
    let link = |id: &'static str| ([7; 16], id);
    type Case<'a> = (
        &'a str,
        Option<([u8; 16], &'a str)>,
        bool,
        &'a dyn Fn(&Home),
    );
    let settings =
        |mark| move |home: &Home| put_sign_in_state(&home.store, Some(HOME), mark, 30).unwrap();
    let cases: [Case<'_>; 10] = [
        ("a password", None, true, &|_| {}),
        ("a password, the switch is off", None, true, &|home| {
            count_outside(&home.store, false).unwrap();
        }),
        ("the provider", Some(link("link")), true, &|_| {}),
        ("the switch is off", Some(link("link")), false, &|home| {
            count_outside(&home.store, false).unwrap();
        }),
        (
            "another mark",
            Some(link("link")),
            false,
            &settings(Some([8; 16])),
        ),
        ("no mark", Some(link("link")), false, &settings(None)),
        ("no settings", Some(link("link")), false, &|home| {
            home.sql("DELETE FROM sign_in_state");
        }),
        ("no such person", Some(link("nobody")), false, &|_| {}),
        (
            "the person of root",
            Some(link("root-link")),
            false,
            &|_| {},
        ),
        ("the link went", Some(link("link")), false, &|home| {
            home.sql("DELETE FROM outside_identities WHERE id = 'link'");
        }),
    ];
    for (name, through, counts, change) in cases {
        let home = Home::new();
        let at = Some(UnixSeconds::new(LOGIN));
        put_outside_identity(&home.store, "root-link", &home.root.id, HOME, at).unwrap();
        home.session("s-ada", &home.ada, through);
        home.session("t-ada", &home.ada, through);
        home.session("s-root", &home.root, None);
        let proved = ProvedBy::session(&home.store.session("s-ada").unwrap().unwrap());
        change(&home);

        let store = &home.store;
        let held = AccountCredential::Session("s-ada".to_owned());
        assert_eq!(
            store.session_in_use("s-ada").unwrap().is_some(),
            counts,
            "{name}"
        );
        let rights = store.rights_behind(&home.ada.id, &proved, NOW).unwrap();
        assert_eq!(rights.is_some(), counts, "{name}");
        let listed = store.sessions(Some(&home.ada.id), NOW).unwrap();
        assert_eq!(listed.len(), 2 * usize::from(counts), "{name}");

        // Root ends the second one by its id, where it is one that counts.
        let asker = Asker {
            account: home.root.id.clone(),
            proved: ProvedBy::session(&store.session("s-root").unwrap().unwrap()),
        };
        let clock = || NOW;
        let ended = store.end_session(&asker, "t-ada", &by(), &clock).unwrap();
        let wanted = match counts {
            true => SessionsEnded::Ended(1),
            false => SessionsEnded::NotThere,
        };
        assert_eq!(ended, wanted, "{name}");

        // The password was right, and the write asks for the session again.
        let ada = store.account(&home.ada.id).unwrap().unwrap();
        let checked = given(held, &ada);
        let stood = Some(Stood::Checked(&checked, &clock));
        let set = store
            .set_password(&ada.id, verifier(), stood, Vouch::Host, &by(), NOW)
            .unwrap();
        assert_eq!(
            matches!(set, Replaced::Applied { .. }),
            counts,
            "{name}: {set:?}"
        );
        let mark = store.account(&ada.id).unwrap().unwrap().mark;
        assert_eq!(mark != ada.mark, counts, "{name}");
    }
}

/// A command opens a store of its own, where no login from outside counts, while the server takes a session of the
/// provider. The command ends it with a row and in the count, for an account that it turns off and for a new password.
/// Break: ask the rule of the logins from outside for each end.
#[test]
fn a_command_names_the_session_of_a_provider_that_it_ends() {
    for turns_off in [true, false] {
        let home = Home::new();
        home.session("a-link", &home.ada, Some((MARK, "link")));
        let proved = ProvedBy::session(&home.store.session("a-link").unwrap().unwrap());
        let stands = || {
            let found = home.store.rights_behind(&home.ada.id, &proved, NOW);
            found.unwrap().is_some()
        };
        assert!(stands(), "the server takes the session");
        let command = command_store(home.store.path().parent().unwrap()).unwrap();
        if turns_off {
            let off = Change {
                disabled: Some(true),
                ..Change::default()
            };
            let done = command.change_account(&home.ada.id, &off, Vouch::Host, &by(), NOW);
            let Ok(Changed::Applied { switched, .. }) = done else {
                panic!("{done:?}");
            };
            assert!(
                matches!(switched, Some(Switched::Off { sessions: 1 })),
                "{switched:?}"
            );
        } else {
            let new = verifier();
            let done = command.set_password(&home.ada.id, new, None, Vouch::Host, &by(), NOW);
            assert!(matches!(done, Ok(Replaced::Applied { .. })), "{done:?}");
        }
        assert!(!stands());
        let sessions = home.store.sessions(Some(&home.ada.id), NOW).unwrap();
        assert!(sessions.is_empty());
        let acts = home.store.session_acts(100).unwrap();
        let ended: Vec<_> = acts
            .iter()
            .filter(|act| act.action == SessionAction::End.label())
            .map(|act| act.detail.as_deref())
            .collect();
        assert_eq!(ended, [Some("a-link")]);
    }
}

/// The bound of an account counts each group once, by hand and from outside, also where the login does not count now.
/// So a provider that comes on again never brings an account past it. Breaks: the write or the read counts the groups
/// by hand alone, or the live ones alone, or a group twice.
#[test]
fn the_bound_counts_the_groups_of_a_login_that_does_not_count_now() {
    let home = Home::new();
    let store = &home.store;
    let add = |group: &str| {
        store
            .add_group_member(group, &home.ada.id, Vouch::Host, &by(), NOW)
            .unwrap()
    };
    let others: Vec<String> = (1..MAX_GROUPS_OF_ACCOUNT)
        .map(|n| home.group(&format!("g-{n:02}"), Role::Viewer))
        .collect();
    let (outside, by_hand) = others.split_at(20);
    outside.iter().for_each(|group| home.gives("link", group));
    for group in by_hand {
        assert_eq!(add(group), MemberAdded::Applied);
    }
    let one_more = home.group("one-more", Role::Viewer);
    for counts in [true, false] {
        count_outside(store, counts).unwrap();
        assert_eq!(add(&one_more), MemberAdded::TooMany, "{counts}");
    }
    // One that she has from outside is no new one, so she can have it by hand too.
    assert_eq!(add(&home.family), MemberAdded::Applied);
    assert_eq!(add(&one_more), MemberAdded::TooMany);
    count_outside(store, true).unwrap();
    assert_eq!(home.groups(NOW).len(), MAX_GROUPS_OF_ACCOUNT);

    // A damaged file past the bound gives nothing at all, also while the login does not count.
    home.gives("link", &one_more);
    for counts in [true, false] {
        count_outside(store, counts).unwrap();
        let refused = store
            .account_rights(&home.ada.id, NOW)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("65 groups"), "{refused}");
        assert!(refused.contains("link to a login provider"), "{refused}");
    }
}

/// A membership whose line of the map is gone, as a damaged file has it, refuses the rights as one by hand does. Break:
/// join the line so that the row disappears.
#[test]
fn a_membership_without_its_line_does_not_read() {
    let home = Home::new();
    // With a connection of its own, because one of the store never turns the references off.
    Connection::open(home.store.path())
        .unwrap()
        .execute_batch("PRAGMA foreign_keys = OFF; DELETE FROM group_map")
        .unwrap();
    home.store.account_rights(&home.ada.id, NOW).unwrap_err();
    count_outside(&home.store, false).unwrap();
    assert_eq!(home.groups(NOW), [""; 0]);
}

/// To turn an account on again that a provider makes an administrator needs the proof, also where its login does not
/// count now: the next one does. Break: the groups by hand alone, or the live ones alone.
#[test]
fn a_provider_that_gives_admin_asks_for_the_proof() {
    for (counts, role, needs) in [
        (true, Role::Admin, true),
        (false, Role::Admin, true),
        (true, Role::Operator, false),
    ] {
        let home = Home::new();
        let chiefs = home.group("chiefs", role);
        home.gives("link", &chiefs);
        count_outside(&home.store, counts).unwrap();
        let turn = |disabled, vouch: Vouch<'_>| {
            let change = Change {
                disabled: Some(disabled),
                ..Change::default()
            };
            home.store
                .change_account(&home.ada.id, &change, vouch, &by(), NOW)
                .unwrap()
        };
        assert!(matches!(turn(true, Vouch::Host), Changed::Applied { .. }));
        let asker = crate::auth::vouch::tests::asker(&home.store, &home.root, NOW);
        let on = turn(false, Vouch::Asker(&asker, &|| NOW));
        match needs {
            true => assert_eq!(on, Changed::Unproved(Unproved::Needed), "{counts} {role:?}"),
            false => assert!(matches!(on, Changed::Applied { .. }), "{on:?}"),
        }
    }
}

/// The three answers about an administrator who has no password, and what the setup token does with each. A refusal
/// leaves the token unspent and makes no account. Breaks: each condition of the answers left out, and the redemption
/// asks about passwords alone.
#[test]
fn an_administrator_of_a_provider_stops_the_setup_token() {
    use AdministratorLogin::{Can, Cannot, NotKnown};
    let settings =
        |issuer, mark| move |home: &Home| put_sign_in_state(&home.store, issuer, mark, 30).unwrap();
    let login = |issuer: &'static str, at: Option<i64>| {
        move |home: &Home| {
            let at = at.map(UnixSeconds::new);
            put_outside_identity(&home.store, "link", &home.ada.id, issuer, at).unwrap();
        }
    };
    let off = |home: &Home| count_outside(&home.store, false).unwrap();
    let late = LOGIN - 10 * DAY;
    let cases: [(&str, Step<'_>, AdministratorLogin); 16] = [
        ("a live login", &|_| {}, Can),
        (
            "a live login with no mark",
            &settings(Some(HOME), None),
            NotKnown,
        ),
        (
            "five minutes ahead",
            &login(HOME, Some(NOW.value() + 300)),
            Can,
        ),
        (
            "more than five minutes ahead",
            &login(HOME, Some(NOW.value() + 301)),
            NotKnown,
        ),
        (
            "another issuer ahead",
            &login(AWAY, Some(NOW.value() + 301)),
            Cannot,
        ),
        (
            "the days ran out",
            &login(HOME, Some(NOW.value() - 30 * DAY)),
            Cannot,
        ),
        ("the provider said no", &login(HOME, None), Cannot),
        ("another issuer", &settings(Some(AWAY), Some(MARK)), Cannot),
        ("the provider is off", &settings(None, Some(MARK)), Cannot),
        (
            "the days ran out, no mark",
            &|home| {
                login(HOME, Some(late - 30 * DAY))(home);
                settings(Some(HOME), None)(home);
            },
            NotKnown,
        ),
        (
            "another issuer, no mark",
            &settings(Some(AWAY), None),
            NotKnown,
        ),
        (
            "no settings",
            &|home| home.sql("DELETE FROM sign_in_state"),
            NotKnown,
        ),
        ("the switch is off", &off, NotKnown),
        (
            "the switch is off, another issuer",
            &|home| {
                login(AWAY, None)(home);
                off(home);
            },
            NotKnown,
        ),
        (
            "the switch is off, no link",
            &|home| {
                home.sql("DELETE FROM outside_identities");
                off(home);
            },
            Cannot,
        ),
        (
            "the account is off",
            &|home| {
                home.sql("UPDATE accounts SET disabled_at = 1 WHERE name = 'ada'");
            },
            Cannot,
        ),
    ];
    for (name, change, wanted) in cases {
        let home = Home::new();
        home.sql(
            "UPDATE accounts SET role = 'admin' WHERE name = 'ada'; UPDATE accounts SET verifier = NULL",
        );
        change(&home);
        assert_eq!(
            home.store.administrator_login(NOW).unwrap(),
            wanted,
            "{name}"
        );

        let token = Token {
            id: "setup".to_owned(),
            verifier: "hashed".to_owned(),
            kind: TokenKind::Setup,
            label: None,
            account: None,
            created_at: NOW,
            expires_at: Some(UnixSeconds::new(NOW.value() + DAY)),
            spent_at: None,
        };
        home.store.put_setup_token(&token).unwrap();
        let redeemed = home
            .store
            .redeem_setup_token("setup", "eve", verifier(), None, || NOW)
            .unwrap();
        let there = home
            .store
            .accounts()
            .unwrap()
            .iter()
            .any(|one| one.name == "eve");
        let spent = home.store.token("setup").unwrap().unwrap().spent_at;
        match wanted {
            Can => assert_eq!(redeemed, Err(NotRedeemed::Unusable), "{name}"),
            NotKnown => assert_eq!(redeemed, Err(NotRedeemed::NotKnown), "{name}"),
            Cannot => assert!(redeemed.is_ok(), "{name}: {redeemed:?}"),
        }
        assert_eq!(
            (there, spent.is_some()),
            (wanted == Cannot, wanted == Cannot),
            "{name}"
        );
    }
}

/// Only an own role counts, and a password comes before each provider. The rule of the last administrator asks for a
/// password alone, so a live login does not let the last one with a password go. Breaks: a role of a group counts;
/// `administrator_login` asks the provider first; the last administrator counts a login from outside.
#[test]
fn a_password_and_an_own_role_decide_about_the_administrators() {
    let home = Home::new();
    let chiefs = home.group("chiefs", Role::Admin);
    home.gives("link", &chiefs);
    count_outside(&home.store, false).unwrap();
    let answer = || home.store.administrator_login(NOW).unwrap();
    assert_eq!(answer(), AdministratorLogin::Can, "root has a password");
    home.sql("UPDATE accounts SET verifier = NULL");
    assert_eq!(
        answer(),
        AdministratorLogin::Cannot,
        "a group is no own role"
    );

    let home = Home::new();
    home.sql("UPDATE accounts SET role = 'admin', verifier = NULL WHERE name = 'ada'");
    let change = Change {
        role: Some(Role::Viewer),
        ..Change::default()
    };
    let changed = home
        .store
        .change_account(&home.root.id, &change, Vouch::Host, &by(), NOW);
    assert_eq!(changed.unwrap(), Changed::LastAdministrator);
}

/// The rules against a plain model, for each mix of the settings, the switch, two links and one session. The same
/// connection goes through all of them.
#[test]
fn the_rules_agree_with_a_plain_model() {
    let connection = Connection::open_in_memory().unwrap();
    for step in crate::auth::MIGRATIONS {
        connection.execute_batch(step.statements).unwrap();
    }
    connection
        .execute_batch(
            "INSERT INTO accounts (id, name, role, created_at, updated_at, mark)
                 VALUES ('ada', 'ada', 'admin', 1, 1, zeroblob(16)), ('bob', 'bob', 'limited', 1, 1, zeroblob(16));
             INSERT INTO account_groups VALUES ('hand', 'hand', 'limited', 1, 1), ('one', 'one', 'limited', 1, 1),
                 ('two', 'two', 'limited', 1, 1);
             INSERT INTO group_members (account_group, account) VALUES ('hand', 'ada'), ('hand', 'bob');
             INSERT INTO sessions (id, verifier, account, csrf, created_at, expires_at)
                 VALUES ('s', 'v', 'ada', 'c', 1, 2);",
        )
        .unwrap();
    let now = NOW.value();
    let times = [
        None,
        Some(now - 30 * DAY),
        Some(now - 30 * DAY + 1),
        Some(now),
        Some(now + 300),
        Some(now + 301),
    ];
    let people: Vec<(&str, &str, Option<i64>)> = ["oidc", "ldap"]
        .into_iter()
        .flat_map(|source| [HOME, AWAY].map(|issuer| (source, issuer)))
        .flat_map(|(source, issuer)| times.map(|at| (source, issuer, at)))
        .collect();
    let rows = [
        None,
        Some((None, Some(MARK))),
        Some((Some(HOME), None)),
        Some((Some(HOME), Some(MARK))),
        Some((Some(AWAY), Some([8; 16]))),
    ];
    let groups = |sql: &str| -> Vec<String> {
        let mut statement = connection.prepare(sql).unwrap();
        let rows = statement.query_map(rusqlite::params!["ada", now], |row| row.get(0));
        let mut found: Vec<String> = rows.unwrap().collect::<Result<_, _>>().unwrap();
        found.sort();
        found
    };
    let mut mixes = 0;
    for (settings, on) in rows.into_iter().flat_map(|row| [(row, false), (row, true)]) {
        connection.execute("DELETE FROM sign_in_state", []).unwrap();
        if let Some((issuer, mark)) = settings {
            connection
                .execute(
                    "INSERT INTO sign_in_state (one, mark, settings, issuer, login_days)
                     VALUES (1, ?1, zeroblob(32), ?2, 30)",
                    rusqlite::params![mark, issuer],
                )
                .unwrap();
        }
        count_on(&connection, on).unwrap();
        let live = |(source, issuer, at): &(&str, &str, Option<i64>)| {
            let named = settings.and_then(|(named, _)| named);
            let days = at.is_some_and(|at| now - 30 * DAY < at && at <= now + 300);
            on && *source == "oidc" && named == Some(*issuer) && days
        };
        let unknown = |(source, issuer, at): &(&str, &str, Option<i64>)| match settings {
            _ if !on => true,
            None | Some((_, None)) => true,
            Some((named, Some(_))) => {
                *source == "oidc" && named == Some(*issuer) && at.is_some_and(|at| at > now + 300)
            }
        };
        for first in &people {
            // The second link has another kind or issuer, as the unique key wants.
            for second in people.iter().step_by(5) {
                if (first.0, first.1) == (second.0, second.1) {
                    continue;
                }
                connection
                    .execute_batch("DELETE FROM outside_members; DELETE FROM group_map; DELETE FROM outside_identities")
                    .unwrap();
                for (id, group, (source, issuer, at)) in
                    [("l1", "one", first), ("l2", "two", second)]
                {
                    connection
                        .execute(
                            "INSERT INTO outside_identities VALUES (?1, ?2, ?3, ?1, 'ada', ?4, 0)",
                            rusqlite::params![id, source, issuer, at],
                        )
                        .unwrap();
                    connection
                        .execute(
                            "INSERT INTO group_map (source, issuer, remote, account_group) VALUES (?1, ?2, 'r', ?3)",
                            rusqlite::params![source, issuer, group],
                        )
                        .unwrap();
                    connection
                        .execute(
                            "INSERT INTO outside_members VALUES (?1, last_insert_rowid())",
                            [id],
                        )
                        .unwrap();
                }
                let place = format!("{settings:?} {on} {first:?} {second:?}");
                let mut wanted = vec!["hand".to_owned()];
                wanted.extend(live(first).then(|| "one".to_owned()));
                wanted.extend(live(second).then(|| "two".to_owned()));
                assert_eq!(groups(&live_groups()), wanted, "{place}");
                let held = format!(
                    "SELECT account_group FROM ({}) WHERE account = ?1 AND ?2 = ?2",
                    held_groups("main")
                );
                assert_eq!(groups(&held), ["hand", "one", "two"], "{place}");

                let answer = administrator_from_outside(&connection, NOW).unwrap();
                let closed = !on || settings.is_none_or(|(_, mark)| mark.is_none());
                let wanted = match (
                    closed,
                    live(first) || live(second),
                    unknown(first) || unknown(second),
                ) {
                    (true, ..) => AdministratorLogin::NotKnown,
                    (false, true, _) => AdministratorLogin::Can,
                    (false, false, true) => AdministratorLogin::NotKnown,
                    (false, false, false) => AdministratorLogin::Cannot,
                };
                assert_eq!(answer, wanted, "{place}");
                mixes += 1;
            }
        }
        for through in [None, Some(MARK), Some([8; 16])] {
            for identity in [None, Some("l1"), Some("gone")] {
                connection
                    .execute(
                        "UPDATE sessions SET through = ?1, identity = ?2",
                        rusqlite::params![through, identity],
                    )
                    .unwrap();
                let counts: bool = connection
                    .query_row(
                        &format!(
                            "SELECT EXISTS (SELECT 1 FROM sessions WHERE {})",
                            session_counts("sessions")
                        ),
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                let mark = settings.and_then(|(_, mark)| mark);
                let wanted = through.is_none()
                    || on && mark.is_some() && through == mark && identity == Some("l1");
                assert_eq!(counts, wanted, "{settings:?} {on} {through:?} {identity:?}");
            }
        }
    }
    assert!(mixes > 800, "{mixes}");
}

/// No read of the groups of one account goes through a whole table, so an account with no link does not pay for the
/// people of a provider. Break: count the groups of every account and pick one after that.
#[test]
fn the_groups_of_one_account_are_found_by_their_keys() {
    let home = Home::new();
    let connection = home.store.locked();
    let held = format!(
        "SELECT count(*) FROM ({}) WHERE account = ?1 AND ?2 = ?2",
        held_groups("main")
    );
    for query in [live_groups(), held] {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap();
        let plan: Vec<String> = statement
            .query_map(rusqlite::params!["ada", 1], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for table in ["group_members", "person", "held", "line"] {
            let scanned = plan
                .iter()
                .any(|step| step.starts_with(&format!("SCAN {table}")));
            assert!(!scanned, "{table}: {plan:#?}");
        }
    }
}

/// Each statement of this store that reads or changes `sessions` either takes the rule of a session that counts, or is
/// here with its reason. A new one must choose. Break: leave the rule out of one read.
#[test]
fn each_read_of_the_sessions_takes_the_rule_or_says_why_not() {
    // The file, the text of the statement, and why it does not ask.
    let exempt = [
        (
            "in_use.rs",
            "(\"sessions AS held\"",
            "the statement after it takes the rule for `held`",
        ),
        (
            "in_use.rs",
            "FROM sessions WHERE id = ?1 AND verifier = ?2",
            "it runs only after `stands` took the rule",
        ),
        (
            "sessions.rs",
            "(\"sessions\", id),",
            "`lasts`, which comes after `stands` alone",
        ),
        ("auth.rs", "INSERT INTO sessions", "a new one"),
        ("login.rs", "INSERT INTO sessions", "a new one"),
        (
            "in_use.rs",
            "SELECT 1 FROM sessions WHERE id = ?1 AND through IS NOT NULL",
            "which kind of session it is, after `stands`",
        ),
        ("auth.rs", "\"DELETE FROM sessions\"", "all of a restore go"),
        (
            "auth.rs",
            "FROM sessions WHERE id = ?1\"",
            "`session`, whose callers write by it and never prove a request",
        ),
        (
            "auth.rs",
            "DELETE FROM sessions WHERE expires_at",
            "the prune",
        ),
        (
            "last_use.rs",
            "UPDATE sessions SET last_used_at",
            "the use of a session that a request proved",
        ),
        (
            "enroll.rs",
            "SELECT verifier = ?2 OR csrf = ?3 FROM sessions",
            "the update after it asks",
        ),
        (
            "session_acts.rs",
            "FROM sessions WHERE account = ?3",
            "the end of a link takes the rule, and a command, which has no switch, ends the others",
        ),
        ("session_acts.rs", "DELETE FROM sessions", "an end"),
        ("sessions.rs", "UPDATE sessions SET client", "a new one"),
        (
            "sessions.rs",
            "SELECT id FROM sessions WHERE account = ?1 AND id <> ?2",
            "the limit of 64, which bounds the rows",
        ),
        ("sessions.rs", "DELETE FROM sessions", "an end"),
        (
            "sessions.rs",
            "SELECT id FROM sessions\n",
            "the end of all of an account, with a row for each",
        ),
    ];
    let mut used = vec![false; exempt.len()];
    let mut asks = 0;
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut waits = vec![folder];
    while let Some(folder) = waits.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() {
                waits.push(path);
                continue;
            }
            if !name.ends_with(".rs") || name.contains("test") || name == "hooks.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let text = text.split("#[cfg(test)]\nmod tests {").next().unwrap();
            for word in [
                "FROM sessions",
                "UPDATE sessions",
                "INTO sessions",
                "JOIN sessions",
                "(\"sessions\"",
                "(\"sessions AS",
            ] {
                for (at, _) in text.match_indices(word) {
                    // The statement around the word: a text of SQL of this store is short.
                    let from = text[..at].rfind(['(', ';', '{']).map_or(0, |at| at + 1);
                    let rest = &text[at..];
                    let until = rest.find(";\n").unwrap_or(rest.len());
                    let statement = &text[from..at + until];
                    if statement.contains("session_counts(") {
                        asks += 1;
                        continue;
                    }
                    let near = &text[from..text.len().min(at + 90)];
                    let found = exempt
                        .iter()
                        .position(|(file, text, _)| *file == name && near.contains(text));
                    match found {
                        Some(place) => used[place] = true,
                        None => panic!("{}: {near}", path.display()),
                    }
                }
            }
        }
    }
    for (used, exempt) in used.iter().zip(&exempt) {
        assert!(used, "no statement is left for {exempt:?}");
    }
    assert!(asks >= 6, "{asks}");
}
