//! Who a login at a provider lets in, what it writes, and what a refusal takes away.

use tadoru_core::Role;

use super::*;
use crate::auth::hooks::{put_closed_factor, put_outside_identity, put_sign_in_state};
use crate::auth::outside::live::count_on;
use crate::auth::outside::live::tests::{AWAY, HOME, Home, MARK, NOW, by};
use crate::auth::session_acts::SessionAction;
use crate::auth::{AccountChange, Change, Changed, ProvedBy, Vouch};
use crate::state_file::testing::command_store;

const DAY: i64 = 86_400;

/// A login of one person, whose parts a test changes.
#[derive(Clone)]
struct Try {
    mark: [u8; 16],
    before: Option<AnswersBefore>,
    sign_up: SignUp,
    issuer: &'static str,
    subject: &'static str,
    name: Option<String>,
    display: Option<String>,
    groups: Vec<String>,
    now: UnixSeconds,
}

fn of(subject: &'static str, groups: &[&str]) -> Try {
    Try {
        mark: MARK,
        before: None,
        sign_up: SignUp::Mapped,
        issuer: HOME,
        subject,
        name: Some(subject.to_owned()),
        display: None,
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        now: NOW,
    }
}

impl Try {
    /// Finish it in `store` with the session `session`. Where the test took no number before, it takes one now.
    fn finish(&self, store: &AuthStore, session: &str) -> Result<OutsideLoggedIn, StoreError> {
        let login = OutsideLogin {
            mark: &self.mark,
            before: self.before.unwrap_or_else(|| store.answers_before()),
            sign_up: self.sign_up,
            issuer: self.issuer,
            subject: self.subject,
            name: self.name.as_deref(),
            display: self.display.as_deref(),
            groups: &self.groups,
        };
        let new = NewSession {
            id: session,
            verifier: &format!("v-{session}"),
            csrf: &format!("c-{session}"),
            created_at: self.now,
            expires_at: UnixSeconds::new(self.now.value() + DAY / 3),
        };
        let from: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        store.finish_outside_login(&login, &new, Some(from), &|| self.now)
    }

    /// Finish it, where it lets the person in. It gives the account, and whether it is new.
    fn done(&self, store: &AuthStore, session: &str) -> (Account, bool) {
        match self.finish(store, session) {
            Ok(OutsideLoggedIn::Done { session, made }) => {
                (store.account(&session.account).unwrap().unwrap(), made)
            }
            other => panic!("{other:?}"),
        }
    }
}

/// A line of the map of `issuer`.
fn maps(home: &Home, issuer: &str, remote: &str, group: &str) {
    home.store
        .locked()
        .execute(
            "INSERT INTO group_map (source, issuer, remote, account_group) VALUES ('oidc', ?1, ?2, ?3)",
            [issuer, remote, group],
        )
        .unwrap();
}

/// Everything that a login can write, so a test sees that a refusal left it alone. The numbers of the answers are
/// apart.
fn all(home: &Home) -> Vec<String> {
    let connection = home.store.locked();
    let mut found = Vec::new();
    for query in [
        "SELECT 'account ' || name || role || coalesce(display, '') || hex(mark) || updated_at FROM accounts",
        "SELECT 'link ' || id || account || coalesce(login_at, 'none') FROM outside_identities",
        "SELECT 'held ' || identity || map_line FROM outside_members",
        "SELECT 'by hand ' || account_group || account FROM group_members",
        "SELECT 'session ' || id FROM sessions",
        "SELECT 'row ' || action || name || coalesce(detail, '') FROM account_changes",
        "SELECT 'act ' || action || detail FROM session_acts",
    ] {
        let mut statement = connection.prepare(query).unwrap();
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap();
        found.extend(rows.map(Result::unwrap));
    }
    found
}

/// The newest rows of the history, the oldest first, as the word, the account, the detail and the actor.
fn rows(home: &Home, count: usize) -> Vec<(AccountAction, String, String, String)> {
    let mut rows: Vec<AccountChange> = home.store.account_changes(count).unwrap();
    rows.reverse();
    rows.into_iter()
        .map(|row| {
            let detail = row.detail.unwrap_or_default();
            (row.action.unwrap(), row.name, detail, row.actor_name)
        })
        .collect()
}

fn groups(store: &AuthStore, account: &Account, now: UnixSeconds) -> Vec<String> {
    let whole = store.account_rights(&account.id, now).unwrap().unwrap();
    let mut names: Vec<_> = whole
        .groups
        .into_iter()
        .map(|(group, _)| group.name)
        .collect();
    names.sort();
    names
}

fn no_password(home: &Home) {
    home.sql("UPDATE accounts SET verifier = NULL WHERE name = 'ada'");
}

fn stands(home: &Home, account: &Account, session: &str) -> bool {
    let Some(session) = home.store.session(session).unwrap() else {
        return false;
    };
    let behind = home
        .store
        .rights_behind(&account.id, &ProvedBy::session(&session), NOW);
    behind.unwrap().is_some()
}

/// A first login makes an account of the role `limited` with no password, its link, its groups and its session, and
/// each has its row. The session counts, and it holds the mark of its login and its link. Breaks: another role, no row,
/// no mark in the session, or a login that is no live one.
#[test]
fn a_first_login_makes_an_account_with_its_groups() {
    let home = Home::new();
    let crew = home.group("crew", Role::Admin);
    maps(&home, HOME, "Crew É", &crew);
    maps(&home, AWAY, "there", &crew);
    let mut bea = of("bea", &["Crew É", "there", "unknown"]);
    bea.display = Some("Bea É".to_owned());
    let (account, made) = bea.done(&home.store, "s-1");
    assert!(made);
    assert_eq!(
        (account.name.as_str(), account.role),
        ("bea", Role::Limited)
    );
    assert_eq!(account.display.as_deref(), Some("Bea É"));
    assert!(!account.has_password());
    assert_eq!(groups(&home.store, &account, NOW), ["crew"]);
    let whole = home
        .store
        .account_rights(&account.id, NOW)
        .unwrap()
        .unwrap();
    assert!(whole.rights().is_admin(), "the group gives the right");

    assert!(stands(&home, &account, "s-1"));
    let connection = home.store.locked();
    let (through, client): ([u8; 16], String) = connection
        .query_row(
            "SELECT through, client FROM sessions
             WHERE identity = (SELECT id FROM outside_identities WHERE subject = 'bea')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((through, client.as_str()), (MARK, "192.0.2.7"));
    drop(connection);

    let row = |word, detail: &str| (word, "bea".to_owned(), detail.to_owned(), "bea".to_owned());
    assert_eq!(
        rows(&home, 3),
        [
            row(AccountAction::Create, "limited"),
            row(AccountAction::LinkAdd, HOME),
            row(AccountAction::ProviderGroups, "+crew"),
        ]
    );
    let act = home.store.session_acts(1).unwrap().remove(0);
    assert_eq!(act.action, SessionAction::Login.label());
    assert_eq!(act.detail.as_deref(), Some("s-1"));

    let (again, made) = bea.done(&home.store, "s-2");
    assert_eq!((again.id, made), (account.id, false));
}

/// No name of a provider leads to an account that exists, and a name that this server cannot carry becomes one that it
/// can. Break: look for the account by its name.
#[test]
fn a_name_of_the_provider_joins_no_account() {
    let home = Home::new();
    let admin = home
        .store
        .create_account("admin", Role::Admin, None, None, Vouch::Host, &by(), NOW)
        .unwrap()
        .unwrap();
    let long = "x".repeat(80);
    let names = [
        ("p-1", Some("admin"), "admin-2".to_owned()),
        ("p-2", Some("ADMIN"), "admin-3".to_owned()),
        ("p-3", Some("a d/m\nin"), "admin-4".to_owned()),
        ("p-4", Some("ÄÖ é"), "user".to_owned()),
        ("p-5", None, "user-2".to_owned()),
        ("p-6", Some(""), "user-3".to_owned()),
        ("p-7", Some(long.as_str()), "x".repeat(64)),
        ("p-8", Some(long.as_str()), format!("{}-2", "x".repeat(62))),
        ("p-9", Some("Bea.K-1_x"), "bea.k-1_x".to_owned()),
    ];
    for (subject, name, wanted) in names {
        let mut login = of(subject, &[]);
        login.sign_up = SignUp::All;
        login.name = name.map(str::to_owned);
        let (account, made) = login.done(&home.store, subject);
        assert!(made);
        assert_eq!(account.name, wanted);
        assert_eq!(account.role, Role::Limited);
        assert_ne!(account.id, admin.id);
    }
    // The identifier of a person at the provider is no name here either, also where a linked account has that name.
    for (subject, wanted) in [
        ("admin", "admin-5"),
        ("user", "user-4"),
        ("bea.k-1_x", "bea.k-1_x-2"),
    ] {
        let mut login = of(subject, &[]);
        login.sign_up = SignUp::All;
        login.name = Some(subject.to_owned());
        let (account, made) = login.done(&home.store, wanted);
        assert!(made, "{subject}");
        assert_eq!(account.name, wanted);
    }
    assert_eq!(groups(&home.store, &admin, NOW), Vec::<String>::new());
}

/// Who gets an account at the first login. A person who gets none leaves nothing. Break: one word that lets somebody
/// else in.
#[test]
fn the_setting_says_who_gets_an_account() {
    for (sign_up, mapped, plain) in [
        (SignUp::Off, false, false),
        (SignUp::Mapped, true, false),
        (SignUp::All, true, true),
    ] {
        let home = Home::new();
        let family = home.family.clone();
        for (subject, group, enters) in [("in", family.as_str(), mapped), ("out", "other", plain)] {
            let login = Try {
                sign_up,
                ..of(subject, &[group])
            };
            let before = all(&home);
            if enters {
                assert!(login.done(&home.store, subject).1, "{sign_up:?} {subject}");
            } else {
                let refused = login.finish(&home.store, subject).unwrap();
                assert_eq!(refused, OutsideLoggedIn::NoAccount, "{sign_up:?} {subject}");
                assert_eq!(all(&home), before);
            }
        }
    }
}

/// A login of a known person sets the groups of the provider to those of the map and leaves those by hand. The name of
/// the account stays, and the name to show follows. The same login again writes no row. A login 60 days later makes the
/// groups count again. Breaks: keep an old membership, take one by hand, or leave the time of the login.
#[test]
fn a_known_person_follows_the_map() {
    let home = Home::new();
    let (crew, hand) = (
        home.group("crew", Role::Limited),
        home.group("hand", Role::Viewer),
    );
    maps(&home, HOME, "crew there", &crew);
    maps(&home, HOME, "also crew", &crew);
    let store = &home.store;
    let added = store.add_group_member(&hand, &home.ada.id, Vouch::Host, &by(), NOW);
    assert_eq!(added.unwrap(), crate::MemberAdded::Applied);
    assert_eq!(home.groups(NOW), ["family", "hand"]);

    let mut ada = of("link", &["crew there", "also crew"]);
    ada.name = Some("other".to_owned());
    ada.display = Some("Ada".to_owned());
    let (account, made) = ada.done(store, "s-1");
    assert_eq!((account.id.as_str(), made), (home.ada.id.as_str(), false));
    assert_eq!(
        (account.name.as_str(), account.display.as_deref()),
        ("ada", Some("Ada"))
    );
    assert_eq!(groups(store, &account, NOW), ["crew", "hand"]);
    let row = |word, detail: &str| (word, "ada".to_owned(), detail.to_owned(), "ada".to_owned());
    let written = [
        row(AccountAction::ProviderGroups, "+crew -family"),
        row(AccountAction::Display, "Ada"),
    ];
    assert_eq!(rows(&home, 2), written);

    for display in [Some("Ada"), None, Some(""), Some("a\nb")] {
        ada.display = display.map(str::to_owned);
        let session = format!("s-{display:?}");
        assert_eq!(ada.done(store, &session).0.display.as_deref(), Some("Ada"));
    }
    assert_eq!(rows(&home, 2), written, "nothing changed");

    let later = UnixSeconds::new(NOW.value() + 60 * DAY);
    assert_eq!(groups(store, &account, later), ["hand"]);
    ada.now = later;
    ada.done(store, "s-later");
    assert_eq!(groups(store, &account, later), ["crew", "hand"]);
}

/// Where an account needs a mapped group, a person with no password and no such group any more is refused, and the
/// refusal takes the groups, the sessions of the provider and the last login. A session of the password goes on, and
/// so does the person where the account has a password or the setting is another one. Breaks: refuse and write nothing,
/// end every session, or refuse a person with a password.
#[test]
fn a_person_who_lost_the_last_mapped_group_loses_what_the_provider_gave() {
    for (sign_up, password, enters) in [
        (SignUp::Mapped, false, false),
        (SignUp::Mapped, true, true),
        (SignUp::All, false, true),
        (SignUp::Off, false, true),
    ] {
        let home = Home::new();
        home.session("a-1", &home.ada, None);
        home.session("a-link", &home.ada, Some((MARK, "link")));
        if !password {
            no_password(&home);
        }
        assert_eq!(home.groups(NOW), ["family"]);
        let login = Try {
            sign_up,
            ..of("link", &["other"])
        };
        let finished = login.finish(&home.store, "s-1").unwrap();
        let place = format!("{sign_up:?} {password}");
        assert_eq!(home.groups(NOW), Vec::<String>::new(), "{place}");
        assert!(stands(&home, &home.ada, "a-1"), "{place}");
        assert_eq!(stands(&home, &home.ada, "a-link"), enters, "{place}");
        assert_eq!(stands(&home, &home.ada, "s-1"), enters, "{place}");
        let state = all(&home);
        let gone = format!("link link{}none", home.ada.id);
        assert_eq!(state.contains(&gone), !enters, "{place}: {state:?}");
        let row = rows(&home, 1).remove(0);
        assert_eq!(
            (row.0, row.2.as_str()),
            (AccountAction::ProviderGroups, "-family")
        );
        if enters {
            assert!(matches!(
                finished,
                OutsideLoggedIn::Done { made: false, .. }
            ));
            assert_eq!(row.3, "ada", "{place}");
        } else {
            assert_eq!(finished, OutsideLoggedIn::NoAccount);
            assert_eq!(row.3, "server", "the person did not ask for that");
            let act = home.store.session_acts(1).unwrap().remove(0);
            assert_eq!(act.action, SessionAction::End.label());
            assert_eq!(act.detail.as_deref(), Some("a-link"));
        }
    }
}

/// A login that began under other settings writes nothing, for a known person and for a new one: a new mark with the
/// same settings, as after the provider went off and on again or the client secret changed, a mark that is empty while
/// they change, another issuer, a provider that is off, no settings, and a switch that is off. Break: leave the
/// question for the mark out of the write.
#[test]
fn a_login_of_other_settings_writes_nothing() {
    type Step = fn(&Home);
    let steps: [(&str, Step); 6] = [
        ("a new mark", |home| {
            put_sign_in_state(&home.store, Some(HOME), Some([8; 16]), 30).unwrap();
        }),
        ("an empty mark", |home| {
            put_sign_in_state(&home.store, Some(HOME), None, 30).unwrap();
        }),
        ("another issuer", |home| {
            put_sign_in_state(&home.store, Some(AWAY), Some(MARK), 30).unwrap();
        }),
        ("the provider is off", |home| {
            put_sign_in_state(&home.store, None, Some(MARK), 30).unwrap();
        }),
        ("no settings", |home| home.sql("DELETE FROM sign_in_state")),
        ("the switch is off", |home| {
            count_on(&home.store.locked(), false).unwrap();
        }),
    ];
    for (name, step) in steps {
        let home = Home::new();
        let family = home.family.clone();
        let known = of("link", &[&family]);
        let new = of("new", &[&family]);
        let refused = of("link", &[]);
        no_password(&home);
        step(&home);
        let before = all(&home);
        for (at, login) in [known, new, refused].iter().enumerate() {
            let finished = login.finish(&home.store, &format!("s-{at}")).unwrap();
            assert_eq!(finished, OutsideLoggedIn::SettingsChanged, "{name}");
        }
        assert_eq!(all(&home), before, "{name}");
    }
}

/// Where two answers about one person cross, the later write ends what the provider gave, whichever answer is newer and
/// whatever each one says. The next login brings the person back. Breaks: the last write wins, or a refusal of a
/// crossed login that writes nothing.
#[test]
fn two_answers_that_cross_leave_nothing_of_the_provider() {
    let home = Home::new();
    let family = home.family.clone();
    no_password(&home);
    let whole = of("link", &[&family]);
    let none = of("link", &[]);
    let many: Vec<String> = (0..65)
        .map(|n| {
            let group = home.group(&format!("g{n}"), Role::Limited);
            maps(&home, HOME, &format!("r{n}"), &group);
            format!("r{n}")
        })
        .collect();
    let over = Try {
        groups: many,
        ..whole.clone()
    };
    for (first, second) in [
        (&whole, &whole),
        (&whole, &none),
        (&none, &whole),
        (&over, &whole),
        (&whole, &over),
    ] {
        let before = Some(home.store.answers_before());
        let [first, second] = [first, second].map(|login| Try {
            before,
            ..login.clone()
        });
        let _ = first.finish(&home.store, "s-1").unwrap();
        let crossed = second.finish(&home.store, "s-2").unwrap();
        assert_eq!(crossed, OutsideLoggedIn::Crossed);
        assert_eq!(home.groups(NOW), Vec::<String>::new());
        assert!(!stands(&home, &home.ada, "s-1") && !stands(&home, &home.ada, "s-2"));

        whole.done(&home.store, "s-3");
        assert_eq!(home.groups(NOW), ["family"]);
        home.sql("DELETE FROM sessions");
    }

    // Two first logins of one person at once.
    let before = Some(home.store.answers_before());
    let bea = Try {
        before,
        ..of("bea", &[&family])
    };
    let (account, made) = bea.done(&home.store, "b-1");
    assert!(made);
    let crossed = bea.finish(&home.store, "b-2").unwrap();
    assert_eq!(crossed, OutsideLoggedIn::Crossed);
    let accounts = home.store.accounts().unwrap();
    assert_eq!(
        accounts
            .iter()
            .filter(|one| one.name.starts_with("bea"))
            .count(),
        1
    );
    assert_eq!(groups(&home.store, &account, NOW), Vec::<String>::new());

    // Two people do not cross.
    let before = Some(home.store.answers_before());
    for subject in ["link", "cid"] {
        let login = Try {
            before,
            ..of(subject, &[&family])
        };
        login.done(&home.store, subject);
    }
}

/// The numbers go on after the store opens again, and past a higher one that a restore brought. Break: start at zero.
#[test]
fn the_numbers_of_the_answers_go_on() {
    let home = Home::new();
    let family = home.family.clone();
    let ada = of("link", &[&family]);
    ada.done(&home.store, "s-1");
    ada.done(&home.store, "s-2");
    let answer = |store: &AuthStore| -> i64 {
        let connection = store.locked();
        let query = "SELECT answer FROM outside_identities WHERE id = 'link'";
        connection.query_row(query, [], |row| row.get(0)).unwrap()
    };
    let opened = command_store(home.store.path().parent().unwrap()).unwrap();
    assert_eq!(opened.answers_before().0, answer(&opened));
    count_on(&opened.locked(), true).unwrap();
    ada.done(&opened, "s-3");

    home.sql("UPDATE outside_identities SET answer = 5000");
    assert_eq!(
        ada.finish(&opened, "s-4").unwrap(),
        OutsideLoggedIn::Crossed
    );
    assert_eq!(answer(&opened), 5001);
    ada.done(&opened, "s-5");
}

/// A person whose account is off is refused and gets no second account. What an earlier login gave stays as it was, for
/// when the account is on again. An older login that is still on its way then ends it. Breaks: take the person for an
/// unknown one, or forget that the provider answered.
#[test]
fn a_person_who_is_off_does_not_get_in() {
    for sign_up in [SignUp::Mapped, SignUp::All] {
        let home = Home::new();
        let family = home.family.clone();
        let turn = |disabled| {
            let asked = Change {
                disabled: Some(disabled),
                ..Change::default()
            };
            let store = &home.store;
            let done = store.change_account(&home.ada.id, &asked, Vouch::Host, &by(), NOW);
            assert!(matches!(done, Ok(Changed::Applied { .. })));
        };
        let old = Try {
            before: Some(home.store.answers_before()),
            sign_up,
            ..of("link", &[&family])
        };
        turn(true);
        let before = all(&home);
        for groups in [vec![], vec![family.clone()]] {
            let login = Try {
                before: None,
                groups,
                ..old.clone()
            };
            let refused = login.finish(&home.store, "s-1").unwrap();
            assert_eq!(refused, OutsideLoggedIn::AccountOff);
            assert_eq!(all(&home), before);
        }
        turn(false);
        assert_eq!(home.groups(NOW), ["family"]);
        let crossed = old.finish(&home.store, "s-2").unwrap();
        assert_eq!(crossed, OutsideLoggedIn::Crossed);
        assert_eq!(home.groups(NOW), Vec::<String>::new());
    }
}

/// An account has 64 groups at most, by hand and from each provider together, and a group that comes twice counts once.
/// A login that gives one more is refused: a new person leaves nothing, and a known one loses what the provider gave.
/// Breaks: count the groups of this provider alone, or keep the first 64.
#[test]
fn a_login_past_the_bound_of_the_groups_is_refused() {
    let home = Home::new();
    let store = &home.store;
    let mut remotes = Vec::new();
    for n in 0..65 {
        let group = home.group(&format!("g{n}"), Role::Limited);
        maps(&home, HOME, &format!("r{n}"), &group);
        maps(&home, HOME, &format!("again {n}"), &group);
        remotes.push((group, format!("r{n}"), format!("again {n}")));
    }
    let give = |range: std::ops::Range<usize>, subject| -> Try {
        let names = remotes[range].iter();
        let groups = names.flat_map(|(_, one, two)| [one.clone(), two.clone()]);
        Try {
            groups: groups.collect(),
            ..of(subject, &[])
        }
    };
    let before = all(&home);
    let refused = give(0..65, "bea").finish(store, "b-1").unwrap();
    assert_eq!(refused, OutsideLoggedIn::TooManyGroups);
    assert_eq!(all(&home), before);
    let (bea, _) = give(0..64, "bea").done(store, "b-2");
    assert_eq!(groups(store, &bea, NOW).len(), 64);

    // One by hand that the provider gives too, one by hand alone, and one of another provider.
    put_outside_identity(store, "other", &home.ada.id, AWAY, None).unwrap();
    home.gives("other", &home.family);
    for group in [&remotes[0].0, &remotes[64].0] {
        let added = store.add_group_member(group, &home.ada.id, Vouch::Host, &by(), NOW);
        assert_eq!(added.unwrap(), crate::MemberAdded::Applied);
    }
    give(0..62, "link").done(store, "a-1");
    assert_eq!(
        home.groups(NOW).len(),
        63,
        "the other provider does not count now"
    );
    assert!(stands(&home, &home.ada, "a-1"));
    let refused = give(0..63, "link").finish(store, "a-2").unwrap();
    assert_eq!(refused, OutsideLoggedIn::TooManyGroups);
    assert!(!stands(&home, &home.ada, "a-1") && !stands(&home, &home.ada, "a-2"));
    assert_eq!(home.groups(NOW).len(), 2, "those by hand stay");
    let row = rows(&home, 1).remove(0);
    assert_eq!(
        (row.0, row.3.as_str()),
        (AccountAction::ProviderGroups, "server")
    );
    assert_eq!(
        row.2.split(' ').count(),
        62,
        "the groups of the login before"
    );
}

/// The second factor of this server is not asked at a login of a provider. The session says so to a rule that asks each
/// session for one, and a session of a password does not. Breaks: ask for the code, or say it of every session.
#[test]
fn a_session_of_a_provider_is_apart_from_the_second_factor() {
    let home = Home::new();
    let family = home.family.clone();
    home.session("a-1", &home.ada, None);
    put_closed_factor(&home.store, &home.ada.id, Some(NOW)).unwrap();
    of("link", &[&family]).done(&home.store, "a-2");
    let behind = |id: &str| {
        let session = home.store.session(id).unwrap().unwrap();
        let proved = ProvedBy::session(&session);
        home.store
            .rights_behind(&home.ada.id, &proved, NOW)
            .unwrap()
    };
    assert!(!behind("a-1").unwrap().outside);
    assert!(behind("a-2").unwrap().outside);
    put_sign_in_state(&home.store, Some(HOME), Some([8; 16]), 30).unwrap();
    assert!(behind("a-2").is_none(), "it does not count any more");
    assert!(!behind("a-1").unwrap().outside);
}

/// A person is the issuer and the subject together, of this kind of provider. Breaks: leave one of the three out.
#[test]
fn a_person_of_another_provider_is_another_person() {
    let home = Home::new();
    let family = home.family.clone();
    home.sql("UPDATE outside_identities SET source = 'ldap' WHERE id = 'link'");
    let (account, made) = of("link", &[&family]).done(&home.store, "s-1");
    assert!(made);
    assert_ne!(account.id, home.ada.id);

    put_sign_in_state(&home.store, Some(AWAY), Some(MARK), 30).unwrap();
    let there = Try {
        issuer: AWAY,
        ..of("link", &[&family])
    };
    let refused = there.finish(&home.store, "s-2").unwrap();
    assert_eq!(
        refused,
        OutsideLoggedIn::NoAccount,
        "the map is of the other issuer"
    );
    maps(&home, AWAY, &family, &family);
    let (third, made) = there.done(&home.store, "s-3");
    assert!(made && third.id != account.id && third.id != home.ada.id);
}

/// The newest 64 sessions of an account stay after a login of a provider too. Break: leave the limit to the password.
#[test]
fn a_login_of_a_provider_keeps_the_limit_of_the_sessions() {
    let home = Home::new();
    let family = home.family.clone();
    let ada = of("link", &[&family]);
    for n in 0..65 {
        ada.done(&home.store, &format!("s-{n}"));
    }
    assert!(!stands(&home, &home.ada, "s-0"));
    assert!(stands(&home, &home.ada, "s-1") && stands(&home, &home.ada, "s-64"));
}

/// Ada with a session through her link, and what is left of it once the provider refused her: nothing of the provider, and
/// one row of the history with the server as its actor.
fn with_a_session(home: &Home) {
    home.session("a-link", &home.ada, Some((MARK, "link")));
    assert_eq!(home.groups(NOW), ["family"]);
}

fn lost_it_all(home: &Home, place: &str) {
    let found: String = home
        .store
        .locked()
        .query_row(
            "SELECT (SELECT count(*) FROM outside_members) || (SELECT count(*) FROM sessions)
                 || (SELECT coalesce(login_at, ' none ') FROM outside_identities WHERE id = 'link')
                 || (SELECT actor_name || detail FROM account_changes ORDER BY rowid DESC LIMIT 1)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(found, "00 none server-family", "{place}");
}

/// Change the schema of the store in a way that only a test does.
fn trigger(home: &Home, sql: &str) {
    let connection = rusqlite::Connection::open(home.store.path()).unwrap();
    connection.execute_batch(sql).unwrap();
}

/// A row that the login needs and that does not read refuses the login, and the refusal is not lost: a known person has
/// nothing of the provider any more, and an older login on its way is crossed. A new person leaves nothing. Breaks: give
/// the error and take the refusal back with it, or leave the read of the rights out.
#[test]
fn a_login_that_meets_a_row_that_does_not_read_is_refused() {
    let steps = [
        (
            "the role of the new group",
            "UPDATE account_groups SET role = 'newer' WHERE name = 'crew'",
        ),
        (
            "a right of the new group",
            "INSERT INTO section_rights (account_group, section, level) SELECT id, 'newer', 'view' FROM account_groups WHERE name = 'crew'",
        ),
        (
            "the role of the account",
            "UPDATE accounts SET role = 'newer' WHERE name = 'ada'",
        ),
        (
            "a line of the map",
            "UPDATE group_map SET remote = CAST(x'ff' AS TEXT) WHERE remote = 'other'",
        ),
        (
            "the name of the account",
            "UPDATE accounts SET name = CAST(x'616461ff' AS TEXT) WHERE name = 'ada'",
        ),
    ];
    for (place, step) in steps {
        let home = Home::new();
        let crew = home.group("crew", Role::Limited);
        maps(&home, HOME, "crew", &crew);
        maps(&home, HOME, "other", &crew);
        with_a_session(&home);
        let old = Try {
            before: Some(home.store.answers_before()),
            ..of("link", &[&home.family])
        };
        home.sql(step);
        let refused = of("link", &["crew"]).finish(&home.store, "s-1").unwrap();
        assert!(
            matches!(refused, OutsideLoggedIn::Unread(_)),
            "{place}: {refused:?}"
        );
        lost_it_all(&home, place);
        let crossed = old.finish(&home.store, "s-1").unwrap();
        assert_eq!(crossed, OutsideLoggedIn::Crossed, "{place}");
        lost_it_all(&home, place);
    }

    for step in [
        "UPDATE account_groups SET role = 'newer' WHERE name = 'crew'",
        "UPDATE group_map SET remote = CAST(x'ff' AS TEXT) WHERE remote = 'other'",
    ] {
        let home = Home::new();
        let crew = home.group("crew", Role::Limited);
        maps(&home, HOME, "crew", &crew);
        maps(&home, HOME, "other", &crew);
        home.sql(step);
        let before = all(&home);
        let old = Try {
            before: Some(home.store.answers_before()),
            ..of("new", &[&home.family])
        };
        let refused = of("new", &["crew"]).finish(&home.store, "s-1").unwrap();
        assert!(
            matches!(refused, OutsideLoggedIn::Unread(_)),
            "{step}: {refused:?}"
        );
        home.sql("UPDATE group_map SET remote = 'other' WHERE remote = CAST(x'ff' AS TEXT)");
        assert_eq!(
            old.finish(&home.store, "s-1").unwrap(),
            OutsideLoggedIn::Crossed
        );
        home.sql(step);
        assert_eq!(all(&home), before, "{step}");
    }
}

/// A write that the store does not take in the middle of a good login refuses it too, where the store takes the refusal.
/// Where it does not, the caller gets the error and nothing changed. Break: refuse for a row that does not read alone.
#[test]
fn a_login_that_the_store_does_not_take_is_refused_where_it_can_be() {
    let home = Home::new();
    let family = home.family.clone();
    with_a_session(&home);
    trigger(
        &home,
        "CREATE TRIGGER no_start BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT, 'no session'); END",
    );
    let before = all(&home);
    let new = of("new", &[&family]).finish(&home.store, "s-1");
    assert!(matches!(new, Err(StoreError::Failed { .. })), "{new:?}");
    assert_eq!(all(&home), before);
    let refused = of("link", &[&family]).finish(&home.store, "s-1").unwrap();
    assert!(matches!(refused, OutsideLoggedIn::Unread(_)), "{refused:?}");
    lost_it_all(&home, "no session");

    let home = Home::new();
    with_a_session(&home);
    trigger(
        &home,
        "CREATE TRIGGER no_end BEFORE UPDATE ON outside_identities BEGIN SELECT RAISE(ABORT, 'no'); END",
    );
    let before = all(&home);
    let failed = of("link", &[&home.family]).finish(&home.store, "s-1");
    assert!(
        matches!(failed, Err(StoreError::Failed { .. })),
        "{failed:?}"
    );
    assert_eq!(all(&home), before);
}

/// A full disk takes the whole transaction back and not one statement alone. Where the refusal still fits, it is written
/// after that, and the caller learns the cause. A new person leaves nothing. Break: give the error and try no refusal.
#[test]
fn a_login_that_fills_the_disk_is_still_refused() {
    let home = Home::new();
    with_a_session(&home);
    // A session with texts of this length takes most of a page. So after this one, the next one needs a new page.
    let long = "s".repeat(1_000);
    home.session(&long, &home.root, None);
    let mut connection = home.store.locked();
    // The wall of the part takes no pragma.
    connection
        .authorizer(None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>)
        .unwrap();
    let pages: i64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .unwrap();
    let bound: i64 = connection
        .query_row(&format!("PRAGMA max_page_count = {pages}"), [], |row| {
            row.get(0)
        })
        .unwrap();
    drop(connection);
    assert_eq!(bound, pages);

    let long = "t".repeat(1_000);
    let before = all(&home);
    let new = of("new", &[&home.family]).finish(&home.store, &long);
    assert!(matches!(new, Err(StoreError::Failed { .. })), "{new:?}");
    assert_eq!(all(&home), before);
    let refused = of("link", &[&home.family])
        .finish(&home.store, &long)
        .unwrap();
    let OutsideLoggedIn::Unread(cause) = refused else {
        panic!("{refused:?}");
    };
    assert!(cause.contains("full"), "{cause}");
    home.sql(&format!(
        "DELETE FROM sessions WHERE account = '{}'",
        home.root.id
    ));
    lost_it_all(&home, "a full disk");
}

/// A name or a name to show that is longer than a row of the history takes, as a restore can bring, stops no refusal and
/// no login. The row has the start of it, cut at a character. Break: give the name to the row as it is.
#[test]
fn a_long_name_stops_no_refusal() {
    let long = format!("a{}", "\u{e9}".repeat(600));
    let home = Home::new();
    let crew = home.group("crew", Role::Limited);
    maps(&home, HOME, "crew", &crew);
    no_password(&home);
    with_a_session(&home);
    home.sql(&format!(
        "UPDATE accounts SET name = '{long}', display = '{long}' WHERE id = '{}'",
        home.ada.id
    ));
    let mut whole = of("link", &["crew"]);
    whole.display = Some("Ada".to_owned());
    whole.done(&home.store, "s-0");
    assert_eq!(home.groups(NOW), ["crew"]);
    of("link", &[&home.family]).done(&home.store, "s-1");

    let refused = of("link", &[]).finish(&home.store, "s-1").unwrap();
    assert_eq!(refused, OutsideLoggedIn::NoAccount);
    lost_it_all(&home, "a long name");
    let row = rows(&home, 1).remove(0);
    assert_eq!(
        row.1,
        long[..1023],
        "the last character of 1,024 octets is half a one"
    );
}

/// A refusal of a person with no account counts for an older answer that comes after it, so that answer makes no account.
/// The same for a link that went since. Another person at the same time comes in, and so does the person with a login that
/// asks after the refusal. Breaks: keep no number of a person who has no link, or trust a new link where the memory is full.
#[test]
fn a_refused_person_gets_no_account_from_an_older_answer() {
    let home = Home::new();
    let store = &home.store;
    let chiefs = home.group("chiefs", Role::Admin);
    maps(&home, HOME, "chiefs", &chiefs);
    let many: Vec<String> = (0..65)
        .map(|n| {
            let group = home.group(&format!("g{n}"), Role::Limited);
            maps(&home, HOME, &format!("r{n}"), &group);
            format!("r{n}")
        })
        .collect();
    for (subject, groups, wanted) in [
        ("bea", vec![], OutsideLoggedIn::NoAccount),
        ("cid", many, OutsideLoggedIn::TooManyGroups),
    ] {
        let at = |subject| Try {
            before: Some(store.answers_before()),
            ..of(subject, &["chiefs"])
        };
        let (old, other) = (
            at(subject),
            at(if subject == "bea" { "dan" } else { "eve" }),
        );
        let refused = Try {
            groups,
            ..of(subject, &[])
        };
        assert_eq!(refused.finish(store, "s-1").unwrap(), wanted);
        let before = all(&home);
        assert_eq!(old.finish(store, "s-1").unwrap(), OutsideLoggedIn::Crossed);
        assert_eq!(all(&home), before, "{subject}");
        assert!(other.done(store, &format!("{subject}-other")).1);
        assert!(of(subject, &["chiefs"]).done(store, subject).1);
    }

    let old = Try {
        before: Some(store.answers_before()),
        ..of("link", &["chiefs"])
    };
    of("link", &[&home.family]).done(store, "a-1");
    home.sql("DELETE FROM outside_identities WHERE id = 'link'");
    assert_eq!(old.finish(store, "a-2").unwrap(), OutsideLoggedIn::Crossed);
    // A link that somebody makes again has no number yet.
    put_outside_identity(store, "link", &home.ada.id, HOME, None).unwrap();
    assert_eq!(old.finish(store, "a-3").unwrap(), OutsideLoggedIn::Crossed);

    // The same where the memory lost the newer answer. A login that asks now comes in.
    home.sql("DELETE FROM outside_identities WHERE id = 'link'");
    put_outside_identity(store, "link", &home.ada.id, HOME, None).unwrap();
    for _ in 0..KEPT {
        let refused = of("somebody", &[]).finish(store, "s-1").unwrap();
        assert_eq!(refused, OutsideLoggedIn::NoAccount);
    }
    let about = |(_, person): &(i64, Who)| *person == who(HOME, "link");
    assert!(!store.answers.heard().kept.iter().any(about));
    home.sql("UPDATE outside_identities SET answer = 0 WHERE id = 'link'");
    let now = of("link", &["chiefs"]);
    assert_eq!(old.finish(store, "a-4").unwrap(), OutsideLoggedIn::Crossed);
    home.sql("UPDATE outside_identities SET answer = 0 WHERE id = 'link'");
    now.done(store, "a-5");
}

/// The memory of the refusals has a bound. Past it, each person with no account whose login began before the oldest one
/// that went is refused, and a login that begins now is not. Break: forget the oldest one and say nothing.
#[test]
fn a_full_memory_of_refusals_lets_nobody_in() {
    let home = Home::new();
    let store = &home.store;
    let family = home.family.clone();
    let old = |subject| Try {
        before: Some(store.answers_before()),
        ..of(subject, &[&family])
    };
    old("link").done(store, "a-0");
    let (bea, cid, ada) = (old("bea"), old("cid"), old("link"));
    let refuse = |subject| {
        let refused = of(subject, &[]).finish(store, "s-1").unwrap();
        assert_eq!(refused, OutsideLoggedIn::NoAccount);
    };
    refuse("bea");
    for _ in 1..KEPT {
        refuse("somebody");
    }
    assert!(cid.done(store, "c-1").1, "all of them are kept");
    let dan = old("dan");
    for login in [
        &bea,
        &Try {
            subject: "eve",
            ..bea.clone()
        },
    ] {
        assert_eq!(
            login.finish(store, "s-1").unwrap(),
            OutsideLoggedIn::Crossed
        );
    }
    assert!(
        !ada.done(store, "a-1").1,
        "the row of a known person has the number"
    );
    assert!(dan.done(store, "d-1").1);
    let kept = store.answers.heard().kept.len();
    assert_eq!(kept, KEPT);
}

/// An archive can have the highest number of an answer that the table takes. After either kind of restore, a person of the
/// archive and a new one log in, and a refusal takes what the login before gave. Break: keep the numbers.
#[test]
fn the_highest_number_of_an_answer_stops_no_login_after_a_restore() {
    use crate::state_file::{RestoreWitness, accounts_snapshot, testing::restored_in_place};
    const HIGHEST: &str = "UPDATE outside_identities SET answer = 9007199254740991";
    let home = Home::new();
    let family = home.family.clone();
    home.sql(HIGHEST);
    let folder = tempfile::tempdir().unwrap();
    let root = home.store.path().parent().unwrap();
    let archive = accounts_snapshot(root, folder.path()).unwrap().unwrap();
    let new = tempfile::tempdir().unwrap();
    for accounts in [Some(archive.as_path()), None] {
        restored_in_place(new.path(), accounts, RestoreWitness::Unmade, false).unwrap();
        let store = command_store(new.path()).unwrap();
        put_sign_in_state(&store, Some(HOME), Some(MARK), 30).unwrap();
        count_on(&store.locked(), true).unwrap();
        of("link", &[&family]).done(&store, "s-1");
        let subject = if accounts.is_some() { "bea" } else { "cid" };
        assert!(of(subject, &[&family]).done(&store, "s-2").1);
        let refused = of(subject, &[]).finish(&store, "s-3").unwrap();
        assert_eq!(refused, OutsideLoggedIn::NoAccount);
        assert!(store.session("s-2").unwrap().is_none());
        store.locked().execute_batch(HIGHEST).unwrap();
        store
            .locked()
            .execute_batch("DELETE FROM sessions")
            .unwrap();
    }
}

/// An account has eight links at most, each to another provider. Break: write the link and look later.
#[test]
fn an_account_gets_no_ninth_link() {
    let home = Home::new();
    let connection = home.store.locked();
    let transaction = connection.unchecked_transaction().unwrap();
    for n in 0..7 {
        let issuer = format!("https://p{n}.example");
        let made = link(&transaction, &home.ada.id, (&issuer, "ada")).unwrap();
        assert_eq!(made.unwrap().len(), 32);
    }
    let ninth = link(&transaction, &home.ada.id, ("https://p8.example", "ada"));
    assert_eq!(ninth.unwrap(), None);
    let made = link(&transaction, &home.root.id, ("https://p8.example", "ada"));
    assert!(made.unwrap().is_some());
}

/// The text of a row says how many groups it leaves out. Break: cut a name in the middle.
#[test]
fn a_text_of_many_groups_ends_at_a_name() {
    let names =
        |count: usize| -> Vec<String> { (0..count).map(|n| format!("+{n:0>63}")).collect() };
    assert_eq!(within(&names(2)), names(2).join(" "));
    let text = within(&names(64));
    assert!(text.len() <= MAX_TEXT, "{}", text.len());
    let (kept, left) = text.split_once(" and ").unwrap();
    let kept = kept.split(' ').count();
    assert_eq!(left, format!("{} more", 64 - kept));
    assert!(kept >= 15, "{kept}");
}
