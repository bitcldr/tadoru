//! What each write of the accounts and the groups asks for, and that a refusal of one leaves the state file as it
//! was.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use rusqlite::Connection;
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Acting, Role, UnixSeconds};

use super::{Unproved, Vouch};
use crate::auth::groups::{Grants, Holder};
use crate::auth::in_use::tests::proved_by;
use crate::auth::tests::verifier;
use crate::auth::{
    Account, AuthStore, Change, Changed, PersonProved, ProvedBy, Removed, Replaced, Session, Token,
    TokenKind,
};
use crate::{Asker, GroupChanged, GroupMade, MemberAdded, RightsSet, SessionsEnded, TokenRevoked};

const NOW: UnixSeconds = UnixSeconds::new(500);

/// Each write that needs the proof, one for each way.
#[derive(Debug, Clone, Copy)]
enum Write {
    NewAdministrator,
    NewWithPassword,
    Raise,
    RaiseOneThatIsOff,
    OnAgainByRole,
    OnAgainByGroup,
    OnAgainAndRaised,
    NewGroup,
    RaiseGroup,
    Member,
    Password,
}

const WRITES: [Write; 11] = [
    Write::NewAdministrator,
    Write::NewWithPassword,
    Write::Raise,
    Write::RaiseOneThatIsOff,
    Write::OnAgainByRole,
    Write::OnAgainByGroup,
    Write::OnAgainAndRaised,
    Write::NewGroup,
    Write::RaiseGroup,
    Write::Member,
    Write::Password,
];

/// A store with three administrators, one of them by the group `chiefs` alone, and accounts of each kind.
struct Town {
    dir: tempfile::TempDir,
    store: AuthStore,
    /// An administrator by the own role.
    boss: Account,
    /// An administrator by the group `chiefs`.
    second: Account,
    viewer: Account,
    /// Off, with no right of an administrator.
    off: Account,
    /// Off, with the role `admin`.
    off_boss: Account,
    /// Off, and in the group `chiefs`.
    off_member: Account,
    /// A group with the role `admin`.
    chiefs: String,
    /// A group with the role `viewer`.
    crew: String,
}

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

fn town() -> Town {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let account = |name: &str, role| {
        store
            .create_account(name, role, None, Some(verifier()), Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap()
    };
    let group = |name: &str, role| {
        let made = store.create_account_group(name, role, Vouch::Host, &by(), NOW);
        match made.unwrap() {
            GroupMade::Applied(group) => group.id,
            other => panic!("{other:?}"),
        }
    };
    let boss = account("boss", Role::Admin);
    // Stays an administrator who can log in, so the others can go.
    account("third", Role::Admin);
    let second = account("second", Role::Operator);
    let viewer = account("viewer", Role::Viewer);
    let off = account("off", Role::Viewer);
    let off_boss = account("off-boss", Role::Admin);
    let off_member = account("off-member", Role::Viewer);
    let (chiefs, crew) = (group("chiefs", Role::Admin), group("crew", Role::Viewer));
    let town = Town {
        dir,
        store,
        boss,
        second,
        viewer,
        off,
        off_boss,
        off_member,
        chiefs,
        crew,
    };
    for id in [&town.second.id, &town.off_member.id] {
        assert_eq!(town.join(&town.chiefs, id, Vouch::Host), Ok(true));
    }
    for id in [&town.off.id, &town.off_boss.id, &town.off_member.id] {
        assert_eq!(town.change(id, None, Some(true), Vouch::Host), Ok(()));
    }
    town
}

impl Town {
    fn change(
        &self,
        id: &str,
        role: Option<Role>,
        disabled: Option<bool>,
        vouch: Vouch<'_>,
    ) -> Result<(), Unproved> {
        let change = Change {
            role,
            disabled,
            ..Change::default()
        };
        match self
            .store
            .change_account(id, &change, vouch, &by(), NOW)
            .unwrap()
        {
            Changed::Applied { .. } => Ok(()),
            Changed::Unproved(unproved) => Err(unproved),
            other => panic!("{other:?}"),
        }
    }

    /// Whether the account came into the group now.
    fn join(&self, group: &str, id: &str, vouch: Vouch<'_>) -> Result<bool, Unproved> {
        match self
            .store
            .add_group_member(group, id, vouch, &by(), NOW)
            .unwrap()
        {
            MemberAdded::Applied => Ok(true),
            MemberAdded::Already => Ok(false),
            MemberAdded::Unproved(unproved) => Err(unproved),
            other => panic!("{other:?}"),
        }
    }

    fn group_role(&self, id: &str, role: Role, vouch: Vouch<'_>) -> Result<(), Unproved> {
        match self
            .store
            .change_account_group(id, None, Some(role), vouch, &by(), NOW)
            .unwrap()
        {
            GroupChanged::Applied(_) => Ok(()),
            GroupChanged::Unproved(unproved) => Err(unproved),
            other => panic!("{other:?}"),
        }
    }

    fn create(&self, role: Role, verifier: Option<&str>, vouch: Vouch<'_>) -> Result<(), Unproved> {
        self.store
            .create_account("new", role, None, verifier, vouch, &by(), NOW)
            .unwrap()
            .map(drop)
    }

    fn write(&self, write: Write, vouch: Vouch<'_>) -> Result<(), Unproved> {
        let admin = Some(Role::Admin);
        match write {
            Write::NewAdministrator => self.create(Role::Admin, None, vouch),
            Write::NewWithPassword => self.create(Role::Limited, Some(verifier()), vouch),
            Write::Raise => self.change(&self.viewer.id, admin, None, vouch),
            Write::RaiseOneThatIsOff => self.change(&self.off.id, admin, None, vouch),
            Write::OnAgainByRole => self.change(&self.off_boss.id, None, Some(false), vouch),
            Write::OnAgainByGroup => self.change(&self.off_member.id, None, Some(false), vouch),
            Write::OnAgainAndRaised => self.change(&self.off.id, admin, Some(false), vouch),
            Write::NewGroup => {
                let made = self
                    .store
                    .create_account_group("new", Role::Admin, vouch, &by(), NOW);
                match made.unwrap() {
                    GroupMade::Applied(_) => Ok(()),
                    GroupMade::Unproved(unproved) => Err(unproved),
                    other => panic!("{other:?}"),
                }
            }
            Write::RaiseGroup => self.group_role(&self.crew, Role::Admin, vouch),
            Write::Member => self.join(&self.chiefs, &self.viewer.id, vouch).map(drop),
            Write::Password => {
                let set = self.store.set_password(
                    &self.viewer.id,
                    "another-verifier",
                    None,
                    vouch,
                    &by(),
                    NOW,
                );
                match set.unwrap() {
                    Replaced::Applied { .. } => Ok(()),
                    Replaced::Unproved(unproved) => Err(unproved),
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// The proof of `person`, by a session of it.
    fn proof(&self, person: &Account) -> PersonProved {
        start(&self.store, person, "s-1", NOW);
        proved_by("s-1", person)
    }

    /// `between` happens to `person`, who has the session `session`. The time of the write after it.
    fn between(&self, between: Between, person: &Account, session: &str) -> UnixSeconds {
        let id = &person.id;
        match between {
            Between::LostRole => self
                .change(id, Some(Role::Viewer), None, Vouch::Host)
                .unwrap(),
            Between::LostGroup => {
                let gone =
                    self.store
                        .remove_group_member(&self.chiefs, id, Vouch::Host, &by(), NOW);
                assert_eq!(gone.unwrap(), Ok(true));
            }
            Between::LoggedOut => {
                assert!(self.store.forget_session(session, None, NOW).unwrap());
            }
            Between::WentOff => self.change(id, None, Some(true), Vouch::Host).unwrap(),
            Between::NewPassword => {
                let set = self
                    .store
                    .set_password(id, verifier(), None, Vouch::Host, &by(), NOW);
                assert!(matches!(set.unwrap(), Replaced::Applied { .. }));
            }
            Between::SessionEnded => return UnixSeconds::new(9_000),
        }
        NOW
    }

    fn rights(&self, holder: Holder<'_>, vouch: Vouch<'_>) -> Result<(), Unproved> {
        let view = Grants::new([(Section::Zones, Level::View)], []).unwrap();
        let none = Grants::default();
        match self
            .store
            .set_own_rights(holder, &view, &none, vouch, &by(), NOW)
            .unwrap()
        {
            RightsSet::Applied { changed: 1 } => Ok(()),
            RightsSet::Unproved(unproved) => Err(unproved),
            other => panic!("{other:?}"),
        }
    }

    fn plant(&self, sql: &str) {
        file(self.dir.path()).execute_batch(sql).unwrap();
    }

    /// Every row of the accounts, of what proves them, of the groups and of the history.
    fn image(&self) -> Vec<String> {
        let connection = file(self.dir.path());
        let mut rows = Vec::new();
        for table in [
            "accounts",
            "tokens",
            "sessions",
            "account_groups",
            "group_members",
            "account_changes",
            "session_acts",
        ] {
            let mut read = connection
                .prepare(&format!("SELECT * FROM {table}"))
                .unwrap();
            let columns = read.column_count();
            let mut found = read.query([]).unwrap();
            while let Some(row) = found.next().unwrap() {
                let values: Vec<rusqlite::types::Value> =
                    (0..columns).map(|at| row.get(at).unwrap()).collect();
                rows.push(format!("{table}: {values:?}"));
            }
        }
        rows
    }
}

fn start(store: &AuthStore, person: &Account, id: &str, now: UnixSeconds) {
    let session = Session {
        id: String::from(id),
        verifier: format!("hash of {id}"),
        account: person.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: now,
        expires_at: UnixSeconds::new(now.value() + 8_500),
    };
    let started = store.start_session(&session, &person.mark, None).unwrap();
    assert!(started.is_done());
}

/// A request of `person`, by the session `asks`, which starts here at `now`.
pub(in crate::auth) fn asker(store: &AuthStore, person: &Account, now: UnixSeconds) -> Asker {
    start(store, person, "asks", now);
    Asker {
        account: person.id.clone(),
        proved: ProvedBy::session(&store.session("asks").unwrap().unwrap()),
    }
}

fn file(root: &Path) -> Connection {
    Connection::open(root.join(sqlite_base::part::FILE)).unwrap()
}

fn clock() -> UnixSeconds {
    NOW
}

/// Each write with no proof is refused and leaves each row as it was. With the proof of an administrator, by the
/// own role or by a group, it is done, and the host needs none. Break: leave the question out of one write.
#[test]
fn each_way_to_an_administrator_needs_the_proof() {
    for write in WRITES {
        let town = town();
        let asker = asker(&town.store, &town.boss, NOW);
        let before = town.image();
        assert_eq!(
            town.write(write, Vouch::Asker(&asker, &clock)),
            Err(Unproved::Needed),
            "{write:?}"
        );
        assert_eq!(town.image(), before, "{write:?}: a refusal wrote");
        assert_eq!(town.write(write, Vouch::Host), Ok(()), "{write:?}");
        assert_ne!(town.image(), before, "{write:?}: nothing is written");
    }
    for write in WRITES {
        for by_group in [false, true] {
            let town = self::town();
            let person = if by_group { &town.second } else { &town.boss };
            let proved = town.proof(person);
            let before = town.image();
            assert_eq!(
                town.write(write, Vouch::Person(&proved, &clock)),
                Ok(()),
                "{write:?}, {by_group}"
            );
            assert_ne!(town.image(), before, "{write:?}, {by_group}");
        }
    }
}

/// What happens to the person between the check of the password and the write.
#[derive(Debug, Clone, Copy)]
enum Between {
    LostRole,
    LostGroup,
    LoggedOut,
    WentOff,
    NewPassword,
    SessionEnded,
}

/// A person who is not as the check found it writes nothing. A loss of the group moves no mark, so only the
/// read of the rights sees it. Break: spend the proof without that read, or before the transaction.
#[test]
fn a_person_who_changed_before_the_write_writes_nothing() {
    for write in WRITES {
        for between in [
            Between::LostRole,
            Between::LostGroup,
            Between::LoggedOut,
            Between::WentOff,
            Between::NewPassword,
            Between::SessionEnded,
        ] {
            let town = town();
            let person = match between {
                Between::LostGroup => &town.second,
                _ => &town.boss,
            };
            let proved = town.proof(person);
            let now = town.between(between, person, "s-1");
            let before = town.image();
            let clock = || now;
            assert_eq!(
                town.write(write, Vouch::Person(&proved, &clock)),
                Err(Unproved::Moved),
                "{write:?}, {between:?}"
            );
            assert_eq!(town.image(), before, "{write:?}, {between:?}");
        }
    }
}

/// Each write of the accounts and the groups, with the smallest thing that it can do.
type Act = (
    &'static str,
    bool,
    fn(&Town, Vouch<'_>) -> Result<(), Unproved>,
);

/// The name of the write, and whether this one needs the proof of the person too.
const ACTS: [Act; 13] = [
    ("a new account", false, |town, vouch| {
        town.create(Role::Viewer, None, vouch)
    }),
    ("a new administrator", true, |town, vouch| {
        town.create(Role::Admin, None, vouch)
    }),
    ("a role", false, |town, vouch| {
        town.change(&town.viewer.id, Some(Role::Operator), None, vouch)
    }),
    ("the role admin", true, |town, vouch| {
        town.change(&town.viewer.id, Some(Role::Admin), None, vouch)
    }),
    ("off", false, |town, vouch| {
        town.change(&town.viewer.id, None, Some(true), vouch)
    }),
    ("the end of an account", false, |town, vouch| {
        let gone = town
            .store
            .remove_account(&town.viewer.id, vouch, &by(), NOW);
        match gone.unwrap() {
            Removed::Applied(_) => Ok(()),
            Removed::Unproved(unproved) => Err(unproved),
            other => panic!("{other:?}"),
        }
    }),
    ("a new group", false, |town, vouch| {
        let made = town
            .store
            .create_account_group("new", Role::Viewer, vouch, &by(), NOW);
        match made.unwrap() {
            GroupMade::Applied(_) => Ok(()),
            GroupMade::Unproved(unproved) => Err(unproved),
            other => panic!("{other:?}"),
        }
    }),
    ("a role of a group", false, |town, vouch| {
        town.group_role(&town.crew, Role::Operator, vouch)
    }),
    ("the end of a group", false, |town, vouch| {
        let gone = town
            .store
            .remove_account_group(&town.crew, vouch, &by(), NOW);
        gone.unwrap().map(|gone| assert!(gone))
    }),
    ("a new member", false, |town, vouch| {
        town.join(&town.crew, &town.viewer.id, vouch).map(drop)
    }),
    ("the end of a member", false, |town, vouch| {
        let gone =
            town.store
                .remove_group_member(&town.chiefs, &town.off_member.id, vouch, &by(), NOW);
        gone.unwrap().map(|gone| assert!(gone))
    }),
    ("the rights of an account", false, |town, vouch| {
        town.rights(Holder::Account(&town.viewer.id), vouch)
    }),
    ("the rights of a group", false, |town, vouch| {
        town.rights(Holder::Group(&town.crew), vouch)
    }),
];

/// The credential of a request ends, or its account loses the right, between the check of the request and the write.
/// Then no write of the accounts and the groups changes a row, and the two have an answer of their own, before the
/// one that asks for a proof. With both in place each write does its work or asks for the proof. Breaks: one write
/// takes what the check found, the end of the credential is not read, and the two answers change places.
#[test]
fn a_request_that_lost_its_right_or_its_credential_writes_nothing() {
    use Unproved::{Ended, Needed, NoRight};
    for (name, needs, act) in ACTS {
        for between in [
            None,
            Some((Between::LostRole, NoRight)),
            Some((Between::LostGroup, NoRight)),
            Some((Between::LoggedOut, Ended)),
            Some((Between::WentOff, Ended)),
            Some((Between::NewPassword, Ended)),
            Some((Between::SessionEnded, Ended)),
        ] {
            let town = town();
            let person = match between {
                Some((Between::LostGroup, _)) => &town.second,
                _ => &town.boss,
            };
            let asker = asker(&town.store, person, NOW);
            let mut now = NOW;
            if let Some((between, _)) = between {
                now = town.between(between, person, "asks");
            }
            let before = town.image();
            let clock = || now;
            let done = act(&town, Vouch::Asker(&asker, &clock));
            let wanted = match between {
                Some((_, refusal)) => Err(refusal),
                None if needs => Err(Needed),
                None => Ok(()),
            };
            assert_eq!(done, wanted, "{name}, {between:?}");
            assert_eq!(
                town.image() == before,
                wanted.is_err(),
                "{name}, {between:?}"
            );
        }
        let town = town();
        let before = town.image();
        assert_eq!(act(&town, Vouch::Nobody), Err(Needed), "{name}, nobody");
        assert_eq!(town.image(), before, "{name}, nobody");
    }
}

/// An administrator who lost the role between the request and the write ends no session and no token of somebody
/// else. Break: one of the three takes what the check found.
#[test]
fn an_administrator_who_lost_the_role_ends_nothing_of_another_account() {
    for between in [Between::LostRole, Between::LostGroup] {
        let town = town();
        let person = match between {
            Between::LostGroup => &town.second,
            _ => &town.boss,
        };
        let viewer = &town.viewer;
        start(&town.store, viewer, "theirs", NOW);
        let token = Token {
            id: String::from("t-1"),
            verifier: String::from("a-hash"),
            kind: TokenKind::Api,
            label: None,
            account: Some(viewer.id.clone()),
            created_at: NOW,
            expires_at: None,
            spent_at: None,
        };
        town.store.put_token(&token, &by(), NOW).unwrap();
        let asker = asker(&town.store, person, NOW);
        town.between(between, person, "asks");
        // A new role ends no session, so the asker is still somebody.
        let (store, by) = (&town.store, by());
        let before = town.image();
        assert_eq!(
            store.end_session(&asker, "theirs", &by, &clock).unwrap(),
            SessionsEnded::NotTheirs
        );
        let all = store.end_sessions_of(&asker, &viewer.id, None, &by, &clock);
        assert_eq!(all.unwrap(), SessionsEnded::NotTheirs);
        let gone = store.forget_token(&asker, "t-1", &by, &clock);
        assert_eq!(gone.unwrap(), TokenRevoked::NotTheirs);
        assert_eq!(town.image(), before, "{between:?}");
    }
}

/// An API token of an administrator that is revoked by the write, or that ran out, changes nothing. Break: ask for
/// the sessions alone.
#[test]
fn a_token_that_ended_writes_nothing() {
    let town = town();
    let token = Token {
        id: String::from("t-1"),
        verifier: String::from("a-hash"),
        kind: TokenKind::Api,
        label: None,
        account: Some(town.boss.id.clone()),
        created_at: NOW,
        expires_at: Some(UnixSeconds::new(600)),
        spent_at: None,
    };
    town.store.put_token(&token, &by(), NOW).unwrap();
    let asker = Asker {
        account: town.boss.id.clone(),
        proved: ProvedBy::token(&token.id),
    };
    let late = || UnixSeconds::new(600);
    let role = |role, vouch| town.change(&town.viewer.id, Some(role), None, vouch);
    assert_eq!(role(Role::Operator, Vouch::Asker(&asker, &clock)), Ok(()));
    let ended = Err(Unproved::Ended);
    assert_eq!(role(Role::Limited, Vouch::Asker(&asker, &late)), ended);
    town.plant("DELETE FROM tokens");
    assert_eq!(role(Role::Limited, Vouch::Asker(&asker, &clock)), ended);
}

/// A request that lost its right does not learn from the answer whether an account or a group is there. One that has
/// it does. Break: read what the write is about before the right.
#[test]
fn a_refusal_does_not_tell_what_is_there() {
    let town = town();
    let missing = "0000000000000000";
    let asker = asker(&town.store, &town.boss, NOW);
    let vouch = Vouch::Asker(&asker, &clock);
    let (store, by) = (&town.store, by());
    let admin = Some(Role::Admin);
    let raise = Change {
        role: admin,
        ..Change::default()
    };
    let none = Grants::default();
    let crew = &town.crew;
    // The answer to a missing account or group, each with the right and then without it.
    let answers = || {
        [
            format!(
                "{:?}",
                store.change_account(missing, &raise, vouch, &by, NOW)
            ),
            format!("{:?}", store.remove_account(missing, vouch, &by, NOW)),
            format!(
                "{:?}",
                store.set_password(missing, "another-verifier", None, vouch, &by, NOW)
            ),
            format!(
                "{:?}",
                store.change_account_group(missing, None, admin, vouch, &by, NOW)
            ),
            format!("{:?}", store.remove_account_group(missing, vouch, &by, NOW)),
            format!(
                "{:?}",
                store.add_group_member(missing, &town.viewer.id, vouch, &by, NOW)
            ),
            format!(
                "{:?}",
                store.add_group_member(&town.chiefs, missing, vouch, &by, NOW)
            ),
            format!(
                "{:?}",
                store.remove_group_member(crew, missing, vouch, &by, NOW)
            ),
            format!(
                "{:?}",
                store.set_own_rights(Holder::Group(missing), &none, &none, vouch, &by, NOW)
            ),
        ]
    };
    let before = town.image();
    assert_eq!(
        answers(),
        [
            "Ok(Missing)",
            "Ok(Missing)",
            "Ok(Missing)",
            "Ok(Missing)",
            "Ok(Ok(false))",
            "Ok(MissingGroup)",
            "Ok(MissingAccount)",
            "Ok(Ok(false))",
            "Ok(Missing)",
        ]
    );
    assert_eq!(town.image(), before);
    town.change(&town.boss.id, Some(Role::Viewer), None, Vouch::Host)
        .unwrap();
    for (at, answer) in answers().iter().enumerate() {
        assert!(answer.contains("NoRight"), "{at}: {answer}");
    }
}

/// The write judges its own rows. A group that gets the role `admin` after a look of the caller refuses the
/// member, and one that loses it takes the member with no proof. Break: judge before the transaction.
#[test]
fn the_write_judges_the_group_of_its_own_moment() {
    let town = town();
    let asker = asker(&town.store, &town.boss, NOW);
    let bare = Vouch::Asker(&asker, &clock);
    let id = &town.viewer.id;
    assert_eq!(
        town.group_role(&town.crew, Role::Admin, Vouch::Host),
        Ok(())
    );
    assert_eq!(town.join(&town.crew, id, bare), Err(Unproved::Needed));
    assert_eq!(town.group_role(&town.crew, Role::Operator, bare), Ok(()));
    assert_eq!(town.join(&town.crew, id, bare), Ok(true));
}

/// All that makes nobody an administrator goes on with no proof. Break: ask for each change.
#[test]
fn a_change_that_makes_no_administrator_needs_no_proof() {
    let town = town();
    let asker = asker(&town.store, &town.boss, NOW);
    let bare = Vouch::Asker(&asker, &clock);
    assert_eq!(town.create(Role::Operator, None, bare), Ok(()));
    let (viewer, boss) = (&town.viewer.id, &town.boss.id);
    let role = |id: &str, role| town.change(id, Some(role), None, bare);
    assert_eq!(role(viewer, Role::Operator), Ok(()));
    // An administrator already, so the role gives nothing.
    assert_eq!(role(boss, Role::Admin), Ok(()));
    // On again with the lower role in the same change, and one that never was an administrator.
    let off_boss = &town.off_boss.id;
    assert_eq!(
        town.change(off_boss, Some(Role::Viewer), Some(false), bare),
        Ok(())
    );
    assert_eq!(town.change(&town.off.id, None, Some(false), bare), Ok(()));
    // Off, and off again, and on while it is on.
    assert_eq!(town.change(viewer, None, Some(true), bare), Ok(()));
    assert_eq!(town.change(boss, None, Some(false), bare), Ok(()));
    // In the group already.
    assert_eq!(town.join(&town.chiefs, &town.second.id, bare), Ok(false));
    assert_eq!(town.join(&town.crew, viewer, bare), Ok(true));
    assert_eq!(town.group_role(&town.chiefs, Role::Admin, bare), Ok(()));
    assert_eq!(town.group_role(&town.crew, Role::Operator, bare), Ok(()));
}

/// A proof that comes is spent also where the write needs none, so one that does not hold refuses it. Break: look
/// at the proof only where the write needs it.
#[test]
fn a_proof_that_does_not_hold_refuses_a_write_that_needs_none() {
    let town = town();
    let proved = town.proof(&town.boss);
    assert!(town.store.forget_session("s-1", None, NOW).unwrap());
    let before = town.image();
    let vouch = Vouch::Person(&proved, &clock);
    let (viewer, crew) = (&town.viewer.id, &town.crew);
    let moved = Err(Unproved::Moved);
    assert_eq!(town.create(Role::Viewer, None, vouch), moved);
    assert_eq!(
        town.change(viewer, Some(Role::Operator), None, vouch),
        moved
    );
    assert_eq!(town.group_role(crew, Role::Operator, vouch), moved);
    assert_eq!(town.join(crew, viewer, vouch), Err(Unproved::Moved));
    assert_eq!(town.image(), before);
}

/// The password alone is no proof while the second factor of the person is on, and the refusal is not the one of a
/// change, because the route counts it as a wrong password. Break: give both the same word.
#[test]
fn a_factor_that_is_on_refuses_the_password() {
    for write in WRITES {
        let town = town();
        let proved = town.proof(&town.boss);
        town.plant(
            "INSERT INTO second_factors (account, id, sealed, confirmed_at, created_at)
                 SELECT id, zeroblob(16), zeroblob(61), 1, 1 FROM accounts WHERE name = 'boss';",
        );
        let before = town.image();
        assert_eq!(
            town.write(write, Vouch::Person(&proved, &clock)),
            Err(Unproved::FactorOn),
            "{write:?}"
        );
        assert_eq!(town.image(), before, "{write:?}");
    }
}

/// A role of a group that this build does not know counts as `admin`, so damage asks for the proof and opens no
/// door. Break: take a role that does not read for none.
#[test]
fn a_group_whose_role_does_not_read_asks_for_the_proof() {
    let town = town();
    town.plant(
        "PRAGMA ignore_check_constraints = 1; UPDATE account_groups SET role = 'later' WHERE name = 'crew';
         INSERT INTO group_members (account_group, account)
             SELECT account_groups.id, accounts.id FROM account_groups, accounts
             WHERE account_groups.name = 'crew' AND accounts.name = 'off';",
    );
    let asker = asker(&town.store, &town.boss, NOW);
    let bare = Vouch::Asker(&asker, &clock);
    assert_eq!(
        town.join(&town.crew, &town.viewer.id, bare),
        Err(Unproved::Needed)
    );
    assert_eq!(
        town.change(&town.off.id, None, Some(false), bare),
        Err(Unproved::Needed)
    );
}
