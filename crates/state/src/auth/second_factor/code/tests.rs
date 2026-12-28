//! The check of a code and its one use, in each write that takes it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use tadoru_core::rights::{Authority, Word};
use tadoru_core::totp::{TotpCode, TotpSeed};
use tadoru_core::{Acting, Role, Secret};

use super::super::{SealedSeed, SecondFactor, VERSION};
use super::*;
use crate::auth::hooks::{put_recovery_code, put_second_factor};
use crate::auth::{
    Account, AccountCredential, Change, Changed, PasswordChecked, PasswordWrite, PersonProved,
    Replaced, Session, Stood, Token, TokenKind, TokenMade, Unproved, Vouch,
};
use crate::{GroupChanged, GroupMade, MAX_GROUPS_OF_ACCOUNT, MemberAdded};

/// In the middle of step 40, so 39 and 41 are allowed too.
const NOW: UnixSeconds = UnixSeconds::new(40 * 30 + 15);
const PASSWORD: &str = "a long passphrase";
const RECOVERY: &str = "k7qd-2m7x-aaaa-bbbb";

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<AuthStore>,
    alice: Account,
    key: SealKey,
}

fn seed() -> TotpSeed {
    TotpSeed::new(std::array::from_fn(|at| 0xa0 + u8::try_from(at).unwrap()))
}

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

fn recovery(text: &str) -> LoginCode {
    let code = LoginCode::parse(text).unwrap();
    assert!(matches!(code, LoginCode::Recovery(_)));
    code
}

/// The code of the phone at `step`.
fn code(step: u64) -> TotpCode {
    seed().code_at(TotpStep::new(step))
}

impl Fixture {
    /// Alice with a factor that is on, whose last used step is 38, one recovery code and the session `s-1`.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::command_store(dir.path()).unwrap();
        let verifier = tadoru_core::hash_password(&Secret::new(PASSWORD)).unwrap();
        let alice = store
            .create_account(
                "alice",
                Role::Admin,
                None,
                Some(&verifier),
                Vouch::Host,
                &by(),
                NOW,
            )
            .unwrap()
            .unwrap();
        let key = SealKey::generate().unwrap();
        let of = Self {
            dir,
            store: Arc::new(store),
            alice,
            key,
        };
        // Before the factor, because the password alone starts it.
        let started = of
            .store
            .start_session(&of.session("s-1"), &of.alice.mark, None);
        assert!(started.unwrap().is_done());
        of.factor([7; 16], 38, true);
        of.recovery_row(RECOVERY);
        of
    }

    fn factor(&self, id: [u8; 16], last_step: u64, is_on: bool) {
        let id = FactorId::new(id);
        let sealed = self.key.seal_with(&mut OsRng, &seed(), &self.alice.id, &id);
        self.put(SecondFactor {
            id,
            sealed: sealed.unwrap(),
            confirmed_at: is_on.then_some(NOW),
            last_step: TotpStep::new(last_step),
            created_at: NOW,
        });
    }

    fn put(&self, factor: SecondFactor) {
        put_second_factor(&self.store, &self.alice.id, &factor).unwrap();
    }

    fn recovery_row(&self, text: &str) {
        let LoginCode::Recovery(code) = recovery(text) else {
            unreachable!()
        };
        put_recovery_code(&self.store, &self.alice.id, &code).unwrap();
    }

    fn session(&self, id: &str) -> Session {
        Session {
            id: id.to_owned(),
            verifier: format!("v-{id}"),
            account: self.alice.id.clone(),
            csrf: String::from("c"),
            created_at: NOW,
            expires_at: UnixSeconds::new(NOW.value() + 1_000),
        }
    }

    fn token(&self, id: &str) -> Token {
        Token {
            id: id.to_owned(),
            verifier: format!("v-{id}"),
            kind: TokenKind::Api,
            account: Some(self.alice.id.clone()),
            label: None,
            created_at: NOW,
            expires_at: None,
            spent_at: None,
        }
    }

    fn check(&self, code: &LoginCode) -> CodeVerdict {
        self.store
            .check_code(&self.alice.id, code, Some(&self.key), NOW)
            .unwrap()
            .unwrap()
    }

    fn right(&self, code: &LoginCode) -> CodeChecked {
        match self.check(code) {
            CodeVerdict::Right(checked) => checked,
            other => panic!("{other:?}"),
        }
    }

    fn checked(&self, code: CodeChecked) -> PasswordChecked {
        let credential = AccountCredential::Session(String::from("s-1"));
        PasswordChecked::by_password(credential, &self.alice, &Secret::new(PASSWORD))
            .unwrap()
            .unwrap()
            .with_code(code)
            .unwrap()
    }

    fn proved(&self, code: CodeChecked) -> PersonProved {
        PersonProved::of(self.checked(code)).unwrap()
    }

    fn login(&self, id: &str, code: &CodeChecked) -> PasswordWrite {
        let stands = LoginStands::new(&self.alice.mark, Some(code));
        self.store
            .start_session(&self.session(id), stands, None)
            .unwrap()
    }

    fn mint(&self, id: &str, proved: &PersonProved) -> PasswordWrite {
        self.store
            .put_api_token(&self.token(id), proved, &by(), || NOW)
            .unwrap()
    }

    fn mint_for(&self, account: &str, id: &str, proved: &PersonProved) -> TokenMade {
        let token = Token {
            account: Some(account.to_owned()),
            ..self.token(id)
        };
        self.store
            .put_token_for(&token, proved, &by(), || NOW)
            .unwrap()
    }

    fn last_step(&self) -> u64 {
        let factor = self.store.second_factor(&self.alice.id).unwrap().unwrap();
        factor.last_step.value()
    }
}

fn open_sessions(store: &AuthStore) -> usize {
    store
        .locked()
        .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
        .unwrap()
}

/// Each of the three steps is right, the newest one of two that match wins, and a step that was used or is older
/// is wrong. A factor that waits for its first code judges none.
/// Break: the last used step is not asked.
#[test]
fn a_code_is_right_in_three_steps_and_after_the_last_used_one() {
    let of = Fixture::new();
    for step in [39, 40, 41] {
        let checked = of.right(&LoginCode::Totp(code(step)));
        assert!(
            checked.matched == Matched::Step(TotpStep::new(step)),
            "{step}"
        );
    }
    for step in [38, 42] {
        let verdict = of.check(&LoginCode::Totp(code(step)));
        assert_eq!(verdict, CodeVerdict::Wrong, "{step}");
    }
    of.factor([7; 16], 40, true);
    for (step, is_right) in [(39, false), (40, false), (41, true)] {
        let verdict = of.check(&LoginCode::Totp(code(step)));
        assert_eq!(matches!(verdict, CodeVerdict::Right(_)), is_right, "{step}");
    }
    of.factor([7; 16], 0, false);
    let waits = of
        .store
        .check_code(&of.alice.id, &LoginCode::Totp(code(40)), Some(&of.key), NOW);
    assert_eq!(waits.unwrap(), None);
}

/// A seed that does not open judges no code of a phone, and a recovery code works. The factor stays on.
/// Break: such a factor counts as none.
#[test]
fn a_seed_that_does_not_open_leaves_the_recovery_codes() {
    let of = Fixture::new();
    let phone = LoginCode::Totp(code(40));
    let with = |key: Option<&SealKey>, code: &LoginCode| {
        of.store
            .check_code(&of.alice.id, code, key, NOW)
            .unwrap()
            .unwrap()
    };
    assert_eq!(with(None, &phone), CodeVerdict::NotOpened(NoSeed::NoKey));
    let other = SealKey::generate().unwrap();
    assert!(matches!(
        with(Some(&other), &phone),
        CodeVerdict::NotOpened(NoSeed::Seal(_))
    ));
    let factor = of.store.second_factor(&of.alice.id).unwrap().unwrap();
    of.put(SecondFactor {
        sealed: SealedSeed([VERSION; SealedSeed::LEN]),
        ..factor
    });
    assert!(matches!(
        of.check(&phone),
        CodeVerdict::NotOpened(NoSeed::Seal(_))
    ));
    assert!(matches!(
        with(None, &recovery(RECOVERY)),
        CodeVerdict::Right(_)
    ));
    assert!(of.store.factor_is_on(&of.alice.id).unwrap());
}

/// Two requests judged one code before either wrote: two logins, two proofs, and a login with a proof. One of
/// them wins, for a code of a phone and for a recovery code.
/// Break: the write does not ask whether the code was used.
#[test]
fn one_code_is_good_for_one_write() {
    for phone in [true, false] {
        for ways in [[true, true], [false, false], [true, false]] {
            let of = Arc::new(Fixture::new());
            let code = match phone {
                true => LoginCode::Totp(code(40)),
                false => recovery(RECOVERY),
            };
            // Both are judged before a thread starts, so none waits for one that failed.
            let judged = ways.map(|is_login| {
                let checked = of.right(&code);
                (is_login, of.proved(checked.clone()), checked)
            });
            let start = Arc::new(AtomicUsize::new(0));
            let tries = judged.map(|(is_login, proved, checked)| {
                let (of, start) = (Arc::clone(&of), Arc::clone(&start));
                std::thread::spawn(move || {
                    start.fetch_add(1, Ordering::SeqCst);
                    let until = Instant::now() + Duration::from_secs(20);
                    while start.load(Ordering::SeqCst) < 2 {
                        assert!(Instant::now() < until, "the other thread did not start");
                        std::thread::yield_now();
                    }
                    match is_login {
                        true => of.login(&format!("s-{:?}", std::thread::current().id()), &checked),
                        false => of.mint(&format!("t-{:?}", std::thread::current().id()), &proved),
                    }
                })
            });
            let mut ends = tries.map(|one| one.join().unwrap());
            ends.sort_by_key(|end| !end.is_done());
            let wanted = [PasswordWrite::Done, PasswordWrite::CodeUsed];
            assert_eq!(ends, wanted, "phone {phone}, logins {ways:?}");
            let made = open_sessions(&of.store) + of.store.tokens().unwrap().len();
            // The session of the fixture is one.
            assert_eq!(made, 2, "phone {phone}, logins {ways:?}");
            assert_eq!(of.check(&code), CodeVerdict::Wrong);
        }
    }
}

/// A code that was used is wrong in its own step and in the next one, and the older step is wrong too.
/// Break: the write takes a step that is the last used one.
#[test]
fn a_used_code_is_never_right_again() {
    let of = Fixture::new();
    let (first, late) = (
        of.right(&LoginCode::Totp(code(40))),
        of.right(&LoginCode::Totp(code(39))),
    );
    assert_eq!(of.login("s-2", &first), PasswordWrite::Done);
    assert_eq!(of.last_step(), 40);
    assert_eq!(of.login("s-3", &first), PasswordWrite::CodeUsed);
    assert_eq!(of.login("s-3", &late), PasswordWrite::CodeUsed);
    let next = UnixSeconds::new(NOW.value() + 30);
    let again = of.store.check_code(
        &of.alice.id,
        &LoginCode::Totp(code(40)),
        Some(&of.key),
        next,
    );
    assert_eq!(again.unwrap(), Some(CodeVerdict::Wrong));
    let spent = of.right(&recovery(RECOVERY));
    assert_eq!(of.store.recovery_codes_left(&of.alice.id).unwrap(), 1);
    assert_eq!(of.login("s-4", &spent), PasswordWrite::Done);
    assert_eq!(of.store.recovery_codes_left(&of.alice.id).unwrap(), 0);
    assert_eq!(of.check(&recovery(RECOVERY)), CodeVerdict::Wrong);
}

/// Where the account changed after the check, or the factor is another one, nothing is written and no code is
/// used up.
/// Breaks: the code is used before the look at the mark. The id of the factor is not asked.
#[test]
fn a_write_that_does_not_hold_leaves_the_code() {
    let of = Fixture::new();
    for code in [LoginCode::Totp(code(40)), recovery(RECOVERY)] {
        let checked = of.right(&code);
        let proved = of.proved(checked.clone());
        // Another seed, as if the mark had not changed with it.
        of.factor([8; 16], 38, true);
        assert_eq!(of.login("s-2", &checked), PasswordWrite::CodeUsed);
        assert_eq!(of.mint("t-2", &proved), PasswordWrite::CodeUsed);
        of.factor([7; 16], 38, true);
        let marked = AccountMark::from_store([9; 16]);
        let stands = LoginStands::new(&marked, Some(&checked));
        let moved = of.store.start_session(&of.session("s-2"), stands, None);
        assert_eq!(moved.unwrap(), PasswordWrite::Moved);
        assert_eq!(of.last_step(), 38);
        assert_eq!(of.store.recovery_codes_left(&of.alice.id).unwrap(), 1);
        assert_eq!(of.check(&code), CodeVerdict::Right(checked));
    }
    assert!(of.store.tokens().unwrap().is_empty());

    // A used code under another mark is a change and no wrong code, so the mark is asked first.
    let checked = of.right(&LoginCode::Totp(code(40)));
    assert_eq!(of.login("s-3", &checked), PasswordWrite::Done);
    let marked = AccountMark::from_store([9; 16]);
    let stands = LoginStands::new(&marked, Some(&checked));
    let moved = of.store.start_session(&of.session("s-4"), stands, None);
    assert_eq!(moved.unwrap(), PasswordWrite::Moved);
}

/// A write that is refused after its proof gives back all that the proof changed, a code and a mark on the session
/// alike. An answer that is no refusal commits, also where it made nothing.
/// Break: the refusal commits.
#[test]
fn a_refused_act_gives_the_proof_back() {
    for (is_refusal, step) in [(true, 38), (false, 40)] {
        let of = Fixture::new();
        let proved = of.proved(of.right(&LoginCode::Totp(code(40))));
        let answer = of.store.write_proved(
            |transaction| {
                assert!(proved.spend(transaction, NOW)?.is_done());
                transaction
                    .execute("UPDATE sessions SET confirmed_at = 1 WHERE id = 's-1'", [])
                    .map_err(|error| StoreError::failed("a mark of a test", &error))?;
                Ok(is_refusal)
            },
            |is_refusal| !*is_refusal,
            |_| false,
        );
        assert_eq!(answer.unwrap(), is_refusal);
        assert_eq!(of.last_step(), step);
        let marked: Option<i64> = of
            .store
            .locked()
            .query_row(
                "SELECT confirmed_at FROM sessions WHERE id = 's-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(marked.is_none(), is_refusal);
    }
}

/// Beside alice: bob, a viewer, and the groups `chiefs` (admin) and `crew` (viewer).
struct Others {
    bob: String,
    chiefs: String,
    crew: String,
}

impl Fixture {
    fn others(&self) -> Others {
        let bob = self
            .store
            .create_account("bob", Role::Viewer, None, None, Vouch::Host, &by(), NOW)
            .unwrap()
            .unwrap();
        Others {
            bob: bob.id,
            chiefs: self.group("chiefs", Role::Admin),
            crew: self.group("crew", Role::Viewer),
        }
    }

    fn group(&self, name: &str, role: Role) -> String {
        match self
            .store
            .create_account_group(name, role, Vouch::Host, &by(), NOW)
        {
            Ok(GroupMade::Applied(group)) => group.id,
            other => panic!("{other:?}"),
        }
    }

    fn join(&self, group: &str, account: &str, vouch: Vouch<'_>) -> MemberAdded {
        self.store
            .add_group_member(group, account, vouch, &by(), NOW)
            .unwrap()
    }

    /// The rows of the history of the accounts.
    fn history(&self) -> usize {
        self.store
            .locked()
            .query_row("SELECT count(*) FROM account_changes", [], |row| row.get(0))
            .unwrap()
    }
}

/// An act with a right proof that its own rule refuses. It says whether the refusal came.
type Act = fn(&Fixture, &Others, Vouch<'_>) -> bool;

/// Each refusal of a write that comes after the proof gives the code back and writes no row of the history, so the
/// same code is good for the corrected request.
/// Break: one of these writes commits its refusal.
#[test]
fn each_refused_write_gives_the_code_back() {
    let refusals: [(&str, Act); 7] = [
        ("the last administrator goes", |of, _, vouch| {
            let demote = Change {
                role: Some(Role::Viewer),
                ..Change::default()
            };
            let made = of
                .store
                .change_account(&of.alice.id, &demote, vouch, &by(), NOW);
            made.unwrap() == Changed::LastAdministrator
        }),
        ("the name of an account is taken", |of, others, vouch| {
            let raise = Change {
                name: Some(String::from("alice")),
                role: Some(Role::Admin),
                ..Change::default()
            };
            let made = of
                .store
                .change_account(&others.bob, &raise, vouch, &by(), NOW);
            made.unwrap() == Changed::NameTaken
        }),
        ("a new account with a taken name", |of, _, vouch| {
            of.store
                .create_account("bob", Role::Admin, None, None, vouch, &by(), NOW)
                .is_err()
        }),
        ("a new group with a taken name", |of, _, vouch| {
            let made = of
                .store
                .create_account_group("crew", Role::Admin, vouch, &by(), NOW);
            made.unwrap() == GroupMade::NameTaken
        }),
        ("a changed group with a taken name", |of, others, vouch| {
            let made = of.store.change_account_group(
                &others.crew,
                Some("chiefs"),
                Some(Role::Admin),
                vouch,
                &by(),
                NOW,
            );
            made.unwrap() == GroupChanged::NameTaken
        }),
        ("an account in too many groups", |of, others, vouch| {
            for n in 0..MAX_GROUPS_OF_ACCOUNT {
                let group = of.group(&format!("g{n}"), Role::Viewer);
                assert_eq!(
                    of.join(&group, &others.bob, Vouch::Host),
                    MemberAdded::Applied
                );
            }
            let before = of.history();
            let refused = of.join(&others.chiefs, &others.bob, vouch) == MemberAdded::TooMany;
            refused && of.history() == before
        }),
        ("a group whose role does not read", |of, others, vouch| {
            let path = of.dir.path().join(sqlite_base::part::FILE);
            rusqlite::Connection::open(path)
                .unwrap()
                .execute_batch(
                    "PRAGMA ignore_check_constraints = 1;
                     UPDATE account_groups SET role = 'later' WHERE name = 'crew';",
                )
                .unwrap();
            of.join(&others.crew, &others.bob, vouch) == MemberAdded::Unread
        }),
    ];
    for (what, act) in refusals {
        let of = Fixture::new();
        let others = of.others();
        let proved = of.proved(of.right(&LoginCode::Totp(code(40))));
        let before = of.history();
        assert!(act(&of, &others, Vouch::Person(&proved, &|| NOW)), "{what}");
        assert_eq!(of.last_step(), 38, "{what}");
        if what != "an account in too many groups" {
            assert_eq!(of.history(), before, "{what}");
        }
    }
}

/// The proof of somebody who is no administrator any more, with the mark of before, gives the code back in each of
/// the writes. An account that leaves a group with the role `admin` keeps its mark.
/// Break: one of these writes commits its refusal.
#[test]
fn a_person_who_is_no_administrator_keeps_the_code() {
    let of = Fixture::new();
    let others = of.others();
    let proved = of.proved(of.right(&LoginCode::Totp(code(40))));
    rusqlite::Connection::open(of.dir.path().join(sqlite_base::part::FILE))
        .unwrap()
        .execute_batch("UPDATE accounts SET role = 'viewer' WHERE name = 'alice';")
        .unwrap();
    let before = of.history();
    let vouch = Vouch::Person(&proved, &|| NOW);
    let kept = |what: &str, refused: bool| {
        assert!(refused, "{what}");
        assert_eq!(of.last_step(), 38, "{what}");
        assert_eq!(of.history(), before, "{what}");
    };
    let moved = Unproved::Moved;
    let admin = Some(Role::Admin);
    let raise = Change {
        role: admin,
        ..Change::default()
    };

    let made = of
        .store
        .create_account("carol", Role::Admin, None, None, vouch, &by(), NOW);
    kept("a new administrator", made.unwrap().err() == Some(moved));
    let made = of
        .store
        .change_account(&others.bob, &raise, vouch, &by(), NOW);
    kept(
        "a raised account",
        made.unwrap() == Changed::Unproved(moved),
    );
    let made = of
        .store
        .set_password(&others.bob, "another", None, vouch, &by(), NOW);
    kept("a new password", made.unwrap() == Replaced::Unproved(moved));
    let made = of
        .store
        .create_account_group("lead", Role::Admin, vouch, &by(), NOW);
    kept("a new group", made.unwrap() == GroupMade::Unproved(moved));
    let made = of
        .store
        .change_account_group(&others.crew, None, admin, vouch, &by(), NOW);
    kept(
        "a raised group",
        made.unwrap() == GroupChanged::Unproved(moved),
    );
    let made = of.join(&others.chiefs, &others.bob, vouch);
    kept("a new member", made == MemberAdded::Unproved(moved));
    let made = of.mint_for(&others.bob, "t-1", &proved);
    kept(
        "a token of another account",
        made == TokenMade::Refused(PasswordWrite::Moved),
    );
}

/// A token for another account gives the code back where that account is gone or off, and uses it up where the token
/// is made.
/// Break: the write commits its refusal.
#[test]
fn a_token_for_another_account_uses_the_code_only_when_it_is_made() {
    let of = Fixture::new();
    let others = of.others();
    let proved = of.proved(of.right(&LoginCode::Totp(code(40))));
    let made = of.mint_for("nobody", "t-1", &proved);
    assert_eq!((made, of.last_step()), (TokenMade::NotThere, 38));
    let switch = |off: bool| {
        let change = Change {
            disabled: Some(off),
            ..Change::default()
        };
        let made = of
            .store
            .change_account(&others.bob, &change, Vouch::Host, &by(), NOW);
        assert!(matches!(made.unwrap(), Changed::Applied { .. }));
    };
    switch(true);
    let made = of.mint_for(&others.bob, "t-1", &proved);
    assert_eq!((made, of.last_step()), (TokenMade::Off, 38));
    switch(false);
    let made = of.mint_for(&others.bob, "t-1", &proved);
    assert_eq!((made, of.last_step()), (TokenMade::Written, 40));
    let again = of.mint_for(&others.bob, "t-2", &proved);
    assert_eq!(again, TokenMade::Refused(PasswordWrite::CodeUsed));
}

/// A write that is done uses the code up, and so does one that finds the account in the group already. A second
/// write with the same proof is refused then, with a word of its own.
/// Break: an answer with no change counts as a refusal.
#[test]
fn each_write_that_is_done_uses_the_code() {
    let done: [(&str, Act); 6] = [
        ("a raised account", |of, others, vouch| {
            let raise = Change {
                role: Some(Role::Admin),
                ..Change::default()
            };
            let made = of
                .store
                .change_account(&others.bob, &raise, vouch, &by(), NOW);
            matches!(made.unwrap(), Changed::Applied { .. })
        }),
        ("a new administrator", |of, _, vouch| {
            of.store
                .create_account("carol", Role::Admin, None, None, vouch, &by(), NOW)
                .unwrap()
                .is_ok()
        }),
        ("a new group", |of, _, vouch| {
            let made = of
                .store
                .create_account_group("lead", Role::Admin, vouch, &by(), NOW);
            matches!(made.unwrap(), GroupMade::Applied(_))
        }),
        ("a raised group", |of, others, vouch| {
            let made = of.store.change_account_group(
                &others.crew,
                None,
                Some(Role::Admin),
                vouch,
                &by(),
                NOW,
            );
            matches!(made.unwrap(), GroupChanged::Applied(_))
        }),
        ("a new member", |of, others, vouch| {
            of.join(&others.chiefs, &others.bob, vouch) == MemberAdded::Applied
        }),
        ("a member that is there", |of, others, vouch| {
            of.join(&others.chiefs, &others.bob, Vouch::Host);
            of.join(&others.chiefs, &others.bob, vouch) == MemberAdded::Already
        }),
    ];
    for (what, act) in done {
        let of = Fixture::new();
        let others = of.others();
        let proved = of.proved(of.right(&LoginCode::Totp(code(40))));
        let vouch = Vouch::Person(&proved, &|| NOW);
        assert!(act(&of, &others, vouch), "{what}");
        assert_eq!(of.last_step(), 40, "{what}");
        assert_eq!(
            of.store
                .set_password(&others.bob, "another", None, vouch, &by(), NOW)
                .unwrap(),
            Replaced::Unproved(Unproved::CodeUsed),
            "{what}"
        );
    }
}

/// A new own password takes a code too, and uses it up.
/// Break: a password with a code is refused as one with none.
#[test]
fn a_new_own_password_uses_the_code() {
    let of = Fixture::new();
    let checked = of.checked(of.right(&LoginCode::Totp(code(40))));
    let stood = || Some(Stood::Checked(&checked, &|| NOW));
    let set = |password: &str| {
        of.store
            .set_password(&of.alice.id, password, stood(), Vouch::Nobody, &by(), NOW)
            .unwrap()
    };
    assert_eq!(set("another"), Replaced::Applied { tokens_ended: 0 });
    assert_eq!(of.last_step(), 40);
    assert_eq!(set("a third"), Replaced::Moved);
}

/// A code of one account opens no other one. No text for a log shows a code, and the one of a proof does not say
/// whether a code is in it.
/// Breaks: the account of the code is not asked. The `Debug` of a proof shows its code.
#[test]
fn a_code_is_of_one_account_and_prints_nothing() {
    let of = Fixture::new();
    let checked = of.right(&recovery(RECOVERY));
    assert_eq!(format!("{checked:?}"), "CodeChecked(..)");
    let credential = AccountCredential::Session(String::from("s-1"));
    let password = PasswordChecked::by_password(credential, &of.alice, &Secret::new(PASSWORD));
    let bare = PersonProved::of(password.unwrap().unwrap()).unwrap();
    let coded = of.proved(checked.clone());
    assert_eq!(
        format!("{bare:?}"),
        format!("{coded:?}"),
        "the text says whether a code is there"
    );
    let other = CodeChecked {
        account: String::from("a-bob"),
        ..checked
    };
    let session = of.session("s-2");
    let stands = LoginStands::new(&of.alice.mark, Some(&other));
    assert!(of.store.start_session(&session, stands, None).is_err());
    let credential = AccountCredential::Session(String::from("s-1"));
    let password = PasswordChecked::by_password(credential, &of.alice, &Secret::new(PASSWORD));
    assert_eq!(password.unwrap().unwrap().with_code(other), None);
}

/// The word that a change of the configuration comes on, by the kind of the code that it uses up. A refusal
/// uses nothing up. Breaks: the factor that is on makes the strongest word, whatever code came; a recovery code
/// counts as one of the phone; the code stays after an administrator lost the role, or goes with the refusal.
#[test]
fn a_code_of_the_phone_alone_gives_the_strongest_word() {
    let of = Fixture::new();
    let word = |proved: &PersonProved, began_as_admin| {
        let word = of.store.spend_for_change(proved, began_as_admin, &|| NOW);
        word.unwrap().map(|word| match word {
            Authority::Account { word, .. } => word,
            other => panic!("{other:?}"),
        })
    };
    let phone = of.proved(of.right(&LoginCode::Totp(code(39))));
    assert_eq!(word(&phone, true), Ok(Word::ProofByPhone));
    assert_eq!(of.last_step(), 39);
    // Another request with the same code.
    assert_eq!(word(&phone, true), Err(Unproved::CodeUsed));

    let recovery = of.proved(of.right(&recovery(RECOVERY)));
    assert_eq!(word(&recovery, true), Ok(Word::Proof));
    assert_eq!(of.store.recovery_codes_left(&of.alice.id).unwrap(), 0);
    assert_eq!(word(&recovery, true), Err(Unproved::CodeUsed));

    // The password alone, checked before the factor came on.
    let alone = crate::auth::in_use::tests::proved_by("s-1", &of.alice);
    assert_eq!(word(&alone, true), Err(Unproved::FactorOn));

    // A seed that waits is no factor, so the password is a whole proof and none by the phone.
    of.factor([7; 16], 0, false);
    assert_eq!(word(&alone, true), Ok(Word::Proof));
}

/// An administrator who lost the role between the check and the use keeps the code. Break: the transaction
/// commits with the refusal.
#[test]
fn a_role_that_went_uses_no_code_for_a_change() {
    let of = Fixture::new();
    let proved = of.proved(of.right(&LoginCode::Totp(code(40))));
    // As a group that takes the role: the mark of the account stays.
    rusqlite::Connection::open(of.dir.path().join(sqlite_base::part::FILE))
        .unwrap()
        .execute_batch("UPDATE accounts SET role = 'operator' WHERE name = 'alice';")
        .unwrap();
    let spend = |began| of.store.spend_for_change(&proved, began, &|| NOW).unwrap();
    assert!(matches!(spend(true), Err(Unproved::Moved)));
    assert_eq!(of.last_step(), 38);
    assert!(spend(false).is_ok());
    assert_eq!(of.last_step(), 40);
}
