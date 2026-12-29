//! The steps from a new seed to a factor that is on, new recovery codes, and the ends of a factor that a person
//! proves.

use std::sync::{Arc, Barrier};

use tadoru_core::Role;
use tadoru_core::totp::LoginCode;

use super::*;
use crate::auth::groups::Behind;
use crate::auth::in_use::tests::{proved_by, proved_with};
use crate::auth::second_factor::Factor;
use crate::auth::zero_tests::{held_reader, places};
use crate::auth::{
    Account, AccountCredential, Change, CodeChecked, CodeVerdict, FactorTaken, LogCut, LoginStands,
    PasswordChecked, ProvedBy, Replaced, SetUp, Stood, Token, TokenKind, Vouch,
};

/// In the middle of step 40.
const NOW: UnixSeconds = UnixSeconds::new(40 * 30 + 15);
const PASSWORD: &str = "a long passphrase";

fn after(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(NOW.value() + seconds)
}

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

/// Root, alice and bob with the sessions `s-NAME` and `other-NAME` and the token `t-NAME`. Root and alice are
/// administrators.
struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<AuthStore>,
    key: Arc<SealKey>,
    root: Account,
    alice: Account,
    bob: Account,
}

fn verifier() -> &'static str {
    static MADE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| tadoru_core::hash_password(&Secret::new(PASSWORD)).unwrap());
    &MADE
}

fn session(id: &str, account: &Account) -> Session {
    Session {
        id: id.to_owned(),
        verifier: format!("v-{id}"),
        account: account.id.clone(),
        csrf: format!("c-{id}"),
        created_at: NOW,
        expires_at: after(5_000),
    }
}

fn token(id: &str, account: &Account) -> Token {
    Token {
        id: id.to_owned(),
        verifier: format!("v-{id}"),
        kind: TokenKind::Api,
        account: Some(account.id.clone()),
        label: None,
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    }
}

/// All that a write can change, for a test that it changed nothing.
type Rows = Vec<String>;

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::command_store(dir.path()).unwrap();
        let made = |name: &str, role| {
            let account = store
                .create_account(name, role, None, Some(verifier()), Vouch::Host, &by(), NOW)
                .unwrap()
                .unwrap();
            for id in ["s", "other"] {
                let session = session(&format!("{id}-{name}"), &account);
                let started = store.start_session(&session, &account.mark, None);
                assert!(started.unwrap().is_done());
            }
            let token = token(&format!("t-{name}"), &account);
            store.put_token(&token, &by(), NOW).unwrap();
            account
        };
        let (root, alice, bob) = (
            made("root", Role::Admin),
            made("alice", Role::Admin),
            made("bob", Role::Viewer),
        );
        Self {
            dir,
            store: Arc::new(store),
            key: Arc::new(SealKey::generate().unwrap()),
            root,
            alice,
            bob,
        }
    }

    /// The account as it is now, with its mark.
    fn now(&self, account: &Account) -> Account {
        self.store.account(&account.id).unwrap().unwrap()
    }

    fn proof(&self, account: &Account) -> PersonProved {
        proved_by(&format!("s-{}", account.name), &self.now(account))
    }

    fn seed(&self, account: &Account) -> (TotpSeed, NewFactor) {
        SealingKey::of_durable(Arc::clone(&self.key))
            .new_factor(&account.id)
            .unwrap()
    }

    fn begin_at(&self, account: &Account, now: UnixSeconds) -> (TotpSeed, FactorId) {
        let (seed, new) = self.seed(account);
        let id = *new.id();
        let begun = self
            .store
            .begin_factor(new, &self.proof(account), || now)
            .unwrap();
        let until = UnixSeconds::new(now.value() + 600);
        assert_eq!(begun, FactorBegun::Waits { until });
        (seed, id)
    }

    fn begin(&self, account: &Account) -> (TotpSeed, FactorId) {
        self.begin_at(account, NOW)
    }

    fn waits(&self, account: &Account, id: &FactorId, now: UnixSeconds) -> SeedWaiting {
        self.store.waiting_seed(&account.id, id, now).unwrap()
    }

    /// The right first code of `seed`, checked.
    fn checked(&self, account: &Account, (seed, id): &(TotpSeed, FactorId)) -> SeedChecked {
        let SeedWaiting::Waits(waiting) = self.waits(account, id, NOW) else {
            panic!("no seed waits");
        };
        let code = seed.code_at(TotpStep::new(40));
        waiting.check(&code, Some(&self.key), NOW).unwrap().unwrap()
    }

    /// Confirm with the session `s-NAME`, whose cookie gets the secret `new`.
    fn confirm_at(
        &self,
        account: &Account,
        checked: &SeedChecked,
        codes: &RecoveryCodes,
        now: UnixSeconds,
    ) -> FactorConfirmed {
        let account = self.now(account);
        let session = self
            .store
            .session(&format!("s-{}", account.name))
            .unwrap()
            .unwrap();
        let confirming = Confirming {
            session: &session,
            mark: &account.mark,
            verifier: another(&session.verifier, "v-new", "v-newer"),
            csrf: another(&session.csrf, "c-new", "c-newer"),
            codes: twin(codes),
        };
        self.store
            .confirm_factor(checked, confirming, &by(), || now)
            .unwrap()
    }

    fn turn_on(&self, account: &Account) -> (TotpSeed, RecoveryCodes) {
        let begun = self.begin(account);
        let checked = self.checked(account, &begun);
        let codes = RecoveryCodes::generate().unwrap();
        let confirmed = self.confirm_at(account, &checked, &codes, NOW);
        assert!(
            matches!(confirmed, FactorConfirmed::On { .. }),
            "{confirmed:?}"
        );
        (begun.0, codes)
    }

    fn verdict(&self, account: &Account, code: &LoginCode, now: UnixSeconds) -> CodeVerdict {
        self.store
            .check_code(&account.id, code, Some(&self.key), now)
            .unwrap()
            .expect("a factor that is on")
    }

    fn right(&self, account: &Account, code: &LoginCode) -> CodeChecked {
        match self.verdict(account, code, NOW) {
            CodeVerdict::Right(checked) => checked,
            other => panic!("{other:?}"),
        }
    }

    /// The proof of `account` with the code of the phone in the step after the one of now.
    fn with_phone(&self, account: &Account, seed: &TotpSeed) -> PersonProved {
        let code = self.right(account, &phone(seed, 41));
        proved_with(&format!("s-{}", account.name), &self.now(account), code)
    }

    fn with_recovery(&self, account: &Account, codes: &RecoveryCodes, at: usize) -> PersonProved {
        let code = self.right(account, &recovery(codes, at));
        proved_with(&format!("s-{}", account.name), &self.now(account), code)
    }

    fn sql(&self, sql: &str) {
        rusqlite::Connection::open(self.store.path())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn rows(&self) -> Rows {
        let reader = rusqlite::Connection::open(self.store.path()).unwrap();
        let mut found = Vec::new();
        for table in [
            "accounts",
            "sessions",
            "tokens",
            "second_factors",
            "recovery_codes",
            "account_changes",
            "session_acts",
        ] {
            let mut read = reader
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2"))
                .unwrap();
            let columns = read.column_count();
            let mut rows = read.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                let values: Vec<rusqlite::types::Value> =
                    (0..columns).map(|at| row.get(at).unwrap()).collect();
                found.push(format!("{table} {values:?}"));
            }
        }
        found
    }

    fn count(&self, sql: &str) -> i64 {
        rusqlite::Connection::open(self.store.path())
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// The words of the history of `account`, oldest first, from the first one of a second factor on.
    fn history(&self, account: &Account) -> Vec<String> {
        let mut rows = self.store.account_changes(100).unwrap();
        rows.reverse();
        rows.into_iter()
            .filter(|row| row.account == account.id)
            .filter_map(|row| row.action)
            .map(|action| action.label().to_owned())
            .filter(|word| !["create", "token"].contains(&word.as_str()))
            .collect()
    }

    fn there(&self, id: &str) -> bool {
        self.store.session(id).unwrap().is_some()
    }
}

fn phone(seed: &TotpSeed, step: u64) -> LoginCode {
    LoginCode::Totp(seed.code_at(TotpStep::new(step)))
}

fn recovery(codes: &RecoveryCodes, at: usize) -> LoginCode {
    let text = codes.texts().nth(at).unwrap();
    LoginCode::parse(text.expose()).unwrap()
}

/// The first of the two that is not `old`, because a confirmation takes no secret that the session has.
fn another(old: &str, first: &'static str, second: &'static str) -> &'static str {
    if old == first { second } else { first }
}

/// The same codes once more. Outside of these tests nobody can copy them.
fn twin(codes: &RecoveryCodes) -> RecoveryCodes {
    RecoveryCodes(codes.0.clone())
}

/// The text of an identifier reads back to it, and no other text does.
/// Break: take upper case, or read the first 32 characters of a longer text.
#[test]
fn the_text_of_an_identifier_reads_back() {
    let id = FactorId::new(std::array::from_fn(|at| u8::try_from(at * 17).unwrap()));
    assert_eq!(id.text(), "00112233445566778899aabbccddeeff");
    assert_eq!(FactorId::parse(&id.text()), Some(id));
    for wrong in [
        "",
        "00112233445566778899aabbccddeef",
        "00112233445566778899aabbccddeeff0",
        "00112233445566778899aabbccddeeff00",
        "00112233445566778899AABBCCDDEEFF",
        "0011223344556677 899aabbccddeeff",
        "é0112233445566778899aabbccddeef",
    ] {
        assert_eq!(FactorId::parse(wrong), None, "{wrong}");
    }
}

/// A seed that waits changes nothing for a login, and nothing in the history. A second one takes its place.
/// Break: a new mark, a row of the history, or a seed that is on at once.
#[test]
fn a_seed_that_waits_asks_nobody_for_a_code() {
    let of = Fixture::new();
    let (_, first) = of.begin(&of.alice);
    let (_, second) = of.begin(&of.alice);
    assert_ne!(first, second);
    assert!(matches!(
        of.waits(&of.alice, &second, NOW),
        SeedWaiting::Waits(_)
    ));
    assert!(matches!(
        of.waits(&of.alice, &first, NOW),
        SeedWaiting::Replaced
    ));
    assert!(matches!(
        of.waits(&of.bob, &second, NOW),
        SeedWaiting::Replaced
    ));
    assert_eq!(of.now(&of.alice), of.alice);
    assert!(!of.store.factor_is_on(&of.alice.id).unwrap());
    assert_eq!(of.history(&of.alice), Vec::<String>::new());
    let login = of
        .store
        .start_session(&session("s-2", &of.alice), &of.alice.mark, None);
    assert!(login.unwrap().is_done());
    assert_eq!(of.count("SELECT count(*) FROM second_factors"), 1);
}

/// No new seed for a factor that is on, for another account, or with a proof that does not hold any more. Nothing
/// changes, and the code of the proof is not used up.
/// Break: a new seed takes the place of any row, or the write asks nothing of the proof.
#[test]
fn a_new_seed_needs_a_proof_and_replaces_no_factor() {
    let of = Fixture::new();
    let (seed, _) = of.turn_on(&of.alice);
    let before = of.rows();
    for proved in [of.proof(&of.alice), of.with_phone(&of.alice, &seed)] {
        let begun = of
            .store
            .begin_factor(of.seed(&of.alice).1, &proved, || NOW)
            .unwrap();
        assert_eq!(begun, FactorBegun::Refused(PasswordWrite::FactorOn));
        assert_eq!(of.rows(), before);
    }

    let of_bob = || of.seed(&of.bob).1;
    of.store
        .begin_factor(of_bob(), &of.proof(&of.root), || NOW)
        .unwrap_err();
    let late = of
        .store
        .begin_factor(of_bob(), &of.proof(&of.bob), || after(5_000));
    assert_eq!(late.unwrap(), FactorBegun::Refused(PasswordWrite::Moved));
    let proved = of.proof(&of.bob);
    of.store.forget_session("s-bob", None, NOW).unwrap();
    let before = of.rows();
    let begun = of.store.begin_factor(of_bob(), &proved, || NOW).unwrap();
    assert_eq!(begun, FactorBegun::Refused(PasswordWrite::Moved));
    assert_eq!(of.rows(), before);
}

/// The right code turns the factor on. The account gets a new mark and ten codes, its other sessions end, and its
/// session stays with its id and its end, a new verifier and a new forgery token. The tokens stay, and nobody else
/// loses anything. The code is used up. The history says it in one row, before the end of the session.
/// Breaks, each alone: no new mark, every session ends or none does, the old verifier stays, the end of the session
/// moves, the step of the code is not kept, old codes stay.
#[test]
fn the_first_code_turns_the_factor_on() {
    let of = Fixture::new();
    of.sql(&format!(
        "INSERT INTO recovery_codes (account, verifier) VALUES ('{}', '{}')",
        of.alice.id,
        "c0de".repeat(16)
    ));
    let (root, bob) = (of.now(&of.root), of.now(&of.bob));
    let begun = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &begun);
    let codes = RecoveryCodes::generate().unwrap();
    let confirmed = of.confirm_at(&of.alice, &checked, &codes, after(7));
    assert_eq!(confirmed, FactorConfirmed::On { sessions: 1 });

    let now = of.now(&of.alice);
    assert_ne!(now.mark, of.alice.mark);
    assert_eq!(now.updated_at, after(7));
    let factor = of.store.second_factor(&of.alice.id).unwrap().unwrap();
    assert_eq!(
        (factor.id, factor.confirmed_at, factor.last_step.value()),
        (begun.1, Some(after(7)), 40)
    );
    let old = session("s-alice", &of.alice);
    let kept = Session {
        verifier: String::from("v-new"),
        csrf: String::from("c-new"),
        ..old
    };
    assert_eq!(of.store.session("s-alice").unwrap(), Some(kept));
    assert!(!of.there("other-alice"));
    assert!(
        of.store
            .token_in_use("t-alice", NOW, |_| true)
            .unwrap()
            .is_some()
    );
    assert_eq!((of.now(&of.root), of.now(&of.bob)), (root, bob));
    for id in ["s-root", "other-root", "s-bob", "other-bob"] {
        assert!(of.there(id), "{id}");
    }
    assert_eq!(of.history(&of.alice), ["totp-on"]);
    let acts = of.store.session_acts(1).unwrap();
    assert_eq!(
        (acts[0].action.as_str(), acts[0].detail.as_deref()),
        ("end-session", Some("other-alice"))
    );

    assert_eq!(of.count("SELECT count(*) FROM recovery_codes"), 10);
    assert_eq!(codes.texts().len(), 10);
    for at in 0..10 {
        let verdict = of.verdict(&of.alice, &recovery(&codes, at), NOW);
        assert!(matches!(verdict, CodeVerdict::Right(_)), "{at}");
    }
    // The code of the confirmation and the one before it are used up, and the next one is good.
    for (step, is_right) in [(39, false), (40, false), (41, true)] {
        let verdict = of.verdict(&of.alice, &phone(&begun.0, step), NOW);
        assert_eq!(matches!(verdict, CodeVerdict::Right(_)), is_right, "{step}");
    }
    assert!(matches!(
        of.waits(&of.alice, &begun.1, NOW),
        SeedWaiting::FactorOn
    ));
}

/// Two seeds and one confirmation: the code of the first seed was right, and the second one waits at the write.
/// Nothing is on, and the session keeps its cookie.
/// Break: the write does not name the seed.
#[test]
fn a_second_seed_stops_the_confirmation_of_the_first() {
    let of = Fixture::new();
    let first = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &first);
    let second = of.begin(&of.alice);
    let before = of.rows();
    let codes = RecoveryCodes::generate().unwrap();
    let confirmed = of.confirm_at(&of.alice, &checked, &codes, NOW);
    assert_eq!(confirmed, FactorConfirmed::Replaced);
    assert_eq!(of.rows(), before);
    let checked = of.checked(&of.alice, &second);
    let confirmed = of.confirm_at(&of.alice, &checked, &codes, NOW);
    assert!(matches!(confirmed, FactorConfirmed::On { .. }));
}

/// A seed waits for 600 seconds and not for 601, and one from the future does not wait. The check before the code
/// and the write agree.
/// Break: one second less, no lower bound, a write that does not ask for the age, or a new seed with the time of the
/// old one.
#[test]
fn a_seed_waits_for_ten_minutes() {
    for (age, waits) in [(0, true), (600, true), (601, false), (-1, false)] {
        let of = Fixture::new();
        let begun = of.begin(&of.alice);
        let checked = of.checked(&of.alice, &begun);
        let found = of.waits(&of.alice, &begun.1, after(age));
        assert_eq!(
            matches!(found, SeedWaiting::Waits(_)),
            waits,
            "{age}: {found:?}"
        );
        let before = of.rows();
        let codes = RecoveryCodes::generate().unwrap();
        let confirmed = of.confirm_at(&of.alice, &checked, &codes, after(age));
        assert_eq!(
            matches!(confirmed, FactorConfirmed::On { .. }),
            waits,
            "{age}"
        );
        if !waits {
            assert_eq!(confirmed, FactorConfirmed::Replaced, "{age}");
            assert_eq!(of.rows(), before, "{age}");
        }
    }
    // A new seed waits from its own start, also where an older one stood in its place.
    let of = Fixture::new();
    of.begin(&of.alice);
    let (_, id) = of.begin_at(&of.alice, after(700));
    let found = of.waits(&of.alice, &id, after(1_300));
    assert!(matches!(found, SeedWaiting::Waits(_)), "{found:?}");
}

/// A wrong code is none, and a seed that does not open judges no code.
#[test]
fn a_wrong_first_code_and_a_lost_key_confirm_nothing() {
    let of = Fixture::new();
    let (seed, id) = of.begin(&of.alice);
    let SeedWaiting::Waits(waiting) = of.waits(&of.alice, &id, NOW) else {
        panic!("no seed waits");
    };
    for (step, is_right) in [(38, false), (39, true), (40, true), (41, true), (42, false)] {
        let code = seed.code_at(TotpStep::new(step));
        let found = waiting.check(&code, Some(&of.key), NOW).unwrap();
        assert_eq!(found.is_some(), is_right, "{step}");
    }
    let code = seed.code_at(TotpStep::new(40));
    assert_eq!(waiting.check(&code, None, NOW).unwrap_err(), NoSeed::NoKey);
    let other = SealKey::generate().unwrap();
    let closed = waiting.check(&code, Some(&other), NOW).unwrap_err();
    assert!(matches!(closed, NoSeed::Seal(_)), "{closed:?}");
    let checked = waiting.check(&code, Some(&of.key), NOW).unwrap();
    assert_eq!(format!("{checked:?}"), "Some(SeedChecked(..))");
}

/// The confirmation asks again for its session, its verifier, its end, the mark, and whether the account is on.
/// Breaks, each alone: one of these conditions out of the write.
#[test]
fn a_confirmation_asks_again_for_all_that_it_stood_on() {
    type Moves = fn(&Fixture);
    let moves: [(&str, Moves, UnixSeconds); 5] = [
        (
            "the session ended",
            |of| {
                assert!(of.store.forget_session("s-alice", None, NOW).unwrap());
            },
            NOW,
        ),
        (
            "the session has another secret",
            |of| {
                of.sql("UPDATE sessions SET verifier = 'v-else' WHERE id = 's-alice'");
            },
            NOW,
        ),
        (
            "the session ran out",
            |of| {
                of.sql("UPDATE sessions SET expires_at = expires_at - 4990 WHERE id = 's-alice'");
            },
            after(10),
        ),
        (
            "the account has another mark",
            |of| {
                of.sql("UPDATE accounts SET mark = randomblob(16) WHERE name = 'alice'");
            },
            NOW,
        ),
        (
            "the account is off",
            |of| {
                of.sql("UPDATE accounts SET disabled_at = 1 WHERE name = 'alice'");
            },
            NOW,
        ),
    ];
    for (what, moved, now) in moves {
        let of = Fixture::new();
        let begun = of.begin(&of.alice);
        let checked = of.checked(&of.alice, &begun);
        let (old, codes) = (
            session("s-alice", &of.alice),
            RecoveryCodes::generate().unwrap(),
        );
        moved(&of);
        let before = of.rows();
        let confirming = Confirming {
            session: &old,
            mark: &of.alice.mark,
            verifier: "v-new",
            csrf: "c-new",
            codes: twin(&codes),
        };
        let confirmed = of.store.confirm_factor(&checked, confirming, &by(), || now);
        assert_eq!(confirmed.unwrap(), FactorConfirmed::Moved, "{what}");
        assert_eq!(of.rows(), before, "{what}");
        let other = session("s-bob", &of.bob);
        let of_another = Confirming {
            session: &other,
            mark: &of.bob.mark,
            verifier: "v-new",
            csrf: "c-new",
            codes,
        };
        of.store
            .confirm_factor(&checked, of_another, &by(), || now)
            .unwrap_err();
        assert_eq!(of.rows(), before, "{what}");
    }
}

/// The session gets another secret and another forgery token, so a caller that sends one of the old ones confirms
/// nothing. The seed still waits after that.
/// Breaks, each alone: the write takes an equal verifier, or an equal forgery token.
#[test]
fn a_confirmation_takes_no_old_secret_of_the_session() {
    let of = Fixture::new();
    let begun = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &begun);
    let old = session("s-alice", &of.alice);
    let before = of.rows();
    let confirm = |verifier: &str, csrf: &str| {
        let confirming = Confirming {
            session: &old,
            mark: &of.alice.mark,
            verifier,
            csrf,
            codes: RecoveryCodes::generate().unwrap(),
        };
        of.store.confirm_factor(&checked, confirming, &by(), || NOW)
    };
    for (verifier, csrf) in [
        (old.verifier.as_str(), "c-new"),
        ("v-new", old.csrf.as_str()),
    ] {
        let refused = confirm(verifier, csrf).unwrap_err().to_string();
        assert!(
            refused.contains("a new verifier and a new forgery token"),
            "{refused}"
        );
        assert!(!refused.contains("s-alice"), "{refused}");
        assert_eq!(of.rows(), before, "{verifier} {csrf}");
    }
    let confirmed = confirm("v-new", "c-new").unwrap();
    assert_eq!(confirmed, FactorConfirmed::On { sessions: 1 });
}

/// What the password alone allowed before the confirmation writes nothing after it: a login, a new token, a new
/// own password and a new seed. The factor refuses each of them. The new mark refuses them too, also where the row
/// of the factor is gone.
/// Breaks, each alone: no new mark, or a write that does not ask for the factor.
#[test]
fn what_the_password_allowed_before_writes_nothing_after() {
    let of = Fixture::new();
    let proved = of.proof(&of.alice);
    let credential = AccountCredential::Session(String::from("s-alice"));
    let checked = PasswordChecked::by_password(credential, &of.alice, &Secret::new(PASSWORD));
    let checked = checked.unwrap().expect("the right password");
    of.turn_on(&of.alice);
    for (wanted, replaced) in [
        (PasswordWrite::FactorOn, Replaced::FactorOn),
        (PasswordWrite::Moved, Replaced::Moved),
    ] {
        if wanted == PasswordWrite::Moved {
            of.sql("DELETE FROM second_factors; DELETE FROM recovery_codes");
        }
        let before = of.rows();
        let login = of
            .store
            .start_session(&session("s-2", &of.alice), &of.alice.mark, None);
        assert_eq!(login.unwrap(), wanted);
        let minted = of
            .store
            .put_api_token(&token("t-2", &of.alice), &proved, &by(), || NOW);
        assert_eq!(minted.unwrap(), wanted);
        let stood = Stood::Checked(&checked, &|| NOW);
        let set = of.store.set_password(
            &of.alice.id,
            "another",
            Some(stood),
            Vouch::Host,
            &by(),
            NOW,
        );
        assert_eq!(set.unwrap(), replaced);
        let begun = of.store.begin_factor(of.seed(&of.alice).1, &proved, || NOW);
        assert_eq!(begun.unwrap(), FactorBegun::Refused(wanted));
        assert_eq!(of.rows(), before);
    }
}

/// Of two confirmations with one code at the same moment, one turns the factor on. The other changes nothing, so
/// its codes are not in the store.
/// Break: a write that asks neither for the verifier of the session nor for a seed that waits.
#[test]
fn one_of_two_confirmations_wins() {
    let of = Fixture::new();
    let begun = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &begun);
    let old = session("s-alice", &of.alice);
    let (both, at_once) = (
        [(); 2].map(|()| RecoveryCodes::generate().unwrap()),
        Barrier::new(2),
    );
    let answers = std::thread::scope(|scope| {
        let threads = both.each_ref().map(|codes| {
            let (of, checked, old, at_once) = (&of, &checked, &old, &at_once);
            scope.spawn(move || {
                let confirming = Confirming {
                    session: old,
                    mark: &of.alice.mark,
                    verifier: "v-new",
                    csrf: "c-new",
                    codes: twin(codes),
                };
                at_once.wait();
                of.store
                    .confirm_factor(checked, confirming, &by(), || NOW)
                    .unwrap()
            })
        });
        threads.map(|thread| thread.join().unwrap())
    });
    let on = FactorConfirmed::On { sessions: 1 };
    let winner = answers.iter().position(|answer| *answer == on).unwrap();
    assert_eq!(answers[1 - winner], FactorConfirmed::Moved);
    for (at, codes) in both.iter().enumerate() {
        let verdict = of.verdict(&of.alice, &recovery(codes, 0), NOW);
        assert_eq!(
            matches!(verdict, CodeVerdict::Right(_)),
            at == winner,
            "{at}"
        );
    }
    assert_eq!(of.count("SELECT count(*) FROM recovery_codes"), 10);
    assert_eq!(of.history(&of.alice), ["totp-on"]);
}

/// Another session of the account confirms a seed after it is on: the factor is on, and that session gets nothing.
#[test]
fn a_confirmed_seed_is_not_confirmed_again() {
    let of = Fixture::new();
    let begun = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &begun);
    let codes = RecoveryCodes::generate().unwrap();
    assert!(matches!(
        of.confirm_at(&of.alice, &checked, &codes, NOW),
        FactorConfirmed::On { .. }
    ));
    let before = of.rows();
    let more = RecoveryCodes::generate().unwrap();
    let again = of.confirm_at(&of.alice, &checked, &more, NOW);
    assert_eq!(again, FactorConfirmed::FactorOn);
    assert_eq!(of.rows(), before);
}

/// A write that fails in the middle leaves all as it was: the seed waits, and the session has its old secret.
/// Break: a write for each step.
#[test]
fn a_step_that_fails_in_the_middle_changes_nothing() {
    let of = Fixture::new();
    let last = "CREATE TRIGGER no_more BEFORE INSERT ON recovery_codes
        WHEN (SELECT count(*) FROM recovery_codes) = 9
        BEGIN SELECT RAISE(ABORT, 'no more'); END";
    let begun = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &begun);
    let codes = RecoveryCodes::generate().unwrap();
    of.sql(last);
    let before = of.rows();
    let old = session("s-alice", &of.alice);
    let confirming = Confirming {
        session: &old,
        mark: &of.alice.mark,
        verifier: "v-new",
        csrf: "c-new",
        codes: twin(&codes),
    };
    of.store
        .confirm_factor(&checked, confirming, &by(), || NOW)
        .unwrap_err();
    assert_eq!(of.rows(), before);

    of.sql("DROP TRIGGER no_more");
    let (seed, _) = of.turn_on(&of.alice);
    of.sql(last);
    let (proved, before) = (of.with_phone(&of.alice, &seed), of.rows());
    of.store
        .renew_recovery_codes(codes, &proved, &by(), || NOW)
        .unwrap_err();
    assert_eq!(of.rows(), before);
}

/// New codes take the place of all old ones, used or not, and use the code of the phone up. No session ends, and
/// the mark stays.
/// Break: the old codes stay, or the proof is not spent.
#[test]
fn new_recovery_codes_replace_the_old_ones() {
    let of = Fixture::new();
    let (seed, old) = of.turn_on(&of.alice);
    let mark = of.now(&of.alice).mark;
    let login = of.right(&of.alice, &recovery(&old, 3));
    let started = of.store.start_session(
        &session("s-2", &of.alice),
        LoginStands::new(&mark, Some(&login)),
        None,
    );
    assert!(started.unwrap().is_done());
    let proved = of.with_phone(&of.alice, &seed);
    let new = RecoveryCodes::generate().unwrap();
    let renewed = of
        .store
        .renew_recovery_codes(twin(&new), &proved, &by(), || NOW);
    assert_eq!(renewed.unwrap(), CodesRenewed::Done);
    for at in 0..10 {
        let verdicts = [&old, &new].map(|codes| of.verdict(&of.alice, &recovery(codes, at), NOW));
        assert_eq!(verdicts[0], CodeVerdict::Wrong, "{at}");
        assert!(matches!(verdicts[1], CodeVerdict::Right(_)), "{at}");
    }
    assert_eq!(of.store.recovery_codes_left(&of.alice.id).unwrap(), 10);
    assert_eq!(of.count("SELECT count(*) FROM recovery_codes"), 10);
    assert_eq!(of.now(&of.alice).mark, mark);
    assert!(of.there("s-alice") && of.there("s-2"));
    assert_eq!(of.history(&of.alice), ["totp-on", "recovery-codes"]);

    let before = of.rows();
    let again = of
        .store
        .renew_recovery_codes(twin(&old), &proved, &by(), || NOW);
    assert_eq!(
        again.unwrap(),
        CodesRenewed::Refused(PasswordWrite::CodeUsed)
    );
    assert_eq!(of.rows(), before);
}

/// New codes need the password and a code of the phone. A recovery code gives none and stays good, the password
/// alone gives none, and an account with no factor gets none.
/// Break: a recovery code is a proof here, or an account with no factor gets codes.
#[test]
fn new_recovery_codes_need_a_code_of_the_phone() {
    let of = Fixture::new();
    let (_, old) = of.turn_on(&of.alice);
    let new = RecoveryCodes::generate().unwrap();
    let before = of.rows();
    let proved = of.with_recovery(&of.alice, &old, 0);
    of.store
        .renew_recovery_codes(twin(&new), &proved, &by(), || NOW)
        .unwrap_err();
    let alone = of.proof(&of.alice);
    let refused = of
        .store
        .renew_recovery_codes(twin(&new), &alone, &by(), || NOW);
    assert_eq!(
        refused.unwrap(),
        CodesRenewed::Refused(PasswordWrite::FactorOn)
    );
    let of_bob = of.proof(&of.bob);
    let off = of
        .store
        .renew_recovery_codes(twin(&new), &of_bob, &by(), || NOW);
    assert_eq!(off.unwrap(), CodesRenewed::FactorOff);
    assert_eq!(of.rows(), before);

    // The recovery code still takes the factor away.
    let taken = of.store.take_factor(&of.alice.id, &proved, &by(), || NOW);
    assert_eq!(taken.unwrap(), FactorTaken::Off { sessions: 0 });
}

/// The own removal needs a code, keeps the session of the proof and ends the others. The one of an administrator
/// needs the code of the administrator and ends all. The tokens stay. The history has one row.
/// Breaks, each alone: end every session or none, keep the mark, take the code of the other account.
#[test]
fn a_person_and_an_administrator_take_a_factor_away() {
    for own in [true, false] {
        let of = Fixture::new();
        let (seed, _) = of.turn_on(&of.alice);
        let login = of.right(&of.alice, &phone(&seed, 41));
        let mark = of.now(&of.alice).mark;
        let stands = LoginStands::new(&mark, Some(&login));
        let started = of
            .store
            .start_session(&session("s-2", &of.alice), stands, None);
        assert!(started.unwrap().is_done());
        let proved = match own {
            true => {
                let verdict = of.verdict(&of.alice, &phone(&seed, 42), after(30));
                let CodeVerdict::Right(code) = verdict else {
                    panic!("{verdict:?}");
                };
                proved_with("s-alice", &of.now(&of.alice), code)
            }
            false => {
                let (seed, _) = of.turn_on(&of.root);
                of.with_phone(&of.root, &seed)
            }
        };
        let taken = of
            .store
            .take_factor(&of.alice.id, &proved, &by(), || NOW)
            .unwrap();
        let sessions = if own { 1 } else { 2 };
        assert_eq!(taken, FactorTaken::Off { sessions }, "{own}");
        assert_eq!(
            (of.there("s-alice"), of.there("s-2")),
            (own, false),
            "{own}"
        );
        assert!(of.store.second_factor(&of.alice.id).unwrap().is_none());
        assert_eq!(of.store.recovery_codes_left(&of.alice.id).unwrap(), 0);
        assert_ne!(of.now(&of.alice).mark, mark, "{own}");
        assert!(
            of.store
                .token_in_use("t-alice", NOW, |_| true)
                .unwrap()
                .is_some()
        );
        assert_eq!(of.history(&of.alice), ["totp-on", "totp-off"]);
        assert_eq!(of.store.factor_is_on(&of.root.id).unwrap(), !own);
        assert!(of.there("s-root") && of.there("s-bob"), "{own}");
    }
}

/// A removal that is refused changes nothing and uses no code up: a person with no right, one who lost it, the
/// password alone, an account that is not there, and one whose factor is not on.
/// Break: the write does not ask for the right, or a refusal commits.
#[test]
fn a_refused_removal_leaves_the_proof() {
    let of = Fixture::new();
    let (of_bob, _) = of.turn_on(&of.bob);
    let (of_alice, _) = of.turn_on(&of.alice);
    let waits = of.begin(&of.root);
    let take = |id: &str, proved: &PersonProved| {
        let before = of.rows();
        let taken = of.store.take_factor(id, proved, &by(), || NOW).unwrap();
        assert_eq!(of.rows(), before, "{taken:?}");
        taken
    };
    let (bob, alice) = (
        of.with_phone(&of.bob, &of_bob),
        of.with_phone(&of.alice, &of_alice),
    );
    let moved = FactorTaken::Refused(PasswordWrite::Moved);
    // A viewer gets one answer for an account that is there and for one that is not.
    assert_eq!(take(&of.alice.id, &bob), moved);
    assert_eq!(take("nobody", &bob), moved);
    assert_eq!(
        take(&of.bob.id, &of.proof(&of.bob)),
        FactorTaken::Refused(PasswordWrite::FactorOn)
    );
    assert_eq!(take("nobody", &alice), FactorTaken::Missing);
    // Root has a seed that waits, which is no factor.
    assert_eq!(take(&of.root.id, &alice), FactorTaken::WasOff);
    assert!(matches!(
        of.waits(&of.root, &waits.1, NOW),
        SeedWaiting::Waits(_)
    ));
    assert_eq!(take(&of.root.id, &of.proof(&of.root)), FactorTaken::WasOff);

    let change = Change {
        role: Some(Role::Viewer),
        ..Change::default()
    };
    of.store
        .change_account(&of.alice.id, &change, Vouch::Host, &by(), NOW)
        .unwrap();
    assert_eq!(take(&of.bob.id, &alice), moved);
}

/// The setup token that mends an administrator takes the second factor and the codes away, so the new password
/// opens the account. The history has a row only where a factor was on.
/// Break: the mend leaves the two tables.
#[test]
fn the_setup_token_takes_the_factor_of_an_administrator_away() {
    for was_on in [true, false] {
        let of = Fixture::new();
        match was_on {
            true => drop(of.turn_on(&of.alice)),
            false => drop(of.begin(&of.alice)),
        }
        // Both administrators have a password that no build reads.
        of.sql("UPDATE accounts SET verifier = 'damaged' WHERE role = 'admin'");
        let setup = Token {
            kind: TokenKind::Setup,
            account: None,
            expires_at: Some(after(100)),
            ..token("setup", &of.alice)
        };
        of.store.put_setup_token(&setup).unwrap();
        let mended = of
            .store
            .redeem_setup_token("setup", "alice", verifier(), None, || NOW)
            .unwrap();
        assert!(matches!(mended, Ok(SetUp::Mended(_))), "{was_on}");
        assert_eq!(of.count("SELECT count(*) FROM second_factors"), 0);
        assert_eq!(of.count("SELECT count(*) FROM recovery_codes"), 0);
        let login =
            of.store
                .start_session(&session("s-2", &of.alice), &of.now(&of.alice).mark, None);
        assert!(login.unwrap().is_done(), "{was_on}");
        let history = of.history(&of.alice);
        assert_eq!(
            history.contains(&String::from("totp-off")),
            was_on,
            "{history:?}"
        );
    }
}

/// The hashes of the old codes and the old secrets of the session are in no page of the state file and of its log
/// after new codes. If a reader holds the log, a later cut takes them. No code and no seed is there in the clear.
/// Break: no cut after the write.
#[test]
fn old_codes_and_secrets_leave_the_file_and_its_log() {
    let of = Fixture::new();
    let old = format!("old-secret-{}", "x".repeat(64));
    of.sql(&format!(
        "UPDATE sessions SET verifier = '{old}', csrf = '{old}' WHERE id = 's-alice'"
    ));
    assert_eq!(of.store.cut_log(), LogCut::Cut);
    let holds = |wanted: &[u8]| {
        places(of.dir.path())
            .iter()
            .any(|(_, octets)| octets.windows(wanted.len()).any(|window| window == wanted))
    };
    assert!(holds(old.as_bytes()));
    let (seed, first) = of.turn_on(&of.alice);
    assert!(!holds(old.as_bytes()));
    let hashes = |codes: &RecoveryCodes| codes.0.each_ref().map(recovery_verifier);
    assert!(hashes(&first).iter().all(|hash| holds(hash.as_bytes())));

    let reader = held_reader(of.dir.path());
    let second = RecoveryCodes::generate().unwrap();
    let proved = of.with_phone(&of.alice, &seed);
    let renewed = of
        .store
        .renew_recovery_codes(twin(&second), &proved, &by(), || NOW);
    assert_eq!(renewed.unwrap(), CodesRenewed::Done);
    assert!(of.store.log_cut_pending().is_some());
    drop(reader);
    assert_eq!(of.store.cut_log(), LogCut::Cut);
    assert!(!hashes(&first).iter().any(|hash| holds(hash.as_bytes())));
    assert!(hashes(&second).iter().all(|hash| holds(hash.as_bytes())));

    let third = RecoveryCodes::generate().unwrap();
    let code = of.verdict(&of.alice, &phone(&seed, 42), after(30));
    let CodeVerdict::Right(code) = code else {
        panic!("{code:?}");
    };
    let proved = proved_with("s-alice", &of.now(&of.alice), code);
    let renewed = of
        .store
        .renew_recovery_codes(twin(&third), &proved, &by(), || NOW);
    assert_eq!(renewed.unwrap(), CodesRenewed::Done);
    assert!(!hashes(&second).iter().any(|hash| holds(hash.as_bytes())));

    assert!(!holds(seed.expose()));
    assert!(!holds(seed.base32().expose().as_bytes()));
    for codes in [&first, &second, &third] {
        for text in codes.texts() {
            assert!(!holds(text.expose().as_bytes()));
        }
        assert!(
            codes
                .0
                .iter()
                .all(|code| !format!("{code:?}").contains(code.text().expose()))
        );
    }
}

/// Any order of new seeds, confirmations, new codes, removals and new passwords leaves at most one row and ten codes
/// for an account, and codes only beside a factor that is on. Bob never loses anything.
/// Break: a removal that leaves the codes, or codes that come beside the old ones.
#[test]
fn codes_stand_only_beside_a_factor_that_is_on() {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let mut met = [0_usize; 5];
    for _ in 0..8 {
        let of = Fixture::new();
        let bob = of.now(&of.bob);
        let mut begun: Option<(TotpSeed, FactorId)> = None;
        let mut on: Option<(TotpSeed, RecoveryCodes)> = None;
        for step in 0..30_u64 {
            let codes = RecoveryCodes::generate().unwrap();
            let proved = match &on {
                Some((_, codes)) => {
                    let at = (0..10).find(|at| {
                        let code = recovery(codes, *at);
                        matches!(of.verdict(&of.alice, &code, NOW), CodeVerdict::Right(_))
                    });
                    of.with_recovery(&of.alice, codes, at.unwrap())
                }
                None => of.proof(&of.alice),
            };
            let act = usize::try_from(next(5)).unwrap();
            let done = match act {
                0 => {
                    let (seed, new) = of.seed(&of.alice);
                    let id = *new.id();
                    let found = of.store.begin_factor(new, &proved, || NOW).unwrap();
                    let waits = matches!(found, FactorBegun::Waits { .. });
                    assert_eq!(waits, on.is_none(), "{step}");
                    if waits {
                        begun = Some((seed, id));
                    }
                    waits
                }
                1 => match begun.take().filter(|_| on.is_none()) {
                    Some(begun) => {
                        let checked = of.checked(&of.alice, &begun);
                        let found = of.confirm_at(&of.alice, &checked, &codes, NOW);
                        assert!(matches!(found, FactorConfirmed::On { .. }), "{step}");
                        on = Some((begun.0, codes));
                        true
                    }
                    None => false,
                },
                2 => {
                    // Each step of the walk has a code of the phone that no step before it used.
                    let proved = match &on {
                        Some((seed, _)) => {
                            let code = phone(seed, 41 + step);
                            let now = after(30 * i64::try_from(step).unwrap());
                            let CodeVerdict::Right(code) = of.verdict(&of.alice, &code, now) else {
                                panic!("{step}: a fresh code");
                            };
                            proved_with("s-alice", &of.now(&of.alice), code)
                        }
                        None => proved,
                    };
                    let renewed =
                        of.store
                            .renew_recovery_codes(twin(&codes), &proved, &by(), || NOW);
                    let is_done = renewed.unwrap() == CodesRenewed::Done;
                    assert_eq!(is_done, on.is_some(), "{step}");
                    on = on.map(|(seed, _)| (seed, codes));
                    is_done
                }
                3 => {
                    let found = of
                        .store
                        .take_factor(&of.alice.id, &proved, &by(), || NOW)
                        .unwrap();
                    let taken = matches!(found, FactorTaken::Off { .. });
                    assert_eq!(taken, on.is_some(), "{step}");
                    if taken {
                        (begun, on) = (None, None);
                    }
                    taken
                }
                _ => {
                    let set = of.store.set_password(
                        &of.alice.id,
                        verifier(),
                        None,
                        Vouch::Host,
                        &by(),
                        NOW,
                    );
                    assert!(matches!(set.unwrap(), Replaced::Applied { .. }));
                    of.sql(&format!(
                        "INSERT INTO sessions (id, verifier, account, csrf, created_at, expires_at)
                         VALUES ('s-alice', 'v-s-alice', '{}', 'c', 1, {})",
                        of.alice.id,
                        after(5_000).value()
                    ));
                    true
                }
            };
            met[act] += usize::from(done);
            let rows = of.count("SELECT count(*) FROM second_factors");
            let codes = of.count("SELECT count(*) FROM recovery_codes");
            let confirmed = of.store.factor_is_on(&of.alice.id).unwrap();
            assert_eq!(confirmed, on.is_some(), "{step}");
            assert!(rows <= 1, "{step}");
            assert_eq!(codes, if confirmed { 10 } else { 0 }, "{step}");
        }
        assert_eq!(of.now(&of.bob), bob);
        assert!(of.there("s-bob") && of.there("other-bob"));
    }
    assert!(met.iter().all(|count| *count > 3), "{met:?}");
}

/// A session of a login provider confirms a factor only while its login counts: the provider went off between the
/// code and the write, and nothing is written. Break: leave the rule out of the update.
#[test]
fn a_session_whose_provider_went_off_confirms_nothing() {
    use crate::auth::hooks::{count_outside, put_outside_identity, put_sign_in_state};
    for counts in [true, false] {
        let fixture = Fixture::new();
        let bob = &fixture.bob;
        let issuer = "https://login.home.example";
        put_sign_in_state(&fixture.store, Some(issuer), Some([7; 16]), 30).unwrap();
        put_outside_identity(&fixture.store, "link", &bob.id, issuer, Some(NOW)).unwrap();
        fixture.sql(
            "UPDATE sessions SET through = x'07070707070707070707070707070707', identity = 'link'
             WHERE id = 's-bob'",
        );
        count_outside(&fixture.store, true).unwrap();
        let begun = fixture.begin(bob);
        let checked = fixture.checked(bob, &begun);
        let codes = RecoveryCodes::generate().unwrap();
        count_outside(&fixture.store, counts).unwrap();
        let before = fixture.rows();
        let confirmed = fixture.confirm_at(bob, &checked, &codes, NOW);
        match counts {
            true => assert!(
                matches!(confirmed, FactorConfirmed::On { .. }),
                "{confirmed:?}"
            ),
            false => {
                assert_eq!(confirmed, FactorConfirmed::Moved);
                assert_eq!(fixture.rows(), before);
            }
        }
    }
}

impl Fixture {
    fn behind(&self, account: &Account, proved: &ProvedBy) -> Option<Behind> {
        self.store.rights_behind(&account.id, proved, NOW).unwrap()
    }

    fn proved_by_session(&self, id: &str) -> ProvedBy {
        ProvedBy::session(&self.store.session(id).unwrap().unwrap())
    }
}

/// The session keeps its id through the enrollment and gets a new verifier. A request that proved the old one has
/// no rights any more, and the new one and the token have those of the account, with the factor on. A seed that
/// waits is a factor that is off. Break: compare the id of the session alone.
#[test]
fn a_session_with_a_new_secret_leaves_the_old_cookie_no_rights() {
    let of = Fixture::new();
    let (old, token) = (of.proved_by_session("s-bob"), ProvedBy::token("t-bob"));
    let begun = of.begin(&of.bob);
    for proved in [&old, &token] {
        let behind = of.behind(&of.bob, proved).unwrap();
        assert_eq!(behind.rights.account, of.bob);
        assert!(matches!(behind.factor, Factor::Off), "{behind:?}");
    }

    let checked = of.checked(&of.bob, &begun);
    let codes = RecoveryCodes::generate().unwrap();
    let on = of.confirm_at(&of.bob, &checked, &codes, NOW);
    assert!(matches!(on, FactorConfirmed::On { .. }), "{on:?}");
    let new = of.proved_by_session("s-bob");
    assert!(of.behind(&of.bob, &old).is_none());
    for proved in [&new, &token] {
        let behind = of.behind(&of.bob, proved).unwrap();
        assert_eq!(behind.rights.account, of.now(&of.bob));
        assert!(matches!(behind.factor, Factor::On), "{behind:?}");
    }
    assert!(of.behind(&of.alice, &new).is_none(), "of another account");
}

/// A write whose request proved the old cookie does nothing once the enrollment is committed, also where the session
/// has the same id: no end of a session, of a token or of a link, and no write of an account. The new cookie writes.
/// Break: ask for the id of the session alone.
#[test]
fn a_write_with_the_old_cookie_does_nothing_after_the_enrollment() {
    let of = Fixture::new();
    let asker = |proved| crate::Asker {
        account: of.alice.id.clone(),
        proved,
    };
    let old = asker(of.proved_by_session("s-alice"));
    let begun = of.begin(&of.alice);
    let checked = of.checked(&of.alice, &begun);
    let codes = RecoveryCodes::generate().unwrap();
    let on = of.confirm_at(&of.alice, &checked, &codes, NOW);
    assert!(matches!(on, FactorConfirmed::On { .. }), "{on:?}");

    let (store, bob, clock) = (&of.store, &of.bob.id, || NOW);
    let before = of.rows();
    let ended = store.end_session(&old, "s-bob", &by(), &clock).unwrap();
    assert_eq!(ended, crate::SessionsEnded::Unproved);
    let ended = store.end_sessions_of(&old, bob, None, &by(), &clock);
    assert_eq!(ended.unwrap(), crate::SessionsEnded::Unproved);
    let gone = store.forget_token(&old, "t-bob", &by(), &clock).unwrap();
    assert_eq!(gone, crate::TokenRevoked::Unproved);
    let link = store.remove_outside_link(&old, bob, "link", &by(), &clock);
    assert_eq!(link.unwrap(), crate::LinkRemoved::Unproved);
    let removed = |asker| store.remove_account(bob, Vouch::Asker(asker, &clock), &by(), NOW);
    let ended = crate::Removed::Unproved(crate::Unproved::Ended);
    assert_eq!(removed(&old).unwrap(), ended);
    assert_eq!(of.rows(), before);

    let new = asker(of.proved_by_session("s-alice"));
    let done = removed(&new).unwrap();
    assert!(matches!(done, crate::Removed::Applied(_)), "{done:?}");
    let shown = format!("{old:?}");
    assert!(
        shown.contains("s-alice") && !shown.contains("v-s-alice"),
        "{shown}"
    );
}

/// The rights and the factor are of one moment: what another process commits between the two reads shows in none of
/// them, and in both the next time. Break: read the factor outside of the transaction.
#[test]
fn the_rights_and_the_factor_are_of_one_moment() {
    let of = Fixture::new();
    let other = crate::state_file::testing::command_store(of.dir.path()).unwrap();
    let token = ProvedBy::token("t-bob");
    let during = of
        .store
        .rights_behind_with(&of.bob.id, &token, NOW, || {
            // A thread of its own, as another request has: one thread holds one copy of the part.
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let change = Change {
                        role: Some(Role::Operator),
                        ..Change::default()
                    };
                    let changed =
                        other.change_account(&of.bob.id, &change, Vouch::Host, &by(), NOW);
                    changed.unwrap();
                    crate::auth::hooks::put_closed_factor(&other, &of.bob.id, Some(NOW)).unwrap();
                });
            });
        })
        .unwrap()
        .unwrap();
    assert_eq!(during.rights.account, of.bob);
    assert!(matches!(during.factor, Factor::Off), "{during:?}");
    let after = of.behind(&of.bob, &token).unwrap();
    assert_eq!(after.rights.account.role, Role::Operator);
    assert!(matches!(after.factor, Factor::On), "{after:?}");
}

/// A table of the factors that does not read costs no request its rights, and the factor says that nobody knows it.
/// Breaks, each alone: the error ends the read, or it counts as off or as on.
#[test]
fn a_factor_that_does_not_read_is_neither_on_nor_off() {
    let of = Fixture::new();
    let session = of.proved_by_session("s-bob");
    crate::state_file::testing::break_table(of.dir.path(), "second_factors").unwrap();
    for proved in [session, ProvedBy::token("t-bob")] {
        let behind = of.behind(&of.bob, &proved).unwrap();
        assert_eq!(behind.rights.account, of.bob);
        assert!(matches!(behind.factor, Factor::Unread(_)), "{behind:?}");
    }
}
