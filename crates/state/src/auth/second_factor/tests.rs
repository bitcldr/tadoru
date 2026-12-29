//! The seal of a seed, the rules of the two tables, and what a password does where a second factor is on.

use crate::Vouch;
use std::sync::Arc;

use rusqlite::Connection;
use tadoru_core::totp::{TotpSeed, TotpStep};
use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;
use crate::auth::hooks::put_second_factor;
use crate::auth::zero_tests::{captured, places};
use crate::auth::{
    Account, AccountCredential, PasswordChecked, PasswordWrite, PersonProved, Replaced, Session,
    Stood, Token, TokenKind,
};
use crate::state_file::STATE_FILE as FILE;

const NOW: UnixSeconds = UnixSeconds::new(1_000);
const PASSWORD: &str = "a long passphrase";

/// A source of the octets that it holds, or one that fails where it holds none.
struct Fixed(Option<u8>);

impl rand::TryRngCore for Fixed {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(std::io::Error::other("no number"))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(std::io::Error::other("no number"))
    }
    fn try_fill_bytes(&mut self, octets: &mut [u8]) -> Result<(), Self::Error> {
        let first = self.0.ok_or_else(|| std::io::Error::other("no random"))?;
        for (place, octet) in octets.iter_mut().zip(first..) {
            *place = octet;
        }
        Ok(())
    }
}

fn key() -> SealKey {
    let octets: Vec<u8> = (1..=32).collect();
    SealKey::of_octets(&octets).unwrap()
}

fn seed() -> TotpSeed {
    TotpSeed::new(std::array::from_fn(|at| 0xa0 + u8::try_from(at).unwrap()))
}

fn sealed(key: &SealKey, seed: &TotpSeed, account: &str, factor: &FactorId) -> SealedSeed {
    key.seal_with(&mut OsRng, seed, account, factor).unwrap()
}

fn row(sealed: SealedSeed, id: FactorId) -> SecondFactor {
    SecondFactor {
        id,
        sealed,
        confirmed_at: Some(NOW),
        last_step: TotpStep::new(33),
        created_at: NOW,
    }
}

fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    (dir, store)
}

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

fn account(store: &AuthStore, name: &str) -> Account {
    static VERIFIER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        tadoru_core::hash_password(&tadoru_core::Secret::new(PASSWORD)).unwrap()
    });
    store
        .create_account(
            name,
            Role::Admin,
            None,
            Some(&VERIFIER),
            Vouch::Host,
            &by(),
            NOW,
        )
        .unwrap()
        .unwrap()
}

/// The octets of a seal are those that another implementation of the cipher gives for the same key, nonce, seed,
/// account and factor, so a later build reads them. Breaks: another word for the use of the key, the account
/// before the factor, or the version left out of what the tag covers.
#[test]
fn a_seal_has_the_octets_of_another_implementation() {
    let factor = FactorId::new([7; 16]);
    let made = key()
        .seal_with(&mut Fixed(Some(0x40)), &seed(), "b470dfe3a6d01b92", &factor)
        .unwrap();
    let hex: String = made.0.iter().map(|octet| format!("{octet:02x}")).collect();
    assert_eq!(
        hex,
        "01404142434445464748494a4b4c4d4e4f5051525354555657\
         afac9650735326ab2ada6f2a051ce89be98d8f7a242fb7a59d403a84170b7c48846aed82"
    );
    let opened = key().open(&made, "b470dfe3a6d01b92", &factor).unwrap();
    assert_eq!(opened.expose(), seed().expose());
}

/// A row that somebody copies to another account in the state file does not open there, and it still opens
/// for its own account. Break: leave the account out of what the tag covers.
#[test]
fn a_row_copied_to_another_account_does_not_open() {
    let (dir, store) = store();
    let (alice, bob) = (account(&store, "alice"), account(&store, "bob"));
    let factor = FactorId::new([7; 16]);
    let of_alice = row(sealed(&key(), &seed(), &alice.id, &factor), factor);
    put_second_factor(&store, &alice.id, &of_alice).unwrap();
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute(
            "INSERT INTO second_factors SELECT ?1, id, sealed, confirmed_at, last_step, created_at
             FROM second_factors",
            [&bob.id],
        )
        .unwrap();
    let open = |account: &Account| {
        let row = store.second_factor(&account.id).unwrap().unwrap();
        assert_eq!(row, of_alice);
        key()
            .open(&row.sealed, &account.id, &row.id)
            .map(|seed| *seed.expose())
    };
    assert_eq!(open(&alice), Ok(*seed().expose()));
    assert_eq!(open(&bob), Err(NotOpened::NoMatch));
}

/// The sealed octets of an older seed do not open under the identifier of a newer one. Another key opens
/// neither. Break: leave the factor out of what the tag covers.
#[test]
fn an_older_seed_does_not_open_as_a_newer_one() {
    let (old, new) = (FactorId::new([1; 16]), FactorId::new([2; 16]));
    let made = sealed(&key(), &seed(), "a", &old);
    assert!(key().open(&made, "a", &old).is_ok());
    let refused = |key: &SealKey, factor| key.open(&made, "a", factor).map(drop);
    assert_eq!(refused(&key(), &new), Err(NotOpened::NoMatch));
    let other = SealKey::generate().unwrap();
    assert_eq!(refused(&other, &old), Err(NotOpened::NoMatch));
}

/// Each changed bit of the stored octets is refused, and a version of a later build has its own word. Break:
/// skip the check of the version.
#[test]
fn each_changed_bit_is_refused() {
    let factor = FactorId::new([7; 16]);
    let made = sealed(&key(), &seed(), "a", &factor);
    for bit in 0..SealedSeed::LEN * 8 {
        let mut changed = made.clone();
        changed.0[bit / 8] ^= 1 << (bit % 8);
        let wanted = match bit {
            0..8 => NotOpened::UnknownVersion,
            _ => NotOpened::NoMatch,
        };
        let answer = key().open(&changed, "a", &factor).map(drop);
        assert_eq!(answer, Err(wanted), "bit {bit}");
    }
}

/// Two different pairs of an account and a factor never give the same covered octets, also where one account is
/// the start of the other or holds the octets of a factor. Break: cut the account to a fixed length.
#[test]
fn no_two_accounts_or_factors_cover_the_same_octets() {
    let mut pairs = vec![
        (String::from("a"), [7; 16]),
        (String::from("ab"), [7; 16]),
        (String::from("abc"), [7; 16]),
        (String::from("\u{7}ab"), [7; 16]),
        (String::from("b470dfe3a6d01b92"), [7; 16]),
        (String::from("b470dfe3a6d01b921"), [7; 16]),
    ];
    for _ in 0..500 {
        let length = usize::from(rand::random::<u8>() % 40);
        let text = (0..length).map(|_| char::from(b'a' + rand::random::<u8>() % 3));
        pairs.push((text.collect(), [rand::random::<u8>() % 3; 16]));
    }
    pairs.sort();
    pairs.dedup();
    let mut covering: Vec<Vec<u8>> = pairs
        .iter()
        .map(|(account, factor)| covered(account, &FactorId::new(*factor)))
        .collect();
    covering.sort();
    covering.dedup();
    assert_eq!(covering.len(), pairs.len());
}

/// Two seals of one seed have two nonces, and a source of random octets that fails makes no seal. Break: a
/// nonce that is the same each time, or an error of the source that is left out.
#[test]
fn each_seal_has_a_nonce_of_its_own() {
    let factor = FactorId::new([7; 16]);
    let key = Arc::new(key());
    let sealing = SealingKey::of_durable(Arc::clone(&key));
    let [first, second] = [(); 2].map(|()| sealing.seal(&seed(), "a", &factor).unwrap());
    assert_ne!(first.0[1..SEED_AT], second.0[1..SEED_AT]);
    let failed = key.seal_with(&mut Fixed(None), &seed(), "a", &factor);
    assert_eq!(failed, Err(NotSealed::NoRandom));
}

/// A key is 32 octets that are not all zero, two keys compare by all of them, and a new one is random. Break:
/// take a file of zeros for a key.
#[test]
fn only_32_octets_that_are_not_all_zero_are_a_key() {
    for bad in [&[0; 32][..], &[1; 31], &[1; 33], &[]] {
        assert!(SealKey::of_octets(bad).is_none(), "{} octets", bad.len());
    }
    let mut last = [1; 32];
    last[31] = 2;
    let (one, other) = (SealKey::of_octets(&[1; 32]), SealKey::of_octets(&last));
    let (one, other) = (one.unwrap(), other.unwrap());
    assert!(one.is(&SealKey::of_octets(&[1; 32]).unwrap()));
    assert!(!one.is(&other));
    let [first, second] = [(); 2].map(|()| SealKey::generate().unwrap());
    assert!(!first.is(&second));
    assert!(!first.is(&SealKey(Box::default())));
}

/// The octets of `value` as they are, in hex and in base32, each in both cases.
fn forms(value: &[u8]) -> Vec<Vec<u8>> {
    let hex: String = value.iter().map(|octet| format!("{octet:02x}")).collect();
    let mut bits = value
        .iter()
        .flat_map(|octet| (0..8).rev().map(move |bit| octet >> bit & 1));
    let mut base32 = String::new();
    while let Some(first) = bits.next() {
        let number = (0..4).fold(first, |number, _| number << 1 | bits.next().unwrap_or(0));
        base32.push(char::from(
            b"abcdefghijklmnopqrstuvwxyz234567"[usize::from(number)],
        ));
    }
    let list = format!("{value:?}");
    let list = list.trim_matches(['[', ']']);
    vec![
        value.to_vec(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
        base32.to_uppercase().into_bytes(),
        base32.into_bytes(),
        list.as_bytes().to_vec(),
    ]
}

fn holds(place: &[u8], wanted: &[u8]) -> bool {
    place.windows(wanted.len()).any(|window| window == wanted)
}

/// The octets of a seed and of the key are in no page of the state file, in no page of its write-ahead log
/// and in no line of the log, in each form that a program prints, with the store open. A mark is found first in
/// each of the three, so a scan that reads nothing fails. Breaks: a seal that copies the seed; a
/// line that prints the octets of the seed.
#[test]
fn a_seed_is_in_no_page_and_in_no_line() {
    let (lines, dir, store) = {
        let (dir, store) = store();
        (captured(), dir, store)
    };
    let (_guard, lines) = lines;
    let (key, seed) = (Arc::new(SealKey::generate().unwrap()), {
        let mut octets = [0; TotpSeed::LEN];
        OsRng.try_fill_bytes(&mut octets).unwrap();
        TotpSeed::new(octets)
    });
    assert_eq!(
        String::from_utf8(forms(seed.expose())[3].clone()).unwrap(),
        seed.base32().expose(),
        "the form that an app shows"
    );
    let sealing = SealingKey::of_durable(Arc::clone(&key));
    let enroll = |name: &str| {
        let account = account(&store, name);
        let factor = FactorId::new(rand::random());
        let made = row(sealing.seal(&seed, &account.id, &factor).unwrap(), factor);
        put_second_factor(&store, &account.id, &made).unwrap();
        let read = store.second_factor(&account.id).unwrap().unwrap();
        let opened = key.open(&read.sealed, &account.id, &factor).unwrap();
        assert_eq!(opened.expose(), seed.expose());
        let refused = key.open(&read.sealed, "another", &factor).unwrap_err();
        tracing::info!(
            "enrolled {name} {read:?} {sealing:?} {key:?} {opened:?} {refused} {refused:?}"
        );
        made
    };
    // The first row is in the file, and the second one is in the log beside it.
    let first = enroll("mark-in-the-file");
    assert_eq!(store.cut_log(), crate::auth::LogCut::Cut);
    let second = enroll("mark-in-the-wal");
    let [file, wal, _] = places(dir.path()).map(|(_, octets)| octets);
    let lines = lines.lock().unwrap().clone();
    assert!(holds(&file, b"mark-in-the-file") && holds(&file, &first.sealed.0));
    assert!(holds(&wal, b"mark-in-the-wal") && holds(&wal, &second.sealed.0));
    assert!(holds(&lines, b"mark-in-the-wal"));
    for (place, octets) in [("the file", file), ("its log", wal), ("a line", lines)] {
        for (what, value) in [
            ("the seed", &seed.expose()[..]),
            ("the key", &key.expose()[..]),
        ] {
            for (form, wanted) in forms(value).iter().enumerate() {
                assert!(!holds(&octets, wanted), "{what} is in {place}, form {form}");
            }
        }
    }
}

/// The tables refuse a row of another shape: an identifier or a seal of another length, a waiting seed that
/// used a code, a second factor for one account, a verifier that is no 64 hex characters, one with more text
/// after a NUL, and one with a NUL in place of its last character. Breaks, each alone: a check of the length
/// out of the table; the search for a NUL out of it. That search also refuses each text whose count in characters
/// is not its count in octets, so the count in octets alone has no case here.
#[test]
fn the_tables_refuse_a_row_of_another_shape() {
    let (dir, store) = store();
    let alice = account(&store, "alice").id;
    let connection = Connection::open(dir.path().join(FILE)).unwrap();
    let factor = |id: usize, sealed: usize, confirmed: &str, step: i64| {
        connection.execute(
            &format!(
                "INSERT INTO second_factors VALUES (?1, zeroblob({id}), zeroblob({sealed}),
                 {confirmed}, {step}, 1)"
            ),
            [&alice],
        )
    };
    for (id, sealed, confirmed, step) in [
        (15, 61, "1", 0),
        (17, 61, "1", 0),
        (16, 60, "1", 0),
        (16, 62, "1", 0),
        (16, 61, "NULL", 1),
        (16, 61, "1", -1),
    ] {
        factor(id, sealed, confirmed, step).expect_err("another shape");
    }
    assert_eq!(factor(16, 61, "NULL", 0), Ok(1));
    factor(16, 61, "NULL", 0).expect_err("a second one");

    let code = |verifier: &str| {
        connection.execute(
            "INSERT INTO recovery_codes (account, verifier) VALUES (?1, ?2)",
            [&alice, verifier],
        )
    };
    let hex = "0123456789abcdef".repeat(4);
    for bad in [
        hex[1..].to_string(),
        format!("{hex}0"),
        hex.to_uppercase(),
        format!("g{}", &hex[1..]),
        format!("{hex}\0zz"),
        format!("{}\0", &hex[1..]),
    ] {
        code(&bad).expect_err(&bad);
    }
    assert_eq!(code(&hex), Ok(1));
}

/// Deleting an account takes its factor and its codes with it, and leaves none of their octets in the state
/// file or in its write-ahead log. Break: leave the cascade out of a table.
#[test]
fn a_deleted_account_leaves_no_factor() {
    let (dir, store) = store();
    let (_root, alice) = (account(&store, "root"), account(&store, "alice"));
    let factor = FactorId::new(rand::random());
    let made = row(sealed(&key(), &seed(), &alice.id, &factor), factor);
    put_second_factor(&store, &alice.id, &made).unwrap();
    let code = "c0de".repeat(16);
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute(
            "INSERT INTO recovery_codes (account, verifier) VALUES (?1, ?2)",
            [&alice.id, &code],
        )
        .unwrap();
    let found = |wanted: &[u8]| {
        places(dir.path())
            .iter()
            .any(|(_, octets)| holds(octets, wanted))
    };
    assert!(found(&made.sealed.0) && found(code.as_bytes()));
    store
        .remove_account(&alice.id, Vouch::Host, &by(), NOW)
        .unwrap();
    assert_eq!(store.second_factor(&alice.id).unwrap(), None);
    assert!(!found(&made.sealed.0), "the seal stays");
    assert!(!found(code.as_bytes()), "the code stays");
}

fn session(id: &str, account: &Account) -> Session {
    Session {
        id: id.to_string(),
        verifier: String::from("hashed"),
        account: account.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: NOW,
        expires_at: UnixSeconds::new(9_000),
    }
}

fn token(id: &str, account: &Account) -> Token {
    Token {
        id: id.to_string(),
        verifier: String::from("hashed"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    }
}

/// What the account has, for a test that a write changed none of it.
fn all_of(store: &AuthStore, account: &Account) -> impl PartialEq + std::fmt::Debug + use<> {
    (
        store.account(&account.id).unwrap(),
        store.session("s-2").unwrap(),
        store.tokens().unwrap(),
        store.account_changes(10).unwrap(),
        store.session_acts(10).unwrap(),
    )
}

/// A right password does nothing where a factor is on that came after the check: no session, no API token and
/// no new password, and the answer of the store names the factor. One whose seal opens with no key is on too,
/// and so is one of an account that changed since. A seed that waits for its first code refuses nothing.
/// Breaks, each alone: the condition out of the write of a session; the condition out of the check that the two
/// others share; ask for a row and not for one that is confirmed; ask for the mark first.
#[test]
fn a_factor_that_is_on_stops_each_write_of_a_password() {
    for (confirmed, moved, wanted) in [
        (Some(NOW), false, PasswordWrite::FactorOn),
        (Some(NOW), true, PasswordWrite::FactorOn),
        (None, false, PasswordWrite::Done),
        (None, true, PasswordWrite::Moved),
    ] {
        let name = format!("confirmed {confirmed:?}, moved {moved}");
        let (_dir, store) = store();
        let _root = account(&store, "root");
        let alice = account(&store, "alice");
        assert!(
            store
                .start_session(&session("s-1", &alice), &alice.mark, None)
                .unwrap()
                .is_done()
        );
        store.put_token(&token("t-1", &alice), &by(), NOW).unwrap();
        let checked = || {
            let credential = AccountCredential::Session(String::from("s-1"));
            PasswordChecked::by_password(credential, &alice, &tadoru_core::Secret::new(PASSWORD))
                .unwrap()
                .unwrap()
        };
        let (for_token, for_password) = (PersonProved::of(checked()).unwrap(), checked());
        // A seal that no key opens.
        let broken = SealedSeed([VERSION; SealedSeed::LEN]);
        let factor = SecondFactor {
            confirmed_at: confirmed,
            last_step: TotpStep::new(0),
            ..row(broken, FactorId::new([7; 16]))
        };
        put_second_factor(&store, &alice.id, &factor).unwrap();
        assert_eq!(store.factor_is_on(&alice.id).unwrap(), confirmed.is_some());
        if moved {
            let role = |role| crate::Change {
                role: Some(role),
                ..crate::Change::default()
            };
            for role in [role(Role::Viewer), role(Role::Admin)] {
                store
                    .change_account(&alice.id, &role, Vouch::Host, &by(), NOW)
                    .unwrap();
            }
        }
        let before = all_of(&store, &alice);

        let started = store
            .start_session(&session("s-2", &alice), &alice.mark, None)
            .unwrap();
        assert_eq!(started, wanted, "{name}: a session");
        let minted = store
            .put_api_token(&token("t-2", &alice), &for_token, &by(), || NOW)
            .unwrap();
        assert_eq!(minted, wanted, "{name}: a token");
        let stood = Stood::Checked(&for_password, &|| NOW);
        let replaced = store
            .set_password(&alice.id, "another", Some(stood), Vouch::Host, &by(), NOW)
            .unwrap();
        match wanted {
            PasswordWrite::Done => {
                assert_eq!(replaced, Replaced::Applied { tokens_ended: 2 }, "{name}");
                continue;
            }
            PasswordWrite::Moved => assert_eq!(replaced, Replaced::Moved, "{name}"),
            PasswordWrite::FactorOn => assert_eq!(replaced, Replaced::FactorOn, "{name}"),
            PasswordWrite::CodeUsed => unreachable!("no code was sent"),
        }
        assert!(
            all_of(&store, &alice) == before,
            "{name}: something changed"
        );
        // The session and the token of before still stand.
        assert!(store.session_in_use("s-1").unwrap().is_some(), "{name}");
        assert!(
            store.token_in_use("t-1", NOW, |_| true).unwrap().is_some(),
            "{name}"
        );
    }
}

/// Where the write of a password cannot read whether a factor is on, it counts as on: no session, no API token and
/// no new own password, and the log has the error. The host still sets a password. Break: let the error of the
/// question be the error of the write.
#[test]
fn a_question_that_fails_in_a_write_counts_as_on() {
    let (_guard, log) = captured();
    let (dir, store) = store();
    let alice = account(&store, "alice");
    assert!(
        store
            .start_session(&session("s-1", &alice), &alice.mark, None)
            .unwrap()
            .is_done()
    );
    let checked = || {
        let credential = AccountCredential::Session(String::from("s-1"));
        PasswordChecked::by_password(credential, &alice, &tadoru_core::Secret::new(PASSWORD))
            .unwrap()
            .unwrap()
    };
    let (for_token, for_password) = (PersonProved::of(checked()).unwrap(), checked());
    crate::state_file::testing::break_table(dir.path(), "second_factors").unwrap();
    let before = all_of(&store, &alice);

    let started = store.start_session(&session("s-2", &alice), &alice.mark, None);
    assert_eq!(started.unwrap(), PasswordWrite::FactorOn);
    let minted = store.put_api_token(&token("t-2", &alice), &for_token, &by(), || NOW);
    assert_eq!(minted.unwrap(), PasswordWrite::FactorOn);
    let stood = Stood::Checked(&for_password, &|| NOW);
    let replaced = store.set_password(&alice.id, "another", Some(stood), Vouch::Host, &by(), NOW);
    assert_eq!(replaced.unwrap(), Replaced::FactorOn);
    assert!(all_of(&store, &alice) == before, "something changed");
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert_eq!(log.matches("so it counts as on").count(), 3, "{log}");
    let by_host = store.set_password(&alice.id, "another", None, Vouch::Host, &by(), NOW);
    assert_eq!(by_host.unwrap(), Replaced::Applied { tokens_ended: 0 });
}

/// The host sets a new password also where a factor is on: that command proves no person by the old one. The
/// factor stays. Break: refuse every new password of such an account.
#[test]
fn the_host_sets_a_password_beside_a_factor() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let factor = FactorId::new([7; 16]);
    let made = row(sealed(&key(), &seed(), &alice.id, &factor), factor);
    put_second_factor(&store, &alice.id, &made).unwrap();
    let stood = Stood::Mark(&alice.mark);
    let replaced = store
        .set_password(&alice.id, "another", Some(stood), Vouch::Host, &by(), NOW)
        .unwrap();
    assert_eq!(replaced, Replaced::Applied { tokens_ended: 0 });
    assert_eq!(store.second_factor(&alice.id).unwrap(), Some(made));
}

/// No text for a log shows an octet of a key or of a seal.
#[test]
fn a_key_and_a_seal_print_nothing() {
    let key = Arc::new(key());
    let made = sealed(&key, &seed(), "a", &FactorId::new([7; 16]));
    assert_eq!(format!("{key:?}"), "SealKey(<redacted>)");
    assert_eq!(
        format!("{:?}", SealingKey::of_durable(key)),
        "SealingKey(SealKey(<redacted>))"
    );
    assert_eq!(format!("{made:?}"), "SealedSeed(..)");
}
