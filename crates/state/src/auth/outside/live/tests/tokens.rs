//! Which API token of an account from outside works, and which accounts have tokens that rest soon.

use super::*;
use crate::auth::{ProvedBy, Switched, TokenRevoked, TokensResting};

impl Home {
    /// Ada as most people from outside are: with no password of her own.
    fn no_password(&self) {
        self.sql("UPDATE accounts SET verifier = NULL WHERE name = 'ada'");
    }

    fn logs_in(&self, at: Option<i64>) {
        let at = at.map(UnixSeconds::new);
        put_outside_identity(&self.store, "link", &self.ada.id, HOME, at).unwrap();
    }

    fn token(&self, id: &str, account: &Account, end: Option<i64>) {
        let token = Token {
            id: id.to_owned(),
            verifier: format!("v-{id}"),
            kind: TokenKind::Api,
            label: None,
            account: Some(account.id.clone()),
            created_at: UnixSeconds::new(LOGIN),
            expires_at: end.map(UnixSeconds::new),
            spent_at: None,
        };
        let at = UnixSeconds::new(LOGIN);
        self.store.put_token(&token, &by(), at).unwrap();
    }

    /// Whether the token `id` of `account` works at `now`. The read of the check and the read of the rights agree.
    fn works(&self, id: &str, account: &Account, now: i64) -> bool {
        let now = UnixSeconds::new(now);
        let found = self.store.token_in_use(id, now, |_| true).unwrap().unwrap();
        let held = ProvedBy::token(id);
        let rights = self.store.rights_behind(&account.id, &held, now).unwrap();
        assert_eq!(rights.is_some(), !found.rests);
        !found.rests
    }
}

/// A home whose ada has no password and the token `t-ada`.
fn home() -> Home {
    let home = Home::new();
    home.no_password();
    home.token("t-ada", &home.ada, None);
    home
}

/// The token works for the days of the last login and not one second more, and a new login brings it back. So do more
/// days. Breaks: no rule for tokens, a limit that counts, a rest that is an end.
#[test]
fn a_token_works_for_the_days_of_a_login() {
    let home = home();
    for (now, works) in [
        (LOGIN, true),
        (LOGIN + 30 * DAY - 1, true),
        (LOGIN + 30 * DAY, false),
        (LOGIN + 31 * DAY, false),
        (LOGIN - 301, false),
        (i64::MAX, false),
        (i64::MIN, false),
    ] {
        assert_eq!(home.works("t-ada", &home.ada, now), works, "{now}");
    }
    let late = LOGIN + 31 * DAY;
    put_sign_in_state(&home.store, Some(HOME), Some(MARK), 32).unwrap();
    assert!(home.works("t-ada", &home.ada, late), "more days");
    put_sign_in_state(&home.store, Some(HOME), Some(MARK), 30).unwrap();
    assert!(!home.works("t-ada", &home.ada, late));
    home.logs_in(Some(late));
    assert!(home.works("t-ada", &home.ada, late), "a new login");
}

/// Each thing that a live login needs, taken away alone, rests the token, and its return wakes it. Breaks: each
/// condition left out, and an identity that this build cannot judge that makes its account a script account.
#[test]
fn a_token_rests_without_one_of_the_grounds_of_a_login() {
    let settings =
        |issuer| move |home: &Home| put_sign_in_state(&home.store, issuer, Some(MARK), 30).unwrap();
    let grounds: [(&str, Step<'_>, Step<'_>); 5] = [
        (
            "the switch is off",
            &|home| count_outside(&home.store, false).unwrap(),
            &|home| count_outside(&home.store, true).unwrap(),
        ),
        (
            "the provider is off",
            &settings(None),
            &settings(Some(HOME)),
        ),
        (
            "another issuer",
            &settings(Some(AWAY)),
            &settings(Some(HOME)),
        ),
        (
            "the provider said no",
            &|home| home.logs_in(None),
            &|home| home.logs_in(Some(LOGIN)),
        ),
        (
            "another kind of provider",
            &|home| home.sql("UPDATE outside_identities SET source = 'ldap'"),
            &|home| home.sql("UPDATE outside_identities SET source = 'oidc'"),
        ),
    ];
    for (name, away, back) in grounds {
        let home = home();
        assert!(home.works("t-ada", &home.ada, NOW.value()), "{name}");
        away(&home);
        assert!(!home.works("t-ada", &home.ada, NOW.value()), "{name}");
        back(&home);
        assert!(home.works("t-ada", &home.ada, NOW.value()), "{name}");
    }
}

/// The rule is for an account from outside with no password. A script account, a person with a password and a person
/// who gets one later keep their tokens, whatever the provider does. A text that no password can be checked against is
/// no password. Breaks: each of the two conditions left out, and any text counts as a password.
#[test]
fn a_local_account_keeps_its_tokens() {
    let home = home();
    let made = home.store.create_account(
        "script",
        Role::Operator,
        None,
        None,
        Vouch::Host,
        &by(),
        NOW,
    );
    let script = made.unwrap().unwrap();
    home.token("t-script", &script, None);
    let late = NOW.value() + 400 * DAY;
    count_outside(&home.store, false).unwrap();
    assert!(home.works("t-script", &script, late));

    let verifier_is = |text: &str| {
        home.sql(&format!(
            "UPDATE accounts SET verifier = '{text}' WHERE name = 'ada'"
        ));
    };
    verifier_is(verifier());
    assert!(home.works("t-ada", &home.ada, late), "a password");
    for broken in ["", "a-verifier"] {
        verifier_is(broken);
        assert!(!home.works("t-ada", &home.ada, late), "{broken:?}");
    }
    // The person of another account does nothing for the token of ada, and nothing against that of the script.
    home.no_password();
    count_outside(&home.store, true).unwrap();
    home.sql("DELETE FROM outside_members");
    let now = Some(NOW);
    put_outside_identity(&home.store, "other", &script.id, HOME, now).unwrap();
    home.logs_in(None);
    assert!(home.works("t-script", &script, NOW.value()));
    assert!(!home.works("t-ada", &home.ada, NOW.value()));
}

/// The last write asks again. A token that rested between the check of the request and the write ends nothing: no
/// session, no token of another account, none of its own, and no write that a password proved. The time is the one
/// inside the write. Breaks: the rule left out of the read that every last write takes, or out of the proof.
#[test]
fn a_token_that_rests_writes_nothing() {
    let home = Home::new();
    home.sql("UPDATE accounts SET role = 'admin' WHERE name = 'ada'");
    home.token("t-ada", &home.ada, None);
    home.token("t-root", &home.root, None);
    home.session("s-root", &home.root, None);
    let ada = home.store.account(&home.ada.id).unwrap().unwrap();
    home.no_password();
    let held = AccountCredential::Token("t-ada".to_owned());
    let asker = Asker {
        account: ada.id.clone(),
        proved: ProvedBy::token("t-ada"),
    };
    let checked = given(held, &ada);
    let store = &home.store;
    let run = |now: i64| {
        let clock = || UnixSeconds::new(now);
        let session = store.end_session(&asker, "s-root", &by(), &clock).unwrap();
        let theirs = store.forget_token(&asker, "t-root", &by(), &clock).unwrap();
        let stood = Some(Stood::Checked(&checked, &clock));
        let set = store.set_password(&ada.id, verifier(), stood, Vouch::Host, &by(), clock());
        (session, theirs, set.unwrap())
    };
    let own = |now: i64| {
        store
            .forget_token(&asker, "t-ada", &by(), &|| UnixSeconds::new(now))
            .unwrap()
    };
    let end = LOGIN + 30 * DAY;
    assert_eq!(own(end), TokenRevoked::Unproved);
    assert_eq!(
        run(end),
        (
            SessionsEnded::Unproved,
            TokenRevoked::Unproved,
            Replaced::Moved
        )
    );
    let same = store.account(&ada.id).unwrap().unwrap();
    assert!(same.verifier.is_none() && same.mark == ada.mark);
    assert!(store.token("t-ada").unwrap().is_some());
    assert!(store.token("t-root").unwrap().is_some());
    assert!(store.session("s-root").unwrap().is_some());
    assert_eq!(
        run(end - 1),
        (
            SessionsEnded::Ended(1),
            TokenRevoked::Revoked,
            Replaced::Applied { tokens_ended: 1 }
        )
    );
}

/// An account that is on again says how many of its tokens did not end, and how many of them wait for a login. The
/// history says the condition. Breaks: count the resting ones as none, or say that they work.
#[test]
fn an_account_that_is_on_again_tells_the_tokens_that_rest() {
    for (counts, resting, said) in [
        (true, 0, "2 API tokens work again"),
        (
            false,
            2,
            "2 API tokens work while a login at the provider counts",
        ),
    ] {
        let home = home();
        home.token("t-more", &home.ada, Some(NOW.value() + 1));
        home.token("t-ended", &home.ada, Some(NOW.value()));
        count_outside(&home.store, counts).unwrap();
        let turn = |disabled| {
            let change = Change {
                disabled: Some(disabled),
                ..Change::default()
            };
            home.store
                .change_account(&home.ada.id, &change, Vouch::Host, &by(), NOW)
                .unwrap()
        };
        let Changed::Applied { .. } = turn(true) else {
            panic!("ada is not off");
        };
        let Changed::Applied { switched, .. } = turn(false) else {
            panic!("ada is not on");
        };
        let on = Switched::On { tokens: 2, resting };
        assert_eq!(switched, Some(on), "{counts}");
        let history = home.store.account_changes(100).unwrap();
        assert!(
            (history.iter()).any(|row| row.detail.as_deref() == Some(said)),
            "{history:?}"
        );
    }
}

/// A wrong secret ends the read before the account: it gets no token, also where the account does not read, and a right
/// one gets the error then. Break: read the account first.
#[test]
fn a_wrong_secret_reads_nothing_of_the_account() {
    let home = home();
    crate::state_file::testing::break_table(home._dir.path(), "accounts").unwrap();
    let ask = |right: bool| home.store.token_in_use("t-ada", NOW, |_| right);
    assert!(matches!(ask(false), Ok(None)));
    ask(true).unwrap_err();
}

/// The count of the tokens that end soon leaves out one that rests, and one with a login that counts is in it. Break:
/// count the rows alone.
#[test]
fn a_token_that_rests_does_not_end_soon() {
    let home = home();
    home.token("t-ends", &home.ada, Some(NOW.value() + DAY));
    home.token("t-root", &home.root, Some(NOW.value() + DAY));
    let until = UnixSeconds::new(NOW.value() + 2 * DAY);
    let count = || home.store.tokens_ending(NOW, until).unwrap();
    assert_eq!(count(), 2);
    count_outside(&home.store, false).unwrap();
    assert_eq!(count(), 1);
}

/// An account is named while its tokens work and the login is too old within the span, with the tokens that do not end
/// first. Breaks: a border that moves, a token that ends before, one of an account that is off, one of an account with a
/// password, a login that does not count.
#[test]
fn an_account_is_named_before_its_tokens_rest() {
    let home = home();
    let end = LOGIN + 30 * DAY;
    home.token("t-last", &home.ada, Some(end + 1));
    home.token("t-ends", &home.ada, Some(end));
    home.token("t-root", &home.root, None);
    let named = |now: i64, until: i64| {
        let (now, until) = (UnixSeconds::new(now), UnixSeconds::new(until));
        home.store.tokens_resting(now, until).unwrap()
    };
    let ada = TokensResting {
        account: "ada".to_owned(),
        tokens: 2,
        rests_at: UnixSeconds::new(end),
    };
    assert_eq!(named(LOGIN, end - 1), []);
    assert_eq!(named(LOGIN, end), std::slice::from_ref(&ada));
    assert_eq!(named(end - 1, end + DAY), std::slice::from_ref(&ada));
    assert_eq!(named(end, end + DAY), [], "they rest already");
    assert!(home.works("t-ada", &home.ada, end - 1) && !home.works("t-ada", &home.ada, end));

    let steps: [(&str, Step<'_>, Step<'_>); 4] = [
        (
            "the switch is off",
            &|home| count_outside(&home.store, false).unwrap(),
            &|home| count_outside(&home.store, true).unwrap(),
        ),
        (
            "the account is off",
            &|home| home.sql("UPDATE accounts SET disabled_at = 1 WHERE name = 'ada'"),
            &|home| home.sql("UPDATE accounts SET disabled_at = NULL"),
        ),
        (
            "a password",
            &|home| {
                home.sql(&format!(
                    "UPDATE accounts SET verifier = '{}' WHERE name = 'ada'",
                    verifier()
                ));
            },
            &Home::no_password,
        ),
        (
            "a new login",
            &|home| home.logs_in(Some(LOGIN + DAY)),
            &|home| {
                home.logs_in(Some(LOGIN));
            },
        ),
    ];
    for (name, away, back) in steps {
        away(&home);
        assert_eq!(named(LOGIN + DAY, end), [], "{name}");
        back(&home);
        assert_eq!(
            named(LOGIN + DAY, end),
            std::slice::from_ref(&ada),
            "{name}"
        );
    }
    home.sql(
        "UPDATE tokens SET spent_at = 1 WHERE id = 't-ada'; DELETE FROM tokens WHERE id = 't-last'",
    );
    assert_eq!(named(LOGIN, end), [], "no token that works");
}

/// The soonest comes first, and 100 accounts is the most. Accounts with a password take no place. Break: the bound in
/// the statement, or no order.
#[test]
fn the_list_of_the_tokens_that_rest_has_a_bound_and_an_order() {
    let home = home();
    let end = LOGIN + 30 * DAY;
    for n in 0..105 {
        // The first four have a password, and rest the soonest if that did not count.
        let first = (n < 4).then(verifier);
        let name = format!("p-{n:03}");
        let made =
            home.store
                .create_account(&name, Role::Viewer, None, first, Vouch::Host, &by(), NOW);
        let account = made.unwrap().unwrap();
        home.token(&format!("t-{n}"), &account, None);
        let at = Some(UnixSeconds::new(LOGIN - 1000 + n));
        put_outside_identity(&home.store, &name, &account.id, HOME, at).unwrap();
    }
    let (now, until) = (UnixSeconds::new(LOGIN), UnixSeconds::new(end));
    let found = home.store.tokens_resting(now, until).unwrap();
    let names: Vec<_> = found.into_iter().map(|one| one.account).collect();
    let wanted: Vec<_> = (4..104).map(|n| format!("p-{n:03}")).collect();
    assert_eq!(names, wanted);
}
