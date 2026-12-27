//! The claims of a token whose signature holds. Every token here is signed by the provider.

use serde_json::{Value, json};
use tadoru_core::{Clock, UnixSeconds};

use super::fixtures::{
    CLIENT, ISSUER, NOW, Signer, claims, confirmed, expected, expected_confirmation, issuer, keys,
    login, login_with, with, without,
};
use crate::{Claim, Expected, JsonProblem, PersonGroups, TokenProblem, check_id_token};

/// A good token with `changes` in its claims.
fn changed(changes: Value) -> Result<(), TokenProblem> {
    login(&with(claims(), changes)).map(drop)
}

/// A good token read at `now` with this clock.
fn at(claims: &Value, now: i64, clock: Clock) -> Result<(), TokenProblem> {
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims.to_string());
    let issuer = issuer();
    let expected = Expected {
        now: UnixSeconds::new(now),
        clock,
        ..expected(&issuer)
    };
    check_id_token(&token, &keys(), &expected).map(drop)
}

/// Break: compare with the `/` at the end taken off, or with no case.
#[test]
fn the_issuer_is_the_same_text() {
    assert_eq!(changed(json!({"iss": ISSUER})), Ok(()));
    for other in [
        "https://id.example/o/tadoru",
        "https://id.example/o/tadoru//",
        "https://ID.example/o/tadoru/",
        "https://id.example:443/o/tadoru/",
        "https://other.example/",
        "",
    ] {
        assert_eq!(
            changed(json!({"iss": other})),
            Err(TokenProblem::Issuer),
            "{other}"
        );
    }
}

/// Break: one entry that is this client is enough.
#[test]
fn the_token_is_for_this_client_alone() {
    for good in [json!(CLIENT), json!([CLIENT]), json!([CLIENT, CLIENT])] {
        assert_eq!(changed(json!({"aud": good})), Ok(()), "{good}");
    }
    for other in [
        json!("other"),
        json!("TADORU"),
        json!(["other"]),
        json!([CLIENT, "other"]),
        json!(["other", CLIENT]),
        json!([]),
    ] {
        assert_eq!(
            changed(json!({"aud": other})),
            Err(TokenProblem::Audience),
            "{other}"
        );
    }
    for form in [
        json!(null),
        json!({}),
        json!([CLIENT, 1]),
        json!([[CLIENT]]),
    ] {
        assert_eq!(
            changed(json!({"aud": form})),
            Err(TokenProblem::WrongForm(Claim::Aud)),
            "{form}"
        );
    }
}

/// Break: do not read `azp`.
#[test]
fn the_token_was_given_to_this_client() {
    assert_eq!(changed(json!({"azp": CLIENT})), Ok(()));
    assert_eq!(
        changed(json!({"azp": "other"})),
        Err(TokenProblem::AuthorizedParty)
    );
    for form in [json!(null), json!([CLIENT]), json!(1)] {
        assert_eq!(
            changed(json!({"azp": form})),
            Err(TokenProblem::WrongForm(Claim::Azp)),
            "{form}"
        );
    }
}

/// An old token of the same person, played again. An empty value fits nothing, also where the
/// caller expects one. Break: a token with an empty `nonce` passes.
#[test]
fn the_token_belongs_to_this_login() {
    for other in ["another", "", "N-0S6_WZA2MJ"] {
        assert_eq!(
            changed(json!({"nonce": other})),
            Err(TokenProblem::Nonce),
            "{other}"
        );
    }
    let token = Signer::Ed.token(
        &Signer::Ed.header().to_string(),
        &with(claims(), json!({"nonce": ""})).to_string(),
    );
    let issuer = issuer();
    let careless = Expected {
        nonce: "",
        ..expected(&issuer)
    };
    assert_eq!(
        check_id_token(&token, &keys(), &careless),
        Err(TokenProblem::Nonce)
    );
}

/// Each claim that a login needs, left out and as another kind of value. Break: a default for one.
#[test]
fn a_claim_that_is_needed_has_to_be_there() {
    for claim in [
        Claim::Iss,
        Claim::Sub,
        Claim::Aud,
        Claim::Exp,
        Claim::Iat,
        Claim::Nonce,
    ] {
        assert_eq!(
            login(&without(claims(), claim.name())),
            Err(TokenProblem::Missing(claim))
        );
        for form in [json!(null), json!(true), json!({})] {
            assert_eq!(
                changed(json!({(claim.name()): form})),
                Err(TokenProblem::WrongForm(claim)),
                "{claim:?} {form}"
            );
        }
    }
    // A login does not ask for the time of the login at the provider.
    assert_eq!(login(&without(claims(), "auth_time")).map(drop), Ok(()));
}

/// Each limit, with one second on both sides. Breaks: `<=` for `<` at each of them, and another
/// number of seconds.
#[test]
fn the_times_of_a_token_have_60_seconds_of_room() {
    let expired = Err(TokenProblem::Expired);
    let early = Err(TokenProblem::NotYetValid);
    let ahead = Err(TokenProblem::IssuedAhead);
    let old = Err(TokenProblem::TooOld);
    for (claim, seconds, outcome) in [
        ("exp", -61, expired),
        ("exp", -60, expired),
        ("exp", -59, Ok(())),
        ("nbf", 59, Ok(())),
        ("nbf", 60, Ok(())),
        ("nbf", 61, early),
        ("iat", 59, Ok(())),
        ("iat", 60, Ok(())),
        ("iat", 61, ahead),
        ("iat", -659, Ok(())),
        ("iat", -660, Ok(())),
        ("iat", -661, old),
    ] {
        assert_eq!(
            changed(json!({claim: NOW + seconds})),
            outcome,
            "{claim} {seconds}"
        );
    }
}

/// RFC 7519 section 2 lets a time have a fraction. The least time of a rule is
/// compared with the second before, and the most with the second after, so no limit widens. Breaks:
/// the other side, one for each limit.
#[test]
fn a_part_of_a_second_is_read() {
    let now = NOW as f64;
    for (claim, seconds, outcome) in [
        ("exp", -59.25, Err(TokenProblem::Expired)),
        ("exp", -58.75, Ok(())),
        ("nbf", 59.75, Ok(())),
        ("nbf", 60.25, Err(TokenProblem::NotYetValid)),
        ("iat", 59.75, Ok(())),
        ("iat", 60.25, Err(TokenProblem::IssuedAhead)),
        ("iat", -659.75, Ok(())),
        ("iat", -660.25, Err(TokenProblem::TooOld)),
        ("iat", -660.75, Err(TokenProblem::TooOld)),
    ] {
        assert_eq!(
            changed(json!({claim: now + seconds})),
            outcome,
            "{claim} {seconds}"
        );
    }
}

/// A time is a number from 0 to 2^53, also in the claims that can be left out.
#[test]
fn a_time_of_another_form_is_refused() {
    const LAST: i64 = 1 << 53;
    assert_eq!(changed(json!({"exp": LAST})), Ok(()));
    assert_eq!(changed(json!({"exp": 9.007_199_254_740_992e15})), Ok(()));
    assert_eq!(changed(json!({"nbf": 0})), Ok(()));
    for form in [
        json!(LAST + 1),
        json!(u64::MAX),
        json!(1e300),
        json!(-1),
        json!(-0.5),
        json!("1800000000"),
        json!(null),
        json!([NOW]),
    ] {
        for claim in [Claim::Exp, Claim::Nbf, Claim::Iat] {
            assert_eq!(
                changed(json!({(claim.name()): form})),
                Err(TokenProblem::WrongForm(claim)),
                "{claim:?} {form}"
            );
        }
    }
}

/// The ends of the clock overflow nothing. Break: the arithmetic in 64 bits.
#[test]
fn the_ends_of_the_clock_are_judged() {
    let last = with(claims(), json!({"exp": 1_i64 << 53, "nbf": 0}));
    for (now, outcome) in [
        (i64::MAX, Err(TokenProblem::Expired)),
        (i64::MIN, Err(TokenProblem::NotYetValid)),
    ] {
        assert_eq!(at(&last, now, Clock::Synchronized), outcome);
    }
    let no_start = without(last, "nbf");
    assert_eq!(
        at(&no_start, i64::MIN, Clock::Synchronized),
        Err(TokenProblem::IssuedAhead)
    );
    for (started_at, outcome) in [
        (i64::MIN, Ok(())),
        (i64::MAX, Err(TokenProblem::LoginTooOld)),
    ] {
        assert_eq!(confirmed(&claims(), started_at).map(drop), outcome);
    }
}

/// A clock that is wrong for certain judges nothing, and each other verdict does. Break: do not ask
/// the clock.
#[test]
fn a_wrong_clock_judges_no_token() {
    for clock in Clock::ALL {
        let outcome = match clock {
            Clock::Wrong => Err(TokenProblem::ClockWrong),
            Clock::Unconfirmed | Clock::Synchronized | Clock::Assumed => Ok(()),
        };
        assert_eq!(at(&claims(), NOW, clock), outcome, "{clock:?}");
    }
}

/// An old login at the provider is no fresh one. Breaks: a missing `auth_time` passes; `<=` for `<`
/// at each limit; the other side of a part
/// of a second.
#[test]
fn a_confirmation_needs_a_login_since_it_began() {
    const START: i64 = NOW - 100;
    let logged_in =
        |time: Value| confirmed(&with(claims(), json!({"auth_time": time})), START).map(drop);
    let old = Err(TokenProblem::LoginTooOld);
    let ahead = Err(TokenProblem::LoginAhead);
    for (time, outcome) in [
        (START - 61, old),
        (START - 60, Ok(())),
        (START - 59, Ok(())),
        (NOW + 59, Ok(())),
        (NOW + 60, Ok(())),
        (NOW + 61, ahead),
    ] {
        assert_eq!(logged_in(json!(time)), outcome, "{time}");
    }
    let start = START as f64;
    assert_eq!(logged_in(json!(start - 60.25)), old);
    assert_eq!(logged_in(json!(start - 59.75)), Ok(()));
    assert_eq!(logged_in(json!(NOW as f64 + 59.75)), Ok(()));
    assert_eq!(logged_in(json!(NOW as f64 + 60.25)), ahead);
    assert_eq!(logged_in(json!(NOW as f64 + 60.75)), ahead);

    assert_eq!(
        confirmed(&without(claims(), "auth_time"), START).map(drop),
        Err(TokenProblem::Missing(Claim::AuthTime))
    );
    assert_eq!(
        logged_in(json!(null)),
        Err(TokenProblem::WrongForm(Claim::AuthTime))
    );
    // The same old login is good for a login.
    assert_eq!(changed(json!({"auth_time": START - 61})), Ok(()));
}

/// A confirmation passes each check of a login too, and gives the same person.
#[test]
fn a_confirmation_is_checked_as_a_login() {
    let person = with(claims(), json!({"groups": ["dns-admins"]}));
    assert_eq!(
        confirmed(&person, NOW).unwrap().person(),
        login(&person).unwrap().person()
    );
    for (changes, problem) in [
        (json!({"nonce": "another"}), TokenProblem::Nonce),
        (json!({"aud": "other"}), TokenProblem::Audience),
        (json!({"exp": NOW - 60}), TokenProblem::Expired),
        (json!({"sub": ""}), TokenProblem::WrongForm(Claim::Sub)),
    ] {
        assert_eq!(confirmed(&with(claims(), changes), NOW), Err(problem));
    }
    let forged = Signer::Stranger.token(&Signer::Ed.header().to_string(), &person.to_string());
    let issuer = issuer();
    let read = crate::check_confirmation(&forged, &keys(), expected_confirmation(&issuer, NOW));
    assert_eq!(read, Err(TokenProblem::Signature(crate::Kid::Sent)));
}

/// `sub` has 1 to 255 ASCII characters (OpenID Connect Core section 2), and goes to a log line, so it
/// holds no end of a line. Break: take each character that is no control character.
#[test]
fn the_id_of_a_person_has_a_bound() {
    for good in ["a".repeat(255), "auth0|7 ~".to_owned()] {
        let read = login(&with(claims(), json!({"sub": good}))).unwrap();
        assert_eq!(read.person().subject(), good);
    }
    for bad in [
        "",
        &"a".repeat(256),
        "a\nb",
        "a\u{1b}[2J",
        "a\u{7f}b",
        "a\u{85}b",
        "J\u{f6}rg",
    ] {
        assert_eq!(
            changed(json!({"sub": bad})),
            Err(TokenProblem::WrongForm(Claim::Sub)),
            "{bad:?}"
        );
    }
}

/// `serde_json` alone takes the last of the two. Break: keep the last one.
#[test]
fn a_repeated_claim_is_refused() {
    let good = claims().to_string();
    let twice = good.replacen('{', r#"{"sub":"admin","#, 1);
    let read = |payload: &str| {
        login_with(
            &Signer::Ed.token(&Signer::Ed.header().to_string(), payload),
            &keys(),
        )
        .map(drop)
    };
    assert_eq!(read(&good), Ok(()));
    let last_wins: Value = serde_json::from_str(&twice).unwrap();
    assert_eq!(last_wins["sub"], "248289761001");
    assert_eq!(
        read(&twice),
        Err(TokenProblem::Payload(JsonProblem::Repeated))
    );
    assert_eq!(
        read("not JSON"),
        Err(TokenProblem::Payload(JsonProblem::Syntax))
    );
    assert_eq!(read("[]"), Err(TokenProblem::PayloadForm));
}

/// The names of a person only make a name here, so one that does not read is as if it was not sent.
#[test]
fn a_name_that_does_not_read_is_not_there() {
    let names = |value: Value| {
        let claims = with(
            claims(),
            json!({"preferred_username": value, "name": value}),
        );
        let read = login(&claims).unwrap();
        let person = read.person();
        assert_eq!(person.name(), person.preferred_username());
        person.name().map(str::to_owned)
    };
    assert_eq!(names(json!("alice")).as_deref(), Some("alice"));
    let longest = "a".repeat(1024);
    assert_eq!(names(json!(longest)), Some(longest));
    for value in [
        json!("a".repeat(1025)),
        json!(""),
        json!(null),
        json!(["alice"]),
    ] {
        assert_eq!(names(value.clone()), None, "{value}");
    }
    let read = login(&claims()).unwrap();
    assert_eq!(read.person().name(), None);
    // Each of the two comes from its own claim.
    let read = login(&with(
        claims(),
        json!({"preferred_username": "alice", "name": "Alice B"}),
    ));
    let read = read.unwrap();
    assert_eq!(read.person().preferred_username(), Some("alice"));
    assert_eq!(read.person().name(), Some("Alice B"));
}

/// The four answers about the groups stay apart: not sent, another form, all of them, and a part.
/// Break: a list that is too long reads as not sent.
#[test]
fn the_groups_say_what_was_sent() {
    let groups = |value: Value| {
        let read = login(&with(claims(), json!({"groups": value}))).unwrap();
        read.person().groups().clone()
    };
    let sent = |names: &[&str], cut| PersonGroups::Sent {
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        cut,
    };
    assert_eq!(
        login(&claims()).unwrap().person().groups(),
        &PersonGroups::NotSent
    );
    assert_eq!(groups(json!([])), sent(&[], false));
    assert_eq!(groups(json!("one")), sent(&["one"], false));
    assert_eq!(
        groups(json!(["b", "a", "B"])),
        sent(&["b", "a", "B"], false)
    );
    for form in [
        json!(null),
        json!({"a": 1}),
        json!(["a", 1]),
        json!([["a"]]),
        json!(true),
    ] {
        assert_eq!(groups(form.clone()), PersonGroups::Unreadable, "{form}");
    }
    let longest = "g".repeat(1024);
    assert_eq!(groups(json!([longest, "a"])), sent(&[&longest, "a"], false));
    assert_eq!(
        groups(json!([format!("{longest}g"), "a", ""])),
        sent(&["a"], true)
    );

    let many: Vec<String> = (0..1001).map(|number| format!("g{number}")).collect();
    let all = |count: usize, cut| PersonGroups::Sent {
        names: many[..count].to_vec(),
        cut,
    };
    assert_eq!(groups(json!(many[..1000])), all(1000, false));
    assert_eq!(groups(json!(many)), all(1000, true));
}

/// The name of the claim is one member, whatever characters it has.
#[test]
fn the_claim_of_the_groups_has_the_name_that_is_set() {
    let claims = with(
        claims(),
        json!({"realm.roles": ["a"], "realm": {"roles": ["b"]}, "groups": ["c"]}),
    );
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims.to_string());
    let issuer = issuer();
    let expected = Expected {
        groups_claim: "realm.roles",
        ..expected(&issuer)
    };
    let read = check_id_token(&token, &keys(), &expected).unwrap();
    let names = vec!["a".to_owned()];
    assert_eq!(
        read.person().groups(),
        &PersonGroups::Sent { names, cut: false }
    );
}
