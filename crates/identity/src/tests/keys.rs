//! The reader of the keys. Each bound is held here, at the reader, and not at a signature that fails.

use serde_json::{Value, json};

use super::fixtures::{
    Signer, claims, decode, encode, key_set, keys, login_with, metadata, with, without,
};
use crate::keys::{KeyProblem, KeySet, KeySetProblem};
use crate::signature::PublicKey;
use crate::token::{Kid, TokenProblem};
use crate::{ANSWER_MAX, JsonProblem};

/// Why the one key `jwk` cannot be used, or `None` where it can.
fn problem(jwk: Value) -> Option<KeyProblem> {
    let set = key_set(vec![jwk]);
    let (_, key) = set.entries().next().unwrap();
    key.as_ref().err().copied()
}

fn rsa(modulus: &[u8], exponent: &[u8]) -> Option<KeyProblem> {
    let changes = json!({"n": encode(modulus), "e": encode(exponent)});
    problem(with(Signer::Rsa.jwk(), changes))
}

#[test]
fn the_keys_of_the_provider_read() {
    let set = keys();
    let read: Vec<_> = set.entries().collect();
    assert_eq!(read.len(), 3);
    assert_eq!(read[0].0, Some("rsa"));
    let Ok(PublicKey::Rsa { modulus, exponent }) = read[0].1 else {
        panic!("{:?}", read[0]);
    };
    assert_eq!((modulus.len(), &exponent[..]), (256, &[1, 0, 1][..]));
    let Ok(PublicKey::P256(point)) = read[1].1 else {
        panic!("{:?}", read[1]);
    };
    // The octets that RFC 7515 appendix A.3 gives for the point start and end with these.
    assert_eq!(
        (point[0], point[1], point[33], point[64]),
        (4, 127, 199, 173)
    );
    let Ok(PublicKey::Ed25519(key)) = read[2].1 else {
        panic!("{:?}", read[2]);
    };
    // RFC 8037 appendix A.1.
    assert_eq!((key[0], key[31]), (0xd7, 0x1a));
}

/// Break: the least size at 1,024 bits, or one bit off at either end.
#[test]
fn an_rsa_modulus_has_2048_to_4096_bits() {
    let modulus = |octets: usize, first: u8| {
        let mut modulus = vec![0xff; octets];
        modulus[0] = first;
        modulus
    };
    let size = Some(KeyProblem::ModulusSize);
    for (octets, first, outcome) in [
        (128, 0xff, size),
        (256, 0x7f, size),
        (256, 0x80, None),
        (512, 0xff, None),
        (513, 0x01, size),
        (257, 0x00, Some(KeyProblem::LeadingZero)),
        (0, 0, size),
    ] {
        let modulus = match octets {
            0 => Vec::new(),
            _ => modulus(octets, first),
        };
        assert_eq!(rsa(&modulus, &[1, 0, 1]), outcome, "{octets} {first}");
    }
}

/// Break: take an even exponent, or 1.
#[test]
fn an_rsa_exponent_is_odd_and_in_range() {
    let modulus = decode(Signer::Rsa.jwk()["n"].as_str().unwrap());
    let bad = Some(KeyProblem::Exponent);
    for (exponent, outcome) in [
        (&[][..], bad),
        (&[0], bad),
        (&[1], bad),
        (&[2], bad),
        (&[3], None),
        (&[4], bad),
        (&[1, 0, 0], bad),
        (&[1, 0, 1], None),
        (&[0, 1, 0, 1], bad),
        (&[1, 0xff, 0xff, 0xff, 0xff], None),
        (&[2, 0, 0, 0, 1], bad),
        (&[0xff; 9], bad),
    ] {
        assert_eq!(rsa(&modulus, exponent), outcome, "{exponent:?}");
    }
}

#[test]
fn a_number_of_a_curve_has_32_octets() {
    for (signer, names) in [(Signer::Ec, &["x", "y"][..]), (Signer::Ed, &["x"])] {
        for name in names {
            for (octets, outcome) in [(31, true), (32, false), (33, true)] {
                let jwk = with(signer.jwk(), json!({(*name): encode(vec![1; octets])}));
                let outcome = outcome.then_some(KeyProblem::Length);
                assert_eq!(problem(jwk), outcome, "{signer:?} {name} {octets}");
            }
        }
    }
}

#[test]
fn a_key_that_cannot_be_used_says_why() {
    let ed = |changes| problem(with(Signer::Ed.jwk(), changes));
    let ec = |changes| problem(with(Signer::Ec.jwk(), changes));
    for (found, expected) in [
        (ed(json!({})), None),
        (
            ed(json!({"kty": "oct", "k": "AAAA"})),
            Some(KeyProblem::Kind),
        ),
        (ed(json!({"kty": "okp"})), Some(KeyProblem::Kind)),
        (ed(json!({"crv": "X25519"})), Some(KeyProblem::Curve)),
        (ec(json!({"crv": "P-384"})), Some(KeyProblem::Curve)),
        (ec(json!({"crv": "Ed25519"})), Some(KeyProblem::Curve)),
        (ed(json!({"use": "sig"})), None),
        (ed(json!({"use": "enc"})), Some(KeyProblem::Use)),
        (ed(json!({"use": null})), Some(KeyProblem::Use)),
        (ed(json!({"key_ops": ["sign", "verify"]})), None),
        (ed(json!({"key_ops": ["sign"]})), Some(KeyProblem::Use)),
        (ed(json!({"key_ops": "verify"})), Some(KeyProblem::Use)),
        (ed(json!({"alg": "EdDSA"})), None),
        (ed(json!({"alg": "RS256"})), Some(KeyProblem::Algorithm)),
        (ed(json!({"alg": "RSA-OAEP"})), Some(KeyProblem::Algorithm)),
        (ed(json!({"kid": 1})), Some(KeyProblem::Kid)),
        (ed(json!({"kid": "k".repeat(256)})), None),
        (ed(json!({"kid": "k".repeat(257)})), Some(KeyProblem::Kid)),
        (ed(json!({"x": 1})), Some(KeyProblem::Encoding)),
        (ed(json!({"x": "a+b/"})), Some(KeyProblem::Encoding)),
        (
            problem(without(Signer::Ec.jwk(), "y")),
            Some(KeyProblem::Encoding),
        ),
        (problem(json!("a key")), Some(KeyProblem::NotObject)),
    ] {
        assert_eq!(found, expected);
    }
}

/// A provider publishes keys for encryption beside those for signatures. Break: the first key that
/// cannot be used refuses the set.
#[test]
fn a_key_that_cannot_be_used_takes_no_other_down() {
    let set = key_set(vec![
        json!({"kid": "enc", "kty": "RSA", "use": "enc", "alg": "RSA-OAEP"}),
        json!({"kid": "oct", "kty": "oct", "k": "AAAA"}),
        json!(7),
        with(Signer::Ed.jwk(), json!({"kid": "old", "x": "AAAA"})),
        Signer::Ed.jwk(),
    ]);
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims().to_string());
    assert!(login_with(&token, &set).is_ok());
}

/// Only the crypto call knows whether a point is on its curve, so such a key reads, and checks
/// nothing.
#[test]
fn a_point_off_the_curve_checks_nothing() {
    let jwk = with(Signer::Ec.jwk(), json!({"x": encode([1; 32])}));
    assert_eq!(problem(jwk.clone()), None);
    let token = Signer::Ec.token(&Signer::Ec.header().to_string(), &claims().to_string());
    assert_eq!(
        login_with(&token, &key_set(vec![jwk])),
        Err(TokenProblem::Signature(Kid::Sent))
    );
}

/// 64 keys and 256 KiB are read whole, and one more of either refuses the set.
#[test]
fn a_set_has_bounds() {
    let read =
        |body: &str| KeySet::read(&metadata(), body.as_bytes()).map(|set| set.entries().count());
    let body = |count: usize| json!({"keys": vec![Signer::Ed.jwk(); count]}).to_string();
    assert_eq!(read(&body(0)), Ok(0));
    assert_eq!(read(&body(64)), Ok(64));
    assert_eq!(read(&body(65)), Err(KeySetProblem::TooMany));

    let text = body(1);
    let padded = |length: usize| format!("{text}{}", " ".repeat(length - text.len()));
    assert_eq!(read(&padded(ANSWER_MAX)), Ok(1));
    assert_eq!(read(&padded(ANSWER_MAX + 1)), Err(KeySetProblem::TooLong));

    let deep = |lists: usize| {
        let nested = format!("{}{}", "[".repeat(lists), "]".repeat(lists));
        text.replacen('{', &format!(r#"{{"deep":{nested},"#), 1)
    };
    assert_eq!(read(&deep(31)), Ok(1));
    assert_eq!(
        read(&deep(32)),
        Err(KeySetProblem::Json(JsonProblem::TooDeep))
    );
    // Past the bound of the parser under this one: a refusal, and no overflow of the stack.
    assert_eq!(
        read(&"[".repeat(100_000)),
        Err(KeySetProblem::Json(JsonProblem::TooDeep))
    );
}

#[test]
fn an_answer_that_is_no_set_is_refused() {
    let read = |body: &str| KeySet::read(&metadata(), body.as_bytes()).map(drop);
    for body in ["[]", "{}", r#"{"keys":{}}"#, r#"{"keys":null}"#] {
        assert_eq!(read(body), Err(KeySetProblem::NoList), "{body}");
    }
    assert_eq!(read("{"), Err(KeySetProblem::Json(JsonProblem::Syntax)));
    assert_eq!(
        read(r#"{"keys":[]} []"#),
        Err(KeySetProblem::Json(JsonProblem::Syntax))
    );
    for body in [
        r#"{"keys":[],"keys":[]}"#,
        r#"{"keys":[{"kid":"a","kid":"b"}]}"#,
    ] {
        assert_eq!(
            read(body),
            Err(KeySetProblem::Json(JsonProblem::Repeated)),
            "{body}"
        );
    }
}
