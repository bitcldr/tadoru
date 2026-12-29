//! The form, the header, the key and the signature of a token.

use serde_json::json;

use super::fixtures::{
    ISSUER, NOW, Signer, claims, decode, encode, expected, issuer, key_set, keys, login,
    login_with, with, without,
};
use crate::fuzzing::{keys_of_the_rfcs, vectors};
use crate::keys::{KeyProblem, KeySet};
use crate::token::{Kid, TokenProblem, verify};
use crate::{ANSWER_MAX, Issuer, JsonProblem, Metadata, check_id_token};

/// A login with the claims of a good token under `header`, signed by `signer`.
fn under(signer: Signer, header: serde_json::Value) -> Result<(), TokenProblem> {
    let token = signer.token(&header.to_string(), &claims().to_string());
    login_with(&token, &keys()).map(drop)
}

/// A good header of the Ed25519 key with `changes`.
fn header(changes: serde_json::Value) -> Result<(), TokenProblem> {
    under(Signer::Ed, with(Signer::Ed.header(), changes))
}

/// The examples of RFC 7515 appendix A.2 and A.3 and of RFC 8037 appendix A.4, whose payloads are
/// no ID tokens, and the last one no JSON: the signature does not depend on the payload. The second
/// signature of the input of A.3 is as good as the first.
#[test]
fn the_signatures_of_the_rfcs_hold() {
    let keys = KeySet::read(&super::fixtures::metadata(), keys_of_the_rfcs().as_bytes()).unwrap();
    let joe = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";
    for (token, payload) in [
        (vectors::RS256, joe),
        (vectors::ES256, joe),
        (vectors::ES256_AGAIN, joe),
        (vectors::EDDSA, "Example of Ed25519 signing"),
    ] {
        let verified = verify(token, &keys).map_err(|problem| (token, problem));
        assert_eq!(verified.unwrap().payload(), payload.as_bytes());
    }
    assert_ne!(vectors::ES256, vectors::ES256_AGAIN);
}

/// A good token of each algorithm logs its person in. Each other test changes one thing of it.
#[test]
fn a_good_token_logs_in() {
    for signer in Signer::OF_THE_PROVIDER {
        let token = signer.token(&signer.header().to_string(), &claims().to_string());
        let read = login_with(&token, &keys()).unwrap();
        assert_eq!(read.person().subject(), "248289761001", "{signer:?}");
    }
}

/// One bit of the claims, of the header or of the signature. Break: `verify` answers yes for one of
/// the algorithms.
#[test]
fn a_changed_token_has_no_good_signature() {
    for signer in Signer::OF_THE_PROVIDER {
        let good = signer.token(&signer.header().to_string(), &claims().to_string());
        let parts: Vec<&str> = good.split('.').collect();
        let other_claims = encode(with(claims(), json!({"sub": "admin"})).to_string());
        let other_header = encode(with(signer.header(), json!({"typ": "jwt"})).to_string());
        let mut signature = decode(parts[2]);
        signature[10] ^= 1;
        for changed in [
            format!("{}.{other_claims}.{}", parts[0], parts[2]),
            format!("{other_header}.{}.{}", parts[1], parts[2]),
            format!("{}.{}.{}", parts[0], parts[1], encode(&signature)),
            format!("{}.{}.", parts[0], parts[1]),
            format!("{}.{}.{}", parts[0], parts[1], encode(&signature[1..])),
        ] {
            assert_eq!(
                login_with(&changed, &keys()),
                Err(TokenProblem::Signature(Kid::Sent)),
                "{signer:?}"
            );
        }
    }
}

/// An ECDSA signature of zeros, which a check with no test of its range takes for each input.
#[test]
fn a_signature_of_zeros_does_not_hold() {
    for signer in [Signer::Ec, Signer::Ed] {
        let good = signer.token(&signer.header().to_string(), &claims().to_string());
        let input = good.rsplit_once('.').unwrap().0;
        let token = format!("{input}.{}", encode([0; 64]));
        assert_eq!(
            login_with(&token, &keys()),
            Err(TokenProblem::Signature(Kid::Sent)),
            "{signer:?}"
        );
    }
}

/// `none` is refused before a key is looked up, whether a signature stands there or not, and in
/// another case it is a word that nobody knows. Break: take `none` as the algorithm of the key.
#[test]
fn a_token_with_no_signature_is_refused() {
    let unsigned = |word: &str| {
        let header = with(Signer::Ed.header(), json!({"alg": word}));
        let token = Signer::Ed.token(&header.to_string(), &claims().to_string());
        let input = token.rsplit_once('.').unwrap().0.to_owned();
        [
            login_with(&format!("{input}."), &keys()),
            login_with(&token, &keys()),
        ]
    };
    for read in unsigned("none") {
        assert_eq!(read, Err(TokenProblem::Unsigned));
    }
    for word in ["None", "nOnE", "NONE"] {
        for read in unsigned(word) {
            assert_eq!(read, Err(TokenProblem::Algorithm), "{word}");
        }
    }
}

/// The public key as the secret of `HS256`, in both forms that a forger has. The reason is the
/// algorithm and never the signature. Break: read `HS256` as the algorithm of the key.
#[test]
fn a_token_with_a_shared_secret_is_refused() {
    let public = Signer::Rsa.jwk();
    for secret in [
        decode(public["n"].as_str().unwrap()),
        public.to_string().into_bytes(),
    ] {
        for word in ["HS256", "HS384", "HS512"] {
            let header = with(Signer::Rsa.header(), json!({"alg": word}));
            let input = format!(
                "{}.{}",
                encode(header.to_string()),
                encode(claims().to_string())
            );
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
            let token = format!(
                "{input}.{}",
                encode(ring::hmac::sign(&key, input.as_bytes()))
            );
            assert_eq!(login_with(&token, &keys()), Err(TokenProblem::SharedSecret));
        }
    }
}

/// Words that are close to the three, and algorithms that this server does not take.
#[test]
fn another_algorithm_is_refused() {
    for word in [
        "RS384", "PS256", "ES384", "ES256K", "Ed448", "ESP256", "ESP384", "ed25519", "eddsa",
        "RS256 ", "",
    ] {
        assert_eq!(
            header(json!({"alg": word})),
            Err(TokenProblem::Algorithm),
            "{word}"
        );
    }
    assert_eq!(header(json!({"alg": null})), Err(TokenProblem::HeaderForm));
    let bare = without(Signer::Ed.header(), "alg");
    assert_eq!(under(Signer::Ed, bare), Err(TokenProblem::HeaderForm));
}

/// RFC 8037 names the algorithm `EdDSA`, and RFC 9864 `Ed25519`. Each name in the header goes with
/// each name in the key, and with none. Break: take one of the names alone.
#[test]
fn an_ed25519_signature_has_two_names() {
    for word in ["EdDSA", "Ed25519"] {
        let header = with(Signer::Ed.header(), json!({"alg": word}));
        let token = Signer::Ed.token(&header.to_string(), &claims().to_string());
        assert!(login_with(&token, &key_set(vec![Signer::Ed.jwk()])).is_ok());
        for of_key in ["EdDSA", "Ed25519"] {
            let set = key_set(vec![with(Signer::Ed.jwk(), json!({"alg": of_key}))]);
            assert_eq!(
                login_with(&token, &set).map(drop),
                Ok(()),
                "{word} {of_key}"
            );
        }
        for of_key in ["Ed448", "ES256"] {
            let set = key_set(vec![with(Signer::Ed.jwk(), json!({"alg": of_key}))]);
            assert_eq!(
                login_with(&token, &set),
                Err(TokenProblem::KeyUnusable(KeyProblem::Algorithm)),
                "{word} {of_key}"
            );
        }
        // The new name picks a key of its own kind too.
        for named in ["rsa", "ec"] {
            let header = with(header.clone(), json!({"kid": named}));
            assert_eq!(under(Signer::Ed, header), Err(TokenProblem::KeyMismatch));
        }
    }
}

/// The signature holds with the key of the algorithm, and the `kid` names a key of another kind.
/// Break: find the key by its `kid` alone.
#[test]
fn a_key_of_another_kind_is_refused() {
    for signer in Signer::OF_THE_PROVIDER {
        for named in Signer::OF_THE_PROVIDER {
            let expected = match signer == named {
                true => Ok(()),
                false => Err(TokenProblem::KeyMismatch),
            };
            let header = with(signer.header(), json!({"kid": named.kid()}));
            assert_eq!(under(signer, header), expected, "{signer:?} {named:?}");
        }
    }
}

/// A key in the token is the key of whoever made the token. Break: take `jwk` where the `kid` is
/// not known.
#[test]
fn a_key_in_the_token_is_not_read() {
    let own = json!({
        "jwk": Signer::Stranger.jwk(),
        "jku": "https://stranger.example/keys",
        "x5u": "https://stranger.example/certificate",
        "x5c": ["AA=="],
    });
    let with_own = |changes| with(with(Signer::Ed.header(), own.clone()), changes);
    assert_eq!(
        under(Signer::Stranger, with_own(json!({}))),
        Err(TokenProblem::Signature(Kid::Sent))
    );
    assert_eq!(
        under(Signer::Stranger, with_own(json!({"kid": "stranger"}))),
        Err(TokenProblem::UnknownKey(Kid::Sent))
    );
    assert_eq!(
        under(Signer::Stranger, without(with_own(json!({})), "kid")),
        Err(TokenProblem::Signature(Kid::Missing))
    );
    // The same members beside a signature of the provider change nothing.
    assert_eq!(under(Signer::Ed, with_own(json!({}))), Ok(()));
}

/// Two providers with one `kid`. The keys of one never check a token of the other, also where a
/// caller crosses them. Breaks: leave out the comparison of the two issuers; leave the issuer out of
/// the person.
#[test]
fn keys_check_the_tokens_of_their_own_issuer_alone() {
    const OTHER: &str = "https://other.example/";
    let other = Issuer::parse(OTHER).unwrap();
    let document = super::fixtures::METADATA.replace(ISSUER, OTHER);
    let metadata = Metadata::read(document.as_bytes(), &other).unwrap();
    let key = with(Signer::Stranger.jwk(), json!({"kid": "ed"}));
    let body = json!({"keys": [key]}).to_string();
    let others = KeySet::read(&metadata, body.as_bytes()).unwrap();

    let ours = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims().to_string());
    // Signed by the key of the other issuer, with the claims of this one: a set that carried no
    // issuer would take it.
    let theirs = Signer::Stranger.token(&Signer::Ed.header().to_string(), &claims().to_string());
    let here = issuer();
    let crossed = Err(TokenProblem::KeysOfAnotherIssuer);
    assert_eq!(check_id_token(&theirs, &others, &expected(&here)), crossed);
    assert_eq!(check_id_token(&ours, &others, &expected(&here)), crossed);
    assert_eq!(check_id_token(&ours, &keys(), &expected(&other)), crossed);
    // Each with its own.
    assert!(check_id_token(&ours, &keys(), &expected(&here)).is_ok());
    let claims = with(claims(), json!({"iss": OTHER}));
    let theirs = Signer::Stranger.token(&Signer::Ed.header().to_string(), &claims.to_string());
    let there = check_id_token(&theirs, &others, &expected(&other)).unwrap();
    let here = check_id_token(&ours, &keys(), &expected(&here)).unwrap();
    // One subject at two issuers is two persons.
    assert_eq!(there.person().subject(), here.person().subject());
    assert_eq!(there.person().issuer(), &other);
    assert_eq!(here.person().issuer(), &issuer());
    assert_ne!(there.person(), here.person());
}

/// The `kid` picks one key or none, and no second one is tried. Break: take the first of two.
#[test]
fn a_token_has_one_key_or_none() {
    let read =
        |token: &str, set: Vec<serde_json::Value>| login_with(token, &key_set(set)).map(drop);
    let (ed, rsa) = (Signer::Ed.jwk(), Signer::Rsa.jwk());
    let twin = with(Signer::Stranger.jwk(), json!({"kid": "ed"}));
    let named = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims().to_string());
    let nameless = without(Signer::Ed.header(), "kid").to_string();
    let nameless = Signer::Ed.token(&nameless, &claims().to_string());

    let two = Err(TokenProblem::KeyAmbiguous(Kid::Sent));
    assert_eq!(read(&named, vec![ed.clone(), twin.clone()]), two);
    assert_eq!(read(&named, vec![twin.clone(), ed.clone()]), two);
    // A key of the same name that cannot be used leaves the choice open too. One of another name
    // does not. Break: drop the keys that cannot be used before the count.
    let broken = json!({"kid": "ed", "kty": "oct", "k": "c2VjcmV0"});
    assert_eq!(read(&named, vec![ed.clone(), broken.clone()]), two);
    assert_eq!(read(&named, vec![broken.clone(), ed.clone()]), two);
    assert_eq!(read(&nameless, vec![ed.clone(), broken]), Ok(()));
    let other = json!({"kid": "other", "kty": "oct", "k": "c2VjcmV0"});
    assert_eq!(read(&named, vec![other, ed.clone()]), Ok(()));
    // One name at two kinds is no doubt, because the algorithm picks the kind.
    let same_name = with(rsa.clone(), json!({"kid": "ed"}));
    assert_eq!(read(&named, vec![same_name, ed.clone()]), Ok(()));

    assert_eq!(read(&nameless, vec![rsa.clone(), ed.clone()]), Ok(()));
    assert_eq!(
        read(&nameless, vec![ed.clone(), Signer::Stranger.jwk()]),
        Err(TokenProblem::KeyAmbiguous(Kid::Missing))
    );
    assert_eq!(
        read(&nameless, vec![rsa.clone()]),
        Err(TokenProblem::UnknownKey(Kid::Missing))
    );
    assert_eq!(
        read(&named, vec![rsa]),
        Err(TokenProblem::UnknownKey(Kid::Sent))
    );
    // A key with no name is not the key that a name asks for.
    assert_eq!(
        read(&named, vec![without(ed, "kid")]),
        Err(TokenProblem::UnknownKey(Kid::Sent))
    );
}

/// The keys are asked for again where a newer key can help, and only there.
#[test]
fn newer_keys_help_a_token_whose_key_can_have_changed() {
    for (problem, helps) in [
        (TokenProblem::UnknownKey(Kid::Sent), true),
        (TokenProblem::UnknownKey(Kid::Missing), true),
        (TokenProblem::Signature(Kid::Missing), true),
        (TokenProblem::Signature(Kid::Sent), false),
        (TokenProblem::KeyMismatch, false),
        (TokenProblem::Expired, false),
    ] {
        assert_eq!(problem.newer_keys_help(), helps, "{problem:?}");
    }
}

/// The key of the token is there and is not for signatures. The signature holds with it. Break: do
/// not read `use`.
#[test]
fn a_key_that_is_not_for_signatures_checks_none() {
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims().to_string());
    for (changes, problem) in [
        (json!({"use": "enc"}), KeyProblem::Use),
        (json!({"key_ops": ["encrypt"]}), KeyProblem::Use),
        (json!({"alg": "ES256"}), KeyProblem::Algorithm),
    ] {
        let set = key_set(vec![Signer::Rsa.jwk(), with(Signer::Ed.jwk(), changes)]);
        assert_eq!(
            login_with(&token, &set),
            Err(TokenProblem::KeyUnusable(problem))
        );
    }
}

/// An extension changes what the token means. RFC 7797 asks for `crit` beside `b64`, and a sender
/// can leave it out. Breaks: do not read `crit`; do not read `b64`.
#[test]
fn a_header_with_an_extension_is_refused() {
    for changes in [
        json!({"crit": ["b64"], "b64": false}),
        json!({"crit": ["exp"], "exp": NOW}),
        json!({"crit": []}),
        json!({"crit": null}),
    ] {
        assert_eq!(header(changes), Err(TokenProblem::Critical));
    }
    for value in [json!(false), json!(true), json!(null)] {
        assert_eq!(header(json!({"b64": value})), Err(TokenProblem::Unencoded));
    }
    // A member that nobody knows and that is not critical is no fault.
    assert_eq!(header(json!({"x-other": 1})), Ok(()));
}

/// Another kind of token of the same provider, for the same client. Break: do not read `typ`.
#[test]
fn a_token_of_another_type_is_refused() {
    for kind in ["at+jwt", "logout+jwt", "application/at+jwt", ""] {
        assert_eq!(
            header(json!({"typ": kind})),
            Err(TokenProblem::Type),
            "{kind}"
        );
    }
    assert_eq!(header(json!({"typ": 1})), Err(TokenProblem::HeaderForm));
    assert_eq!(header(json!({"typ": "jwt"})), Ok(()));
    let bare = without(Signer::Ed.header(), "typ");
    assert_eq!(under(Signer::Ed, bare), Ok(()));
}

/// `serde_json` alone reads the last of two members, and another reader the first. Break: keep the
/// last one.
#[test]
fn a_repeated_member_of_the_header_is_refused() {
    for text in [
        r#"{"alg":"none","kid":"ed","alg":"EdDSA"}"#,
        r#"{"alg":"EdDSA","kid":"rsa","kid":"ed"}"#,
        r#"{"alg":"EdDSA","kid":"ed","x":[{"y":1,"y":1}]}"#,
    ] {
        let token = Signer::Ed.token(text, &claims().to_string());
        assert_eq!(
            login_with(&token, &keys()),
            Err(TokenProblem::Header(JsonProblem::Repeated)),
            "{text}"
        );
    }
}

#[test]
fn a_header_that_is_no_object_is_refused() {
    let read = |text: &str| login_with(&Signer::Ed.token(text, &claims().to_string()), &keys());
    let syntax = Err(TokenProblem::Header(JsonProblem::Syntax));
    assert_eq!(read(""), syntax);
    assert_eq!(read(r#"{"alg":"EdDSA","kid":"ed"} x"#), syntax);
    assert_eq!(read(r#"["alg","EdDSA"]"#), Err(TokenProblem::HeaderForm));
}

/// A name of a key has at most 256 octets. The limit is a key of the set with that name.
#[test]
fn the_name_of_a_key_has_a_bound() {
    let named = |length: usize| {
        let kid = "k".repeat(length);
        let set = key_set(vec![with(Signer::Ed.jwk(), json!({"kid": kid}))]);
        let header = with(Signer::Ed.header(), json!({"kid": kid}));
        let token = Signer::Ed.token(&header.to_string(), &claims().to_string());
        login_with(&token, &set).map(drop)
    };
    assert_eq!(named(256), Ok(()));
    assert_eq!(named(257), Err(TokenProblem::HeaderForm));
    assert_eq!(header(json!({"kid": 7})), Err(TokenProblem::HeaderForm));
    assert_eq!(header(json!({"kid": null})), Err(TokenProblem::HeaderForm));
}

#[test]
fn a_token_has_three_parts() {
    let good = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims().to_string());
    let (input, signature) = good.rsplit_once('.').unwrap();
    for (token, problem) in [
        (String::new(), TokenProblem::NotCompact),
        (input.to_owned(), TokenProblem::NotCompact),
        (format!("{good}."), TokenProblem::NotCompact),
        (format!("{input}.a.b.{signature}"), TokenProblem::Encrypted),
        (
            format!("{input}.a.b.c.{signature}"),
            TokenProblem::NotCompact,
        ),
        (
            format!("{input}.a.b.c.d.{signature}"),
            TokenProblem::NotCompact,
        ),
    ] {
        assert_eq!(login_with(&token, &keys()), Err(problem), "{token}");
    }
}

/// One token has one text. The two signed parts are changed before the signature, so it holds over
/// what stands there. Break: an engine of base64 that takes spare bits.
#[test]
fn a_part_has_one_spelling() {
    // Two octets past a multiple of three leave two spare bits in the last character.
    let padded = |text: String| {
        let blanks = (5 - text.len() % 3) % 3;
        encode(format!("{text}{}", " ".repeat(blanks)))
    };
    let header = padded(Signer::Ed.header().to_string());
    let payload = padded(claims().to_string());
    let good = Signer::Ed.token_of_parts(&header, &payload);
    assert!(login_with(&good, &keys()).is_ok());

    // The next character of the alphabet has the same bits but for the last one, which is spare.
    let spare = |part: &str| {
        let (start, last) = part.split_at(part.len() - 1);
        let next = char::from(last.as_bytes()[0] + 1);
        assert!(next.is_ascii_alphanumeric(), "{next}");
        format!("{start}{next}")
    };
    let lax = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::general_purpose::NO_PAD.with_decode_allow_trailing_bits(true),
    );
    use base64::Engine as _;
    for part in [&header, &payload] {
        assert_eq!(lax.decode(spare(part)).unwrap(), decode(part), "spare bits");
        assert_eq!(part.len() % 4, 3, "one `=` makes the padded form");
    }
    let encoding = Err(TokenProblem::Encoding);
    for part in [spare(&header), format!("{header}="), format!("{header}\n")] {
        let token = Signer::Ed.token_of_parts(&part, &payload);
        assert_eq!(login_with(&token, &keys()), encoding, "{part}");
    }
    for part in [
        spare(&payload),
        format!("{payload}="),
        format!(" {payload}"),
    ] {
        let token = Signer::Ed.token_of_parts(&header, &part);
        assert_eq!(login_with(&token, &keys()), encoding, "{part}");
    }
    let (input, signature) = good.rsplit_once('.').unwrap();
    assert_eq!(lax.decode(spare(signature)).unwrap(), decode(signature));
    for part in [spare(signature), format!("{signature}==")] {
        assert_eq!(
            login_with(&format!("{input}.{part}"), &keys()),
            encoding,
            "{part}"
        );
    }
    // The alphabet of plain base64 has `+` and `/` where this one has `-` and `_`.
    let plain = Signer::Ed.token_of_parts(&header, &encode(r#"{"a":"???>>>"}"#).replace('_', "/"));
    assert!(plain.contains('/'));
    assert_eq!(login_with(&plain, &keys()), encoding);
}

/// A header of 16 KiB, decoded, and one octet more.
#[test]
fn a_header_has_a_bound() {
    let read = |length: usize| {
        let text = Signer::Ed.header().to_string();
        let blanks = " ".repeat(length - text.len());
        login_with(
            &Signer::Ed.token(&format!("{text}{blanks}"), &claims().to_string()),
            &keys(),
        )
        .map(drop)
    };
    assert_eq!(read(16 * 1024), Ok(()));
    assert_eq!(read(16 * 1024 + 1), Err(TokenProblem::HeaderTooLong));
}

/// A token of 256 KiB, and one character more, each with a signature that holds.
#[test]
fn a_token_has_a_bound() {
    // A header whose part has 4n + 2 characters leaves a length for the payload that base64url can
    // have, at the bound and one past it.
    let text = Signer::Ed.header().to_string();
    let blanks = (4 - text.len() % 3) % 3;
    let header = encode(format!("{text}{}", " ".repeat(blanks)));
    assert_eq!(header.len() % 4, 2);
    let read = |length: usize| {
        // 86 characters of the signature and two dots.
        let room = length - header.len() - 88;
        let text = claims().to_string();
        let blanks = " ".repeat(room * 3 / 4 - text.len());
        let token = Signer::Ed.token_of_parts(&header, &encode(format!("{text}{blanks}")));
        assert_eq!(token.len(), length);
        login_with(&token, &keys()).map(drop)
    };
    assert_eq!(read(ANSWER_MAX), Ok(()));
    assert_eq!(read(ANSWER_MAX + 1), Err(TokenProblem::TooLong));
}

/// The claims are an object at the first of 32 levels.
#[test]
fn the_depth_of_the_claims_has_a_bound() {
    let nested = |lists: usize| {
        let deep = format!("{}{}", "[".repeat(lists), "]".repeat(lists));
        login(&with(
            claims(),
            json!({"deep": serde_json::from_str::<serde_json::Value>(&deep).unwrap()}),
        ))
        .map(drop)
    };
    assert_eq!(nested(31), Ok(()));
    assert_eq!(nested(32), Err(TokenProblem::Payload(JsonProblem::TooDeep)));
}
