//! The six fuzz targets of this crate. The checks live here rather than in `fuzz/`, so that `cargo
//! test` runs every seed and every regression through them.
//!
//! What a reader takes is read here a second time with `serde_json` alone, and has to hold the rules
//! again in other words. What it refuses has to be refused with no panic.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use tadoru_core::login_provider::Issuer;
use tadoru_core::{Clock, UnixSeconds};

use crate::claims::{Confirmation, Expected, ExpectedConfirmation, IdToken, PersonGroups};
use crate::keys::KeySet;
use crate::metadata::Metadata;
use crate::redemption::{add_userinfo, tokens};
use crate::signature::{Algorithm, PublicKey};
use crate::token::{Verified, verify};

pub(crate) mod vectors;

/// The issuer of every target.
pub(crate) const ISSUER: &str = "https://id.example/o/tadoru/";

/// The client, the nonce and the clock of the target of the claims.
pub(crate) const CLIENT: &str = "tadoru";
pub(crate) const NONCE: &str = "n-0S6_WzA2Mj";
pub(crate) const NOW: i64 = 1_800_000_000;

/// The metadata of [`ISSUER`] with nothing but what is needed.
pub(crate) const METADATA: &str = r#"{"issuer":"https://id.example/o/tadoru/",
"authorization_endpoint":"https://id.example/authorize","token_endpoint":"https://id.example/token",
"jwks_uri":"https://id.example/keys"}"#;

fn metadata() -> Result<Metadata, String> {
    let issuer = Issuer::parse(ISSUER).map_err(|error| error.to_string())?;
    Metadata::read(METADATA.as_bytes(), &issuer).map_err(|error| error.to_string())
}

/// The keys of the RFCs, with no `kid`, as their tokens have none.
pub(crate) fn keys_of_the_rfcs() -> String {
    use vectors::{EC_X, EC_Y, ED_X, RSA_E, RSA_N};
    format!(
        r#"{{"keys":[{{"kty":"RSA","n":"{RSA_N}","e":"{RSA_E}"}},
{{"kty":"EC","crv":"P-256","x":"{EC_X}","y":"{EC_Y}"}},
{{"kty":"OKP","crv":"Ed25519","x":"{ED_X}"}}]}}"#
    )
}

fn ensure(holds: bool, rule: &str) -> Result<(), String> {
    match holds {
        true => Ok(()),
        false => Err(format!("taken, and it breaks a rule: {rule}")),
    }
}

/// The target `oidc_metadata`: the octets are the document of [`ISSUER`].
pub fn oidc_metadata(data: &[u8]) -> Result<(), String> {
    let issuer = Issuer::parse(ISSUER).map_err(|error| error.to_string())?;
    let Ok(read) = Metadata::read(data, &issuer) else {
        return Ok(());
    };
    let again: Value = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    ensure(again["issuer"] == ISSUER, "the issuer is the one asked")?;
    let endpoints = [
        (
            "authorization_endpoint",
            Some(read.authorization_endpoint()),
        ),
        ("token_endpoint", Some(read.token_endpoint())),
        ("jwks_uri", Some(read.jwks_uri())),
        ("userinfo_endpoint", read.userinfo_endpoint()),
    ];
    for (name, url) in endpoints {
        ensure(again[name].as_str() == url.map(|url| url.as_str()), name)?;
        let Some(url) = url else { continue };
        let text = url.as_str();
        let rest = text.strip_prefix("https://").unwrap_or_default();
        let host = rest.split(['/', '?']).next().unwrap_or_default();
        let port = match url.port() {
            443 => String::new(),
            port => format!(":{port}"),
        };
        let peer = url.peer().to_string();
        let shown = match peer.contains(':') {
            true => format!("[{peer}]"),
            false => peer,
        };
        ensure(!host.is_empty() && !host.contains('@'), "a host alone")?;
        ensure(!text.contains(['#', '\\', ' ']), "no fragment, no blank")?;
        // An IPv6 address and a port can be written in more than one way.
        if !host.contains(['[', ':']) {
            let host = host.to_ascii_lowercase();
            ensure(host == format!("{shown}{port}"), "the host of the text")?;
        }
        let path = url.target().to_ascii_lowercase().replace("%2e", ".");
        let path = path.split('?').next().unwrap_or_default().to_owned() + "/";
        ensure(!path.contains("/./") && !path.contains("/../"), "no dots")?;
        ensure(url.target().starts_with('/'), "a target of a request")?;
    }
    Ok(())
}

/// The target `oidc_keys`: the octets are the answer of the `jwks_uri`.
pub fn oidc_keys(data: &[u8]) -> Result<(), String> {
    let Ok(read) = KeySet::read(&metadata()?, data) else {
        return Ok(());
    };
    let again: Value = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    let listed = again["keys"].as_array().ok_or("no list of keys")?;
    let entries: Vec<_> = read.entries().collect();
    ensure(
        entries.len() == listed.len() && listed.len() <= 64,
        "each key once, and at most 64",
    )?;
    for ((kid, key), listed) in entries.into_iter().zip(listed) {
        let Ok(key) = key else { continue };
        ensure(listed["kid"].as_str() == kid, "the kid")?;
        ensure(
            listed.get("use").is_none_or(|to| to == "sig"),
            "a key for signatures",
        )?;
        let is = |name: &str, octets: &[u8]| {
            ensure(listed[name] == URL_SAFE_NO_PAD.encode(octets), name)
        };
        let (kind, algorithm) = match key {
            PublicKey::Rsa { modulus, exponent } => {
                is("n", modulus)?;
                is("e", exponent)?;
                let top = modulus.first().copied().unwrap_or_default();
                let fits = (modulus.len() == 256 && top >= 0x80)
                    || (257..=512).contains(&modulus.len()) && top > 0;
                ensure(fits, "2,048 to 4,096 bits")?;
                ("RSA", "RS256")
            }
            PublicKey::P256(point) => {
                ensure(point[0] == 4 && listed["crv"] == "P-256", "the curve")?;
                is("x", &point[1..33])?;
                is("y", &point[33..])?;
                ("EC", "ES256")
            }
            PublicKey::Ed25519(octets) => {
                ensure(listed["crv"] == "Ed25519", "the curve")?;
                is("x", octets)?;
                ("OKP", "EdDSA")
            }
        };
        ensure(listed["kty"] == kind, "the kind")?;
        ensure(
            listed
                .get("alg")
                .is_none_or(|word| word == algorithm || kind == "OKP" && word == "Ed25519"),
            "the algorithm",
        )?;
    }
    Ok(())
}

/// The target `oidc_token`: the octets are a token, checked with the keys of the RFCs up to its
/// signature.
///
/// What holds has the signed input of an RFC, and a signature by the key of that RFC over it. The
/// signature itself can be another one: ES256 has more than one for an input.
pub fn oidc_token(data: &[u8]) -> Result<(), String> {
    let Ok(token) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let keys = KeySet::read(&metadata()?, keys_of_the_rfcs().as_bytes())
        .map_err(|error| error.to_string())?;
    let Ok(verified) = verify(token, &keys) else {
        return Ok(());
    };
    let (input, signature) = token.rsplit_once('.').ok_or("no signature")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|error| error.to_string())?;
    for (known, algorithm) in [
        (vectors::RS256, Algorithm::Rs256),
        (vectors::ES256, Algorithm::Es256),
        (vectors::EDDSA, Algorithm::Ed25519),
    ] {
        let known = known.rsplit_once('.').map(|(input, _)| input);
        if known != Some(input) {
            continue;
        }
        let key = keys
            .find(None, algorithm)
            .map_err(|_| "a key of the RFC is not found")?;
        ensure(
            key.verify(input.as_bytes(), &signature),
            "the signature is by the key of the RFC",
        )?;
        let payload = input.split_once('.').map(|(_, payload)| payload);
        return ensure(
            payload == Some(&URL_SAFE_NO_PAD.encode(verified.payload())),
            "the payload is the one of the token",
        );
    }
    Err("a token that nobody signed was taken".to_owned())
}

/// The target `oidc_claims`: the octets are the payload of a token whose signature holds, which a
/// fuzzer cannot make.
pub fn oidc_claims(data: &[u8]) -> Result<(), String> {
    let issuer = Issuer::parse(ISSUER).map_err(|error| error.to_string())?;
    let expected = expected(&issuer);
    let payload = Verified::unsigned(data);
    let login = IdToken::read(&payload, &expected);
    let fresh = Confirmation::read(&payload, &expected_confirmation(&issuer, NOW - 30));
    let Ok(login) = login else {
        return ensure(fresh.is_err(), "a confirmation is a login too");
    };
    let again: Value = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    let person = login.person();
    ensure(
        again["iss"] == ISSUER && again["nonce"] == NONCE,
        "iss, nonce",
    )?;
    ensure(person.issuer() == &issuer, "the issuer of the person")?;
    ensure(again["sub"] == person.subject(), "sub")?;
    ensure(
        (1..=255).contains(&person.subject().len()),
        "the length of sub",
    )?;
    ensure(person.subject().is_ascii(), "sub is ASCII")?;
    let audience = match &again["aud"] {
        Value::Array(entries) => !entries.is_empty() && entries.iter().all(|one| one == CLIENT),
        one => one == CLIENT,
    };
    ensure(audience, "aud is this client alone")?;
    ensure(again.get("azp").is_none_or(|party| party == CLIENT), "azp")?;
    let now = NOW as f64;
    let at = |name: &str| again[name].as_f64();
    ensure(at("exp").is_some_and(|end| now < end + 60.0), "exp")?;
    ensure(
        at("iat").is_some_and(|made| made <= now + 60.0 && made >= now - 660.0),
        "iat",
    )?;
    ensure(
        again
            .get("nbf")
            .is_none_or(|from| from.as_f64().is_some_and(|from| now >= from - 60.0)),
        "nbf",
    )?;
    if let Ok(fresh) = fresh {
        ensure(fresh.person() == person, "the same person")?;
        let since = now - 90.0;
        ensure(
            at("auth_time").is_some_and(|login| login >= since && login <= now + 60.0),
            "auth_time",
        )?;
    }
    Ok(())
}

/// The target `oidc_token_answer`: the octets are the answer of the token endpoint.
pub fn oidc_token_answer(data: &[u8]) -> Result<(), String> {
    let Ok((id_token, access_token)) = tokens(data) else {
        return Ok(());
    };
    let again: Value = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    ensure(again["id_token"] == id_token.expose(), "the ID token")?;
    ensure(!id_token.is_empty(), "an ID token of some length")?;
    ensure(again["access_token"] == access_token.expose(), "the token")?;
    let kind = again["token_type"].as_str().unwrap_or_default();
    ensure(kind.to_lowercase() == "bearer", "the type")?;
    // The grammar of RFC 6750 as a state: some characters, then `=` alone.
    let mut padding = false;
    for (at, character) in access_token.expose().chars().enumerate() {
        padding |= character == '=';
        let body =
            matches!(character, 'a'..='z' | 'A'..='Z' | '0'..='9') || "-._~+/".contains(character);
        ensure(
            at < 16_384
                && if padding {
                    character == '=' && at > 0
                } else {
                    body
                },
            "a token that a header can hold",
        )?;
    }
    ensure(!access_token.is_empty(), "a token of some length")
}

/// The target `oidc_userinfo`: the octets are the answer of the userinfo endpoint for the person of
/// an ID token that has a name and no groups.
pub fn oidc_userinfo(data: &[u8]) -> Result<(), String> {
    let issuer = Issuer::parse(ISSUER).map_err(|error| error.to_string())?;
    let claims = format!(
        r#"{{"iss":"{ISSUER}","sub":"alice","aud":"{CLIENT}","nonce":"{NONCE}","exp":{},"iat":{NOW},
"name":"Alice"}}"#,
        NOW + 300
    );
    let login = IdToken::read(&Verified::unsigned(claims.as_bytes()), &expected(&issuer))
        .map_err(|error| error.to_string())?;
    let mut person = login.person().clone();
    if add_userinfo(&mut person, data, "groups").is_err() {
        return ensure(&person == login.person(), "a refusal adds nothing");
    }
    let again: Value = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    ensure(again["sub"] == "alice", "the same person")?;
    ensure(person.subject() == "alice", "the subject stays")?;
    ensure(person.name() == Some("Alice"), "a signed name stays")?;
    if let Some(name) = person.preferred_username() {
        ensure(again["preferred_username"] == name, "the user name")?;
    }
    match (person.groups(), again.get("groups")) {
        (PersonGroups::NotSent, None) => Ok(()),
        (PersonGroups::Unreadable, Some(groups)) => ensure(
            !groups.is_string()
                && !groups
                    .as_array()
                    .is_some_and(|all| all.iter().all(Value::is_string)),
            "groups that do not read",
        ),
        (PersonGroups::Sent { names, .. }, Some(groups)) => ensure(
            names.iter().all(|name| {
                groups == name.as_str()
                    || groups
                        .as_array()
                        .is_some_and(|all| all.iter().any(|one| one == name.as_str()))
            }),
            "each group was sent",
        ),
        _ => Err("groups from nowhere, or groups that were lost".to_owned()),
    }
}

pub(crate) fn expected(issuer: &Issuer) -> Expected<'_> {
    Expected {
        issuer,
        client_id: CLIENT,
        nonce: NONCE,
        groups_claim: "groups",
        now: UnixSeconds::new(NOW),
        clock: Clock::Synchronized,
    }
}

/// The same for a confirmation that began at `started_at`.
pub(crate) fn expected_confirmation(issuer: &Issuer, started_at: i64) -> ExpectedConfirmation<'_> {
    ExpectedConfirmation {
        issuer,
        client_id: CLIENT,
        nonce: NONCE,
        started_at: UnixSeconds::new(started_at),
        groups_claim: "groups",
        now: UnixSeconds::new(NOW),
        clock: Clock::Synchronized,
    }
}
