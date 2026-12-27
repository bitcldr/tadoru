//! An ID token as it comes: a JWS in its compact form (RFC 7515), its header, and the order of the
//! checks.
//!
//! The payload is read as JSON only after the signature holds. [`Verified`] keeps that order: this
//! file alone makes one, and [`crate::claims`] reads nothing else.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::ANSWER_MAX;
use crate::claims::{Claim, Confirmation, Expected, ExpectedConfirmation, IdToken};
use crate::json::{Json, JsonProblem};
use crate::keys::{KID_MAX, KeyProblem, KeySet, NoKey};
use crate::signature::Algorithm;

/// The most octets of a header, decoded. Some providers put the certificates of the key there.
const HEADER_MAX: usize = 16 * 1024;

/// Whether the token names its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kid {
    Sent,
    Missing,
}

/// Why a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenProblem {
    #[error("the login began for another purpose")]
    AnotherPurpose,
    #[error("the keys were read for other settings of the provider")]
    KeysOfOtherSettings,
    #[error("the keys were read from another address than the metadata name")]
    KeysOfAnotherAddress,
    #[error("the keys are those of another issuer")]
    KeysOfAnotherIssuer,
    #[error("the token has more than 256 KiB")]
    TooLong,
    #[error("the token does not have three parts")]
    NotCompact,
    #[error("the token is encrypted, and this server reads a signed one alone")]
    Encrypted,
    #[error("a part of the token is not base64url")]
    Encoding,
    #[error("the header of the token has more than 16 KiB")]
    HeaderTooLong,
    #[error("the header of the token does not read: {0}")]
    Header(JsonProblem),
    #[error("the header of the token has the wrong form")]
    HeaderForm,
    #[error("the token asks for an extension that this server does not know")]
    Critical,
    #[error("the token asks for a payload that is not encoded")]
    Unencoded,
    #[error("the token is of another type than an ID token")]
    Type,
    #[error("the token has no signature")]
    Unsigned,
    #[error(
        "the token is signed with a shared secret, such as HS256. Choose a signing key for this \
         client at the provider"
    )]
    SharedSecret,
    #[error("the token is signed with none of RS256, ES256, EdDSA and Ed25519")]
    Algorithm,
    #[error("the provider has no key for the token ({0})")]
    UnknownKey(Kid),
    #[error("the key of the token cannot be used: {0}")]
    KeyUnusable(KeyProblem),
    #[error("the key of the token is for another algorithm")]
    KeyMismatch,
    #[error("the provider has more than one key for the token ({0})")]
    KeyAmbiguous(Kid),
    #[error("the signature of the token does not hold ({0})")]
    Signature(Kid),
    #[error("the claims of the token do not read: {0}")]
    Payload(JsonProblem),
    #[error("the claims of the token are no JSON object")]
    PayloadForm,
    #[error("the token has no {}", .0.name())]
    Missing(Claim),
    #[error("the {} of the token has the wrong form", .0.name())]
    WrongForm(Claim),
    #[error("the token is from another issuer")]
    Issuer,
    #[error("the token is for another client, or also for another one")]
    Audience,
    #[error("the token was given to another client")]
    AuthorizedParty,
    #[error("the token belongs to another login")]
    Nonce,
    #[error("the clock of this server is wrong, so no token can be judged")]
    ClockWrong,
    #[error("the token has expired")]
    Expired,
    #[error("the token is not valid yet")]
    NotYetValid,
    #[error("the token was made in the future")]
    IssuedAhead,
    #[error("the token was made more than 10 minutes ago")]
    TooOld,
    #[error("the person logged in at the provider before the confirmation began")]
    LoginTooOld,
    #[error("the person logged in at the provider in the future")]
    LoginAhead,
}

impl std::fmt::Display for Kid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Sent => "the token names its key",
            Self::Missing => "the token does not name its key",
        })
    }
}

impl TokenProblem {
    /// Whether the provider can have a newer key that the token fits. A token that does not name its
    /// key shows a change of the key only by a signature that does not hold. Keys from an address that
    /// the metadata no longer name are old, too.
    pub fn newer_keys_help(self) -> bool {
        matches!(
            self,
            Self::UnknownKey(_) | Self::Signature(Kid::Missing) | Self::KeysOfAnotherAddress
        )
    }
}

/// The ID token of a login, checked in full (OpenID Connect Core section 3.1.3.7).
///
/// Nothing of a token that fails comes back but the reason.
pub fn check_id_token(
    token: &str,
    keys: &KeySet,
    expected: &Expected<'_>,
) -> Result<IdToken, TokenProblem> {
    IdToken::read(&verified(token, keys, expected)?, expected)
}

/// The ID token of a flow that asked the provider for a fresh login, with `max_age=0`.
///
/// It is checked as in [`check_id_token`], and the person must have logged in at the provider since
/// `expected.started_at`, with 60 seconds of room for the two clocks: a login up to 60 seconds before
/// `started_at` passes too.
///
/// The caller takes the nonce and `started_at` out of the store of the server once, before this
/// call, and never puts them back. Nothing here remembers a token, so a record that stays in the
/// store lets the same token confirm a second time.
///
/// ```
/// use identity::{Confirmation, ExpectedConfirmation, KeySet, TokenProblem, check_confirmation};
/// fn confirm(
///     keys: &KeySet,
///     expected: ExpectedConfirmation<'_>,
/// ) -> Result<Confirmation, TokenProblem> {
///     check_confirmation("", keys, expected)
/// }
/// ```
///
/// What a login expects is not what a confirmation expects:
///
/// ```compile_fail,E0308
/// use identity::{Confirmation, Expected, KeySet, TokenProblem, check_confirmation};
/// fn confirm(
///     keys: &KeySet,
///     expected: Expected<'_>,
/// ) -> Result<Confirmation, TokenProblem> {
///     check_confirmation("", keys, expected)
/// }
/// ```
///
/// The token of a login is no confirmation:
///
/// ```compile_fail,E0308
/// fn confirm(_: identity::Confirmation) {}
/// fn take(login: identity::IdToken) {
///     confirm(login);
/// }
/// ```
pub fn check_confirmation(
    token: &str,
    keys: &KeySet,
    expected: ExpectedConfirmation<'_>,
) -> Result<Confirmation, TokenProblem> {
    let verified = verified(token, keys, &expected.of_each_token())?;
    Confirmation::read(&verified, &expected)
}

/// The payload of a token whose signature holds.
pub(crate) struct Verified(Vec<u8>);

impl Verified {
    pub(crate) fn payload(&self) -> &[u8] {
        &self.0
    }

    /// A payload with no signature, for the tests of the claims.
    #[cfg(any(test, fuzzing))]
    pub(crate) fn unsigned(payload: &[u8]) -> Self {
        Self(payload.to_vec())
    }
}

fn verified(token: &str, keys: &KeySet, expected: &Expected<'_>) -> Result<Verified, TokenProblem> {
    if keys.issuer() != expected.issuer {
        return Err(TokenProblem::KeysOfAnotherIssuer);
    }
    verify(token, keys)
}

/// The steps up to the signature.
pub(crate) fn verify(token: &str, keys: &KeySet) -> Result<Verified, TokenProblem> {
    if token.len() > ANSWER_MAX {
        return Err(TokenProblem::TooLong);
    }
    let parts: Vec<&str> = token.splitn(6, '.').collect();
    let [header, payload, signature] = parts[..] else {
        return Err(match parts.len() {
            5 => TokenProblem::Encrypted,
            _ => TokenProblem::NotCompact,
        });
    };
    let decoded = |part| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| TokenProblem::Encoding)
    };
    let Header { algorithm, kid } = Header::read(&decoded(header)?)?;
    let sent = kid.as_ref().map_or(Kid::Missing, |_| Kid::Sent);
    let key = keys
        .find(kid.as_deref(), algorithm)
        .map_err(|none| match none {
            NoKey::Unknown => TokenProblem::UnknownKey(sent),
            NoKey::Unusable(problem) => TokenProblem::KeyUnusable(problem),
            NoKey::Mismatch => TokenProblem::KeyMismatch,
            NoKey::Ambiguous => TokenProblem::KeyAmbiguous(sent),
        })?;
    let payload_octets = decoded(payload)?;
    // The octets that came, and not a second encoding of them.
    let signed = &token[..header.len() + 1 + payload.len()];
    if !key.verify(signed.as_bytes(), &decoded(signature)?) {
        return Err(TokenProblem::Signature(sent));
    }
    Ok(Verified(payload_octets))
}

/// What the header says that this crate uses. A key in the header, or the address of one (`jwk`,
/// `jku`, `x5c`, `x5u`), is never read: whoever made the token chose it.
struct Header {
    algorithm: Algorithm,
    kid: Option<String>,
}

impl Header {
    fn read(octets: &[u8]) -> Result<Self, TokenProblem> {
        if octets.len() > HEADER_MAX {
            return Err(TokenProblem::HeaderTooLong);
        }
        let Json::Object(members) = Json::read(octets).map_err(TokenProblem::Header)? else {
            return Err(TokenProblem::HeaderForm);
        };
        // RFC 7515 section 4.1.11: an extension that is not known refuses the token.
        if members.contains_key("crit") {
            return Err(TokenProblem::Critical);
        }
        // RFC 7797 changes what is signed, and asks for a `crit` that a sender can forget.
        if members.contains_key("b64") {
            return Err(TokenProblem::Unencoded);
        }
        if let Some(kind) = members.get("typ") {
            let kind = kind.text().ok_or(TokenProblem::HeaderForm)?;
            if !kind.eq_ignore_ascii_case("JWT") {
                return Err(TokenProblem::Type);
            }
        }
        let word = members
            .get("alg")
            .and_then(Json::text)
            .ok_or(TokenProblem::HeaderForm)?;
        let algorithm = Algorithm::of(word).ok_or(match word {
            "none" => TokenProblem::Unsigned,
            _ if Algorithm::shared_secret(word) => TokenProblem::SharedSecret,
            _ => TokenProblem::Algorithm,
        })?;
        let kid = match members.get("kid") {
            None => None,
            Some(Json::Text(kid)) if kid.len() <= KID_MAX => Some(kid.clone()),
            Some(_) => return Err(TokenProblem::HeaderForm),
        };
        Ok(Self { algorithm, kid })
    }
}
