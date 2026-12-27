//! What the token endpoint gave for a code, and what it proves.
//!
//! The two tokens stay together with the provider and the start that they belong to. No function
//! gives one of them out, so the access token goes to the userinfo endpoint of the same provider,
//! and the answer of that endpoint goes into the person of the same ID token.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tadoru_core::login_provider::{ClientAuth, HttpsUrl};
use tadoru_core::{Clock, Secret, UnixSeconds};
use zeroize::Zeroizing;

use crate::claims::{Confirmation, Expected, ExpectedConfirmation, IdToken, Person, PersonGroups};
use crate::flow::{Grant, LoginStart, Mark, Provider, Purpose};
use crate::form;
use crate::json::{Json, JsonProblem, Members};
use crate::keys::KeySet;
use crate::token::{TokenProblem, check_confirmation, check_id_token};

/// The most characters of an access token, which goes into a header.
const ACCESS_TOKEN_MAX: usize = 16 * 1024;

/// Why the answer of the token endpoint is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokensProblem {
    #[error("it does not read: {0}")]
    Json(JsonProblem),
    #[error("it is no JSON object")]
    NotObject,
    #[error("it has no ID token")]
    NoIdToken,
    #[error("it has no access token, or one that is no bearer token")]
    AccessToken,
    #[error("the type of its token is not Bearer")]
    TokenType,
}

/// Why the answer of the userinfo endpoint is refused. Nothing of it is used then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UserinfoProblem {
    #[error("it does not read: {0}")]
    Json(JsonProblem),
    #[error("it is no JSON object")]
    NotObject,
    #[error("it is of another person than the ID token, or of none")]
    AnotherPerson,
}

/// Why the token endpoint refused the code or this client (RFC 6749 section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OauthError {
    #[error("invalid_request")]
    InvalidRequest,
    #[error("invalid_client: the id or the secret of the client is wrong, or the way to send it")]
    InvalidClient,
    #[error("invalid_grant: the code is spent, too old or for another address")]
    InvalidGrant,
    #[error("unauthorized_client")]
    UnauthorizedClient,
    #[error("unsupported_grant_type")]
    UnsupportedGrantType,
    #[error("invalid_scope")]
    InvalidScope,
    #[error("an error that the standard does not name")]
    Other,
}

impl OauthError {
    /// The error in the body of a refusal, or `None` where it holds none.
    pub(crate) fn read(body: &[u8]) -> Option<Self> {
        let Ok(Json::Object(members)) = Json::read(body) else {
            return None;
        };
        Some(match members.get("error")?.text()? {
            "invalid_request" => Self::InvalidRequest,
            "invalid_client" => Self::InvalidClient,
            "invalid_grant" => Self::InvalidGrant,
            "unauthorized_client" => Self::UnauthorizedClient,
            "unsupported_grant_type" => Self::UnsupportedGrantType,
            "invalid_scope" => Self::InvalidScope,
            _ => Self::Other,
        })
    }
}

/// The body of a token request, and the value of its `Authorization` where the client proves itself
/// there. RFC 6749 section 2.3 allows one of the two ways for each request.
pub(crate) fn token_request(grant: &Grant) -> (Zeroizing<String>, Option<Zeroizing<String>>) {
    let settings = grant.provider().registration();
    let (id, secret) = (settings.client_id.as_str(), settings.client_secret.expose());
    let start = grant.start();
    let mut members = vec![
        ("grant_type", "authorization_code"),
        ("code", grant.code().expose()),
        ("redirect_uri", start.redirect_uri.as_str()),
        ("code_verifier", start.verifier.secret().expose()),
    ];
    match settings.client_auth {
        ClientAuth::Post => {
            members.extend([("client_id", id), ("client_secret", secret)]);
            (form::body(&members), None)
        }
        ClientAuth::Basic => {
            // Each of the two is encoded before the `:` goes between them (section 2.3.1).
            let (id, secret) = (form::encode(id), form::encode(secret));
            let mut pair = Zeroizing::new(String::with_capacity(id.len() + secret.len() + 1));
            pair.push_str(&id);
            pair.push(':');
            pair.push_str(&secret);
            (form::body(&members), Some(credential("Basic", &pair)))
        }
    }
}

fn credential(scheme: &str, pair: &str) -> Zeroizing<String> {
    // Four characters for each three octets.
    let room = scheme.len() + 1 + pair.len().div_ceil(3) * 4;
    let mut value = Zeroizing::new(String::with_capacity(room));
    value.push_str(scheme);
    value.push(' ');
    STANDARD.encode_string(pair, &mut value);
    value
}

/// The keys of a provider under the settings and the address that they were read for.
#[derive(Debug)]
pub struct ProviderKeys {
    pub(crate) mark: Mark,
    pub(crate) jwks_uri: HttpsUrl,
    pub(crate) keys: KeySet,
}

/// The tokens of one code. Neither is checked yet.
pub struct Redemption {
    provider: Arc<Provider>,
    start: LoginStart,
    id_token: Secret,
    access_token: Secret,
}

impl Redemption {
    /// Read the answer to the token request of `grant`.
    pub(crate) fn read(grant: Grant, body: &[u8]) -> Result<Self, TokensProblem> {
        let (id_token, access_token) = tokens(body)?;
        let (provider, start) = grant.spent();
        Ok(Self {
            provider,
            start,
            id_token,
            access_token,
        })
    }

    /// The person of a login (OpenID Connect Core section 3.1.3.7).
    ///
    /// It borrows, so where [`TokenProblem::newer_keys_help`] says so, the same token is checked
    /// again with newer keys. The code is never sent again for that.
    pub fn login(
        &self,
        keys: &ProviderKeys,
        now: UnixSeconds,
        clock: Clock,
    ) -> Result<CheckedPerson<'_, IdToken>, TokenProblem> {
        let Purpose::Login = self.start.purpose else {
            return Err(TokenProblem::AnotherPurpose);
        };
        let settings = self.settings(keys)?;
        let expected = Expected {
            issuer: &settings.issuer,
            client_id: &settings.client_id,
            nonce: self.start.nonce.expose(),
            groups_claim: &settings.groups_claim,
            now,
            clock,
        };
        let who = check_id_token(self.id_token.expose(), &keys.keys, &expected)?;
        Ok(CheckedPerson { of: self, who })
    }

    /// The person of a confirmation, who logged in at the provider since it began. See
    /// [`Redemption::login`] for `keys`.
    pub fn confirmation(
        &self,
        keys: &ProviderKeys,
        now: UnixSeconds,
        clock: Clock,
    ) -> Result<CheckedPerson<'_, Confirmation>, TokenProblem> {
        let Purpose::Confirmation { started_at } = self.start.purpose else {
            return Err(TokenProblem::AnotherPurpose);
        };
        let settings = self.settings(keys)?;
        let expected = ExpectedConfirmation {
            issuer: &settings.issuer,
            client_id: &settings.client_id,
            nonce: self.start.nonce.expose(),
            started_at,
            groups_claim: &settings.groups_claim,
            now,
            clock,
        };
        let who = check_confirmation(self.id_token.expose(), &keys.keys, expected)?;
        Ok(CheckedPerson { of: self, who })
    }

    /// The settings, where the keys were read for them and from the address of the metadata.
    fn settings(
        &self,
        keys: &ProviderKeys,
    ) -> Result<&crate::flow::RegistrationParts, TokenProblem> {
        let settings = self.provider.registration();
        if keys.mark != settings.mark {
            return Err(TokenProblem::KeysOfOtherSettings);
        }
        match &keys.jwks_uri == self.provider.metadata().jwks_uri() {
            true => Ok(settings),
            false => Err(TokenProblem::KeysOfAnotherAddress),
        }
    }
}

impl fmt::Debug for Redemption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Redemption").finish_non_exhaustive()
    }
}

mod who {
    /// The two results of a check, which hold a person.
    pub trait Who {
        fn person(&self) -> &crate::claims::Person;
        fn person_mut(&mut self) -> &mut crate::claims::Person;
    }
}
pub(crate) use who::Who;

impl Who for IdToken {
    fn person(&self) -> &Person {
        IdToken::person(self)
    }
    fn person_mut(&mut self) -> &mut Person {
        IdToken::person_mut(self)
    }
}

impl Who for Confirmation {
    fn person(&self) -> &Person {
        Confirmation::person(self)
    }
    fn person_mut(&mut self) -> &mut Person {
        Confirmation::person_mut(self)
    }
}

/// A checked ID token, with the redemption that it came from.
#[derive(Debug)]
pub struct CheckedPerson<'a, T> {
    of: &'a Redemption,
    who: T,
}

impl<T: Who> CheckedPerson<'_, T> {
    /// Whether the userinfo endpoint can say more: the ID token has no claim of the groups, and the
    /// provider has such an endpoint.
    pub fn asks_userinfo(&self) -> bool {
        self.who.person().groups() == &PersonGroups::NotSent
            && self.provider().metadata().userinfo_endpoint().is_some()
    }

    /// Whether the ID token has the claim of the groups, in any form.
    pub(crate) fn has_groups(&self) -> bool {
        self.who.person().groups() != &PersonGroups::NotSent
    }

    /// The result with what the ID token holds alone.
    pub fn finish(self) -> T {
        self.who
    }

    pub(crate) fn provider(&self) -> &Provider {
        &self.of.provider
    }

    /// The value of the `Authorization` of the userinfo request (RFC 6750 section 2.1).
    pub(crate) fn bearer(&self) -> Zeroizing<String> {
        let token = self.of.access_token.expose();
        let mut value = Zeroizing::new(String::with_capacity(token.len() + 7));
        value.push_str("Bearer ");
        value.push_str(token);
        value
    }

    /// The result with what the answer of the userinfo endpoint adds.
    pub(crate) fn with_userinfo(mut self, body: &[u8]) -> Result<T, UserinfoProblem> {
        let groups_claim = &self.of.provider.registration().groups_claim;
        add_userinfo(self.who.person_mut(), body, groups_claim)?;
        Ok(self.who)
    }
}

/// Add the claims of `body` to `person`, where they are of the same person (Core section 5.3.2).
pub(crate) fn add_userinfo(
    person: &mut Person,
    body: &[u8],
    groups_claim: &str,
) -> Result<(), UserinfoProblem> {
    let Json::Object(claims) = Json::read(body).map_err(UserinfoProblem::Json)? else {
        return Err(UserinfoProblem::NotObject);
    };
    if claims.get("sub").and_then(Json::text) != Some(person.subject()) {
        return Err(UserinfoProblem::AnotherPerson);
    }
    person.fill(&claims, groups_claim);
    Ok(())
}

/// The ID token and the access token of the answer (RFC 6749 section 5.1, Core section 3.1.3.3).
pub(crate) fn tokens(body: &[u8]) -> Result<(Secret, Secret), TokensProblem> {
    let Json::Object(mut members) = Json::read(body).map_err(TokensProblem::Json)? else {
        return Err(TokensProblem::NotObject);
    };
    // Each token moves under a wipe before anything is judged, the one that is not kept too.
    let id_token = take(&mut members, "id_token");
    let access_token = take(&mut members, "access_token");
    drop(take(&mut members, "refresh_token"));
    let bearer = members
        .get("token_type")
        .and_then(Json::text)
        .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"));
    if !bearer {
        return Err(TokensProblem::TokenType);
    }
    let access_token = access_token
        .filter(|token| token.len() <= ACCESS_TOKEN_MAX && bearer_token(token.expose()))
        .ok_or(TokensProblem::AccessToken)?;
    let id_token = id_token
        .filter(|token| !token.is_empty())
        .ok_or(TokensProblem::NoIdToken)?;
    Ok((id_token, access_token))
}

fn take(members: &mut Members, name: &str) -> Option<Secret> {
    match members.remove(name)? {
        Json::Text(text) => Some(Secret::new(text)),
        _ => None,
    }
}

/// `b64token` of RFC 6750 section 2.1.
fn bearer_token(token: &str) -> bool {
    let start = token.trim_end_matches('=');
    !start.is_empty()
        && start
            .bytes()
            .all(|octet| octet.is_ascii_alphanumeric() || b"-._~+/".contains(&octet))
}
