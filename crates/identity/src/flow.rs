//! One login from its start to the code that the browser brings back.
//!
//! The types hold the order. A [`Grant`], which is what a code is redeemed with, comes from
//! [`Provider::check_callback`] alone, and that compares the answer of the browser with the
//! [`LoginStart`] of the same browser first. A [`Provider`] is the metadata together with the
//! [`Registration`] that they were read for, so no secret goes to the endpoint of another provider.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tadoru_core::{Secret, UnixSeconds};

use crate::form;
use crate::metadata::{Issuer, Listed, Metadata};
use crate::signature::sha256;
use crate::url::HttpsUrl;

/// The most octets of the id of the client.
const CLIENT_ID_MAX: usize = 1024;
/// The most octets of the secret of the client.
const SECRET_MAX: usize = 4096;
/// The most scopes, and the most octets of one.
const SCOPES_MAX: usize = 32;
const SCOPE_MAX: usize = 256;
/// The most octets of the address that the browser is sent to.
const ADDRESS_MAX: usize = 8192;
/// The most octets of the query of the callback.
const QUERY_MAX: usize = 16 * 1024;
/// The most characters of a code.
const CODE_MAX: usize = 4096;

/// What the authorization endpoint can hold in its own query. The first ones are written here, and a
/// parameter must not be there twice (RFC 6749 section 3.1). The last three change how the answer
/// comes back or what is asked: with `form_post`, the browser leaves the login cookie out.
const OWN_PARAMETERS: [&str; 12] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "max_age",
    "response_mode",
    "request",
    "request_uri",
];

/// Why a login cannot start with these settings and this provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FlowProblem {
    #[error("the address of the console has a path or a query")]
    ConsoleAddress,
    #[error("the id of the client is empty, longer than 1,024 characters or not ASCII")]
    ClientId,
    #[error("the secret of the client is empty or longer than 4,096 octets")]
    ClientSecret,
    #[error("the scopes do not hold openid, or one of them is no scope")]
    Scopes,
    #[error("the metadata are of another issuer than the settings")]
    AnotherIssuer,
    #[error("the provider lists its PKCE methods, and S256 is not one of them")]
    NoS256,
    #[error("the authorization endpoint has a parameter that this server writes or cannot follow")]
    EndpointQuery,
    #[error("the login began with other settings")]
    OtherSettings,
    #[error("the provider changed its endpoints since the login began, so start the login again")]
    OtherEndpoints,
    #[error("the login has an empty state or nonce")]
    NoState,
    #[error("the address for the browser is longer than 8,192 characters")]
    TooLong,
}

/// Why the answer that the browser brought back is refused. Nothing was asked yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallbackProblem {
    #[error("the login began with other settings")]
    OtherSettings,
    #[error("the provider changed its endpoints since the login began, so start the login again")]
    OtherEndpoints,
    #[error("the query is longer than 16 KiB or does not read")]
    Query,
    #[error("the answer has one of its parameters twice")]
    Repeated,
    #[error("the state is not the one of this login")]
    State,
    #[error("the answer names another issuer")]
    Issuer,
    #[error("the answer names no issuer, and the provider says that it does")]
    NoIssuer,
    #[error("the provider refused the login: the person or the provider said no")]
    AccessDenied,
    #[error("the provider answered with an error")]
    Refused,
    #[error("the answer has no code, or one that is no code")]
    Code,
}

/// The mark of the settings that a login and all that the provider sent belong to. A change of the
/// settings gives another one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Mark([u8; 16]);

impl Mark {
    pub const fn new(octets: [u8; 16]) -> Self {
        Self(octets)
    }
}

/// The address of the callback, `<console>/api/session/oidc/callback`. The address of the browser and
/// the token request take the one value, because the two must be the same octets (RFC 6749 section
/// 4.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectUri(String);

impl RedirectUri {
    /// The callback of the console at this address, which is a host and a port alone.
    pub fn of(console: &HttpsUrl) -> Result<Self, FlowProblem> {
        if console.target() != "/" {
            return Err(FlowProblem::ConsoleAddress);
        }
        let origin = console.as_str().trim_end_matches('/');
        Ok(Self(format!("{origin}/api/session/oidc/callback")))
    }

    /// The text that the provider has to allow.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How the client proves itself at the token endpoint (OpenID Connect Core section 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuth {
    /// The id and the secret in the header of HTTP Basic.
    Basic,
    /// The id and the secret in the body.
    Post,
}

/// The settings of one provider, as [`Registration::new`] takes them.
pub struct RegistrationParts {
    pub mark: Mark,
    pub issuer: Issuer,
    /// Where the metadata are, if not at the standard address. Who sets it trusts that host as much
    /// as the issuer: it names the endpoint that gets the secret.
    pub metadata_url: Option<HttpsUrl>,
    pub redirect_uri: RedirectUri,
    pub client_id: String,
    pub client_secret: Secret,
    pub client_auth: ClientAuth,
    pub scopes: Vec<String>,
    /// The claim with the groups of a person.
    pub groups_claim: String,
}

/// The checked settings of one provider, with the secret of this client there.
pub struct Registration(RegistrationParts);

impl Registration {
    pub fn new(parts: RegistrationParts) -> Result<Self, FlowProblem> {
        let id = &parts.client_id;
        if !(1..=CLIENT_ID_MAX).contains(&id.len()) || !id.bytes().all(printable) {
            return Err(FlowProblem::ClientId);
        }
        if !(1..=SECRET_MAX).contains(&parts.client_secret.len()) {
            return Err(FlowProblem::ClientSecret);
        }
        // RFC 6749 section 3.3.
        let scope = |scope: &String| {
            (1..=SCOPE_MAX).contains(&scope.len())
                && scope
                    .bytes()
                    .all(|octet| octet.is_ascii_graphic() && octet != b'"' && octet != b'\\')
        };
        let scopes = &parts.scopes;
        if scopes.len() > SCOPES_MAX
            || !scopes.iter().all(scope)
            || !scopes.iter().any(|scope| scope == "openid")
        {
            return Err(FlowProblem::Scopes);
        }
        Ok(Self(parts))
    }

    pub(crate) fn parts(&self) -> &RegistrationParts {
        &self.0
    }

    /// Where the metadata of this provider are.
    pub fn metadata_url(&self) -> HttpsUrl {
        match &self.0.metadata_url {
            Some(url) => url.clone(),
            None => self.0.issuer.metadata_url(),
        }
    }
}

/// The issuer alone: a person can put a secret in any field.
impl fmt::Debug for Registration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Registration")
            .field("issuer", &self.0.issuer)
            .finish_non_exhaustive()
    }
}

/// The PKCE verifier (RFC 7636): 32 random octets, as 43 characters.
#[derive(Debug, Clone)]
pub struct Verifier(Secret);

impl Verifier {
    pub fn new(octets: [u8; 32]) -> Self {
        Self(Secret::new(URL_SAFE_NO_PAD.encode(octets)))
    }

    pub(crate) fn secret(&self) -> &Secret {
        &self.0
    }

    /// What the first request sends in its place (section 4.2).
    fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(sha256(self.0.expose().as_bytes()))
    }
}

/// What a login is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Login,
    /// A fresh login of a person who has a session, which began at this time of the server.
    Confirmation {
        started_at: UnixSeconds,
    },
}

/// The start of a login: what the server sent, or can compute again, and compares the answer with.
///
/// It is a plain value, for a store or a cookie of the caller. A caller that stores it takes it out
/// of the store once and before the code is redeemed, so that a second answer finds none.
#[derive(Debug, Clone)]
pub struct LoginStart {
    pub mark: Mark,
    pub issuer: Issuer,
    pub client_id: String,
    pub redirect_uri: RedirectUri,
    pub state: Secret,
    pub nonce: Secret,
    pub verifier: Verifier,
    pub purpose: Purpose,
    /// Keep it with the rest. A digest that is made again when the answer comes is the one of the
    /// metadata of that time, and shows no change.
    pub endpoints: EndpointsDigest,
}

/// The SHA-256 of what a login relies on from the metadata: the authorization endpoint, the token
/// endpoint, and whether the answer names the issuer.
///
/// The metadata can change while the browser is away, with the same settings. The code of a login then
/// must not go to a token endpoint that came later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointsDigest([u8; 32]);

impl EndpointsDigest {
    /// The digest that [`EndpointsDigest::octets`] gave.
    pub const fn new(octets: [u8; 32]) -> Self {
        Self(octets)
    }

    pub const fn octets(self) -> [u8; 32] {
        self.0
    }

    fn of(metadata: &Metadata) -> Self {
        // An address holds no line break, so two lists never give one text.
        let text = format!(
            "{}\n{}\n{}",
            metadata.authorization_endpoint().as_str(),
            metadata.token_endpoint().as_str(),
            metadata.sends_iss()
        );
        Self(sha256(text.as_bytes()))
    }
}

/// The metadata of a provider with the settings that they were read for.
pub struct Provider {
    registration: Arc<Registration>,
    metadata: Metadata,
}

impl Provider {
    /// The two together, where the provider can be used.
    pub(crate) fn new(
        registration: Arc<Registration>,
        metadata: Metadata,
    ) -> Result<Self, FlowProblem> {
        if metadata.issuer() != &registration.parts().issuer {
            return Err(FlowProblem::AnotherIssuer);
        }
        if metadata.pkce() == Listed::No {
            return Err(FlowProblem::NoS256);
        }
        if let Some((_, query)) = metadata.authorization_endpoint().as_str().split_once('?') {
            let names = form::members(query).ok_or(FlowProblem::EndpointQuery)?;
            if names
                .iter()
                .any(|(name, _)| OWN_PARAMETERS.contains(&name.as_str()))
            {
                return Err(FlowProblem::EndpointQuery);
            }
        }
        Ok(Self {
            registration,
            metadata,
        })
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    pub(crate) fn registration(&self) -> &RegistrationParts {
        self.registration.parts()
    }

    /// The start of a login with the settings of now.
    pub fn start(
        &self,
        state: Secret,
        nonce: Secret,
        verifier: Verifier,
        purpose: Purpose,
    ) -> LoginStart {
        let parts = self.registration();
        LoginStart {
            mark: parts.mark,
            issuer: parts.issuer.clone(),
            client_id: parts.client_id.clone(),
            redirect_uri: parts.redirect_uri.clone(),
            state,
            nonce,
            verifier,
            purpose,
            endpoints: EndpointsDigest::of(&self.metadata),
        }
    }

    /// Whether the login began with the settings of this provider.
    fn began(&self, start: &LoginStart) -> bool {
        let parts = self.registration();
        start.mark == parts.mark
            && start.issuer == parts.issuer
            && start.client_id == parts.client_id
            && start.redirect_uri == parts.redirect_uri
    }

    /// The address that the browser goes to (OpenID Connect Core section 3.1.2.1). The query that the
    /// endpoint has stays.
    pub fn address(&self, start: &LoginStart) -> Result<String, FlowProblem> {
        if !self.began(start) {
            return Err(FlowProblem::OtherSettings);
        }
        if start.endpoints != EndpointsDigest::of(&self.metadata) {
            return Err(FlowProblem::OtherEndpoints);
        }
        if start.state.is_empty() || start.nonce.is_empty() {
            return Err(FlowProblem::NoState);
        }
        let scope = self.registration().scopes.join(" ");
        let challenge = start.verifier.challenge();
        let mut members = vec![
            ("response_type", "code"),
            ("client_id", start.client_id.as_str()),
            ("redirect_uri", start.redirect_uri.as_str()),
            ("scope", scope.as_str()),
            ("state", start.state.expose()),
            ("nonce", start.nonce.expose()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Purpose::Confirmation { .. } = start.purpose {
            members.push(("max_age", "0"));
        }
        let endpoint = self.metadata.authorization_endpoint().as_str();
        let between = match endpoint.split_once('?') {
            None => "?",
            Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
            Some(_) => "&",
        };
        let address = format!("{endpoint}{between}{}", *form::body(&members));
        match address.len() > ADDRESS_MAX {
            true => Err(FlowProblem::TooLong),
            false => Ok(address),
        }
    }

    /// The code of the answer that the browser brought back, where the answer belongs to `start`.
    ///
    /// `query` is the text after the `?`. No part of it is used before `state` fits, and an error of
    /// the provider is held to the same checks (RFC 9207 section 2.4).
    pub fn check_callback(
        self: &Arc<Self>,
        start: LoginStart,
        query: &str,
    ) -> Result<Grant, CallbackProblem> {
        if !self.began(&start) {
            return Err(CallbackProblem::OtherSettings);
        }
        if start.endpoints != EndpointsDigest::of(&self.metadata) {
            return Err(CallbackProblem::OtherEndpoints);
        }
        if query.len() > QUERY_MAX {
            return Err(CallbackProblem::Query);
        }
        let members = form::members(query).ok_or(CallbackProblem::Query)?;
        let one = |name: &str| {
            let mut found = members.iter().filter(|(sent, _)| sent.as_str() == name);
            match (found.next(), found.next()) {
                (_, Some(_)) => Err(CallbackProblem::Repeated),
                (first, None) => Ok(first.map(|(_, value)| value.as_str())),
            }
        };
        let (state, issuer, error, code) =
            (one("state")?, one("iss")?, one("error")?, one("code")?);
        if start.state.is_empty() || state.map(Secret::new).as_ref() != Some(&start.state) {
            return Err(CallbackProblem::State);
        }
        match issuer {
            Some(issuer) if issuer != start.issuer.as_str() => {
                return Err(CallbackProblem::Issuer);
            }
            None if self.metadata.sends_iss() => return Err(CallbackProblem::NoIssuer),
            _ => {}
        }
        match error {
            Some("access_denied") => return Err(CallbackProblem::AccessDenied),
            Some(_) => return Err(CallbackProblem::Refused),
            None => {}
        }
        // RFC 6749 appendix A.11.
        let code = code
            .filter(|code| (1..=CODE_MAX).contains(&code.len()) && code.bytes().all(printable))
            .ok_or(CallbackProblem::Code)?;
        Ok(Grant {
            provider: Arc::clone(self),
            start,
            code: Secret::new(code),
        })
    }
}

impl fmt::Debug for Mark {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Mark")
    }
}

impl fmt::Debug for Provider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Provider")
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

/// A code that belongs to the login of this browser.
///
/// Only [`Provider::check_callback`] makes one, and the token request consumes it. So one check gives
/// one request. Two callbacks with the same start still give two: only the caller, which takes the
/// start out of its store, can stop the second.
#[derive(Debug)]
pub struct Grant {
    provider: Arc<Provider>,
    start: LoginStart,
    code: Secret,
}

impl Grant {
    pub(crate) fn provider(&self) -> &Arc<Provider> {
        &self.provider
    }

    pub(crate) fn code(&self) -> &Secret {
        &self.code
    }

    pub(crate) fn start(&self) -> &LoginStart {
        &self.start
    }

    /// The provider and the start, once the code is spent.
    pub(crate) fn spent(self) -> (Arc<Provider>, LoginStart) {
        (self.provider, self.start)
    }
}

/// `VSCHAR` of RFC 6749 appendix A: ASCII with no control character.
fn printable(octet: u8) -> bool {
    octet == b' ' || octet.is_ascii_graphic()
}
