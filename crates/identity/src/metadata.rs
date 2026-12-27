//! The metadata of the provider (OpenID Connect Discovery 1.0).

use crate::ANSWER_MAX;
use crate::flow::ClientAuth;
use crate::json::{Json, JsonProblem, Members};
use crate::signature::Algorithm;
use crate::url::{HttpsUrl, UrlProblem};

/// The name of a provider: an `https` address with no query and no fragment.
///
/// It keeps its text as it came, because a provider and its tokens have to name it with the same
/// octets, the `/` at the end too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer(HttpsUrl);

impl Issuer {
    /// Read the issuer that somebody set.
    pub fn parse(text: &str) -> Result<Self, UrlProblem> {
        let url = HttpsUrl::parse(text)?;
        if url.has_query() {
            return Err(UrlProblem::Query);
        }
        Ok(Self(url))
    }

    /// The issuer as it was set.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The standard address of the metadata (Discovery section 4.1): a `/` at the end of the path
    /// goes before the rest is added.
    pub fn metadata_url(&self) -> HttpsUrl {
        self.0.below("/.well-known/openid-configuration")
    }
}

/// A member of the metadata that this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Issuer,
    AuthorizationEndpoint,
    TokenEndpoint,
    JwksUri,
    UserinfoEndpoint,
    SigningAlgorithms,
    CodeChallengeMethods,
    ClientAuthMethods,
    SendsIss,
}

impl Field {
    /// The name of the member in the document.
    pub fn name(self) -> &'static str {
        match self {
            Self::Issuer => "issuer",
            Self::AuthorizationEndpoint => "authorization_endpoint",
            Self::TokenEndpoint => "token_endpoint",
            Self::JwksUri => "jwks_uri",
            Self::UserinfoEndpoint => "userinfo_endpoint",
            Self::SigningAlgorithms => "id_token_signing_alg_values_supported",
            Self::CodeChallengeMethods => "code_challenge_methods_supported",
            Self::ClientAuthMethods => "token_endpoint_auth_methods_supported",
            Self::SendsIss => "authorization_response_iss_parameter_supported",
        }
    }
}

/// Why the metadata are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MetadataProblem {
    #[error("the metadata have more than 256 KiB")]
    TooLong,
    #[error("the metadata do not read: {0}")]
    Json(JsonProblem),
    #[error("the metadata are no JSON object")]
    NotObject,
    #[error("the metadata have no {}", .0.name())]
    Missing(Field),
    #[error("the {} of the metadata has the wrong form", .0.name())]
    WrongForm(Field),
    #[error("the {} of the metadata is no address that this server takes: {}", .0.name(), .1)]
    Address(Field, UrlProblem),
    #[error(
        "the metadata name another issuer than the one that is set, also where only a / differs"
    )]
    AnotherIssuer,
    #[error(
        "the provider signs with a shared secret alone, such as HS256. Choose a signing key for this \
         client at the provider"
    )]
    SharedSecretAlone,
    #[error("the provider signs with none of RS256, ES256, EdDSA and Ed25519")]
    NoAlgorithm,
}

/// Whether the metadata list something that this server uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listed {
    Yes,
    No,
    /// The metadata do not say.
    NotSaid,
}

/// The checked metadata of one issuer.
#[derive(Debug, Clone)]
pub struct Metadata {
    issuer: Issuer,
    authorization_endpoint: HttpsUrl,
    token_endpoint: HttpsUrl,
    jwks_uri: HttpsUrl,
    userinfo_endpoint: Option<HttpsUrl>,
    sends_iss: bool,
    pkce: Listed,
    basic: Listed,
    post: Listed,
}

impl Metadata {
    /// Read the metadata that the provider sent for `asked`.
    ///
    /// The `issuer` in them has to be `asked`, octet for octet (Discovery section 4.3). An endpoint
    /// can be on another host, as large providers have it.
    pub fn read(body: &[u8], asked: &Issuer) -> Result<Self, MetadataProblem> {
        if body.len() > ANSWER_MAX {
            return Err(MetadataProblem::TooLong);
        }
        let Json::Object(members) = Json::read(body).map_err(MetadataProblem::Json)? else {
            return Err(MetadataProblem::NotObject);
        };
        if text(&members, Field::Issuer)? != asked.as_str() {
            return Err(MetadataProblem::AnotherIssuer);
        }
        check_algorithms(&members)?;
        let sends_iss = match members.get(Field::SendsIss.name()) {
            None => false,
            Some(Json::Bool(sends)) => *sends,
            Some(_) => return Err(MetadataProblem::WrongForm(Field::SendsIss)),
        };
        let userinfo_endpoint = match members.contains_key(Field::UserinfoEndpoint.name()) {
            true => Some(address(&members, Field::UserinfoEndpoint)?),
            false => None,
        };
        Ok(Self {
            issuer: asked.clone(),
            authorization_endpoint: address(&members, Field::AuthorizationEndpoint)?,
            token_endpoint: address(&members, Field::TokenEndpoint)?,
            jwks_uri: address(&members, Field::JwksUri)?,
            userinfo_endpoint,
            sends_iss,
            pkce: listed(&members, Field::CodeChallengeMethods, "S256")?,
            basic: listed(&members, Field::ClientAuthMethods, "client_secret_basic")?,
            post: listed(&members, Field::ClientAuthMethods, "client_secret_post")?,
        })
    }

    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Where the browser goes. It can have a query, which stays.
    pub fn authorization_endpoint(&self) -> &HttpsUrl {
        &self.authorization_endpoint
    }

    pub fn token_endpoint(&self) -> &HttpsUrl {
        &self.token_endpoint
    }

    pub fn jwks_uri(&self) -> &HttpsUrl {
        &self.jwks_uri
    }

    pub fn userinfo_endpoint(&self) -> Option<&HttpsUrl> {
        self.userinfo_endpoint.as_ref()
    }

    /// Whether the provider says that its answer to the browser names the issuer (RFC 9207). An
    /// answer without it is then refused.
    pub fn sends_iss(&self) -> bool {
        self.sends_iss
    }

    /// Whether the provider takes a PKCE challenge with `S256`.
    pub fn pkce(&self) -> Listed {
        self.pkce
    }

    /// Whether the provider takes the secret of a client in this way. One that does not say takes
    /// `Basic` (Discovery section 3). The setting decides all the same, because metadata can be
    /// incomplete.
    pub fn client_auth(&self, way: ClientAuth) -> Listed {
        match way {
            ClientAuth::Basic => self.basic,
            ClientAuth::Post => self.post,
        }
    }
}

fn text(members: &Members, field: Field) -> Result<&str, MetadataProblem> {
    members
        .get(field.name())
        .ok_or(MetadataProblem::Missing(field))?
        .text()
        .ok_or(MetadataProblem::WrongForm(field))
}

fn texts(members: &Members, field: Field) -> Result<Option<Vec<&str>>, MetadataProblem> {
    members
        .get(field.name())
        .map(|value| value.texts().ok_or(MetadataProblem::WrongForm(field)))
        .transpose()
}

fn listed(members: &Members, field: Field, word: &str) -> Result<Listed, MetadataProblem> {
    Ok(match texts(members, field)? {
        None => Listed::NotSaid,
        Some(words) if words.contains(&word) => Listed::Yes,
        Some(_) => Listed::No,
    })
}

fn address(members: &Members, field: Field) -> Result<HttpsUrl, MetadataProblem> {
    HttpsUrl::parse(text(members, field)?)
        .map_err(|problem| MetadataProblem::Address(field, problem))
}

/// A provider that lists its algorithms has to list one that this crate checks.
fn check_algorithms(members: &Members) -> Result<(), MetadataProblem> {
    let Some(listed) = texts(members, Field::SigningAlgorithms)? else {
        return Ok(());
    };
    if listed.iter().any(|word| Algorithm::of(word).is_some()) {
        return Ok(());
    }
    match listed.iter().any(|word| Algorithm::shared_secret(word)) {
        true => Err(MetadataProblem::SharedSecretAlone),
        false => Err(MetadataProblem::NoAlgorithm),
    }
}
