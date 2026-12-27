//! A login at an OpenID Connect provider: the requests to it, and the readers of its metadata, its
//! keys and the ID token of a login.
//!
//! Every octet comes from outside, so each reader has a bound and never panics. A refusal is one of
//! a closed list of reasons and holds no text of the provider, because it goes to a log line.
//!
//! The claims of a token come from [`check_id_token`] or [`check_confirmation`] alone, and both check
//! the signature first. The two take two types and give two types, so a login never counts as
//! a fresh confirmation.
//!
//! A login goes through types that hold its order. A [`Provider`] is the metadata with the settings
//! that they were read for. Its [`LoginStart`] gives the address for the browser, and
//! [`Provider::check_callback`] alone makes the [`Grant`] with the code. A [`Redemption`] holds the
//! tokens of one code, and gives none of them out.
//!
//! The [`ProviderClient`] makes the four requests. Its module is the one place that opens a connection
//! or reads a clock, and the time of a check comes from the caller.

mod ask;
mod claims;
mod flow;
mod form;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
mod json;
mod keys;
mod metadata;
mod redemption;
mod signature;
#[cfg(test)]
mod tests;
mod token;

pub use ask::{
    AskDeadline, AskProblem, AskReason, AskStep, AskWay, HandshakeProblem, ProviderClient,
};
pub use claims::{
    Claim, Confirmation, Expected, ExpectedConfirmation, IdToken, Person, PersonGroups,
};
pub use flow::{
    CallbackProblem, EndpointsDigest, FlowProblem, Grant, LoginStart, Mark, Provider, Purpose,
    RedirectUri, Registration, RegistrationParts, Verifier,
};
pub use json::JsonProblem;
pub use keys::{KeyProblem, KeySet, KeySetProblem};
pub use metadata::{Field, Listed, Metadata, MetadataProblem};
pub use redemption::{
    CheckedPerson, OauthError, ProviderKeys, Redemption, TokensProblem, UserinfoProblem,
};
pub use tadoru_core::login_provider::{ClientAuth, HttpsUrl, Issuer, UrlProblem};
pub use token::{Kid, TokenProblem, check_confirmation, check_id_token};

/// The most octets of an answer of the provider that a reader takes.
pub const ANSWER_MAX: usize = 256 * 1024;
