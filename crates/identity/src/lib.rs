//! What an OpenID Connect provider sends, read and checked: its metadata, its keys, and the ID token
//! of a login.
//!
//! Every octet comes from outside, so each reader has a bound and never panics. A refusal is one of
//! a closed list of reasons and holds no text of the provider, because it goes to a log line.
//!
//! The claims of a token come from [`check_id_token`] or [`check_confirmation`] alone, and both check
//! the signature first. The two take two types and give two types, so a login never counts as
//! a fresh confirmation.
//!
//! Nothing here opens a connection or reads a clock.

mod claims;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
mod json;
mod keys;
mod metadata;
mod signature;
#[cfg(test)]
mod tests;
mod token;
mod url;

pub use claims::{
    Claim, Confirmation, Expected, ExpectedConfirmation, IdToken, Person, PersonGroups,
};
pub use json::JsonProblem;
pub use keys::{KeyProblem, KeySet, KeySetProblem};
pub use metadata::{Field, Issuer, Metadata, MetadataProblem, Pkce};
pub use token::{Kid, TokenProblem, check_confirmation, check_id_token};
pub use url::{HttpsUrl, UrlProblem};

/// The most octets of an answer of the provider that a reader takes.
pub const ANSWER_MAX: usize = 256 * 1024;
