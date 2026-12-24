//! The private keys that sign the zones of this server.
//!
//! A [`SigningKey`] is made by [`SigningKey::generate`] or read from PKCS #8 by
//! [`SigningKey::from_pkcs8`]. It signs octets that the caller wrote (RFC 4034 section 3.1.8.1),
//! and gives the DNSKEY and DS data of its public part.
//!
//! No private octet leaves this crate. [`Pkcs8`] has no `Debug` and no public read, and no error
//! carries anything of a key. The crate reads and writes no file, and logs nothing.

mod crypto;
mod error;
mod key;
mod pkcs8;

pub use error::{DsError, KeyError, SignError};
pub use key::{KeyRole, NewKeyAlgorithm, SigningAlgorithm, SigningKey};
pub use pkcs8::Pkcs8;
