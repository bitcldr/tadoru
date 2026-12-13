//! Transaction signatures (TSIG, RFC 8945): the keys of the server and their HMAC, the check of
//! a signed request, and the signature of its answer.
//!
//! A key is a name, one algorithm and a secret that two peers share. The HMAC of RFC 2104 with
//! that secret, over the octets that RFC 8945 section 4.3 names, is the MAC of a message. The wire
//! form of the record and the octets of that input live in `dns-proto`, which holds no crypto.

mod algorithm;
mod fault;
mod judge;
mod key;
mod mac;
mod refusal;
mod replays;
mod signed;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub use algorithm::TsigAlgorithm;
pub use fault::TsigFileFault;
pub use judge::{Foreign, Judged, judge};
pub use key::{TsigKey, TsigKeyProblem, TsigKeys, TsigNotAdded};
pub use mac::{TsigHmac, TsigMac};
pub use refusal::TsigRefusal;
pub use replays::{NotBooked, Replays};
pub use signed::Signed;
