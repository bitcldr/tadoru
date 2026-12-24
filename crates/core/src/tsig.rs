//! Transaction signatures (TSIG, RFC 8945): the keys of the server and their HMAC, the check of
//! a signed request, the signature of its answer and of each message of a stream, and the client
//! side: a request that this server signs, and the check of its reply and of a stream.
//!
//! A key is a name, one algorithm and a secret that two peers share. The HMAC of RFC 2104 with
//! that secret, over the octets that RFC 8945 section 4.3 names, is the MAC of a message. The wire
//! form of the record and the octets of that input live in `dns-proto`, which holds no crypto.

mod algorithm;
mod asked;
mod fault;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
mod judge;
mod key;
mod mac;
mod refusal;
mod replays;
mod reply;
mod signed;
mod stream;
#[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
pub mod testing;

/// The twin of the fixture, which fails a release build where its gate is lost.
#[cfg(all(
    not(test),
    not(fuzzing),
    not(debug_assertions),
    feature = "test-support"
))]
#[allow(dead_code)]
mod testing {}
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub use algorithm::TsigAlgorithm;
pub use asked::TsigAsked;
pub use fault::TsigFileFault;
pub use judge::{Foreign, Judged, judge};
pub use key::{TsigKey, TsigKeyProblem, TsigKeys, TsigNotAdded};
pub use mac::{TsigHmac, TsigMac};
pub use refusal::TsigRefusal;
pub use replays::{NotBooked, Replays};
pub use reply::ReplyFault;
pub use signed::Signed;
pub use stream::{StreamCheck, StreamSigner};
