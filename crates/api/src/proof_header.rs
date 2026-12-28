//! The proof of a person in the header `Tadoru-Proof`, for a change of a file of the configuration. The body of
//! such a change can be a whole file, and a rollback has none, so the proof has no place there.
//!
//! The guard takes the header out of the request before anything else runs, on every route. So no log line, no
//! id of a command and no stored answer can hold it, whatever a handler does with the headers.

use std::sync::{Arc, Mutex, PoisonError};

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::problem::Problem;
use crate::routes::Proof;

/// The name of the header.
pub const NAME: &str = "tadoru-proof";

/// The longest value that is read, in octets.
pub const LONGEST: usize = 8 * 1024;

/// What a request had under [`NAME`], out of its headers and not read yet.
pub(crate) enum TakenOut {
    Absent,
    One(HeaderValue),
    /// More than one. Which one counts is a guess, so neither does.
    Many,
}

/// Take every value of [`NAME`] out of `headers`.
pub(crate) fn take_out(headers: &mut HeaderMap) -> TakenOut {
    let many = headers.get_all(NAME).iter().nth(1).is_some();
    match headers.remove(NAME) {
        None => TakenOut::Absent,
        Some(_) if many => TakenOut::Many,
        Some(value) => TakenOut::One(value),
    }
}

impl TakenOut {
    /// The proof, for a route that takes one where `takes` says so. A refusal repeats nothing of the header.
    pub(crate) fn read(self, takes: bool) -> Result<Option<HeaderProof>, Problem> {
        match self {
            Self::Absent => Ok(None),
            Self::One(_) | Self::Many if !takes => Err(not_taken()),
            Self::Many => Err(unreadable()),
            Self::One(value) => {
                let proof = read(value.as_bytes()).map_err(|Unreadable| unreadable())?;
                Ok(Some(HeaderProof(Arc::new(Mutex::new(Some(proof))))))
            }
        }
    }
}

/// A value that is no proof. It holds nothing of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

/// Read a value of the header: the JSON object of a proof in base64url, with no padding.
///
/// # Errors
///
/// [`Unreadable`] for each value that is something else, and for one past [`LONGEST`].
pub fn read(value: &[u8]) -> Result<Proof, Unreadable> {
    if value.len() > LONGEST {
        return Err(Unreadable);
    }
    // Made at its room once, so no growth leaves a copy that nothing wipes.
    let mut json = Zeroizing::new(vec![0; base64::decoded_len_estimate(value.len())]);
    let length = URL_SAFE_NO_PAD
        .decode_slice(value, &mut json)
        .map_err(|_| Unreadable)?;
    let json = json.get(..length).ok_or(Unreadable)?;
    // The derive takes a list too, whose order nobody writes down.
    if json.trim_ascii_start().first() != Some(&b'{') {
        return Err(Unreadable);
    }
    serde_json::from_slice(json).map_err(|_| Unreadable)
}

/// The proof of a request, on its way from the guard to the handler. The handler takes it once. Its `Debug`
/// shows no part of it, because the one of [`Proof`] shows none.
#[derive(Debug, Clone)]
pub(crate) struct HeaderProof(Arc<Mutex<Option<Proof>>>);

impl HeaderProof {
    pub(crate) fn take(&self) -> Option<Proof> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// The 400 of a header that is no proof.
fn unreadable() -> Problem {
    Problem::bad_request(
        "the header `Tadoru-Proof` is no proof: send it once, as the JSON object with `password` and, with a second \
         factor, `code`, in base64url with no padding, 8 KiB at most. This answer repeats no part of it",
    )
}

/// The 422 of the header on a route that takes none.
fn not_taken() -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "proof-not-taken",
        "This route takes no `Tadoru-Proof`",
        "leave the header `Tadoru-Proof` out. No password was checked",
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "proof_header_tests.rs"]
mod tests;
