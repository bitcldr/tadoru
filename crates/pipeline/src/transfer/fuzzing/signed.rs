//! The signature layer of the modes of the fuzz target `pipeline` whose service holds
//! [`KEY`](crate::notify::fuzzing::KEY): the mode of a transfer and the mode of a query.
//!
//! A request that passes the TSIG step with the key at [`NOW`] is judged on its plain form, the
//! request without its record, which `Signed::request` gives. Each rule of those modes that does
//! not read a TSIG record holds on the plain request and the plain answer, as it holds for an
//! unsigned request. This layer holds the rest:
//!
//! - The answer carries a record that checks with `Asked` as its client checks it, and comes back
//!   without the record.
//! - The messages of a signed transfer go through the seal of the transfer in order, as the writer
//!   of a connection signs them. Each carries a record, `StreamCheck` takes each, and the stream as
//!   a whole checks. The messages come back without their records.
//!
//! The MAC covers the Original ID and not the header ID, and a fuzzed request can change its header
//! ID and keep a MAC that passes. So each check reads a copy whose header ID is the Original ID,
//! and the plain message gets the header ID of the request back.

use dns_proto::Rcode;
use tadoru_core::tsig::{Judged, Replays};

use super::super::Stop;
use crate::Transport;
#[cfg(any(fuzzing, debug_assertions))]
use crate::notify::fuzzing::asked_of;
use crate::notify::fuzzing::{NOW, Verdict, keys, signature_rules};
use crate::tsig::Seal;

/// `query` without its TSIG record, where it passes the TSIG step with [`KEY`] at [`NOW`] over
/// `transport`, and `None` otherwise.
///
/// [`KEY`]: crate::notify::fuzzing::KEY
pub(super) fn plain_of(query: &[u8], transport: Transport) -> Option<Vec<u8>> {
    match tadoru_core::tsig::judge(query, &keys(), &Replays::new(), transport, NOW) {
        Judged::Signed(signed) => Some(signed.request().to_vec()),
        _ => None,
    }
}

/// The rules of the TSIG record of `out`, the answer with `rcode` to `query` as it came, by the
/// `verdict` of the step on it. The answer to a request that passed comes back without its record.
/// An answer to any other request is held to the rules of its record (`signature_rules`) and comes
/// back as `None`.
pub(super) fn answer(
    query: &[u8],
    out: &[u8],
    rcode: Rcode,
    verdict: &Verdict,
) -> Result<Option<Vec<u8>>, String> {
    match verdict.signer {
        Some(_) => unseal_answer(query, out).map(Some),
        None => signature_rules(query, out, rcode, verdict).map(|()| None),
    }
}

/// The answer `out` to the signed `query`, checked as its client checks it, without its record.
#[cfg(any(fuzzing, debug_assertions))]
fn unseal_answer(query: &[u8], out: &[u8]) -> Result<Vec<u8>, String> {
    let request = dns_proto::tsig::find(query).ok().flatten();
    let (asked, copy) = asked_of(query, request.as_ref(), out)?;
    let without = asked
        .check_reply(&copy, NOW)
        .map_err(|fault| format!("a signed answer does not check: {fault}"))?;
    Ok(with_id_of(without, query))
}

/// A release build has no fixture of the client of `tadoru-core`, so its tests check no record.
#[cfg(not(any(fuzzing, debug_assertions)))]
fn unseal_answer(_: &[u8], out: &[u8]) -> Result<Vec<u8>, String> {
    Ok(out.to_vec())
}

/// The messages of the transfer of the signed `query`, each signed by `seal` in order as the
/// writer of a connection signs them, checked by `StreamCheck`, and given back without their
/// records. A stop stays as it is, and ends the checks: a stream that stopped is not whole.
#[cfg(any(fuzzing, debug_assertions))]
pub(super) fn unseal_stream(
    query: &[u8],
    seal: &Seal,
    messages: Vec<Result<Vec<u8>, Stop>>,
) -> Result<Vec<Result<Vec<u8>, Stop>>, String> {
    let request = dns_proto::tsig::find(query).ok().flatten();
    let (asked, _) = asked_of(query, request.as_ref(), &[])?;
    let mut check = asked.stream();
    let mut whole = true;
    let mut plain = Vec::with_capacity(messages.len());
    for (at, message) in messages.into_iter().enumerate() {
        let mut message = match message {
            Ok(message) => message,
            Err(stop) => {
                whole = false;
                plain.push(Err(stop));
                continue;
            }
        };
        seal.sign(&mut message)
            .map_err(|error| format!("message {at} of a signed stream takes no record: {error}"))?;
        let carries = dns_proto::tsig::find(&message)
            .map_err(|fault| format!("message {at} does not read: {fault}"))?
            .is_some();
        if !carries {
            return Err(format!("message {at} of a signed stream carries no record"));
        }
        let copy = request.as_ref().map_or_else(
            || message.clone(),
            |found| with_id(&message, found.record().original_id()),
        );
        let without = check
            .next(&copy, NOW)
            .map_err(|fault| format!("message {at} of a signed stream does not check: {fault}"))?
            .into_owned();
        plain.push(Ok(with_id_of(without, query)));
    }
    if whole {
        check
            .finish()
            .map_err(|fault| format!("a signed stream does not check as a whole: {fault}"))?;
    }
    Ok(plain)
}

/// A release build has no fixture of the client of `tadoru-core`.
#[cfg(not(any(fuzzing, debug_assertions)))]
pub(super) fn unseal_stream(
    _: &[u8],
    _: &Seal,
    messages: Vec<Result<Vec<u8>, Stop>>,
) -> Result<Vec<Result<Vec<u8>, Stop>>, String> {
    Ok(messages)
}

/// `message` with the header ID `id`.
#[cfg(any(fuzzing, debug_assertions))]
fn with_id(message: &[u8], id: u16) -> Vec<u8> {
    let mut copy = message.to_vec();
    if let Some(octets) = copy.get_mut(..2) {
        octets.copy_from_slice(&id.to_be_bytes());
    }
    copy
}

/// `message` with the header ID of `query`.
#[cfg(any(fuzzing, debug_assertions))]
fn with_id_of(message: Vec<u8>, query: &[u8]) -> Vec<u8> {
    match dns_proto::Header::parse(query) {
        Ok(header) => with_id(&message, header.id),
        Err(_) => message,
    }
}
