//! A fixture for the tests and the fuzz targets of other crates: the stream of a server that
//! leaves some messages unsigned, and the check of the client of a request that came. No path of
//! production calls it.
//!
//! [`StreamSigner`](super::StreamSigner) signs every message, as this server does. A primary may
//! leave up to 99 messages in a row with no record (RFC 8945 section 5.3.1), so a fake primary
//! signs with the chain of this module. It is made of the input functions of `dns-proto` alone,
//! and shares no code with the check.

use std::sync::Arc;

use dns_proto::tsig::{self, Tsig};
use dns_proto::{Name, ProtoError};

use super::{Signed, TsigAsked, TsigKey};

/// The Fudge of every record of the chain.
const FUDGE: u16 = 300;

/// The messages `bodies` of a stream that answers the request of `signed`, each signed at `now`
/// where `signs` says so and left as it is where not. The first message is signed over the
/// request MAC, and each later signed one over the prior MAC, each unsigned message since it,
/// whole, and the timers (RFC 8945 section 5.3.1). Refused where a body does not take its record,
/// such as a body that is not a message.
// The gate of the module, again on the function, so that a reader of this file alone sees it.
#[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
pub fn stream_for_tests(
    signed: &Signed,
    bodies: &[Vec<u8>],
    signs: &[bool],
    now: u64,
) -> Result<Vec<Vec<u8>>, ProtoError> {
    let (key, algorithm, request_mac, id) = signed.parts();
    let times = vec![now; bodies.len()];
    chain(key, algorithm, request_mac, id, bodies, signs, &times)
}

/// The check of the client that signed `request` with `key`: its request MAC and its ID, read from
/// the TSIG record of `request` as it went out. `None` where `request` carries no record that
/// reads.
#[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
pub fn asked_for_tests(request: &[u8], key: Arc<TsigKey>) -> Option<TsigAsked> {
    let found = tsig::find(request).ok()??;
    let record = found.record();
    Some(TsigAsked::of_parts(
        key,
        Box::from(record.mac()),
        record.original_id(),
    ))
}

/// The chain of RFC 8945 section 5.3.1, from the input functions alone: the first signed message
/// over `request_mac`, each later signed one over the prior MAC, each unsigned message since it,
/// whole, and the timers. Each record names `algorithm` and carries `id` as its Original ID, the
/// time of its message from `times`, and a MAC as long as the longer of the MAC of the key and
/// the request MAC.
pub(super) fn chain(
    key: &TsigKey,
    algorithm: &Name<'_>,
    request_mac: &[u8],
    id: u16,
    bodies: &[Vec<u8>],
    signs: &[bool],
    times: &[u64],
) -> Result<Vec<Vec<u8>>, ProtoError> {
    let mac_len = key.algorithm().mac_len().max(request_mac.len());
    let mut wires: Vec<Vec<u8>> = Vec::with_capacity(bodies.len());
    let mut prior: Option<Vec<u8>> = None;
    let mut since = Vec::new();
    for ((body, &sign), &time) in bodies.iter().zip(signs).zip(times) {
        if !sign {
            since.push(body.as_slice());
            wires.push(body.clone());
            continue;
        }
        let record = Tsig::new(key.name().borrowed(), algorithm.borrowed(), time, FUDGE, id)
            .ok_or(ProtoError::RdataTooLong { len: 8 })?;
        let mut hmac = key.hmac();
        match &prior {
            None => tsig::answer_input(request_mac, body, &record, |octets| hmac.update(octets))?,
            Some(prior) => {
                tsig::prior_mac_input(prior, |octets| hmac.update(octets))?;
                for unsigned in since.drain(..) {
                    hmac.update(unsigned);
                }
                tsig::later_input(body, &record, |octets| hmac.update(octets))?;
            }
        }
        let mac = hmac.finish();
        let full = mac.full();
        let wire_mac = full.get(..mac_len).unwrap_or(full);
        let mut wire = body.clone();
        tsig::append(&mut wire, &record.with_mac(wire_mac))?;
        prior = Some(wire_mac.to_vec());
        wires.push(wire);
    }
    Ok(wires)
}
