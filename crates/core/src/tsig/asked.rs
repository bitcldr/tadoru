//! The client side of TSIG: a request that this server signs, and the check of its reply (RFC 8945
//! sections 5.1 and 5.4).
//!
//! The check of a record runs in this order, and the first step that fails gives the fault:
//!
//! 1. The record: its place and its form, as `dns_proto::tsig::find` reads them.
//! 2. The key name and the algorithm name of the request, in any case.
//! 3. The Original ID of the request.
//! 4. The header ID of the request. The MAC does not cover the header ID, because its input takes
//!    the Original ID in that place, so the check is a step of its own. An answer carries the ID
//!    of its request, and so does each message of a transfer.
//! 5. The Error NOERROR, and then no Other Data. A TSIG error comes before the MAC, because an
//!    unsigned BADKEY or BADSIG has no MAC to check. The MAC of a later message of a stream does
//!    not cover the Other Data, so an empty Other Data is a check of its own.
//! 6. The MAC Size: at least the bound of the RFC and the MAC that the key sends, at most the
//!    output of the hash.
//! 7. The MAC, compared in constant time.
//! 8. The time, against the Fudge of the record.
//!
//! The input of the MAC takes the key name and the algorithm name in lower case, and step 2
//! compares them in any case. So a change of the TSIG owner or of the algorithm name that leaves
//! the same names in any case still checks: the case of a letter, or a pointer of the owner that
//! leads to the same name.

use std::sync::Arc;

use dns_proto::tsig::{self, Found, Tsig, TsigError, TsigFault};
use dns_proto::{Header, Name, ProtoError};

use super::key::TsigKey;
use super::mac::TsigHmac;
use super::reply::ReplyFault;
use super::signed::FUDGE;
use super::stream::StreamCheck;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod known;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod tests;

/// A request that this server signed, and what the check of its answer needs: the key, the MAC of
/// the request as it went out, and its ID. Its print holds the key name and the ID, never the MAC.
pub struct TsigAsked {
    key: Arc<TsigKey>,
    request_mac: Box<[u8]>,
    /// The header ID of the request at its signature, which is its Original ID too.
    original_id: u16,
}

impl TsigAsked {
    /// Sign `message` with `key` at `now`, seconds since 1970, and keep its MAC.
    ///
    /// The record names the key, the algorithm by its name on the wire, Time Signed `now`, Fudge
    /// 300, the header ID as Original ID, the Error NOERROR, no Other Data, and the MAC that the
    /// key sends. Each reply must carry the ID that `message` has now. A request that goes out
    /// again with a new ID needs a new signature.
    ///
    /// Refused, with `message` as it was: a message shorter than a header, an ARCOUNT of 65,535, a
    /// message that does not fit 65,535 octets with its record, and a `now` past the 48 bits of
    /// Time Signed.
    pub fn sign(message: &mut Vec<u8>, key: Arc<TsigKey>, now: u64) -> Result<Self, ProtoError> {
        let hmac = key.hmac();
        Self::sign_with(message, key, now, hmac)
    }

    /// [`Self::sign`] with `hmac`, which the key keyed, so a test can give an HMAC of no output.
    fn sign_with(
        message: &mut Vec<u8>,
        key: Arc<TsigKey>,
        now: u64,
        mut hmac: TsigHmac,
    ) -> Result<Self, ProtoError> {
        let algorithm = key.algorithm();
        let original_id = Header::parse(message)?.id;
        let algorithm_name = wire_algorithm(&key).ok_or(ProtoError::NameTooLong { offset: 0 })?;
        let record = Tsig::new(
            key.name().borrowed(),
            algorithm_name,
            now,
            FUDGE,
            original_id,
        )
        // Time Signed holds 48 bits of seconds.
        .ok_or(ProtoError::RdataTooLong { len: 8 })?;
        tsig::request_input(message, &record, |octets| hmac.update(octets))?;
        let mac = hmac.finish();
        let wire = mac.for_wire();
        if wire.len() != algorithm.mac_len() {
            return Err(ProtoError::UnexpectedEnd {
                offset: 0,
                needed: algorithm.mac_len(),
                available: wire.len(),
            });
        }
        let request_mac = Box::from(wire);
        tsig::append(message, &record.with_mac(wire))?;
        Ok(Self {
            key,
            request_mac,
            original_id,
        })
    }

    /// The check of a request that `key` signed with `request_mac` and the ID `original_id`, for
    /// the fixture that reads a request as it went out.
    #[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
    pub(super) fn of_parts(key: Arc<TsigKey>, request_mac: Box<[u8]>, original_id: u16) -> Self {
        Self {
            key,
            request_mac,
            original_id,
        }
    }

    /// The exact octets that [`Self::sign`] adds with `key` to a message whose first question is
    /// `question`, written in full right after the header, as every request of this server writes
    /// it. The key name goes as a pointer into that name where the two share a suffix, and in full
    /// otherwise, so a writer that keeps this much room keeps no octet more than the record takes.
    /// A NOTIFY keeps it under 512 octets.
    pub fn room(key: &TsigKey, question: &Name<'_>) -> usize {
        let mut head = vec![0; Header::LEN];
        head[5] = 1;
        head.extend_from_slice(question.wire());
        head.extend_from_slice(&[0; 4]);
        let mac = ZEROS.get(..key.algorithm().mac_len()).unwrap_or(&ZEROS);
        wire_algorithm(key)
            .and_then(|algorithm| Tsig::new(key.name().borrowed(), algorithm, 0, FUDGE, 0))
            .map_or(TsigKey::TRAILER_MAX, |record| {
                tsig::appended_len(&head, &record.with_mac(mac))
            })
    }

    /// The reply without its TSIG record, with ARCOUNT less one, where the record checks against
    /// this request at `now`, in the order of the module documentation.
    pub fn check_reply(&self, reply: &[u8], now: u64) -> Result<Vec<u8>, ReplyFault> {
        let found = tsig::find(reply).map_err(ReplyFault::Malformed)?;
        self.answer(reply, &found.ok_or(ReplyFault::Unsigned)?, now)
    }

    /// The check of each message of a stream that answers this request, an AXFR or an IXFR.
    pub fn stream(&self) -> StreamCheck {
        StreamCheck::new(Self {
            key: Arc::clone(&self.key),
            request_mac: self.request_mac.clone(),
            original_id: self.original_id,
        })
    }

    /// Steps 2 to 8 of the reply `message`, whose record is `found`, as the first message of a
    /// stream checks too. It gives the message without its record.
    pub(super) fn answer(
        &self,
        message: &[u8],
        found: &Found<'_>,
        now: u64,
    ) -> Result<Vec<u8>, ReplyFault> {
        let record = found.record();
        self.fields(message, record)?;
        let without = tsig::without(found);
        let mut hmac = self.key.hmac();
        tsig::answer_input(&self.request_mac, &without, record, |octets| {
            hmac.update(octets);
        })
        .map_err(|error| ReplyFault::Malformed(TsigFault::Data(error)))?;
        mac(hmac, record)?;
        time(record, now)?;
        Ok(without)
    }

    /// Steps 2 to 6: the fields of `record` in `message` that need no MAC.
    pub(super) fn fields(&self, message: &[u8], record: &Tsig<'_>) -> Result<(), ReplyFault> {
        let algorithm = self.key.algorithm();
        if record.name() != self.key.name() || !algorithm.matches(record.algorithm()) {
            return Err(ReplyFault::Key);
        }
        if record.original_id() != self.original_id {
            return Err(ReplyFault::OriginalId {
                got: record.original_id(),
            });
        }
        let id = Header::parse(message)
            .map_err(|error| ReplyFault::Malformed(TsigFault::Malformed(error)))?
            .id;
        if id != self.original_id {
            return Err(ReplyFault::HeaderId { got: id });
        }
        if record.error() != TsigError::NOERROR {
            return Err(ReplyFault::Refused {
                error: record.error(),
                server_time: server_time(record.other_data()),
            });
        }
        if !record.other_data().is_empty() {
            return Err(ReplyFault::OtherData {
                len: record.other_data().len(),
            });
        }
        let size = record.mac().len();
        if size < algorithm.shortest_mac_len().max(algorithm.mac_len())
            || size > algorithm.output_len()
        {
            return Err(ReplyFault::Size { got: size });
        }
        Ok(())
    }

    /// The check of a signed refusal in `reply`, such as BADTIME, past the Error where
    /// [`Self::check_reply`] stops: the key name and the algorithm name, the Original ID, the
    /// header ID, a MAC Size within the bound of the RFC and the output of the hash, and the MAC,
    /// which covers the Error and the Other Data. It gives the Error. A client acts on the Error
    /// alone, so this is for the oracle of a fuzz target and for tests.
    #[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
    pub fn check_refusal(&self, reply: &[u8]) -> Result<TsigError, ReplyFault> {
        let found = tsig::find(reply)
            .map_err(ReplyFault::Malformed)?
            .ok_or(ReplyFault::Unsigned)?;
        let record = found.record();
        let algorithm = self.key.algorithm();
        if record.name() != self.key.name() || !algorithm.matches(record.algorithm()) {
            return Err(ReplyFault::Key);
        }
        if record.original_id() != self.original_id {
            return Err(ReplyFault::OriginalId {
                got: record.original_id(),
            });
        }
        let id = Header::parse(reply)
            .map_err(|error| ReplyFault::Malformed(TsigFault::Malformed(error)))?
            .id;
        if id != self.original_id {
            return Err(ReplyFault::HeaderId { got: id });
        }
        let size = record.mac().len();
        if size < algorithm.shortest_mac_len() || size > algorithm.output_len() {
            return Err(ReplyFault::Size { got: size });
        }
        let without = tsig::without(&found);
        let mut hmac = self.key.hmac();
        tsig::answer_input(&self.request_mac, &without, record, |octets| {
            hmac.update(octets);
        })
        .map_err(|error| ReplyFault::Malformed(TsigFault::Data(error)))?;
        mac(hmac, record)?;
        Ok(record.error())
    }

    /// A new HMAC of the key.
    pub(super) fn hmac(&self) -> TsigHmac {
        self.key.hmac()
    }
}

/// A MAC of zeros as long as the longest output, for the length of a record before it is signed.
const ZEROS: [u8; 64] = [0; 64];

/// The algorithm of `key` by its name on the wire. Each name of the table reads as a name of one
/// label.
fn wire_algorithm(key: &TsigKey) -> Option<Name<'static>> {
    Name::from_text(&format!("{}.", key.algorithm().wire_name()))
}

/// Step 7: the MAC that `hmac` gives against the MAC of `record`, in constant time.
pub(super) fn mac(hmac: TsigHmac, record: &Tsig<'_>) -> Result<(), ReplyFault> {
    if hmac.finish().matches(record.mac()) {
        Ok(())
    } else {
        Err(ReplyFault::Mac)
    }
}

/// Step 8: Time Signed within the Fudge of the record of `now`. At exactly the Fudge it passes.
pub(super) fn time(record: &Tsig<'_>, now: u64) -> Result<(), ReplyFault> {
    if now.abs_diff(record.time_signed()) > u64::from(record.fudge()) {
        return Err(ReplyFault::Time {
            time_signed: record.time_signed(),
        });
    }
    Ok(())
}

/// The time of the server in the Other Data of a BADTIME: 6 octets, 48 bits of seconds.
fn server_time(other_data: &[u8]) -> Option<u64> {
    (other_data.len() == 6).then(|| {
        other_data
            .iter()
            .fold(0u64, |sum, &octet| (sum << 8) | u64::from(octet))
    })
}

/// The key name and the ID, never the request MAC.
impl std::fmt::Debug for TsigAsked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TsigAsked")
            .field("key", &format_args!("{}", self.key.name()))
            .field("algorithm", &self.key.algorithm())
            .field("original_id", &self.original_id)
            .field("request_mac_len", &self.request_mac.len())
            .finish()
    }
}
