//! The check of a signed request, in the order of RFC 8945 section 5.2: the form of the record,
//! the key, the size of the MAC, the MAC, the time, the replay book, and the truncation policy of
//! the key. The first step that fails gives the answer, and no later step runs.

use std::sync::Arc;

use dns_proto::tsig::{self, Found, Tsig, TsigFault};
use dns_proto::{Header, Name, Opcode, Question, RecordType};

use super::key::{TsigKey, TsigKeys};
use super::refusal::{Kind, Sealed, TsigRefusal, UnsignedError};
use super::replays::{Replays, Truncation};
use super::signed::{Signed, Signer};
use crate::Transport;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(super) mod known;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// What the check of a request found. [`judge`] gives it.
#[derive(Debug)]
pub enum Judged {
    /// No TSIG record, a message shorter than a header, or a message whose records do not walk.
    /// The request goes on as it came, and the pipeline answers it as it answers any request.
    Unsigned,
    /// QR is set: no answer at all, on any transport.
    Response,
    /// Every check passed. The request goes on without its record.
    Signed(Signed),
    /// A check failed. The answer is the refusal, and nothing else runs.
    Refused(TsigRefusal),
    /// An UPDATE signed by a name that the set does not hold. The path of an update decides it.
    /// Any other path answers [`Foreign::into_refusal`], a BADKEY.
    Foreign(Foreign),
}

/// An UPDATE signed by a name that the key set does not hold, and the BADKEY that answers it.
#[derive(Debug)]
pub struct Foreign {
    name: Name<'static>,
    refusal: TsigRefusal,
}

impl Foreign {
    /// The key name, as the request carried it.
    pub fn name(&self) -> &Name<'static> {
        &self.name
    }

    /// The BADKEY of step 1.
    pub fn into_refusal(self) -> TsigRefusal {
        self.refusal
    }
}

/// Check the TSIG record of `message`, which came over `transport`, against `keys` at `now`,
/// seconds since 1970, and enter it in `replays` where the book covers it.
///
/// The steps, numbered as the table of RFC 8945 section 5.2, each refused in its own way:
///
/// - First, QR set is [`Judged::Response`], whatever the record holds.
/// - Step 0, the record: a fault of its place or its form is FORMERR, with no record. A message
///   whose records do not walk is [`Judged::Unsigned`]: the parse of the pipeline refuses it.
/// - Step 1, the key: a name that the set does not hold, or a key of another algorithm, is BADKEY,
///   unsigned. An UPDATE of a name that the set does not hold is [`Judged::Foreign`].
/// - Step 2a, the size: a MAC shorter than the RFC allows, or longer than the output, is FORMERR.
/// - Step 2b, the MAC: one that does not match is BADSIG, unsigned. Nothing judges the Error of
///   the request.
/// - Step 3, the time: Time Signed further than Fudge from `now` is BADTIME, signed.
/// - The book, for an AXFR, an IXFR off UDP and an UPDATE: a replay is BADTIME and a full book is
///   SERVFAIL, both signed. It reads the policy of step 4 in the same step, so a MAC that the
///   policy refuses never enters.
/// - Step 4, the policy: a MAC shorter than the key sends is BADTRUNC, signed.
pub fn judge(
    message: &[u8],
    keys: &TsigKeys,
    replays: &Replays,
    transport: Transport,
    now: u64,
) -> Judged {
    let Ok(header) = Header::parse(message) else {
        return Judged::Unsigned;
    };
    if header.is_response() {
        return Judged::Response;
    }
    let found = match tsig::find(message) {
        Ok(Some(found)) => found,
        Ok(None) | Err(TsigFault::Malformed(_)) => return Judged::Unsigned,
        Err(_) => return refused(message, &header, Kind::Malformed),
    };
    let key = match keys.get(found.record().name()) {
        Some(key) if key.algorithm().matches(found.record().algorithm()) => Arc::clone(key),
        Some(_) => return unsigned(message, &header, &found, UnsignedError::BadKey),
        None if header.flags.opcode() == Opcode::UPDATE => {
            let refusal = unsigned_refusal(message, &header, &found, UnsignedError::BadKey);
            return Judged::Foreign(Foreign {
                name: found.record().name().clone().into_owned(),
                refusal,
            });
        }
        None => return unsigned(message, &header, &found, UnsignedError::BadKey),
    };
    checked(message, &header, &found, key, replays, transport, now)
}

/// Steps 2a to 4, for a record whose key the set holds under its algorithm.
fn checked(
    message: &[u8],
    header: &Header,
    found: &Found<'_>,
    key: Arc<TsigKey>,
    replays: &Replays,
    transport: Transport,
    now: u64,
) -> Judged {
    let record = found.record();
    let algorithm = key.algorithm();
    let size = record.mac().len();
    if size < algorithm.shortest_mac_len() || size > algorithm.output_len() {
        return refused(message, header, Kind::Malformed);
    }
    let request = tsig::without(found);
    let mut hmac = key.hmac();
    if tsig::request_input(&request, record, |octets| hmac.update(octets)).is_err() {
        return refused(message, header, Kind::Malformed);
    }
    let mac = hmac.finish();
    if !mac.matches(record.mac()) {
        return unsigned(message, header, found, UnsignedError::BadSig);
    }
    let (time_signed, fudge) = (record.time_signed(), record.fudge());
    let sealed = |key, why| {
        let signer = Signer::new(key, record);
        refused(message, header, Kind::Sealed { signer, why })
    };
    if now.abs_diff(time_signed) > u64::from(fudge) {
        let why = Sealed::BadTime {
            time_signed,
            fudge,
            now,
        };
        return sealed(key, why);
    }
    let truncation = if size < algorithm.mac_len() {
        Truncation::Refused
    } else {
        Truncation::Taken
    };
    if Replays::covers(
        header.flags.opcode(),
        first_type(message, header),
        transport,
    ) && let Err(not) = replays.enter(&key, &mac, time_signed, fudge, now, truncation)
    {
        let why = Sealed::Book {
            not,
            time_signed,
            fudge,
            now,
        };
        return sealed(key, why);
    }
    if truncation == Truncation::Refused {
        return sealed(key, Sealed::BadTrunc { now });
    }
    let signer = Signer::new(key, record);
    Judged::Signed(Signed::new(signer, request))
}

/// The type of the first question, which says whether the book covers a query.
fn first_type(message: &[u8], header: &Header) -> Option<RecordType> {
    if header.qdcount() == 0 {
        return None;
    }
    Question::parse(message, Header::LEN)
        .ok()
        .map(|(question, _)| question.qtype)
}

fn refused(message: &[u8], header: &Header, kind: Kind) -> Judged {
    Judged::Refused(TsigRefusal::new(message, header, kind))
}

fn unsigned(message: &[u8], header: &Header, found: &Found<'_>, error: UnsignedError) -> Judged {
    Judged::Refused(unsigned_refusal(message, header, found, error))
}

/// BADKEY or BADSIG: the fields of the request record as they came, with MAC Size 0, the Error
/// and no Other Data.
fn unsigned_refusal(
    message: &[u8],
    header: &Header,
    found: &Found<'_>,
    error: UnsignedError,
) -> TsigRefusal {
    let record = found.record();
    let kind = Tsig::new(
        record.name().clone().into_owned(),
        record.algorithm().clone().into_owned(),
        record.time_signed(),
        record.fudge(),
        record.original_id(),
    )
    // Time Signed was read from its 48 bits, so the record always builds.
    .map_or(Kind::Malformed, |unsigned| Kind::Unsigned {
        error,
        record: unsigned.with_error(error.value()),
    });
    TsigRefusal::new(message, header, kind)
}
