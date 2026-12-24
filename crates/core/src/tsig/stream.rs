//! The messages of a signed AXFR or IXFR (RFC 8945 section 5.3.1): the signer of the server, and
//! the check of a client.
//!
//! The first message is signed as an answer, over the request MAC. Each later signed message is
//! signed over the prior MAC, the MAC of the message before that carried a record, then each
//! message with no record since it, whole, then the message and the TSIG timers alone. The signer
//! here signs every message. The check takes up to 99 messages in a row with no record, as older
//! servers send, and the first and the last message must carry one.

use std::borrow::Cow;

use dns_proto::ProtoError;
use dns_proto::tsig::{self, TsigError, TsigFault};

use super::asked::{self, TsigAsked};
use super::mac::TsigHmac;
use super::reply::ReplyFault;
use super::signed::{Chain, FUDGE, Prior, Signer};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The most messages in a row with no TSIG record that a client takes in a stream.
const UNSIGNED_RUN: u8 = 99;

/// The check of the messages of an AXFR or an IXFR that answers a [`TsigAsked`], in the order that
/// they come.
///
/// It keeps no message. Its state is the request, one HMAC that holds the prior MAC and each
/// message with no record since it, and the count of those messages. A message with no record
/// goes into the HMAC as it comes and comes back borrowed, so a run of 99 messages of 65,535
/// octets with no record costs the state of one HMAC. The walk of the records of each message
/// builds one name at a time, at most 255 octets, which it drops before the next. A signed message
/// comes back as one copy without its record. Its print holds the key name and the state, never a
/// MAC.
pub struct StreamCheck {
    asked: TsigAsked,
    state: State,
}

#[allow(
    clippy::large_enum_variant,
    reason = "one state for each stream, held in place: a box would cost an allocation at each \
              signed message"
)]
enum State {
    /// No message came yet.
    First,
    /// The last signed message checked. The HMAC holds its MAC and the `run` messages with no
    /// record since it.
    Running { hmac: TsigHmac, run: u8 },
    /// A message failed with this fault.
    Failed(ReplyFault),
}

impl StreamCheck {
    pub(super) fn new(asked: TsigAsked) -> Self {
        Self {
            asked,
            state: State::First,
        }
    }

    /// One message of the stream at `now`. A message with a TSIG record comes back without it,
    /// with ARCOUNT less one, as one copy. A message with none comes back as it came.
    ///
    /// The first message must carry a record, which checks as a reply does. A later record checks
    /// in the same order, with its MAC over the running HMAC. The 100th message in a row with no
    /// record is [`ReplyFault::Unsigned`]. A fault ends the stream: each later call gives
    /// [`ReplyFault::After`], and [`Self::finish`] gives the fault again.
    ///
    /// A message with no record that comes back is not yet checked: the next signed message checks
    /// it. Only `finish` vouches for the whole stream, so a caller takes no effect from a message
    /// before `finish` passes.
    pub fn next<'m>(&mut self, message: &'m [u8], now: u64) -> Result<Cow<'m, [u8]>, ReplyFault> {
        let result = self.step(message, now);
        if let Err(fault) = &result
            && !matches!(self.state, State::Failed(_))
        {
            self.state = State::Failed(fault.clone());
        }
        result
    }

    fn step<'m>(&mut self, message: &'m [u8], now: u64) -> Result<Cow<'m, [u8]>, ReplyFault> {
        if let State::Failed(_) = self.state {
            return Err(ReplyFault::After);
        }
        let found = tsig::find(message).map_err(ReplyFault::Malformed)?;
        match (&mut self.state, found) {
            (State::Failed(_), _) => Err(ReplyFault::After),
            (State::First, None) => Err(ReplyFault::Unsigned),
            (State::First, Some(found)) => {
                let without = self.asked.answer(message, &found, now)?;
                self.state = State::Running {
                    hmac: started(&self.asked, found.record().mac())?,
                    run: 0,
                };
                Ok(Cow::Owned(without))
            }
            (State::Running { hmac, run }, None) => {
                if *run >= UNSIGNED_RUN {
                    return Err(ReplyFault::Unsigned);
                }
                hmac.update(message);
                *run += 1;
                Ok(Cow::Borrowed(message))
            }
            (State::Running { hmac, run }, Some(found)) => {
                let record = found.record();
                self.asked.fields(message, record)?;
                let without = tsig::without(&found);
                tsig::later_input(&without, record, |octets| hmac.update(octets))
                    .map_err(|error| ReplyFault::Malformed(TsigFault::Data(error)))?;
                let done = std::mem::replace(hmac, started(&self.asked, record.mac())?);
                asked::mac(done, record)?;
                asked::time(record, now)?;
                *run = 0;
                Ok(Cow::Owned(without))
            }
        }
    }

    /// The end of the stream. It takes the check, so no message comes after it.
    ///
    /// It gives the fault of a message that failed, and [`ReplyFault::Unsigned`] where no message
    /// came or where the last one carried no record. A stream that lost its last messages leaves a
    /// prefix that checks: the end of a transfer is the work of its reader, which needs the
    /// closing SOA.
    pub fn finish(self) -> Result<(), ReplyFault> {
        match self.state {
            State::Failed(fault) => Err(fault),
            State::Running { run: 0, .. } => Ok(()),
            State::First | State::Running { .. } => Err(ReplyFault::Unsigned),
        }
    }
}

/// A new HMAC of the key of `asked` that holds `prior`, the MAC of a signed message as it came.
fn started(asked: &TsigAsked, prior: &[u8]) -> Result<TsigHmac, ReplyFault> {
    let mut hmac = asked.hmac();
    tsig::prior_mac_input(prior, |octets| hmac.update(octets))
        .map_err(|error| ReplyFault::Malformed(TsigFault::Data(error)))?;
    Ok(hmac)
}

/// The request and the state, never a MAC.
impl std::fmt::Debug for StreamCheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (state, run) = match &self.state {
            State::First => ("first", 0),
            State::Running { run, .. } => ("running", *run),
            State::Failed(_) => ("failed", 0),
        };
        formatter
            .debug_struct("StreamCheck")
            .field("asked", &self.asked)
            .field("state", &state)
            .field("run", &run)
            .finish()
    }
}

/// The signer of the messages of a stream that answers a signed request. [`super::Signed::stream`]
/// gives it.
///
/// It keeps the signer of the answer, the MAC of the last message that it signed, and its Time
/// Signed. Its print holds the key name and the length of that MAC, never its octets.
pub struct StreamSigner {
    signer: Signer,
    /// `None` before the first message.
    prior: Option<Prior>,
    /// The Time Signed of the last message, 0 before the first.
    last_time: u64,
}

impl StreamSigner {
    pub(super) fn new(signer: Signer) -> Self {
        Self {
            signer,
            prior: None,
            last_time: 0,
        }
    }

    /// Append the TSIG record of the next message of the stream to `message`, signed at `now`.
    ///
    /// The first message is signed as an answer. Each later one is signed over the MAC of the one
    /// before, with the timers alone. Time Signed is the larger of `now` and the Time Signed of the
    /// message before, so a clock that steps back does not show in the stream. Each record has
    /// Fudge 300 and the Error NOERROR.
    ///
    /// Refused, with `message` and the signer as they were, where the record does not fit, as
    /// [`super::Signed::sign`] is. The caller can then send a shorter message.
    pub fn sign(&mut self, message: &mut Vec<u8>, now: u64) -> Result<(), ProtoError> {
        let time_signed = now.max(self.last_time);
        let chain = self.prior.as_ref().map_or(Chain::Answer, Chain::Later);
        let prior =
            self.signer
                .chained(message, chain, time_signed, FUDGE, TsigError::NOERROR, &[])?;
        self.prior = Some(prior);
        self.last_time = time_signed;
        Ok(())
    }

    /// The most octets that [`Self::sign`] adds to a message: the record with the key name in
    /// full. A message of a transfer keeps this much room for it.
    pub fn trailer_len(&self) -> usize {
        self.signer.trailer_len()
    }
}

impl std::fmt::Debug for StreamSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamSigner")
            .field("signer", &self.signer)
            .field("prior", &self.prior)
            .field("last_time", &self.last_time)
            .finish()
    }
}
