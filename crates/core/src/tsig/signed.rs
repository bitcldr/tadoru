//! The signature of an answer: the record that this server appends to the answer of a signed
//! request, and to a signed refusal (RFC 8945 section 5.3).
//!
//! One function, [`Signer::chained`], signs both and each message of a stream, and
//! [`Signer::seal`] is its form for an answer. The MAC of an answer covers the request MAC as it
//! came, the answer with the Original ID of the request in its header, and the TSIG variables of
//! the answer. The MAC of a later message of a stream covers the prior MAC, the message and the
//! TSIG timers alone (RFC 8945 section 5.3.1). Its MAC Size is the longer of the MAC that the key
//! sends and the MAC of the request, so a client that sent a long MAC gets one as long.

use std::sync::Arc;

use dns_proto::tsig::{self, Tsig, TsigError};
use dns_proto::{Name, ProtoError};

use super::key::{TsigKey, lower_case};
use super::stream::StreamSigner;

/// The Fudge of every answer that this server signs at `now`, the value that RFC 8945 section 10
/// recommends. A BADTIME carries the Fudge of its request instead.
pub(super) const FUDGE: u16 = 300;

/// A MAC of zeros as long as the longest output, for the length of a record before it is signed.
const ZEROS: [u8; 64] = [0; 64];

/// A request that passed every check, and the signer of its answer.
///
/// It keeps no Time Signed and no Fudge of the request: its answer carries `now` and [`FUDGE`], so
/// no field is there to copy by mistake. Its print holds the key name and the algorithm, never
/// the request MAC.
pub struct Signed {
    signer: Signer,
    request: Vec<u8>,
}

impl Signed {
    pub(super) fn new(signer: Signer, request: Vec<u8>) -> Self {
        Self { signer, request }
    }

    /// The key that signed the request.
    pub fn key(&self) -> &Arc<TsigKey> {
        &self.signer.key
    }

    /// The request without its TSIG record, with ARCOUNT less one and the header ID as it came.
    /// The pipeline answers this.
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    /// Append the TSIG record of the answer to `answer`, signed at `now`, seconds since 1970.
    ///
    /// The record names the key in lower case and the algorithm name of the request in lower case.
    /// It carries Time Signed `now`, Fudge 300, the Original ID of the request record and the Error
    /// NOERROR. Refused, with `answer` as it was, where the record does not fit: an answer past
    /// 65,535 octets or with an ARCOUNT of 65,535, or a `now` past the 48 bits of Time Signed.
    pub fn sign(&self, answer: &mut Vec<u8>, now: u64) -> Result<(), ProtoError> {
        self.signer
            .seal(answer, now, FUDGE, TsigError::NOERROR, &[])
    }

    /// The signer of the messages of an AXFR or an IXFR that answers this request. The request
    /// stays here, so the pipeline can still sign a single answer, such as a refusal.
    pub fn stream(&self) -> StreamSigner {
        StreamSigner::new(self.signer.clone())
    }

    /// The most octets that [`Self::sign`] adds to an answer: the record with the key name in
    /// full. The budget of an answer over UDP keeps this much room for it.
    pub fn trailer_len(&self) -> usize {
        self.signer.trailer_len()
    }

    /// The exact octets that [`Self::sign`] adds to an answer whose first question has the name
    /// `question`, or that has no question. The key name goes as a pointer into that name where
    /// the two share a suffix, and in full otherwise.
    ///
    /// The count reads only the header and the first question name, and a writer always writes
    /// that name in full right after the header, since nothing comes before it to point at. So a
    /// writer counts this from the message that it writes, before the message exists. A writer
    /// that pads the answer to a block keeps this much room, so the answer with its record ends on
    /// the block.
    pub fn appended_len(&self, question: Option<&Name<'_>>) -> usize {
        let mut head = vec![0; 12];
        if let Some(name) = question {
            head[5] = 1;
            head.extend_from_slice(name.wire());
            head.extend_from_slice(&[0; 4]);
        }
        self.signer.appended_len(&head)
    }

    /// The key, the algorithm name, the request MAC and the Original ID of the signer, for the
    /// chain of the fixture.
    #[cfg(any(test, fuzzing, all(debug_assertions, feature = "test-support")))]
    pub(super) fn parts(&self) -> (&TsigKey, &Name<'static>, &[u8], u16) {
        let signer = &self.signer;
        (
            &signer.key,
            &signer.algorithm,
            &signer.request_mac,
            signer.original_id,
        )
    }
}

impl std::fmt::Debug for Signed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signed")
            .field("signer", &self.signer)
            .field("request_len", &self.request.len())
            .finish()
    }
}

/// What the signature of an answer takes from its request: the key, the algorithm name, the MAC
/// and the Original ID. A signed refusal holds one too, and an unsigned one cannot.
#[derive(Clone)]
pub(super) struct Signer {
    key: Arc<TsigKey>,
    /// The algorithm name of the request, in lower case. The answer names the algorithm that the
    /// client named, which a key of a truncated form takes in two names.
    algorithm: Name<'static>,
    /// The MAC of the request as it came, truncated where it was truncated.
    request_mac: Box<[u8]>,
    /// The Original ID of the request record, not its header ID: a forwarded request checks at the
    /// client that signed it.
    original_id: u16,
}

impl Signer {
    /// The signer of the answer to `record`, which `key` signed.
    pub(super) fn new(key: Arc<TsigKey>, record: &Tsig<'_>) -> Self {
        Self {
            key,
            algorithm: lower_case(record.algorithm()),
            request_mac: Box::from(record.mac()),
            original_id: record.original_id(),
        }
    }

    /// The MAC Size of every answer: the longer of the MAC that the key sends and the request MAC.
    /// The check of the request held its MAC to the output, so this never passes it.
    fn mac_size(&self) -> usize {
        self.key.algorithm().mac_len().max(self.request_mac.len())
    }

    /// The name of the key, for the log line of a signed refusal.
    pub(super) fn key_name(&self) -> &Name<'static> {
        self.key.name()
    }

    /// The record of [`Self::seal`] with the key name in full and the MAC of [`Self::mac_size`].
    pub(super) fn trailer_len(&self) -> usize {
        let mac = ZEROS.get(..self.mac_size()).unwrap_or(&ZEROS);
        Tsig::new(
            self.key.name().borrowed(),
            self.algorithm.borrowed(),
            0,
            FUDGE,
            self.original_id,
        )
        .map_or(0, |record| record.with_mac(mac).wire_len())
    }

    /// The octets that the record of [`Self::seal`] adds to `message`, by the header and the first
    /// question name of `message`.
    fn appended_len(&self, message: &[u8]) -> usize {
        let mac = ZEROS.get(..self.mac_size()).unwrap_or(&ZEROS);
        Tsig::new(
            self.key.name().borrowed(),
            self.algorithm.borrowed(),
            0,
            FUDGE,
            self.original_id,
        )
        .map_or(0, |record| {
            tsig::appended_len(message, &record.with_mac(mac))
        })
    }

    /// Append to `answer` the record of these fields, signed by the key over the request MAC.
    /// `answer` stays as it was on any refusal.
    pub(super) fn seal(
        &self,
        answer: &mut Vec<u8>,
        time_signed: u64,
        fudge: u16,
        error: TsigError,
        other_data: &[u8],
    ) -> Result<(), ProtoError> {
        self.chained(answer, Chain::Answer, time_signed, fudge, error, other_data)
            .map(drop)
    }

    /// Append to `answer` the record of these fields, signed by the key over `chain`, and give
    /// back the MAC that the record carries.
    ///
    /// The record is first built with no MAC, as the input of the MAC takes it, then gets the
    /// first [`Self::mac_size`] octets of the output. `answer` stays as it was on any refusal.
    pub(super) fn chained(
        &self,
        answer: &mut Vec<u8>,
        chain: Chain<'_>,
        time_signed: u64,
        fudge: u16,
        error: TsigError,
        other_data: &[u8],
    ) -> Result<Prior, ProtoError> {
        let record = Tsig::new(
            self.key.name().borrowed(),
            self.algorithm.borrowed(),
            time_signed,
            fudge,
            self.original_id,
        )
        // Time Signed holds 48 bits of seconds, some 8.9 million years. A clock past them gives
        // a field that its record cannot carry.
        .ok_or(ProtoError::RdataTooLong { len: 8 })?
        .with_error(error)
        .with_other_data(other_data);
        let mut hmac = self.key.hmac();
        match chain {
            Chain::Answer => tsig::answer_input(&self.request_mac, answer, &record, |octets| {
                hmac.update(octets);
            })?,
            Chain::Later(prior) => {
                tsig::prior_mac_input(prior.octets(), |octets| hmac.update(octets))?;
                tsig::later_input(answer, &record, |octets| hmac.update(octets))?;
            }
        }
        let mac = hmac.finish();
        let full = mac.full();
        let wire = full.get(..self.mac_size()).unwrap_or(full);
        let prior = Prior::of(wire);
        tsig::append(answer, &record.with_mac(wire))?;
        Ok(prior)
    }
}

/// What the MAC of a record covers before the message: the request MAC, or the prior MAC of a
/// stream.
#[derive(Clone, Copy)]
pub(super) enum Chain<'p> {
    /// An answer, and the first message of a stream: the request MAC and the full variables.
    Answer,
    /// A later message of a stream: this prior MAC, and the timers alone.
    Later(&'p Prior),
}

/// The MAC of a record exactly as it went on the wire: the prior MAC of the next message of a
/// stream. Its print holds its length alone.
#[derive(Clone)]
pub(super) struct Prior {
    octets: [u8; ZEROS.len()],
    len: usize,
}

impl Prior {
    /// The first 64 octets of `mac`, the most that any output of this build holds.
    fn of(mac: &[u8]) -> Self {
        let mut octets = ZEROS;
        let len = mac.len().min(octets.len());
        if let (Some(place), Some(from)) = (octets.get_mut(..len), mac.get(..len)) {
            place.copy_from_slice(from);
        }
        Self { octets, len }
    }

    pub(super) fn octets(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or_default()
    }
}

impl std::fmt::Debug for Prior {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Prior")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// The key name, the algorithm name, the Original ID and the MAC Size, never the request MAC.
impl std::fmt::Debug for Signer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Signer")
            .field("key", &format_args!("{}", self.key.name()))
            .field("algorithm", &format_args!("{}", self.algorithm))
            .field("original_id", &self.original_id)
            .field("request_mac_len", &self.request_mac.len())
            .finish()
    }
}
