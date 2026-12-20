//! The answer to a signed request that failed a check (RFC 8945 section 5.2).
//!
//! A refusal carries the header of the request with QR and its RCODE, the first question where
//! its name is in full, an OPT record where the request carried one, and then the TSIG record of
//! its step: none for FORMERR, an unsigned one for BADKEY and BADSIG, and one that the key signs
//! for BADTIME, a refusal of the replay book and BADTRUNC. Only the signed kind holds a key and a
//! request MAC, so no BADKEY or BADSIG can be signed.

use dns_proto::tsig::{self, Tsig, TsigError};
use dns_proto::{Header, Name, ProtoError, Question, Rcode, RecordType};

use super::replays::NotBooked;
use super::signed::{FUDGE, Signer};

/// The answer of a check that failed. It is the whole answer: nothing else runs.
pub struct TsigRefusal {
    /// The header ID of the request.
    id: u16,
    /// The third octet of the header: QR, and the opcode and RD of the request.
    flags: u8,
    /// The first question of the request, its octets as they came at offset 12, where its name
    /// is in full there. A name with a pointer read the header of the request, which the refusal
    /// changes, so such a question is left out.
    question: Option<Box<[u8]>>,
    /// The request carried an OPT record.
    edns: bool,
    kind: Kind,
}

/// The TSIG record of a refusal, by the step that refused.
pub(super) enum Kind {
    /// Step 0 or 2a: FORMERR, with no record.
    Malformed,
    /// Step 1 or 2b: NOTAUTH with the fields of the request record as they came, MAC Size 0 and
    /// no Other Data.
    Unsigned {
        error: UnsignedError,
        record: Tsig<'static>,
    },
    /// Step 3, the book, or step 4: signed by the key over the request MAC.
    Sealed { signer: Signer, why: Sealed },
}

/// The Error of an unsigned refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UnsignedError {
    BadKey,
    BadSig,
}

/// Why a signed refusal refused, with the fields that its record takes from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sealed {
    /// Step 3: BADTIME, with the Time Signed and the Fudge of the request, and Other Data `now`.
    BadTime {
        time_signed: u64,
        fudge: u16,
        now: u64,
    },
    /// The book refused it. `Replayed` and `Behind` are BADTIME, with the fields of step 3.
    /// `Full` is SERVFAIL with the Error NOERROR, Time Signed `now` and Fudge 300.
    Book {
        not: NotBooked,
        time_signed: u64,
        fudge: u16,
        now: u64,
    },
    /// Step 4: BADTRUNC, Time Signed `now` and Fudge 300.
    BadTrunc { now: u64 },
    /// A replay of an update that this server is forwarding for another client: SERVFAIL with the
    /// Error NOERROR, Time Signed `now` and Fudge 300 ([`TsigRefusal::looped`]).
    Looped { now: u64 },
}

impl TsigRefusal {
    /// The refusal of `message`, whose header is `header`.
    pub(super) fn new(message: &[u8], header: &Header, kind: Kind) -> Self {
        let flags = message.get(2).map_or(0x80, |flags| 0x80 | (flags & 0x79));
        Self {
            id: header.id,
            flags,
            question: first_question(message, header),
            edns: carries_opt(message, header).unwrap_or(false),
            kind,
        }
    }

    /// The same refusal as a signed SERVFAIL with the Error NOERROR, where it is a replay that
    /// the book refused: the answer to a copy of an update that this server is forwarding for
    /// another client, in place of BADTIME. Every other refusal stays as it is. It still counts as
    /// `replayed`.
    #[must_use]
    pub fn looped(self) -> Self {
        let Self {
            id,
            flags,
            question,
            edns,
            kind,
        } = self;
        let kind = match kind {
            Kind::Sealed {
                signer,
                why:
                    Sealed::Book {
                        not: NotBooked::Replayed,
                        now,
                        ..
                    },
            } => Kind::Sealed {
                signer,
                why: Sealed::Looped { now },
            },
            other => other,
        };
        Self {
            id,
            flags,
            question,
            edns,
            kind,
        }
    }

    /// FORMERR, NOTAUTH, or SERVFAIL for a full book and for a copy in a forward.
    pub fn rcode(&self) -> Rcode {
        match &self.kind {
            Kind::Malformed => Rcode::FORMERR,
            Kind::Unsigned { .. } => Rcode::NOTAUTH,
            Kind::Sealed { why, .. } => match why {
                Sealed::Book { not, .. } => not.rcode(),
                Sealed::Looped { .. } => Rcode::SERVFAIL,
                Sealed::BadTime { .. } | Sealed::BadTrunc { .. } => Rcode::NOTAUTH,
            },
        }
    }

    /// The Error of the record. `None` for FORMERR, which has no record.
    pub fn error(&self) -> Option<TsigError> {
        Some(match &self.kind {
            Kind::Malformed => return None,
            Kind::Unsigned { error, .. } => error.value(),
            Kind::Sealed { why, .. } => match why {
                Sealed::BadTime { .. } => TsigError::BADTIME,
                Sealed::Book { not, .. } => not.error(),
                Sealed::BadTrunc { .. } => TsigError::BADTRUNC,
                Sealed::Looped { .. } => TsigError::NOERROR,
            },
        })
    }

    /// The key name of the record, for the log line of the refusal: the name of the request record
    /// for BADKEY and BADSIG, and the name of the key for a signed refusal. `None` for FORMERR,
    /// which has no record.
    pub fn key(&self) -> Option<&Name<'static>> {
        match &self.kind {
            Kind::Malformed => None,
            Kind::Unsigned { record, .. } => Some(record.name()),
            Kind::Sealed { signer, .. } => Some(signer.key_name()),
        }
    }

    /// Whether the key signs the record: BADTIME, a refusal of the book and BADTRUNC.
    pub fn is_signed(&self) -> bool {
        matches!(self.kind, Kind::Sealed { .. })
    }

    /// The outcome that `dns_tsig_requests_total` counts.
    pub fn word(&self) -> &'static str {
        match &self.kind {
            Kind::Malformed => "malformed",
            Kind::Unsigned { error, .. } => match error {
                UnsignedError::BadKey => "badkey",
                UnsignedError::BadSig => "badsig",
            },
            Kind::Sealed { why, .. } => match why {
                Sealed::BadTime { .. } => "badtime",
                Sealed::Book { not, .. } => not.word(),
                Sealed::BadTrunc { .. } => "badtrunc",
                Sealed::Looped { .. } => NotBooked::Replayed.word(),
            },
        }
    }

    /// Append the refusal to `out`, with `payload_size` in its OPT record where it has one.
    ///
    /// The whole refusal is appended or `out` stays as it was. A signed refusal is refused where
    /// its record does not fit, as [`super::Signed::sign`] is.
    pub fn write(&self, payload_size: u16, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        let mut message = Vec::with_capacity(Header::LEN + 64);
        let rcode = self.rcode().value().to_be_bytes();
        message.extend_from_slice(&self.id.to_be_bytes());
        message.extend_from_slice(&[self.flags, rcode[1] & 0x0F]);
        message.extend_from_slice(&[0, u8::from(self.question.is_some()), 0, 0, 0, 0]);
        message.extend_from_slice(&[0, u8::from(self.edns)]);
        if let Some(question) = &self.question {
            message.extend_from_slice(question);
        }
        if self.edns {
            // The root, the type OPT, the payload size as the class, a TTL of 0 for the extended
            // RCODE 0, version 0 and DO clear, and no option.
            message.extend_from_slice(&[0, 0, 41]);
            message.extend_from_slice(&payload_size.to_be_bytes());
            message.extend_from_slice(&[0; 6]);
        }
        match &self.kind {
            Kind::Malformed => {}
            Kind::Unsigned { record, .. } => tsig::append(&mut message, record)?,
            Kind::Sealed { signer, why } => match *why {
                Sealed::BadTime {
                    time_signed,
                    fudge,
                    now,
                }
                | Sealed::Book {
                    not: NotBooked::Replayed | NotBooked::Behind,
                    time_signed,
                    fudge,
                    now,
                } => signer.seal(
                    &mut message,
                    time_signed,
                    fudge,
                    TsigError::BADTIME,
                    &seconds(now),
                )?,
                Sealed::Book {
                    not: NotBooked::Full,
                    now,
                    ..
                } => signer.seal(&mut message, now, FUDGE, TsigError::NOERROR, &[])?,
                Sealed::BadTrunc { now } => {
                    signer.seal(&mut message, now, FUDGE, TsigError::BADTRUNC, &[])?;
                }
                Sealed::Looped { now } => {
                    signer.seal(&mut message, now, FUDGE, TsigError::NOERROR, &[])?;
                }
            },
        }
        out.extend_from_slice(&message);
        Ok(())
    }
}

impl UnsignedError {
    /// BADKEY or BADSIG.
    pub(super) fn value(self) -> TsigError {
        match self {
            Self::BadKey => TsigError::BADKEY,
            Self::BadSig => TsigError::BADSIG,
        }
    }
}

/// The octets of the first question of `message`, where it has one and its name is in full at
/// offset 12. The refusal writes it at the same offset, so its octets read the same there.
fn first_question(message: &[u8], header: &Header) -> Option<Box<[u8]>> {
    if header.qdcount() == 0 {
        return None;
    }
    let (question, end) = Question::parse(message, Header::LEN).ok()?;
    if end.checked_sub(Header::LEN)? != question.wire_len() {
        return None;
    }
    message.get(Header::LEN..end).map(Box::from)
}

/// Whether an additional record of `message` has the type OPT. It walks the owner, the type and
/// RDLENGTH of each record, as `tsig::find` does, and reads no data, so a record that the parse of
/// the pipeline refuses, such as a delete of class ANY in an UPDATE, still counts. `None` where
/// the records do not walk.
fn carries_opt(message: &[u8], header: &Header) -> Option<bool> {
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        at = Name::parse(message, at).ok()?.1.checked_add(4)?;
    }
    let before = usize::from(header.ancount()) + usize::from(header.nscount());
    for index in 0..before + usize::from(header.arcount()) {
        let after = Name::parse(message, at).ok()?.1;
        let fixed = message.get(after..after.checked_add(10)?)?;
        if index >= before && u16::from_be_bytes([fixed[0], fixed[1]]) == RecordType::OPT.value() {
            return Some(true);
        }
        at = after + 10 + usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
    }
    Some(false)
}

/// Other Data of a BADTIME: the time of the server in the 48 bits of Time Signed.
fn seconds(now: u64) -> [u8; 6] {
    let [_, _, low @ ..] = now.to_be_bytes();
    low
}

/// The step and the header ID, never a key or a MAC.
impl std::fmt::Debug for TsigRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TsigRefusal")
            .field("id", &self.id)
            .field("word", &self.word())
            .field("rcode", &self.rcode())
            .field("error", &self.error())
            .finish_non_exhaustive()
    }
}
