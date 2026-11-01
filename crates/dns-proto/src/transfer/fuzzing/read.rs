//! The `transfer_read` target: [`Reader`] on a stream of whole frames, against a model of its own.
//!
//! The input is eleven octets of choices, an apex, and frames:
//!
//! - octet 0: the mode, its low seven bits modulo 3: AXFR, IXFR over TCP, IXFR over UDP. Bit 7
//!   asks the harness to pass over a frame of another ID, as a transport of many queries does;
//! - octets 1 to 4: the serial of the client, for IXFR;
//! - octets 5 and 6: the ID of the query;
//! - octets 7, 8 and 9: the limits of records, of messages and of octets, where 0 is wide and any
//!   other value `v` is `v` records, `v` messages and `v * 256` octets;
//! - octet 10: the length of the apex, and then the apex in wire form, which must read whole;
//! - the rest: frames, each two octets of length and a message. A frame that the input cuts short
//!   is the end of the stream, as a closed connection is.
//!
//! The harness feeds each frame to the reader, and calls `finish` where the frames run out first.
//! After a `Done`, a later frame of the same ID is a trailing frame of the transfer, which the
//! harness reports and the reader never sees. The target works out from the frames after the last
//! one fed whether a frame trailed, apart from the flag of the harness. The model reads the same
//! frames by the order of the checks of `read.rs`, with code of its own: its own map of copies, its
//! own serial order. The outcome must be the model's, to the variant and its fields, and the reader
//! must end at the frame where the model ends. It never panics, and a `Done` must hold each rule
//! on its own: each message had the ID and the question of the mode, no
//! message an authority record, the answer ended at its last record, the SOA came first and last,
//! no record came twice by a rule built apart from the key of the reader, the form of an IXFR
//! answer, and the limits.

use std::collections::BTreeMap;

use crate::message::MAX_MESSAGE_LEN;
use crate::transfer::{Bound, Limits, Mode, Reader, Step, TransferError, Transferred};
use crate::{
    Class, Message, MessageKind, Name, Opcode, ProtoError, RData, Rcode, Record, RecordType,
};

/// The limits of an octet of 0: wide, but small enough that one input stays fast.
const WIDE: Limits = Limits {
    records: 2_000,
    messages: 64,
    octets: 1 << 20,
};

/// What the harness saw: the outcome of the reader, and whether a frame of the transfer came
/// after its end.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    outcome: Result<Transferred, TransferError>,
    trailing: bool,
}

/// The choices of an input, and its frames.
struct Input<'a> {
    mode: Mode,
    demultiplex: bool,
    id: u16,
    limits: Limits,
    apex: Name<'static>,
    frames: Vec<&'a [u8]>,
}

fn limit(octet: u8, wide: usize, unit: usize) -> usize {
    match octet {
        0 => wide,
        v => usize::from(v) * unit,
    }
}

impl<'a> Input<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let (control, rest) = data.split_first_chunk::<11>()?;
        let serial = u32::from_be_bytes([control[1], control[2], control[3], control[4]]);
        let mode = match (control[0] & 0x7f) % 3 {
            0 => Mode::Axfr,
            kind => Mode::Ixfr {
                serial,
                datagram: kind == 2,
            },
        };
        let len = usize::from(control[10]);
        let wire = rest.get(..len)?;
        let (apex, end) = Name::parse(wire, 0).ok()?;
        if end != len {
            return None;
        }
        let mut frames = Vec::new();
        let mut rest = &rest[len..];
        while let Some((prefix, after)) = rest.split_first_chunk::<2>() {
            let Some(frame) = after.get(..usize::from(u16::from_be_bytes(*prefix))) else {
                break;
            };
            frames.push(frame);
            rest = &after[frame.len()..];
        }
        Some(Self {
            mode,
            demultiplex: control[0] & 0x80 != 0,
            id: u16::from_be_bytes([control[5], control[6]]),
            limits: Limits {
                records: limit(control[7], WIDE.records, 1),
                messages: limit(control[8], WIDE.messages, 1),
                octets: limit(control[9], WIDE.octets, 256),
            },
            apex: apex.into_owned(),
            frames,
        })
    }

    /// Whether the harness passes over `frame`: one of another ID, where it demultiplexes.
    fn passes_over(&self, frame: &[u8]) -> bool {
        self.demultiplex && frame.len() >= 2 && u16::from_be_bytes([frame[0], frame[1]]) != self.id
    }
}

/// What the harness fed the reader: the frames, in order, the place in the input of the last one,
/// and whether the frames ran out first, so that the harness called `finish`.
struct Fed<'a> {
    frames: Vec<&'a [u8]>,
    last: Option<usize>,
    finished: bool,
}

/// Feed the frames to the reader as a transport does. Gives what it saw and what it fed.
fn harness<'a>(input: &Input<'a>) -> (Seen, Fed<'a>) {
    let mut reader = Some(Reader::new(
        input.id,
        input.apex.clone(),
        input.mode,
        input.limits,
    ));
    let mut fed = Fed {
        frames: Vec::new(),
        last: None,
        finished: false,
    };
    let mut outcome = None;
    for (at, &frame) in input.frames.iter().enumerate() {
        if input.passes_over(frame) {
            continue;
        }
        let Some(current) = reader.take() else {
            // A frame of the transfer after its end.
            let outcome = outcome.unwrap_or(Err(TransferError::Unfinished));
            return (
                Seen {
                    outcome,
                    trailing: true,
                },
                fed,
            );
        };
        fed.frames.push(frame);
        fed.last = Some(at);
        match current.read(frame) {
            Ok(Step::More(next)) => reader = Some(next),
            Ok(Step::Done(done)) => outcome = Some(Ok(done)),
            Err(error) => {
                outcome = Some(Err(error));
                break;
            }
        }
    }
    let outcome = match (outcome, reader) {
        (Some(outcome), _) => outcome,
        (None, Some(reader)) => {
            fed.finished = true;
            Err(reader.finish())
        }
        (None, None) => Err(TransferError::Unfinished),
    };
    (
        Seen {
            outcome,
            trailing: false,
        },
        fed,
    )
}

/// RFC 1982 section 3.2, written apart from `is_ahead`: the distance from `old` to `new`, modulo
/// 2^32, is between 1 and 2^31 - 1.
fn ahead(new: u32, old: u32) -> bool {
    let distance = (i64::from(new) - i64::from(old)).rem_euclid(1 << 32);
    0 < distance && distance < 1 << 31
}

fn serial_of(record: &Record<'_>) -> Option<u32> {
    match &record.rdata {
        RData::Soa(soa) => Some(soa.serial),
        _ => None,
    }
}

/// The identity of a record as the model writes it: owner, type, class and data, in canonical
/// form, with no TTL.
fn identity(record: &Record<'_>) -> Vec<u8> {
    let mut key = Vec::new();
    record.name.write_canonical(&mut key);
    key.extend(record.record_type().value().to_be_bytes());
    key.extend(record.class.value().to_be_bytes());
    let at = key.len();
    if record.rdata.write_canonical(&mut key).is_err() {
        key.truncate(at);
        record.rdata.write(&mut key);
    }
    key
}

/// The state of the model between records.
enum Form {
    Start,
    Deciding(Record<'static>),
    Whole {
        soa: Record<'static>,
        records: Vec<Record<'static>>,
        first_copy: BTreeMap<Vec<u8>, usize>,
    },
}

/// The model: what the reader must give for `fed`, ended by `finish` where it does not end, and
/// the place in `fed` of the frame that ended the answer, or `None` where the frames ran out first.
fn model(input: &Input<'_>, fed: &[&[u8]]) -> (Result<Transferred, TransferError>, Option<usize>) {
    let mut ended = None;
    let outcome = model_at(input, fed, &mut ended);
    (outcome, ended)
}

/// The model, which sets `ended` to the frame it reads, so that every return of a frame names it.
fn model_at(
    input: &Input<'_>,
    fed: &[&[u8]],
    ended: &mut Option<usize>,
) -> Result<Transferred, TransferError> {
    let (client, datagram) = match input.mode {
        Mode::Axfr => (None, false),
        Mode::Ixfr { serial, datagram } => (Some(serial), datagram),
    };
    let qtype = if client.is_some() {
        RecordType::IXFR
    } else {
        RecordType::AXFR
    };
    let apex = &input.apex;
    let mut form = Form::Start;
    let (mut records_in, mut messages_in, mut octets_in) = (0usize, 0usize, 0usize);
    let over =
        |have: usize, more: usize, most: usize| have.checked_add(more).is_none_or(|sum| sum > most);
    for (index, &bytes) in fed.iter().enumerate() {
        *ended = Some(index);
        if over(messages_in, 1, input.limits.messages) {
            return Err(TransferError::TooLarge(Bound::Messages));
        }
        messages_in += 1;
        if over(octets_in, bytes.len(), input.limits.octets) {
            return Err(TransferError::TooLarge(Bound::Octets));
        }
        octets_in += bytes.len();
        if bytes.len() > MAX_MESSAGE_LEN {
            return Err(TransferError::Malformed(ProtoError::MessageTooLong {
                len: bytes.len(),
            }));
        }
        let message = Message::parse(bytes).map_err(TransferError::Malformed)?;
        if message.flags.kind() != MessageKind::Response || message.flags.opcode() != Opcode::QUERY
        {
            return Err(TransferError::NotAnAnswer);
        }
        if message.id != input.id {
            return Err(TransferError::WrongId {
                expected: input.id,
                got: message.id,
            });
        }
        if message.rcode() != Rcode::NOERROR {
            return Err(TransferError::Rcode(message.rcode()));
        }
        if datagram && message.flags.truncated() {
            return Err(TransferError::Truncated);
        }
        let first = matches!(form, Form::Start);
        let ours =
            |q: &crate::Question<'_>| q.name == *apex && q.qclass == Class::IN && q.qtype == qtype;
        let question_ok = match message.questions.len() {
            0 => !first,
            1 => ours(&message.questions[0]),
            _ => false,
        };
        if !question_ok {
            return Err(TransferError::Question);
        }
        if !message.authorities.is_empty() {
            return Err(TransferError::Authority);
        }
        if message.answers.is_empty() {
            return Err(if first {
                TransferError::FirstNotSoa
            } else {
                TransferError::Empty
            });
        }
        let mut done = false;
        for record in message.answers {
            if done {
                return Err(TransferError::AfterEnd);
            }
            let is_soa = record.record_type() == RecordType::SOA;
            if matches!(form, Form::Start) {
                if !(is_soa && record.name == *apex && record.class == Class::IN) {
                    return Err(TransferError::FirstNotSoa);
                }
            } else if record.class != Class::IN {
                return Err(TransferError::Class(record.class));
            } else if !record.name.is_subdomain_of(apex) {
                return Err(TransferError::OutOfZone(record.name.into_owned()));
            } else if matches!(record.record_type().value(), 0 | 41 | 128..=255 | 65_535) {
                return Err(TransferError::NotData(record.record_type()));
            } else if is_soa && record.name != *apex {
                return Err(TransferError::SoaMismatch);
            }
            if over(records_in, 1, input.limits.records) {
                return Err(TransferError::TooLarge(Bound::Records));
            }
            records_in += 1;
            let record = record.into_owned();
            form = match form {
                Form::Start if client.is_some() => Form::Deciding(record),
                Form::Start => Form::Whole {
                    soa: record,
                    records: Vec::new(),
                    first_copy: BTreeMap::new(),
                },
                Form::Deciding(soa) if same_soa(&record, &soa) => {
                    done = true;
                    Form::Whole {
                        soa,
                        records: Vec::new(),
                        first_copy: BTreeMap::new(),
                    }
                }
                Form::Deciding(_) if is_soa => return Err(TransferError::Sequence),
                Form::Deciding(soa) => {
                    let first_copy = BTreeMap::from([(identity(&record), 0)]);
                    Form::Whole {
                        soa,
                        records: vec![record],
                        first_copy,
                    }
                }
                Form::Whole {
                    soa,
                    records,
                    first_copy,
                } if is_soa => {
                    if !same_soa(&record, &soa) {
                        return Err(TransferError::SoaMismatch);
                    }
                    done = true;
                    Form::Whole {
                        soa,
                        records,
                        first_copy,
                    }
                }
                Form::Whole {
                    soa,
                    mut records,
                    mut first_copy,
                } => {
                    match first_copy.get(&identity(&record)) {
                        Some(&at) => records[at].ttl = records[at].ttl.min(record.ttl),
                        None => {
                            first_copy.insert(identity(&record), records.len());
                            records.push(record);
                        }
                    }
                    Form::Whole {
                        soa,
                        records,
                        first_copy,
                    }
                }
            };
        }
        if done {
            let Form::Whole { soa, records, .. } = form else {
                return Err(TransferError::Unfinished);
            };
            return Ok(Transferred::Whole { soa, records });
        }
        if let (Form::Deciding(soa), 0, Some(client)) = (&form, index, client) {
            let server = serial_of(soa).unwrap_or(0);
            if server == client || ahead(client, server) {
                return Ok(Transferred::Current { soa: soa.clone() });
            }
            if datagram {
                return Ok(Transferred::OverTcp { soa: soa.clone() });
            }
        }
        if datagram {
            return Err(TransferError::Unfinished);
        }
    }
    *ended = None;
    Err(TransferError::Unfinished)
}

/// Whether two SOA records are the same by the rule of the reader, written apart from it: the
/// owner in any case, and every octet after the owner in full.
fn same_soa(one: &Record<'_>, other: &Record<'_>) -> bool {
    let after_owner = |record: &Record<'_>| in_full(record).split_off(record.name.wire().len());
    one.name.wire().eq_ignore_ascii_case(other.name.wire())
        && after_owner(one) == after_owner(other)
}

fn in_full(record: &Record<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    // A record that read always writes again; a failure shows as an empty record.
    let _ = record.write(&mut out);
    out
}

/// The types whose names fold their case in the canonical form (RFC 4034 section 6.2, with RFC 6840
/// section 5.1): NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO, MX, RP, AFSDB, RT, SIG, PX, NXT,
/// SRV, NAPTR, KX, A6, DNAME and RRSIG.
const FOLDED: [u16; 23] = [
    2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 15, 17, 18, 21, 24, 26, 30, 33, 35, 36, 38, 39, 46,
];

/// Whether two records of `records` are one, by a rule built apart from the key of the reader: the
/// same owner in any case, type and class, and the same data, compared as values for a type whose
/// names fold and octet for octet in full for any other.
fn twice(records: &[Record<'_>]) -> bool {
    let mut groups: BTreeMap<(Vec<u8>, u16, u16), Vec<&Record<'_>>> = BTreeMap::new();
    for record in records {
        let owner = record.name.wire().to_ascii_lowercase();
        let key = (owner, record.record_type().value(), record.class.value());
        groups.entry(key).or_default().push(record);
    }
    let data = |record: &Record<'_>| {
        let mut out = Vec::new();
        record.rdata.write(&mut out);
        out
    };
    groups.values().any(|group| {
        group.iter().enumerate().any(|(at, first)| {
            group[at + 1..].iter().any(|second| {
                if FOLDED.contains(&first.record_type().value()) {
                    first.rdata == second.rdata
                } else {
                    data(first) == data(second)
                }
            })
        })
    })
}

/// Each rule of a `Done` on its own, from the frames that the reader took.
fn check_done(input: &Input<'_>, fed: &[&[u8]], done: &Transferred) -> Result<(), String> {
    let messages: Vec<Message<'_>> = fed
        .iter()
        .map(|bytes| Message::parse(bytes).map_err(|error| format!("a fed frame: {error}")))
        .collect::<Result<_, _>>()?;
    let qtype = if matches!(input.mode, Mode::Axfr) {
        RecordType::AXFR
    } else {
        RecordType::IXFR
    };
    let first = messages.first().ok_or("Done with no message")?;
    if messages
        .iter()
        .any(|message| message.id != input.id || !message.authorities.is_empty())
    {
        return Err("a message of another ID, or with an authority record".to_owned());
    }
    let ours = |question: &crate::Question<'_>| {
        question.name == input.apex && question.qclass == Class::IN && question.qtype == qtype
    };
    let first_holds = matches!(first.questions.as_slice(), [question] if ours(question));
    let later_hold = messages[1..]
        .iter()
        .all(|message| match message.questions.as_slice() {
            [] => true,
            [question] => ours(question),
            _ => false,
        });
    if !first_holds || !later_hold {
        return Err("a message holds a question other than the one of the mode".to_owned());
    }
    let answers: Vec<&Record<'_>> = messages
        .iter()
        .flat_map(|message| &message.answers)
        .collect();
    if answers.len() > input.limits.records
        || messages.len() > input.limits.messages
        || fed.iter().map(|bytes| bytes.len()).sum::<usize>() > input.limits.octets
    {
        return Err("Done past a limit".to_owned());
    }
    let opening = answers.first().ok_or("Done with no record")?;
    let last = answers.last().ok_or("Done with no record")?;
    match done {
        Transferred::Whole { soa, records } => {
            let closing = same_soa(last, soa);
            if in_full(opening) != in_full(soa) || !closing || answers.len() < 2 {
                return Err("a whole zone that does not open and close with its SOA".to_owned());
            }
            if twice(records)
                || records.iter().any(|record| {
                    record.record_type() == RecordType::SOA && record.name == input.apex
                })
            {
                return Err(
                    "a whole zone with a record twice, or the SOA among its records".to_owned(),
                );
            }
        }
        Transferred::Current { soa } | Transferred::OverTcp { soa } => {
            let Mode::Ixfr {
                serial: client,
                datagram,
            } = input.mode
            else {
                return Err("a lone SOA of an AXFR".to_owned());
            };
            let server = serial_of(soa).ok_or("a lone SOA that is no SOA")?;
            let current = server == client || ahead(client, server);
            let fits = match done {
                Transferred::Current { .. } => current,
                _ => datagram && !current,
            };
            if answers.len() != 1 || messages.len() != 1 || !fits {
                return Err(format!("{done:?} for the client serial {client}"));
            }
        }
        // The model reads the incremental form from task 4 of `03-ixfr.md`. Until then an answer in
        // that form fails the target, so it never passes unchecked.
        Transferred::Incremental { .. } => {
            return Err("an incremental answer, which the model does not read yet".to_owned());
        }
    }
    Ok(())
}

/// Whether the reader, as the harness saw it, agrees with the model on the frames it fed: the same
/// outcome to the variant and its fields, the records of a whole answer in their case, which
/// equality folds, and the same frame at which the answer ended (review R-AXA-001, R-AX-003).
fn agrees(input: &Input<'_>, seen: &Seen, fed: &Fed<'_>) -> Result<(), String> {
    let (expected, ended) = model(input, &fed.frames);
    if seen.outcome != expected {
        return Err(format!(
            "the reader gave {:?}, the model {expected:?}",
            seen.outcome
        ));
    }
    if let (Ok(Transferred::Whole { records, .. }), Ok(Transferred::Whole { records: model, .. })) =
        (&seen.outcome, &expected)
        && records.iter().map(in_full).ne(model.iter().map(in_full))
    {
        return Err("the records differ from the model in their case".to_owned());
    }
    let reader_ended = if fed.finished {
        None
    } else {
        fed.frames.len().checked_sub(1)
    };
    if reader_ended != ended {
        return Err(format!(
            "the reader ended at frame {reader_ended:?}, the model at {ended:?}"
        ));
    }
    Ok(())
}

/// The `transfer_read` target: see the module documentation.
pub fn transfer_read_for_fuzzing(data: &[u8]) -> Result<(), String> {
    let Some(input) = Input::read(data) else {
        return Ok(());
    };
    let (seen, fed) = harness(&input);
    agrees(&input, &seen, &fed)?;
    if let Ok(done) = &seen.outcome {
        check_done(&input, &fed.frames, done)?;
    }
    // A frame of the transfer after its end: worked out from the frames after the last one fed,
    // apart from the flag the harness sets.
    let after = fed.last.map_or(0, |at| at + 1);
    let later = input.frames[after..]
        .iter()
        .any(|frame| !input.passes_over(frame));
    if seen.trailing != (seen.outcome.is_ok() && later) {
        return Err(format!(
            "trailing {} after {:?}",
            seen.trailing, seen.outcome
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
