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
//! one fed whether a frame trailed, apart from the flag of the harness. It never panics, and a
//! `Done` must hold each rule on its own: each message had the ID and the question of the mode, no
//! message an authority record, the answer ended at its last record, the SOA came first and last,
//! no record came twice by a rule built apart from the key of the reader, the form of an IXFR
//! answer, and the limits.

use std::collections::BTreeMap;

use crate::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use crate::{Message, Name, RData, Record, RecordType};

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
        question.name == input.apex
            && question.qclass == crate::Class::IN
            && question.qtype == qtype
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
            if in_full(opening) != in_full(soa) || **last != *soa || answers.len() < 2 {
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
    }
    Ok(())
}

/// The `transfer_read` target: see the module documentation.
pub fn transfer_read_for_fuzzing(data: &[u8]) -> Result<(), String> {
    let Some(input) = Input::read(data) else {
        return Ok(());
    };
    let (seen, fed) = harness(&input);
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
