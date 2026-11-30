//! The `transfer_read` target: [`Reader`] on a stream of whole frames, against a model of its own.
//!
//! The input is eleven octets of choices, an apex, and frames:
//!
//! - octet 0: the mode, its low six bits modulo 3: AXFR, IXFR over TCP, IXFR over UDP. Bit 6
//!   reads the stream with `Reader::padded`, as a transport over TLS or QUIC does. Bit 7 asks the
//!   harness to pass over a frame of another ID, as a transport of many queries does;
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
//! message an authority record, a message with no answer record only after the first of a padded
//! stream, the answer ended at its last record, the SOA came first and last,
//! no record came twice by a rule built apart from the key of the reader, the form of an IXFR
//! answer, and the limits.
//!
//! The model reads the incremental form of RFC 1995 too, by its own order of serials: the distance
//! from the client round the circle, which climbs to the server. It compares each SOA that must be
//! the same octet for octet after its owner, which compares in any case, as `Record ==` folds the
//! case of the names of the data. Its rule of copies walks the layout of each opaque type whose
//! names fold, such as AFSDB, by code of its own. An incremental `Done` holds
//! each rule on its own: the server ahead of the client, the SOA first and last, two SOA records
//! per difference and two more, the start at the client, the climb to the server, each boundary in
//! full, and each list the records of its part of the stream, each once, with no SOA. The model
//! builds each difference with `Difference::new`, and a refusal there fails the target.
//!
//! A padded `Done` also reads the same apart from the model: the frames that the reader took, less
//! each empty one after the first, give an equal `Done` through a plain reader of the same limits.

use std::collections::BTreeMap;

use crate::message::MAX_MESSAGE_LEN;
use crate::transfer::{Bound, Difference, Limits, Mode, Reader, Step, TransferError, Transferred};
use crate::{
    Class, Message, MessageKind, Name, Opcode, ProtoError, RData, Rcode, Record, RecordType, Serial,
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
    padded: bool,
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
        let mode = match (control[0] & 0x3f) % 3 {
            0 => Mode::Axfr,
            kind => Mode::Ixfr {
                serial: Serial::new(serial),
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
            padded: control[0] & 0x40 != 0,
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
    let reader = Reader::new(input.id, input.apex.clone(), input.mode, input.limits);
    let mut reader = Some(if input.padded {
        reader.padded()
    } else {
        reader
    });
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

/// RFC 1982 section 3.2, written apart from `Serial::is_ahead_of`: the distance from `old` to
/// `new`, modulo 2^32, is between 1 and 2^31 - 1.
fn ahead(new: u32, old: u32) -> bool {
    let distance = (i64::from(new) - i64::from(old)).rem_euclid(1 << 32);
    0 < distance && distance < 1 << 31
}

fn serial_of(record: &Record<'_>) -> Option<u32> {
    match &record.rdata {
        RData::Soa(soa) => Some(soa.serial.value()),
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
    Incremental(Box<Changes>),
}

/// The model of the incremental form: the differences read, and the one being read.
struct Changes {
    soa: Record<'static>,
    server: u32,
    client: u32,
    differences: Vec<Difference>,
    older: Record<'static>,
    newer: Option<Record<'static>>,
    deleted: Copies,
    added: Copies,
}

/// Records of a list of the model, each once by its own identity, with the lowest TTL.
#[derive(Default)]
struct Copies {
    records: Vec<Record<'static>>,
    first_copy: BTreeMap<Vec<u8>, usize>,
}

impl Copies {
    fn keep(&mut self, record: Record<'static>) {
        match self.first_copy.get(&identity(&record)) {
            Some(&at) => self.records[at].ttl = self.records[at].ttl.min(record.ttl),
            None => {
                self.first_copy
                    .insert(identity(&record), self.records.len());
                self.records.push(record);
            }
        }
    }
}

/// The distance of `serial` from `client` round the circle of 2^32, written apart from
/// `Serial::is_ahead_of`: the serials of an incremental answer climb by it, up to the server.
fn rank(serial: u32, client: u32) -> i64 {
    (i64::from(serial) - i64::from(client)).rem_euclid(1 << 32)
}

/// Where the model met a difference that `Difference::new` refuses, which the reader can never
/// give: the target fails, and the model never predicts an error for it.
const REFUSED: &str = "the model built a difference that Difference::new refuses";

/// The model: what the reader must give for `fed`, ended by `finish` where it does not end, and
/// the place in `fed` of the frame that ended the answer, or `None` where the frames ran out first.
fn model(
    input: &Input<'_>,
    fed: &[&[u8]],
) -> Result<(Result<Transferred, TransferError>, Option<usize>), String> {
    let mut ended = None;
    let mut refused = false;
    let outcome = model_at(input, fed, &mut ended, &mut refused);
    match refused {
        true => Err(REFUSED.to_owned()),
        false => Ok((outcome, ended)),
    }
}

/// The model, which sets `ended` to the frame it reads, so that every return of a frame names it.
fn model_at(
    input: &Input<'_>,
    fed: &[&[u8]],
    ended: &mut Option<usize>,
    refused: &mut bool,
) -> Result<Transferred, TransferError> {
    let (client, datagram) = match input.mode {
        Mode::Axfr => (None, false),
        Mode::Ixfr { serial, datagram } => (Some(serial.value()), datagram),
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
        match (message.answers.is_empty(), first, input.padded) {
            (true, true, _) => return Err(TransferError::FirstNotSoa),
            (true, false, false) => return Err(TransferError::Empty),
            // A later message of padding alone: only its counts above change.
            (true, false, true) => continue,
            (false, _, _) => {}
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
                Form::Deciding(soa) if is_soa => {
                    let (Some(client), Some(server)) = (client, serial_of(&soa)) else {
                        return Err(TransferError::Sequence);
                    };
                    if serial_of(&record) != Some(client) {
                        return Err(TransferError::Sequence);
                    }
                    if !ahead(server, client) {
                        return Err(TransferError::SerialOrder);
                    }
                    Form::Incremental(Box::new(Changes {
                        soa,
                        server,
                        client,
                        differences: Vec::new(),
                        older: record,
                        newer: None,
                        deleted: Copies::default(),
                        added: Copies::default(),
                    }))
                }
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
                Form::Incremental(mut changes) if is_soa => {
                    let Some(serial) = serial_of(&record) else {
                        return Err(TransferError::Sequence);
                    };
                    match changes.newer.take() {
                        None => {
                            let older = serial_of(&changes.older).unwrap_or(changes.client);
                            let (from, to) =
                                (rank(older, changes.client), rank(serial, changes.client));
                            if !(from < to && to <= rank(changes.server, changes.client)) {
                                return Err(TransferError::SerialOrder);
                            }
                            if serial == changes.server && !same_soa(&record, &changes.soa) {
                                return Err(TransferError::SoaMismatch);
                            }
                            changes.newer = Some(record);
                        }
                        Some(newer) => {
                            let at_server = serial_of(&newer) == Some(changes.server);
                            let same = |one: &Record<'_>| same_soa(&record, one);
                            if at_server && !same(&changes.soa) {
                                return Err(TransferError::SoaMismatch);
                            }
                            if !at_server && !same(&newer) {
                                return Err(TransferError::Sequence);
                            }
                            let older = core::mem::replace(&mut changes.older, record);
                            let deleted = core::mem::take(&mut changes.deleted).records;
                            let added = core::mem::take(&mut changes.added).records;
                            let Ok(difference) = Difference::new(older, newer, deleted, added)
                            else {
                                *refused = true;
                                return Err(TransferError::Sequence);
                            };
                            changes.differences.push(difference);
                            done = at_server;
                        }
                    }
                    Form::Incremental(changes)
                }
                Form::Incremental(mut changes) => {
                    match changes.newer {
                        None => changes.deleted.keep(record),
                        Some(_) => changes.added.keep(record),
                    }
                    Form::Incremental(changes)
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
            return match form {
                Form::Whole { soa, records, .. } => Ok(Transferred::Whole { soa, records }),
                Form::Incremental(changes) => Ok(Transferred::Incremental {
                    soa: changes.soa,
                    differences: changes.differences,
                }),
                Form::Start | Form::Deciding(_) => Err(TransferError::Unfinished),
            };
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
/// same owner in any case, type and class, and the same data, by [`one_record`].
fn twice(records: &[Record<'_>]) -> bool {
    let mut groups: BTreeMap<(Vec<u8>, u16, u16), Vec<&Record<'_>>> = BTreeMap::new();
    for record in records {
        let owner = record.name.wire().to_ascii_lowercase();
        let key = (owner, record.record_type().value(), record.class.value());
        groups.entry(key).or_default().push(record);
    }
    groups.values().any(|group| {
        group.iter().enumerate().any(|(at, first)| {
            group[at + 1..]
                .iter()
                .any(|second| one_record(first, second))
        })
    })
}

/// Whether two records are one by the rule of [`twice`]: the same owner in any case, type and
/// class, and the same data. A type whose names fold compares as values where it has a variant,
/// and by its own walk of the layout ([`folded`]) where the crate holds it as opaque data. Any
/// other type compares octet for octet.
fn one_record(first: &Record<'_>, second: &Record<'_>) -> bool {
    let data = |record: &Record<'_>| {
        let mut out = Vec::new();
        record.rdata.write(&mut out);
        out
    };
    let rtype = first.record_type().value();
    let same_data = match (&first.rdata, &second.rdata) {
        (RData::Unknown(_), RData::Unknown(_)) if FOLDED.contains(&rtype) => {
            match (folded(rtype, &data(first)), folded(rtype, &data(second))) {
                (Some(one), Some(other)) => one == other,
                _ => data(first) == data(second),
            }
        }
        _ if FOLDED.contains(&rtype) => first.rdata == second.rdata,
        _ => data(first) == data(second),
    };
    first.name.wire().eq_ignore_ascii_case(second.name.wire())
        && first.record_type() == second.record_type()
        && first.class == second.class
        && same_data
}

/// The data of an opaque record of a type whose names fold, with each of those names in lowercase,
/// read by this target's own walk of each layout (RFC 4034 section 6.2): AFSDB, RT and KX (a
/// number, then a name), PX (a number, then two names), SIG (18 octets, then the signer, then the
/// signature), NXT (a name, then the bitmap), DNAME (a name) and A6 (RFC 2874 section 3.1). `None`
/// for another type, or for data that does not follow its layout. A name of more than 255 octets
/// (`Name::MAX_WIRE`) is no name, so the canonical form keeps such data as it is, and so does this.
fn folded(rtype: u16, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = data.to_vec();
    let mut at = 0;
    let name = |out: &mut Vec<u8>, at: &mut usize| -> Option<()> {
        let start = *at;
        loop {
            let len = usize::from(*out.get(*at)?);
            if len > 63 || *at + 1 + len - start > Name::MAX_WIRE {
                return None;
            }
            out.get_mut(*at + 1..*at + 1 + len)?.make_ascii_lowercase();
            *at += 1 + len;
            if len == 0 {
                return Some(());
            }
        }
    };
    match rtype {
        18 | 21 | 36 => {
            at = 2;
            name(&mut out, &mut at)?;
        }
        26 => {
            at = 2;
            name(&mut out, &mut at)?;
            name(&mut out, &mut at)?;
        }
        24 => {
            at = 18;
            name(&mut out, &mut at)?;
            return Some(out);
        }
        30 => {
            name(&mut out, &mut at)?;
            return Some(out);
        }
        39 => name(&mut out, &mut at)?,
        38 => {
            let prefix = *out.first()?;
            if prefix > 128 {
                return None;
            }
            at = 1 + usize::from(128 - prefix).div_ceil(8);
            if prefix > 0 {
                name(&mut out, &mut at)?;
            }
        }
        _ => return None,
    }
    (at == out.len()).then_some(out)
}

/// Each rule of an incremental `Done` on its own, from the answer records that the reader took.
fn check_incremental(
    client: u32,
    answers: &[&Record<'_>],
    soa: &Record<'static>,
    differences: &[Difference],
) -> Result<(), String> {
    let server = serial_of(soa).ok_or("an incremental answer whose SOA is no SOA")?;
    if !ahead(server, client) {
        return Err(format!("an incremental answer from {client} to {server}"));
    }
    let (Some(first), Some(last)) = (answers.first(), answers.last()) else {
        return Err("an incremental answer with no record".to_owned());
    };
    if in_full(first) != in_full(soa) || !same_soa(last, soa) {
        return Err("an incremental answer that does not open and close with its SOA".to_owned());
    }
    let is_soa = |record: &Record<'_>| record.record_type() == RecordType::SOA;
    let soas = answers.iter().filter(|record| is_soa(record)).count();
    if differences.is_empty() || soas != 2 + 2 * differences.len() {
        return Err(format!(
            "{soas} SOA records for {} differences",
            differences.len()
        ));
    }
    let mut at = rank(client, client);
    for (index, difference) in differences.iter().enumerate() {
        let older = serial_of(difference.older()).ok_or("an older SOA that is no SOA")?;
        let newer = serial_of(difference.newer()).ok_or("a newer SOA that is no SOA")?;
        let next = differences.get(index + 1).map_or(soa, Difference::older);
        let climbs = rank(older, client) == at && at < rank(newer, client);
        if !climbs || rank(newer, client) > rank(server, client) {
            return Err(format!("the difference {index} from {older} to {newer}"));
        }
        if !same_soa(difference.newer(), next) {
            return Err(format!("the boundary after the difference {index}"));
        }
        at = rank(newer, client);
    }
    if at != rank(server, client) {
        return Err("the last difference does not end at the server".to_owned());
    }
    // The parts of the stream, split at each SOA after the first and before the last: the older
    // SOA and the deleted records, then the newer SOA and the added records, for each difference.
    let inner = &answers[1..answers.len() - 1];
    let mut parts: Vec<Vec<&Record<'_>>> = Vec::new();
    for record in inner {
        match is_soa(record) {
            true => parts.push(vec![*record]),
            false => parts
                .last_mut()
                .ok_or("a record before the first part")?
                .push(*record),
        }
    }
    let lists = differences.iter().flat_map(|difference| {
        [
            (difference.older(), difference.deleted()),
            (difference.newer(), difference.added()),
        ]
    });
    for (part, (boundary, list)) in parts.iter().zip(lists) {
        let (opening, records) = part.split_first().ok_or("an empty part")?;
        let holds = |record: &&Record<'_>| list.iter().any(|kept| one_record(kept, record));
        let found = |kept: &Record<'_>| records.iter().any(|record| one_record(kept, record));
        if in_full(opening) != in_full(boundary)
            || twice(list)
            || list
                .iter()
                .any(|kept| kept.record_type() == RecordType::SOA)
            || !records.iter().all(holds)
            || !list.iter().all(found)
        {
            return Err("a list that is not the records of its part".to_owned());
        }
    }
    Ok(())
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
    if first.answers.is_empty()
        || (!input.padded && messages.iter().any(|message| message.answers.is_empty()))
    {
        return Err("a message with no answer record that the stream may not hold".to_owned());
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
            let client = client.value();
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
        Transferred::Incremental { soa, differences } => {
            let Mode::Ixfr { serial: client, .. } = input.mode else {
                return Err("an incremental answer of an AXFR".to_owned());
            };
            check_incremental(client.value(), &answers, soa, differences)?;
        }
    }
    Ok(())
}

/// A padded stream reads as the same stream without its empty messages: the frames that the reader
/// took to `done`, less each one after the first with no answer record, fed to a plain reader of
/// the same query and limits, end in a `Done` equal to `done` at the last frame, and not before.
/// So an empty message changes nothing but the counts, apart from the model.
fn same_without_empties(
    input: &Input<'_>,
    fed: &[&[u8]],
    done: &Transferred,
) -> Result<(), String> {
    let mut kept = Vec::new();
    for (at, &bytes) in fed.iter().enumerate() {
        let message = Message::parse(bytes).map_err(|error| format!("a fed frame: {error}"))?;
        if at == 0 || !message.answers.is_empty() {
            kept.push(bytes);
        }
    }
    let mut reader = Reader::new(input.id, input.apex.clone(), input.mode, input.limits);
    for (at, bytes) in kept.iter().enumerate() {
        let last = at + 1 == kept.len();
        match (reader.read(bytes), last) {
            (Ok(Step::More(next)), false) => reader = next,
            (Ok(Step::Done(plain)), true) if plain == *done => return Ok(()),
            (step, _) => {
                return Err(format!(
                    "without its empty messages the stream gave {step:?} at frame {at}, and padded \
                     {done:?}"
                ));
            }
        }
    }
    Err("a padded Done with no frame".to_owned())
}

/// Whether the reader, as the harness saw it, agrees with the model on the frames it fed: the same
/// outcome to the variant and its fields, the records of a whole answer in their case, which
/// equality folds, and the same frame at which the answer ended.
fn agrees(input: &Input<'_>, seen: &Seen, fed: &Fed<'_>) -> Result<(), String> {
    let (expected, ended) = model(input, &fed.frames)?;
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
    if let (
        Ok(Transferred::Incremental { differences, .. }),
        Ok(Transferred::Incremental {
            differences: model, ..
        }),
    ) = (&seen.outcome, &expected)
    {
        let all = |differences: &[Difference]| -> Vec<Vec<u8>> {
            differences
                .iter()
                .flat_map(|difference| difference.records().map(in_full))
                .collect()
        };
        if all(differences) != all(model) {
            return Err("the differences differ from the model in their case".to_owned());
        }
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
        if input.padded {
            same_without_empties(&input, &fed.frames, done)?;
        }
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
