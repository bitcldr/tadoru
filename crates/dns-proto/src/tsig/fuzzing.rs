//! The `tsig_find` target: any octets through [`find`]. The checks live here rather than in
//! `fuzz/`, so that `cargo test` runs every seed and every regression through them.
//!
//! - `find` never panics.
//! - Where [`Message::parse`] reads the octets whole, and they are at most 65,535 octets, the
//!   records that the readers of the crate step over decide the outcome. `find` is not
//!   `Malformed`. No TSIG record is no record, and two or more are `Repeated`. Of one, its place
//!   and its fixed fields decide the fault exactly: `Section` of its section outside the
//!   additional section, `NotLast` where a record follows it, `Class` with its class where that is
//!   not ANY, and `Ttl` with its TTL where the class is ANY and the TTL is not 0. A record found,
//!   `CompressedAlgorithm` and `Data` come only for a last record of class ANY and TTL 0: the
//!   oracle does not read the data.
//! - A record found writes back to the same octets: [`without`] is the message before it with
//!   ARCOUNT less one, and [`append`] of the record to that message gives the type, class, TTL,
//!   RDLENGTH and data octet for octet, and an owner that reads as the key name. `find` of the
//!   result gives the same record again where it is the same octets, and so does `find` of the
//!   record behind a bare header, where that fits 65,535 octets. `append` adds exactly
//!   [`appended_len`] octets.
//! - The input of a MAC is as long as its parts, starts with Original ID and the rest of the
//!   message, and holds the key name in lower case after the message.

use super::{
    Found, Tsig, TsigFault, append, appended_len, find, later_input, request_input, without,
};
use crate::message::MAX_MESSAGE_LEN;
use crate::{
    Class, Edns, Header, Message, Name, ProtoError, Question, Record, RecordType, Section,
};

/// The `tsig_find` target: see the module documentation.
pub fn tsig_find_for_fuzzing(data: &[u8]) -> Result<(), String> {
    let found = find(data);
    check_against_parse(data, &found)?;
    if let Ok(Some(found)) = &found {
        check_found(data, found)?;
    }
    Ok(())
}

fn check_against_parse(
    data: &[u8],
    found: &Result<Option<Found<'_>>, TsigFault>,
) -> Result<(), String> {
    // `Message::parse` reads a message longer than a message can be, which `find` refuses first.
    if data.len() > MAX_MESSAGE_LEN {
        return Ok(());
    }
    if Message::parse(data).is_err() {
        return Ok(());
    }
    if let Err(TsigFault::Malformed(error)) = found {
        return Err(format!(
            "find says {error}, and Message::parse reads the message"
        ));
    }
    let seen = records_of(data)
        .map_err(|error| format!("Message::parse reads the message, and its records: {error}"))?;
    let tsigs: Vec<(usize, &Seen)> = seen
        .iter()
        .enumerate()
        .filter(|(_, record)| record.record_type == RecordType::TSIG)
        .collect();
    let agrees = match (tsigs.as_slice(), found) {
        ([], Ok(None)) => true,
        ([_, _, ..], Err(TsigFault::Repeated)) => true,
        ([(index, one)], found) => {
            let additional = one.section == Section::Additional;
            let last = additional && index + 1 == seen.len();
            let shape = last && one.class == Class::ANY && one.ttl == 0;
            match found {
                Err(TsigFault::Section(section)) => !additional && *section == one.section,
                Err(TsigFault::NotLast) => additional && !last,
                Err(TsigFault::Class(class)) => {
                    last && one.class != Class::ANY && *class == one.class
                }
                Err(TsigFault::Ttl(ttl)) => {
                    last && one.class == Class::ANY && one.ttl != 0 && *ttl == one.ttl
                }
                Ok(Some(_)) | Err(TsigFault::CompressedAlgorithm | TsigFault::Data(_)) => shape,
                _ => false,
            }
        }
        _ => false,
    };
    if agrees {
        Ok(())
    } else {
        Err(format!(
            "find gives {found:?}, and the records of the parse are {seen:?}"
        ))
    }
}

/// One record as the readers of the crate step over it: its section, and its type, class and TTL
/// as the octets of its fixed fields give them.
#[derive(Debug)]
struct Seen {
    section: Section,
    record_type: RecordType,
    class: Class,
    ttl: u32,
}

/// The records of a message that `Message::parse` reads, in their order on the wire. Each record
/// is stepped over by `Record::parse`, or by `Edns::parse` for an OPT record, as the parse does,
/// and not by the walk of `find`.
fn records_of(data: &[u8]) -> Result<Vec<Seen>, ProtoError> {
    let header = Header::parse(data)?;
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        at = Question::parse(data, at)?.1;
    }
    let sections = [
        (Section::Answer, header.ancount()),
        (Section::Authority, header.nscount()),
        (Section::Additional, header.arcount()),
    ];
    let mut seen = Vec::new();
    for (section, count) in sections {
        for _ in 0..count {
            let (_, after) = Name::parse(data, at)?;
            let fixed = data
                .get(after..after + 10)
                .ok_or(ProtoError::UnexpectedEnd {
                    offset: after,
                    needed: 10,
                    available: data.len().saturating_sub(after),
                })?;
            let record_type = RecordType::new(u16::from_be_bytes([fixed[0], fixed[1]]));
            let class = Class::new(u16::from_be_bytes([fixed[2], fixed[3]]));
            let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
            at = if record_type == RecordType::OPT {
                Edns::parse(data, at)?.2
            } else {
                Record::parse(data, at)?.1
            };
            seen.push(Seen {
                section,
                record_type,
                class,
                ttl,
            });
        }
    }
    Ok(seen)
}

fn check_found(data: &[u8], found: &Found<'_>) -> Result<(), String> {
    let record = found.record();
    let offset = found.offset();
    let before = without(found);
    let arcount = |octets: &[u8]| u16::from_be_bytes([octets[10], octets[11]]);
    if before.len() != offset
        || before[..10] != data[..10]
        || before[12..] != data[12..offset]
        || arcount(&before) + 1 != arcount(data)
    {
        return Err(format!("without gives {before:?} of {data:?}"));
    }

    let mut again = before.clone();
    match append(&mut again, record) {
        Ok(()) => {}
        Err(ProtoError::MessageTooLong { .. })
            if before.len() + appended_len(&before, record) > MAX_MESSAGE_LEN =>
        {
            return Ok(());
        }
        Err(error) => return Err(format!("append refuses the record found: {error}")),
    }
    if again.len() - before.len() != appended_len(&before, record) {
        return Err(format!(
            "append adds {} octets, and appended_len says {}",
            again.len() - before.len(),
            appended_len(&before, record)
        ));
    }
    let (_, old_end) = Name::parse(data, offset).map_err(|error| error.to_string())?;
    let (owner, new_end) = Name::parse(&again, before.len()).map_err(|error| error.to_string())?;
    if owner != *record.name() || again[new_end..] != data[old_end..] {
        return Err(format!(
            "the record writes back as {again:?}, from {data:?}"
        ));
    }
    // `find` of the message written again is held only where the record took the octets that it
    // had. A name before the record can point into the header and read on into the record, so
    // a key name that comes out shorter changes that name. The record on its own reads back
    // behind a bare header in any case.
    if again == data {
        same_record(&again, record)?;
    }
    if Header::LEN + record.wire_len() <= MAX_MESSAGE_LEN {
        let mut bare = vec![0; Header::LEN];
        append(&mut bare, record).map_err(|error| error.to_string())?;
        same_record(&bare, record)?;
    }

    let mut input = Vec::new();
    request_input(&before, record, |octets| input.extend_from_slice(octets))
        .map_err(|error| error.to_string())?;
    let variables =
        record.name().wire_len() + 2 + 4 + record.algorithm().wire_len() + 6 + 2 + 2 + 2;
    let lower: Vec<u8> = record
        .name()
        .wire()
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    let key_at = before.len();
    if input.len() != before.len() + variables + record.other_data().len()
        || input[..2] != record.original_id().to_be_bytes()
        || input[2..before.len()] != before[2..]
        || input[key_at..key_at + lower.len()] != lower[..]
    {
        return Err(format!("the input of the request is {input:?}"));
    }
    let mut later = Vec::new();
    later_input(&before, record, |octets| later.extend_from_slice(octets))
        .map_err(|error| error.to_string())?;
    if later.len() != before.len() + 8 || later[..before.len()] != input[..before.len()] {
        return Err(format!("the input of a later message is {later:?}"));
    }
    Ok(())
}

/// `find` of `message` gives `record`, with its algorithm name in the same case.
fn same_record(message: &[u8], record: &Tsig<'_>) -> Result<(), String> {
    match find(message) {
        Ok(Some(back))
            if back.record() == record
                && back.record().algorithm().eq_exact(record.algorithm()) =>
        {
            Ok(())
        }
        other => Err(format!("the record written again reads as {other:?}")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
