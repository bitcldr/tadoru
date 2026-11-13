//! The `message_parse_keeping` fuzz target: [`Message::parse_keeping_classes`] on any octets,
//! against [`Message::parse`] and against the octets themselves (11.03 task 11b, reviews
//! MP11-P-003 and MP11-P-004).
//!
//! The checks, for any octets:
//!
//! 1. Where a scan of the structure finds every record that it reaches to be of class IN, the two
//!    readers give the same result, the error included.
//! 2. Where the new reader reads the octets, each record of class IN is the record that
//!    [`Record::parse`] reads at its offset, and each record of another class is opaque, of its
//!    type. Its payload is the one that [`RData::parse`] reads alone, by its type, at the same
//!    range, written out, where that read succeeds, whatever the other records of the message are.
//!    A type with a layout, and a DNAME that reads as one name, holds its names in full, with no
//!    pointer where a label starts. Any other type holds the octets of its payload as they came.
//! 3. The message writes, or fails with `MessageTooLong` or `RdataTooLong` alone. A message that
//!    writes reads again as itself, and writes the same octets a second time.
//!
//! The driver lives in the crate, because [`legacy_layout`] and [`Reader`] are private to it.

use core::ops::Range;

use crate::rdata::{Reader, legacy_layout, walk_legacy};
use crate::{Class, Header, Message, Name, ProtoError, RData, Record, RecordType};

/// One record that the scan reached: its class, its type, where it starts, and its payload.
#[derive(Debug, Clone)]
pub(crate) struct Scanned {
    pub(crate) class: Class,
    pub(crate) rtype: RecordType,
    pub(crate) start: usize,
    pub(crate) payload: Range<usize>,
}

/// The records that a walk of the structure alone reaches, in the order of the message: each owner,
/// the fixed fields and the length of the payload, with no payload read. The walk stops at the
/// first octet that does not read.
pub(crate) fn scan(octets: &[u8]) -> Vec<Scanned> {
    let mut found = Vec::new();
    let Ok(header) = Header::parse(octets) else {
        return found;
    };
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        let Ok((_, after)) = Name::parse(octets, at) else {
            return found;
        };
        if after + 4 > octets.len() {
            return found;
        }
        at = after + 4;
    }
    let records = usize::from(header.ancount())
        + usize::from(header.nscount())
        + usize::from(header.arcount());
    for _ in 0..records {
        let Ok((_, after)) = Name::parse(octets, at) else {
            return found;
        };
        let Some(fields) = octets.get(after..after + 10) else {
            return found;
        };
        let rtype = RecordType::new(u16::from_be_bytes([fields[0], fields[1]]));
        let class = Class::new(u16::from_be_bytes([fields[2], fields[3]]));
        let length = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
        let payload = after + 10..after + 10 + length;
        if payload.end > octets.len() {
            return found;
        }
        found.push(Scanned {
            class,
            rtype,
            start: at,
            payload: payload.clone(),
        });
        at = payload.end;
    }
    found
}

/// The checks of the target on `octets`, or the first that failed.
pub fn message_parse_keeping_for_fuzzing(octets: &[u8]) -> Result<(), String> {
    let kept = Message::parse_keeping_classes(octets);
    let scanned = scan(octets);
    if scanned
        .iter()
        .all(|record| record.class == Class::IN || record.rtype == RecordType::OPT)
    {
        let parsed = Message::parse(octets);
        if kept != parsed {
            return Err(format!(
                "the readers differ where every record is IN: {kept:?} against {parsed:?}"
            ));
        }
    }
    let Ok(message) = kept else {
        return Ok(());
    };
    records_hold(octets, &message, &scanned)?;
    round_trip(&message)
}

/// Check 2 of the module.
fn records_hold(octets: &[u8], message: &Message<'_>, scanned: &[Scanned]) -> Result<(), String> {
    let ordinary: Vec<&Scanned> = scanned
        .iter()
        .filter(|record| record.rtype != RecordType::OPT)
        .collect();
    let records: Vec<&Record<'_>> = message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .collect();
    if ordinary.len() != records.len() {
        return Err(format!(
            "the scan found {} records and the reader {}",
            ordinary.len(),
            records.len()
        ));
    }
    for (index, (record, scanned)) in records.iter().zip(&ordinary).enumerate() {
        if record.class != scanned.class {
            return Err(format!(
                "record {index}: class {:?} read, {:?} scanned",
                record.class, scanned.class
            ));
        }
        if record.class == Class::IN {
            let (alone, _) = Record::parse(octets, scanned.start)
                .map_err(|error| format!("record {index}: Record::parse refuses it: {error:?}"))?;
            if &alone != *record {
                return Err(format!("record {index}: {record:?} is not {alone:?}"));
            }
            continue;
        }
        let RData::Unknown(unknown) = &record.rdata else {
            return Err(format!("record {index} outside IN is typed: {record:?}"));
        };
        if unknown.record_type() != scanned.rtype {
            return Err(format!("record {index}: the type changed: {record:?}"));
        }
        let data = unknown.data();
        // The typed reader of the payload alone, which reads its names by its own code and not by
        // `legacy_layout`, so a layout that is missing or wrong shows here.
        let alone = RData::parse(octets, scanned.rtype, scanned.payload.clone());
        if let Ok(typed) = &alone {
            let mut written = Vec::new();
            typed.write(&mut written);
            if written != data {
                return Err(format!(
                    "record {index}: {data:02x?} is not the payload {written:02x?} written out"
                ));
            }
        }
        match legacy_layout(scanned.rtype) {
            Some(layout) => full_names(layout, data)
                .map_err(|error| format!("record {index}: a name is not in full: {error:?}"))?,
            None if scanned.rtype == RecordType::DNAME => {
                if let Ok(RData::Dname(_)) = alone {
                    let mut reader = Reader::new(data, 0..data.len())
                        .map_err(|error| format!("record {index}: {error:?}"))?;
                    reader
                        .full_name()
                        .and_then(|_| reader.finish(0))
                        .map_err(|error| {
                            format!("record {index}: the target is not in full: {error:?}")
                        })?;
                }
            }
            None => {
                if data != &octets[scanned.payload.clone()] {
                    return Err(format!("record {index}: the octets of the payload changed"));
                }
            }
        }
    }
    Ok(())
}

/// Whether `data`, read alone by `layout`, holds each name in full: a name that starts with a
/// pointer, or holds one where a label starts, is refused, as a payload kept apart from its message
/// has nothing for a pointer to aim at.
pub(crate) fn full_names(layout: crate::rdata::Legacy, data: &[u8]) -> Result<(), ProtoError> {
    let mut reader = Reader::new(data, 0..data.len())?;
    let mut out = Vec::with_capacity(data.len());
    walk_legacy(layout, &mut reader, &mut out, |reader, out| {
        reader.full_name()?.write(out);
        Ok(())
    })?;
    reader.finish(0)
}

/// Check 3 of the module.
fn round_trip(message: &Message<'_>) -> Result<(), String> {
    let mut written = Vec::new();
    match message.write(&mut written) {
        Ok(()) => {}
        // A name written out in full can grow a payload past its RDLENGTH, or the message past
        // 65535 octets. Each is named, so no other error hides here.
        Err(ProtoError::MessageTooLong { .. } | ProtoError::RdataTooLong { .. }) => return Ok(()),
        Err(other) => return Err(format!("a message that reads must write: {other:?}")),
    }
    let again = Message::parse_keeping_classes(&written)
        .map_err(|error| format!("a message written must read: {error:?}"))?;
    if &again != message {
        return Err(format!("the round trip changed the message: {again:?}"));
    }
    let mut twice = Vec::new();
    again
        .write(&mut twice)
        .map_err(|error| format!("a second write must succeed: {error:?}"))?;
    match twice == written {
        true => Ok(()),
        false => Err("the second write gives other octets".to_owned()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
