//! The `notify_read` target: any octets as a NOTIFY request, through [`Received::read`], and as a
//! reply to a fixed request, through [`Notify::check_reply`]. The checks live here rather than in
//! `fuzz/`, so that `cargo test` runs every seed and every regression through them.
//!
//! For each reader, a model of its own reads the header from the octets with masks written here,
//! and predicts the outcome by the order of the checks, to the variant and its fields. A request
//! that reads must have QR 0, OPCODE 4, AA 1, TC, RD, RA and Z 0, the code NOERROR, and one
//! question of SOA and IN. Its hint is the serial of the one SOA of class IN at the apex of its
//! answer section, and it is signed where its additional section holds a TSIG record. Written again by
//! `Notify::new`, with its hint, it reads back with its ID, its apex and its serial, or with no
//! hint where the hint left the request past 512 octets, and the request with QR set passes
//! `check_reply`. A reply that passes holds the question of the request, has TC, RD, RA and Z 0,
//! and has AA where its code is NOERROR. The model walks the records after the question for an OPT
//! record, as far as they read, and the walk finds one exactly where `Message::parse` reads the
//! reply whole and lifts one out. Neither reader panics.

use crate::message::MAX_MESSAGE_LEN;
use crate::notify::{NOTIFY_LIMIT, Notify, NotifyError, Received};
use crate::{
    Class, Header, Message, Name, Opcode, ProtoError, Question, RData, Rcode, Record, RecordType,
    Serial,
};

/// The ID of the fixed request that a reply answers: "NT".
const ID: u16 = 0x4E54;

/// The apex of the fixed request, in wire form.
const APEX: &[u8] = b"\x07example\x03com\x00";

/// The masks of the flags word, written from RFC 1035 section 4.1.1 rather than taken from
/// `Flags`, so that a wrong mask there cannot hide.
const QR: u16 = 0x8000;
const AA: u16 = 0x0400;
const TC_RD_RA_Z: u16 = 0x03C0;
const RCODE: u16 = 0x000F;

/// The flags word of a message whose header has read.
fn flags_word(data: &[u8]) -> u16 {
    match data.get(2..4) {
        Some(&[high, low]) => u16::from_be_bytes([high, low]),
        _ => 0,
    }
}

fn opcode(word: u16) -> Opcode {
    Opcode::new(((word >> 11) & 0xF) as u8).unwrap_or(Opcode::QUERY)
}

/// The fixed request that the target reads a reply against.
fn fixed() -> Result<Notify, String> {
    let (apex, _) = Name::parse(APEX, 0).map_err(|error| format!("the apex: {error}"))?;
    Ok(Notify::new(ID, &apex, None, 0))
}

/// The `notify_read` target: see the module documentation.
pub fn notify_read_for_fuzzing(data: &[u8]) -> Result<(), String> {
    let read = Received::read(data);
    let expected = model_request(data);
    if read.as_ref().map(Received::serial).map_err(Clone::clone) != expected {
        return Err(format!("read {read:?}, the model {expected:?}"));
    }
    if let Ok(read) = &read {
        check_request(data, read)?;
    }

    let notify = fixed()?;
    let checked = notify.check_reply(data);
    let expected = model_reply(data);
    if checked != expected {
        return Err(format!("check_reply {checked:?}, the model {expected:?}"));
    }
    if checked.is_ok() {
        let word = flags_word(data);
        if word & TC_RD_RA_Z != 0 || (word & RCODE == 0 && word & AA == 0) {
            return Err(format!("a reply passed with the flags {word:#06x}"));
        }
    }
    // Where the general reader reads the whole reply, every record reads, so the walk finds an OPT
    // record exactly where that reader lifts one out.
    if let (Ok(message), Ok(header)) = (Message::parse(data), Header::parse(data)) {
        let mut at = Header::LEN;
        for _ in 0..header.qdcount() {
            at = Question::parse(data, at).map_or(at, |(_, next)| next);
        }
        let records = [6, 8, 10].map(|offset| usize::from(count_at(data, offset)));
        if opt_among(data, at, records.iter().sum()) != message.edns.is_some() {
            return Err(format!(
                "the walk and the general reader disagree on OPT: {message:?}"
            ));
        }
    }
    Ok(())
}

/// What `Received::read` must give: the serial of the hint, or the error, by the order of the
/// checks.
fn model_request(data: &[u8]) -> Result<Option<Serial>, NotifyError> {
    if data.len() > MAX_MESSAGE_LEN {
        return Err(NotifyError::Malformed(ProtoError::MessageTooLong {
            len: data.len(),
        }));
    }
    let message = Message::parse(data).map_err(NotifyError::Malformed)?;
    let word = flags_word(data);
    if word & QR != 0 {
        return Err(NotifyError::NotARequest);
    }
    if opcode(word) != Opcode::NOTIFY {
        return Err(NotifyError::Opcode(opcode(word)));
    }
    if word & AA == 0 || word & TC_RD_RA_Z != 0 || message.rcode() != Rcode::NOERROR {
        return Err(NotifyError::Profile);
    }
    let one = message.questions.len() == 1;
    let Some(question) = message
        .questions
        .first()
        .filter(|question| one && question.qtype == RecordType::SOA)
        .filter(|question| question.qclass == Class::IN)
    else {
        return Err(NotifyError::Question);
    };
    let at_apex: Vec<Serial> = message
        .answers
        .iter()
        .filter(|record| record.name == question.name && record.class == Class::IN)
        .filter_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial),
            _ => None,
        })
        .collect();
    Ok(match at_apex.as_slice() {
        [serial] if message.answers.len() == 1 => Some(*serial),
        _ => None,
    })
}

/// A request that read: its fields, and the request that `Notify::new` writes from it.
fn check_request(data: &[u8], read: &Received) -> Result<(), String> {
    let message = Message::parse(data).map_err(|error| format!("parse after a read: {error}"))?;
    let (question, _) =
        Question::parse(data, Header::LEN).map_err(|error| format!("the question: {error}"))?;
    if read.id() != message.id || !read.apex().eq_exact(&question.name) {
        return Err(format!("read {read:?} of {question:?}"));
    }
    let signed = message
        .additionals
        .iter()
        .any(|record| record.record_type() == RecordType::TSIG);
    if read.signed() != signed || read.edns() != message.edns.as_ref() {
        return Err(format!(
            "signed {} or edns {:?}",
            read.signed(),
            read.edns()
        ));
    }

    let hint: Option<&Record<'_>> = read.serial().and_then(|_| message.answers.first());
    let notify = Notify::new(read.id(), read.apex(), hint, 0);
    let again = Received::read(notify.wire())
        .map_err(|error| format!("the request of Notify::new does not read: {error}"))?;
    if again.id() != read.id() || !again.apex().eq_exact(read.apex()) {
        return Err(format!("written again as {again:?}"));
    }
    let hinted = notify.wire().get(6..8) == Some(&[0, 1]);
    if again.serial() != (if hinted { read.serial() } else { None }) {
        return Err(format!(
            "the hint {:?} came back as {again:?}",
            read.serial()
        ));
    }
    if hinted && notify.wire().len() > NOTIFY_LIMIT {
        return Err(format!(
            "a hinted request of {} octets",
            notify.wire().len()
        ));
    }
    if read.serial().is_some() && !hinted && hint_fits(read, hint) {
        return Err("a hint that fits was left out".to_owned());
    }
    let mut reply = notify.wire().to_vec();
    if let Some(octet) = reply.get_mut(2) {
        *octet |= 0x80;
    }
    match notify.check_reply(&reply) {
        Ok(Rcode::NOERROR) => Ok(()),
        other => Err(format!("the request with QR set gives {other:?}")),
    }
}

/// Whether the writer must keep `hint`: the request with it in its answer section fits in 512
/// octets, by the general writer.
fn hint_fits(read: &Received, hint: Option<&Record<'_>>) -> bool {
    let Some(hint) = hint else {
        return false;
    };
    let question = Question {
        name: read.apex().clone(),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut message = Message::query(read.id(), Opcode::NOTIFY, question);
    message.flags = message.flags.with_authoritative(true);
    message.answers.push(hint.clone());
    let mut out = Vec::new();
    message.write(&mut out).is_ok() && out.len() <= NOTIFY_LIMIT
}

/// What `check_reply` must give against the fixed request, by the order of the checks.
fn model_reply(data: &[u8]) -> Result<Rcode, NotifyError> {
    if data.len() > MAX_MESSAGE_LEN {
        return Err(NotifyError::Malformed(ProtoError::MessageTooLong {
            len: data.len(),
        }));
    }
    let header = Header::parse(data).map_err(NotifyError::Malformed)?;
    let mut questions = Vec::new();
    let mut at = Header::LEN;
    while questions.len() < usize::from(header.qdcount()) {
        let (question, next) = Question::parse(data, at).map_err(NotifyError::Malformed)?;
        questions.push(question);
        at = next;
    }
    let word = flags_word(data);
    if word & QR == 0 {
        return Err(NotifyError::NotAReply);
    }
    if opcode(word) != Opcode::NOTIFY {
        return Err(NotifyError::Opcode(opcode(word)));
    }
    let id = count_at(data, 0);
    if id != ID {
        return Err(NotifyError::Id {
            expected: ID,
            got: id,
        });
    }
    // With no OPT record, the code is the four bits of the header alone.
    let rcode = Rcode::new(word & RCODE).unwrap_or(Rcode::NOERROR);
    let records = [6, 8, 10].map(|offset| usize::from(count_at(data, offset)));
    if word & TC_RD_RA_Z != 0
        || opt_among(data, at, records.iter().sum())
        || (rcode == Rcode::NOERROR && word & AA == 0)
    {
        return Err(NotifyError::Profile);
    }
    let asked = Name::parse(APEX, 0).map(|(apex, _)| apex);
    match (questions.as_slice(), asked) {
        ([question], Ok(apex))
            if question.name == apex
                && question.qtype == RecordType::SOA
                && question.qclass == Class::IN =>
        {
            Ok(rcode)
        }
        _ => Err(NotifyError::Question),
    }
}

/// The 16 bits at `offset` of a message whose header has read.
fn count_at(data: &[u8], offset: usize) -> u16 {
    match data.get(offset..offset + 2) {
        Some(&[high, low]) => u16::from_be_bytes([high, low]),
        _ => 0,
    }
}

/// Whether an OPT record stands among the `count` records from `at` on, where each record that
/// comes before it reads as far as its data length: the spans of the records, one after another,
/// until one does not read.
fn opt_among(data: &[u8], at: usize, count: usize) -> bool {
    let span = |start: usize| -> Option<(u16, usize)> {
        let (_, owner_end) = Name::parse(data, start).ok()?;
        let rtype = count_at(data, owner_end);
        let len = usize::from(count_at(data, owner_end.checked_add(8)?));
        let end = owner_end.checked_add(10)?.checked_add(len)?;
        (end <= data.len()).then_some((rtype, end))
    };
    core::iter::successors(span(at), |&(_, end)| span(end))
        .take(count)
        .any(|(rtype, _)| rtype == 41)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
