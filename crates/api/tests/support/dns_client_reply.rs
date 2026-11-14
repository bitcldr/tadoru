//! The oracle of the fuzz target `dns_client_reply`: what `api::dns_client::convert` must give for
//! any octets, read here again with `dns-proto` and `zone` (11.03 task 12, review DC-P-012). The
//! target and `tests/regressions/dns_client_reply.rs` share this file, so a replay under
//! `cargo test` checks what the fuzzer checks.
//!
//! The checks, with a clock that never stops the conversion:
//!
//! 1. A slice past 65,535 octets is `Unread::TooLong`. Octets that
//!    `Message::parse_keeping_classes` refuses are `Unread::Proto` with its error.
//! 2. The header part (the ID, the opcode, the response code with its extended part, the seven
//!    flags) and the four counts are those of the octets.
//! 3. Past 4,096 questions and records, `TooLarge` with `Entries`. Past 4,096 options of the OPT
//!    record, `TooLarge` with `Options`. Past 1 MiB of text, as `serde_json` writes the question
//!    names, the owners, the data, the zone lines and the texts of the Extended DNS Errors,
//!    `TooLarge` with `Text`. A `TooLarge` holds no question, no record and no `edns`. [`check`]
//!    runs a second conversion within a bound of text that the ID of the reply gives, from 0 to
//!    65,535 octets, so the fuzzer moves the bound across small replies too.
//! 4. In a `Message`, each section has as many entries as the reader gives, in its order, and each
//!    has the owner, TTL, class, type and data of the reader's record, as `Display` writes them.
//!    `wire_ttl` is the TTL field of the octets where its top bit is set, and absent otherwise.
//! 5. A record has exactly one of `zone_line` and `not_addable`. It has a `zone_line` only where
//!    it is of class IN and `zone::addable` takes its type, and then `zone::read_line` reads the
//!    line to the same owner in its case, the TTL, the type and the octets of the data. The line is
//!    also the one of `zone::record_line`, octet for octet. That part checks that the converter
//!    calls `record_line`, and the read back here is the check of `record_line` itself, which
//!    [`reads_back`] does as `is_record` of `zone` does.
//! 6. A record of class IN whose type `addable` takes, with no `zone_line`, has the reason `data`.
//!    Its generic line, which this oracle writes itself, does not read back to it either. That is
//!    the check of `zone` that does not go through `record_line`: the writer of the zone line
//!    refuses nothing that the generic form can carry.
//! 7. Each other record has the reason `class` outside IN, and the reason of `addable` otherwise.
//! 8. `edns` is absent where the reader has none. Otherwise it holds the version, the payload size
//!    and the DO bit, each Extended DNS Error that reads with its code, name and text, and every
//!    other option with its code and length, in their order.

use api::dns_client::{
    Bound, Converted, DnsClientMessage, DnsClientRecord, MOST_ENTRIES, MOST_OPTIONS, MOST_TEXT,
    NotAddableReason, Unread, convert, convert_within,
};
use dns_proto::{
    Class, EXTENDED_ERROR, ExtendedError, Header, MAX_MESSAGE_LEN, Message, MessageKind, Name,
    RData, Record, RecordType,
};

/// The checks on `octets`, or the first that failed: within [`MOST_TEXT`], and within the bound
/// of text that the first two octets give (review CR-A-005).
pub fn check(octets: &[u8]) -> Result<(), String> {
    holds(octets, &convert(octets, || true))?;
    let most = match octets {
        [high, low, ..] => usize::from(u16::from_be_bytes([*high, *low])),
        _ => MOST_TEXT,
    };
    holds_within(octets, most, &convert_within(octets, most, || true))
        .map_err(|error| format!("within {most} octets of text: {error}"))
}

/// The checks on what a conversion of `octets` gave, which a test can break on purpose.
pub fn holds(octets: &[u8], converted: &Converted) -> Result<(), String> {
    holds_within(octets, MOST_TEXT, converted)
}

/// [`holds`] for a conversion within `most` octets of text.
pub fn holds_within(octets: &[u8], most: usize, converted: &Converted) -> Result<(), String> {
    if octets.len() > MAX_MESSAGE_LEN {
        let expected = Converted::Unread(Unread::TooLong {
            length: octets.len(),
        });
        return same("a slice past 65535 octets", converted, &expected);
    }
    let (header, message) = match Header::parse(octets)
        .and_then(|header| Message::parse_keeping_classes(octets).map(|read| (header, read)))
    {
        Ok(read) => read,
        Err(error) => {
            let expected = Converted::Unread(Unread::Proto(error));
            return same("octets that do not read", converted, &expected);
        }
    };
    let head = head(&header, &message);
    let entries = message.questions.len()
        + message.answers.len()
        + message.authorities.len()
        + message.additionals.len();
    let options = message
        .edns
        .as_ref()
        .map_or(0, |edns| edns.options().count());
    let bound = if entries > MOST_ENTRIES {
        Some(Bound::Entries)
    } else if options > MOST_OPTIONS {
        Some(Bound::Options)
    } else if text_of(&message) > most {
        Some(Bound::Text)
    } else {
        None
    };
    match (converted, bound) {
        (Converted::TooLarge { message, bound }, Some(expected)) => {
            if *bound != expected {
                return Err(format!("the bound {bound:?}, and {expected:?} was passed"));
            }
            match **message == head {
                true => Ok(()),
                false => Err(format!("a reply too large holds {message:?}, not {head:?}")),
            }
        }
        (Converted::Message(whole), None) => message_holds(whole, &head, &message, octets),
        (other, bound) => Err(format!("{other:?} for a reply past the bound {bound:?}")),
    }
}

fn same(what: &str, converted: &Converted, expected: &Converted) -> Result<(), String> {
    match converted == expected {
        true => Ok(()),
        false => Err(format!("{what}: {converted:?}, not {expected:?}")),
    }
}

/// The length of `text` as JSON writes it, inside its quotes.
fn json_len(text: &str) -> usize {
    serde_json::to_string(text).map_or(usize::MAX, |written| written.len() - 2)
}

/// All the text that a whole conversion of `message` writes.
fn text_of(message: &Message<'_>) -> usize {
    let mut spent = 0usize;
    for question in &message.questions {
        spent = spent.saturating_add(json_len(&question.name.to_string()));
    }
    for record in records(message) {
        spent = spent
            .saturating_add(json_len(&record.name.to_string()))
            .saturating_add(json_len(&record.rdata.to_string()))
            .saturating_add(zone::record_line(record).map_or(0, |line| json_len(&line)));
    }
    for (code, value) in message.edns.iter().flat_map(|edns| edns.options()) {
        if let (EXTENDED_ERROR, Ok(error)) = (code, ExtendedError::parse(value)) {
            spent = spent.saturating_add(json_len(error.text()));
        }
    }
    spent
}

fn records<'m>(message: &'m Message<'m>) -> impl Iterator<Item = &'m Record<'m>> {
    message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
}

/// The header part and the counts of the octets, with no section, written here field by field.
fn head(header: &Header, message: &Message<'_>) -> DnsClientMessage {
    let flags = header.flags;
    DnsClientMessage {
        id: header.id,
        opcode: flags.opcode().to_string(),
        rcode: message.rcode().to_string(),
        flags: api::dns_client::DnsClientFlags {
            qr: flags.kind() == MessageKind::Response,
            aa: flags.authoritative(),
            tc: flags.truncated(),
            rd: flags.recursion_desired(),
            ra: flags.recursion_available(),
            ad: flags.authentic_data(),
            cd: flags.checking_disabled(),
        },
        question: Vec::new(),
        answer: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
        counts: api::dns_client::DnsClientCounts {
            question: header.qdcount(),
            answer: header.ancount(),
            authority: header.nscount(),
            additional: header.arcount(),
        },
    }
}

/// The TTL field of each record of `octets`, in the order of the sections, with the OPT record
/// left out. Each record is read with `Record::parse_keeping_classes` to find the next one.
fn wire_ttls(octets: &[u8]) -> Result<Vec<u32>, String> {
    let fail = |error| format!("the walk of the TTLs: {error:?}");
    let header = Header::parse(octets).map_err(fail)?;
    let mut at = Header::LEN;
    for _ in 0..header.qdcount() {
        at = dns_proto::Question::parse(octets, at).map_err(fail)?.1;
    }
    let mut ttls = Vec::new();
    let records =
        u32::from(header.ancount()) + u32::from(header.nscount()) + u32::from(header.arcount());
    for _ in 0..records {
        let (_, after) = Name::parse(octets, at).map_err(fail)?;
        let field = |offset: usize| octets.get(after + offset).copied().unwrap_or(0);
        let rtype = RecordType::new(u16::from_be_bytes([field(0), field(1)]));
        if rtype == RecordType::OPT {
            at = after + 10 + usize::from(u16::from_be_bytes([field(8), field(9)]));
            continue;
        }
        ttls.push(u32::from_be_bytes([field(4), field(5), field(6), field(7)]));
        at = Record::parse_keeping_classes(octets, at).map_err(fail)?.1;
    }
    Ok(ttls)
}

fn message_holds(
    whole: &DnsClientMessage,
    head: &DnsClientMessage,
    message: &Message<'_>,
    octets: &[u8],
) -> Result<(), String> {
    let ttls = wire_ttls(octets)?;
    let mut ttl = ttls.iter();
    let header_part = DnsClientMessage {
        question: Vec::new(),
        answer: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
        ..whole.clone()
    };
    if header_part != *head {
        return Err(format!("the header part {header_part:?}, not {head:?}"));
    }
    if whole.question.len() != message.questions.len() {
        return Err(format!(
            "{} questions, and the reply holds {}",
            whole.question.len(),
            message.questions.len()
        ));
    }
    for (index, (shown, asked)) in whole.question.iter().zip(&message.questions).enumerate() {
        let expected = (
            asked.name.to_string(),
            asked.qtype.to_string(),
            asked.qclass.to_string(),
        );
        if (shown.name.clone(), shown.rtype.clone(), shown.class.clone()) != expected {
            return Err(format!("question {index}: {shown:?}, not {expected:?}"));
        }
    }
    for (name, shown, read) in [
        ("answer", &whole.answer, &message.answers),
        ("authority", &whole.authority, &message.authorities),
        ("additional", &whole.additional, &message.additionals),
    ] {
        if shown.len() != read.len() {
            return Err(format!(
                "the {name} section holds {} records, and the reply {}",
                shown.len(),
                read.len()
            ));
        }
        for (index, (shown, read)) in shown.iter().zip(read).enumerate() {
            let wire = ttl.next().copied().filter(|wire| *wire > 0x7FFF_FFFF);
            if shown.wire_ttl != wire {
                return Err(format!(
                    "{name} {index}: the wire TTL {:?}, not {wire:?}",
                    shown.wire_ttl
                ));
            }
            record_holds(shown, read).map_err(|error| format!("{name} {index}: {error}"))?;
        }
    }
    edns_holds(whole, message)
}

fn record_holds(shown: &DnsClientRecord, read: &Record<'_>) -> Result<(), String> {
    let expected = (
        read.name.to_string(),
        read.ttl.seconds(),
        read.class.to_string(),
        read.record_type().to_string(),
        read.rdata.to_string(),
    );
    let got = (
        shown.owner.clone(),
        shown.ttl,
        shown.class.clone(),
        shown.rtype.clone(),
        shown.data.clone(),
    );
    if got != expected {
        return Err(format!("{got:?}, not {expected:?}"));
    }
    let addable = zone::addable(read.record_type());
    match (&shown.zone_line, shown.not_addable) {
        (Some(line), None) => {
            if read.class != Class::IN || addable.is_err() {
                return Err(format!(
                    "a zone line for a record that a zone cannot hold: {line}"
                ));
            }
            if !reads_back(line, read) {
                return Err(format!("the zone line does not read back: {line}"));
            }
            match zone::record_line(read) {
                Ok(export) if export == *line => Ok(()),
                other => Err(format!(
                    "the zone line {line}, and the export gives {other:?}"
                )),
            }
        }
        (None, Some(reason)) => {
            let expected = match (read.class == Class::IN, addable) {
                (false, _) => NotAddableReason::Class,
                (true, Err(reason)) => reason.into(),
                (true, Ok(())) => NotAddableReason::Data,
            };
            if reason != expected {
                return Err(format!("the reason {reason:?}, not {expected:?}"));
            }
            if expected == NotAddableReason::Data && reads_back(&generic_line(read), read) {
                return Err(format!(
                    "the reason data, and the generic line reads back: {read}"
                ));
            }
            Ok(())
        }
        (line, reason) => Err(format!("zone_line {line:?} and not_addable {reason:?}")),
    }
}

/// The line of `record` in the generic form of RFC 3597 section 5, written here.
fn generic_line(record: &Record<'_>) -> String {
    let mut data = Vec::new();
    record.rdata.write(&mut data);
    let hex: String = data.iter().map(|octet| format!("{octet:02X}")).collect();
    format!(
        "{} {} IN {} \\# {} {hex}",
        record.name,
        record.ttl.seconds(),
        record.record_type(),
        data.len()
    )
}

/// Whether `zone::read_line` reads `line` to `record`: the owner in its case, the TTL, the type
/// and the octets of the data.
fn reads_back(line: &str, record: &Record<'_>) -> bool {
    let Ok(zone::Line::Record {
        owner,
        lifetime,
        rdata,
    }) = zone::read_line(line)
    else {
        return false;
    };
    let wire = |rdata: &RData<'_>| {
        let mut out = Vec::new();
        rdata.write(&mut out);
        out
    };
    owner.eq_exact(&record.name)
        && lifetime == Some(record.ttl)
        && rdata.record_type() == record.record_type()
        && wire(&rdata) == wire(&record.rdata)
}

fn edns_holds(whole: &DnsClientMessage, message: &Message<'_>) -> Result<(), String> {
    let (shown, read) = match (&whole.edns, &message.edns) {
        (None, None) => return Ok(()),
        (Some(shown), Some(read)) => (shown, read),
        (shown, _) => return Err(format!("edns {shown:?}, and the reply differs")),
    };
    if (shown.version, shown.payload_size, shown.dnssec_ok)
        != (read.version, read.payload_size, read.dnssec_ok)
    {
        return Err(format!("the fixed fields of edns {shown:?}"));
    }
    let mut errors = Vec::new();
    let mut options = Vec::new();
    for (code, value) in read.options() {
        match (code, ExtendedError::parse(value)) {
            (EXTENDED_ERROR, Ok(error)) => errors.push((
                error.code().value(),
                error.code().name().map(str::to_owned),
                error.text().to_owned(),
            )),
            _ => options.push((code, value.len())),
        }
    }
    let shown_errors: Vec<_> = shown
        .extended_errors
        .iter()
        .map(|error| (error.code, error.name.clone(), error.text.clone()))
        .collect();
    if shown_errors != errors {
        return Err(format!(
            "the extended errors {shown_errors:?}, not {errors:?}"
        ));
    }
    let shown_options: Vec<_> = shown
        .options
        .iter()
        .map(|option| (option.code, usize::from(option.length)))
        .collect();
    match shown_options == options {
        true => Ok(()),
        false => Err(format!("the options {shown_options:?}, not {options:?}")),
    }
}
