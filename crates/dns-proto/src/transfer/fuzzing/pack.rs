//! The `transfer_pack` target: [`Pack`] on records read from the input. The input is nine octets
//! of choices and then a question and records in wire form:
//!
//! - octet 0: bit 0 the RD bit of the query, bit 1 an OPT record in the query, bit 2 its DO bit,
//!   bit 3 an EDNS EXPIRE of the server ([`Pack::with_expire`]), and bit 4 that it is the option
//!   with no data, where the seconds are otherwise octets 1, 2 and 7, and bits 5 to 7 the room of a
//!   TSIG record that every message keeps, one of [`TRAILERS`];
//! - octets 1 and 2: the ID;
//! - octets 3 and 4: the aim, where 0 is [`TRANSFER_MESSAGE`];
//! - octets 5 and 6: the length of a record of type 65280 of zero octets that the target puts
//!   among the records, where 0 is none and 65,535 stands for 65,536, one past what RDLENGTH holds;
//! - octet 7: the place of that record, modulo the count of records plus one;
//! - octet 8: bits 0 and 1 the padding ([`Pack::with_padding`]), none or up to a ceiling of one of
//!   [`CEILINGS`], and bit 2 its block, 128 where set and 468 where clear;
//! - the rest: a question, or the root of type AXFR where none reads, and then records read one
//!   after another until one does not read, at most [`MAX_RECORDS`].
//!
//! What the target holds `Pack` to: each message reads, is at most 65,535 octets with its room, and
//! has the header of RFC 5936 section 2.2.1; the first message holds the question as it was given,
//! and a later one none; every message holds the OPT record that the query asks for, the one of the
//! first with the EXPIRE of the server, and a later one with no option but the padding; each
//! message holds a record, and one of two or more records is at most the aim with its room,
//! unpadded; each message is the octets that `Message::write` gives for its parts, with the padding
//! option that brings it to the next block or as far as the ceiling and 65,535 less the room, or
//! with none where fewer than 4 octets are left; a message ends only where the next record passes
//! the aim or would pass 65,535 in full, each with the room and unpadded; the records of the
//! messages are the records given, in their order, octet for octet once written in full; and an
//! `Oversized` names the next record, with the length of a message that holds it alone with its
//! OPT record and the room, past 65,535, and ends the messages.

use crate::message::MAX_MESSAGE_LEN;
use crate::transfer::{Oversized, Pack, TRANSFER_MESSAGE};
use crate::{
    Class, Edns, Expire, Flags, Message, MessageKind, Name, Opcode, PADDING, Padding, Question,
    RData, Rcode, Record, RecordType, Ttl, UnknownRdata,
};

/// The most records one input gives, so that one input stays fast.
const MAX_RECORDS: usize = 2_000;

/// The payload size that the target's server advertises.
const PAYLOAD: u16 = 1232;

/// The rooms of a TSIG record that bits 5 to 7 of the first octet choose: none, the edges of one
/// octet and of a full pair of the aim, the longest record that the server signs, and more.
const TRAILERS: [usize; 8] = [0, 1, 22, 64, 100, 128, 235, 1_000];

/// The ceilings of the padding that bits 0 and 1 of octet 8 choose, after none: the least payload
/// size, the size that the query of the target advertises, and the message limit.
const CEILINGS: [u16; 3] = [512, 4096, u16::MAX];

/// The choices of the first nine octets.
struct Choices {
    recursion_desired: bool,
    opt: Option<Edns<'static>>,
    expire: Option<Expire>,
    id: u16,
    aim: usize,
    filler: Option<(usize, u8)>,
    trailer: usize,
    padding: Option<Padding>,
}

impl Choices {
    fn read(control: &[u8; 9]) -> Self {
        let opt = (control[0] & 2 != 0).then(|| {
            let mut edns = Edns::new(4096);
            edns.dnssec_ok = control[0] & 4 != 0;
            edns
        });
        let aim = usize::from(u16::from_be_bytes([control[3], control[4]]));
        let filler = match u16::from_be_bytes([control[5], control[6]]) {
            0 => None,
            u16::MAX => Some((usize::from(u16::MAX) + 1, control[7])),
            len => Some((usize::from(len), control[7])),
        };
        let seconds = u32::from_be_bytes([0, control[1], control[2], control[7]]);
        let expire = match (control[0] & 8 != 0, control[0] & 16 != 0) {
            (false, _) => None,
            (true, true) => Some(Expire::Asked),
            (true, false) => Some(Expire::Seconds(seconds)),
        };
        Self {
            recursion_desired: control[0] & 1 != 0,
            opt,
            expire,
            id: u16::from_be_bytes([control[1], control[2]]),
            aim: if aim == 0 { TRANSFER_MESSAGE } else { aim },
            filler,
            trailer: TRAILERS[usize::from(control[0] >> 5)],
            padding: match usize::from(control[8] & 3) {
                0 => None,
                choice => {
                    let block = if control[8] & 4 != 0 { 128 } else { 468 };
                    Some(Padding::new(Padding::block_of(block), CEILINGS[choice - 1]))
                }
            },
        }
    }
}

/// The question and the records of `rest`.
fn read_records(rest: &[u8]) -> (Question<'_>, Vec<Record<'_>>) {
    let (question, mut at) = Question::parse(rest, 0).unwrap_or((
        Question {
            name: Name::root(),
            qtype: RecordType::AXFR,
            qclass: Class::IN,
        },
        0,
    ));
    let mut records = Vec::new();
    while records.len() < MAX_RECORDS {
        let Ok((record, next)) = Record::parse(rest, at) else {
            break;
        };
        records.push(record);
        at = next;
    }
    (question, records)
}

/// The octets of `record` with every name in full.
fn in_full(record: &Record<'_>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    record
        .write(&mut out)
        .map_err(|error| format!("{record}: {error}"))?;
    if out.len() != record.wire_len() {
        return Err(format!(
            "{record}: wire_len {} but {} octets",
            record.wire_len(),
            out.len()
        ));
    }
    Ok(out)
}

/// The message that `Message::write` gives for the parts of one message of a transfer, unpadded,
/// or with a padding option of `pad` octets.
fn general(
    choices: &Choices,
    question: Option<&Question<'_>>,
    records: &[Record<'_>],
    pad: Option<usize>,
) -> Result<Vec<u8>, String> {
    let mut message = Message::query(choices.id, Opcode::QUERY, question_or_root(question));
    message.questions = question.into_iter().cloned().collect();
    message.flags = Flags::query(Opcode::QUERY)
        .with_kind(MessageKind::Response)
        .with_authoritative(true)
        .with_recursion_desired(choices.recursion_desired);
    message.answers = records.to_vec();
    message.edns = choices.opt.as_ref().map(|query| {
        let mut edns = Edns::new(PAYLOAD);
        edns.dnssec_ok = query.dnssec_ok;
        let edns = match question {
            Some(_) => edns.with_expire(choices.expire),
            None => edns,
        };
        match pad {
            Some(pad) => edns.with_padding(pad),
            None => edns,
        }
    });
    let mut out = Vec::new();
    message
        .write(&mut out)
        .map_err(|error| format!("the general writer refused the parts: {error}"))?;
    Ok(out)
}

fn question_or_root<'a>(question: Option<&Question<'a>>) -> Question<'a> {
    question.cloned().unwrap_or(Question {
        name: Name::root(),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    })
}

/// The checks of one message, the `index`th, which holds `held` of the records. Gives the length of
/// the message unpadded, which the aim and the split of the messages count.
fn check_message(
    choices: &Choices,
    question: &Question<'_>,
    index: usize,
    bytes: &[u8],
    held: &[Record<'_>],
) -> Result<usize, String> {
    let at = format!("message {index}");
    if bytes.len() + choices.trailer > MAX_MESSAGE_LEN {
        return Err(format!(
            "{at} is {} octets, with a room of {}",
            bytes.len(),
            choices.trailer
        ));
    }
    let read = Message::parse(bytes).map_err(|error| format!("{at} does not read: {error}"))?;
    let flags = read.flags;
    let header = read.id == choices.id
        && flags.kind() == MessageKind::Response
        && flags.opcode() == Opcode::QUERY
        && flags.authoritative()
        && !flags.truncated()
        && flags.recursion_desired() == choices.recursion_desired
        && !flags.recursion_available()
        && !flags.authentic_data()
        && !flags.checking_disabled()
        && read.rcode() == Rcode::NOERROR;
    if !header {
        return Err(format!("{at} has the header {:02x?}", &bytes[..12]));
    }
    let first = index == 0;
    let question_kept = match (first, read.questions.as_slice()) {
        (true, [kept]) => {
            kept.name.eq_exact(&question.name)
                && kept.qtype == question.qtype
                && kept.qclass == question.qclass
        }
        (false, []) => true,
        _ => false,
    };
    if !question_kept {
        return Err(format!("{at} holds the questions {:?}", read.questions));
    }
    let expire = if first { choices.expire } else { None };
    let opt_kept = match (&choices.opt, &read.edns) {
        (None, None) => true,
        (Some(query), Some(edns)) => {
            let padded = edns.options().filter(|(code, _)| *code == PADDING).count();
            edns.payload_size == PAYLOAD
                && edns.version == 0
                && edns.dnssec_ok == query.dnssec_ok
                && edns.expire() == expire
                && padded <= usize::from(choices.padding.is_some())
                && edns.options().count() == usize::from(expire.is_some()) + padded
        }
        _ => false,
    };
    if !opt_kept || !read.authorities.is_empty() || !read.additionals.is_empty() {
        return Err(format!("{at} has the wrong OPT record or another section"));
    }
    let asked = first.then_some(question);
    let plain = general(choices, asked, held, None)?;
    if held.is_empty() || (held.len() > 1 && plain.len() + choices.trailer > choices.aim) {
        return Err(format!(
            "{at} holds {} records in {} octets unpadded and a room of {}, against an aim of {}",
            held.len(),
            plain.len(),
            choices.trailer,
            choices.aim
        ));
    }
    let expected = match (&choices.opt, choices.padding) {
        (Some(_), Some(padding)) => {
            let least = plain.len() + 4;
            let block = usize::from(padding.block());
            let ceiling = usize::from(padding.ceiling())
                .min(MAX_MESSAGE_LEN)
                .saturating_sub(choices.trailer);
            let target = least.div_ceil(block).saturating_mul(block).min(ceiling);
            match target >= least {
                true => general(choices, asked, held, Some(target - least))?,
                false => plain.clone(),
            }
        }
        _ => plain.clone(),
    };
    if expected != bytes {
        return Err(format!(
            "{at} is {} octets, and not what Message::write gives for its parts, {} unpadded",
            bytes.len(),
            plain.len()
        ));
    }
    Ok(plain.len())
}

/// The choices, the question and the records of an input, with the opaque record of its choices
/// in its place. `None` for an input shorter than its choices.
fn prepare(data: &[u8]) -> Option<(Choices, Question<'_>, Vec<Record<'_>>)> {
    let (control, rest) = data.split_first_chunk::<9>()?;
    let choices = Choices::read(control);
    let (question, mut records) = read_records(rest);
    if let Some((len, place)) = choices.filler {
        let data = vec![0u8; len];
        let rdata = UnknownRdata::new(RecordType::new(65280), &data)
            .map(|rdata| RData::Unknown(rdata).into_owned());
        if let Some(rdata) = rdata {
            let at = usize::from(place) % (records.len() + 1);
            let owner = question.name.clone();
            records.insert(at, Record::new(owner, Class::IN, Ttl::ZERO, rdata));
        }
    }
    Some((choices, question, records))
}

/// What `Pack` gives for the choices, the question and the records of an input.
fn pack(
    choices: &Choices,
    question: &Question<'_>,
    records: &[Record<'_>],
) -> Vec<Result<Vec<u8>, Oversized>> {
    Pack::new(
        choices.id,
        question.clone(),
        choices.recursion_desired,
        choices.opt.as_ref(),
        PAYLOAD,
        choices.trailer,
        records.iter(),
    )
    .with_aim(choices.aim)
    .with_expire(choices.expire)
    .with_padding(choices.padding)
    .collect()
}

/// The `transfer_pack` target: see the module documentation.
pub fn transfer_pack_for_fuzzing(data: &[u8]) -> Result<(), String> {
    let Some((choices, question, records)) = prepare(data) else {
        return Ok(());
    };
    let items = pack(&choices, &question, &records);

    let mut sent = 0;
    for (index, item) in items.iter().enumerate() {
        let bytes = match item {
            Ok(bytes) => bytes,
            Err(oversized) => {
                if index + 1 != items.len() {
                    return Err("a message follows Oversized".to_owned());
                }
                return check_oversized(&choices, &question, index, &records[sent..], oversized);
            }
        };
        let read = Message::parse(bytes).map_err(|error| format!("message {index}: {error}"))?;
        let count = read.answers.len();
        let held = records.get(sent..sent + count).ok_or(format!(
            "message {index} holds more records than were given"
        ))?;
        for (given, got) in held.iter().zip(&read.answers) {
            if in_full(given)? != in_full(got)? {
                return Err(format!("message {index} holds {got} for {given}"));
            }
        }
        let unpadded = check_message(&choices, &question, index, bytes, held)?;
        sent += count;
        // A message ends where the next record passes the aim, or would pass 65,535 in full, each
        // with the room, the message unpadded. A record alone past the aim ends its message too.
        let trailer = choices.trailer;
        let alone = count == 1 && unpadded + trailer > choices.aim;
        if let (Some(next), false) = (records.get(sent), alone) {
            let mut more = held.to_vec();
            more.push(next.clone());
            let passes_aim = general(&choices, (index == 0).then_some(&question), &more, None)
                .map_or(true, |longer| longer.len() + trailer > choices.aim);
            if !passes_aim && unpadded + next.wire_len() + trailer <= MAX_MESSAGE_LEN {
                return Err(format!("message {index} ended before {next}, which fits"));
            }
        }
    }
    if sent != records.len() {
        return Err(format!("{} records of {} went", sent, records.len()));
    }
    Ok(())
}

/// The checks of an `Oversized` in place of message `index`: it names the next record, whose
/// message alone with every name in full, with the OPT record of its message and with the room, is
/// its `len`, past 65,535.
fn check_oversized(
    choices: &Choices,
    question: &Question<'_>,
    index: usize,
    rest: &[Record<'_>],
    oversized: &Oversized,
) -> Result<(), String> {
    let next = rest.first().ok_or("Oversized names no record")?;
    let first = index == 0;
    let start = 12 + if first { question.wire_len() } else { 0 };
    // The OPT record of the first message: 11 octets, and the EDNS EXPIRE of the server, its
    // header of 4 octets and its value.
    let expire = choices
        .expire
        .and_then(Expire::to_value)
        .map_or(0, |value| 4 + value.len());
    let room = match (first, choices.opt.is_some()) {
        (_, false) => 0,
        (true, true) => 11 + expire,
        (false, true) => 11,
    };
    let len = start + next.wire_len() + room + choices.trailer;
    let named = oversized.owner.eq_exact(&next.name) && oversized.rtype == next.record_type();
    if !named || oversized.len != len || len <= MAX_MESSAGE_LEN {
        return Err(format!("{oversized} for {next}, alone {len} octets"));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Rp, Soa, TxtData};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
    }

    /// A zone of the common types, with owners in mixed case.
    fn zone() -> Vec<Record<'static>> {
        let apex = name("example.com.");
        vec![
            record(
                "example.com.",
                RData::Soa(Soa {
                    mname: name("ns.example.com."),
                    rname: name("admin.Example.com."),
                    serial: crate::Serial::new(7),
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 300,
                }),
            ),
            record("example.com.", RData::Ns(name("ns.example.com."))),
            record("ns.example.com.", RData::A(Ipv4Addr::new(192, 0, 2, 53))),
            record("Www.example.com.", RData::A(Ipv4Addr::new(192, 0, 2, 1))),
            record("www.example.com.", RData::Aaaa(Ipv6Addr::LOCALHOST)),
            record(
                "example.com.",
                RData::Mx {
                    preference: 10,
                    exchange: name("mail.example.com."),
                },
            ),
            record(
                "example.com.",
                RData::Txt(TxtData::new(b"\x05hello").unwrap()),
            ),
            record(
                "_sip._tcp.example.com.",
                RData::Srv {
                    priority: 0,
                    weight: 5,
                    port: 5060,
                    target: apex.clone(),
                },
            ),
            record(
                "example.com.",
                RData::Rp(Rp {
                    mailbox: apex,
                    text: Name::root(),
                }),
            ),
            record(
                "example.com.",
                RData::Unknown(
                    UnknownRdata::new(RecordType::new(65280), b"\x07example\x03com\x00").unwrap(),
                ),
            ),
        ]
    }

    /// An input of the target: the nine octets of choices, the question of `apex` and `records`.
    fn input(control: [u8; 9], records: &[Record<'_>]) -> Vec<u8> {
        let mut bytes = control.to_vec();
        Question {
            name: name("example.com."),
            qtype: RecordType::AXFR,
            qclass: Class::IN,
        }
        .write(&mut bytes);
        for record in records {
            record.write(&mut bytes).unwrap();
        }
        bytes
    }

    fn pack_seeds() -> Vec<(&'static str, Vec<u8>)> {
        let zone = zone();
        // The SOA alone and a record of zero octets after it, which brings the first message to
        // 490 octets: past the block of 468 and short of the ceiling of 512.
        let soa_alone = transfer_pack_lens(&input([2, 0, 15, 0, 0, 0, 0, 0, 0], &zone[..1]))[0];
        let [high, low] = u16::try_from(490 - soa_alone - 2 - 10)
            .unwrap()
            .to_be_bytes();
        vec![
            (
                "zone-of-common-types",
                input([3, 0x12, 0x34, 0, 0, 0, 0, 0, 0], &zone),
            ),
            (
                "small-aim-splits-sets",
                input([2, 0, 1, 0, 120, 0, 0, 0, 0], &zone),
            ),
            ("do-and-rd", input([7, 0xab, 0xcd, 0, 0, 0, 0, 0, 0], &zone)),
            (
                "alone-of-20000",
                input([0, 0, 2, 0, 0, 0x4e, 0x20, 1, 0], &zone),
            ),
            (
                "fills-65535",
                input([0, 0, 3, 0, 0, 0xff, 0xdc, 10, 0], &zone),
            ),
            (
                "past-65535",
                input([2, 0, 4, 0, 0, 0xff, 0xdd, 10, 0], &zone),
            ),
            (
                "rdlength-65536",
                input([0, 0, 5, 0, 0, 0xff, 0xff, 3, 0], &zone),
            ),
            (
                "first-message-alone",
                input([2, 0, 6, 0, 0, 0xff, 0xc1, 0, 0], &zone[..1]),
            ),
            (
                "expire-seconds",
                input([10, 0x0e, 0x10, 0, 0, 0, 0, 0x20, 0], &zone),
            ),
            (
                "first-message-alone-with-expire-asked",
                input([26, 0, 7, 0, 0, 0xff, 0xbd, 0, 0], &zone[..1]),
            ),
            (
                "trailer-235-splits-sets",
                input([0xc2, 0, 8, 0x01, 0x90, 0, 0, 0, 0], &zone),
            ),
            (
                "padded-message-limit",
                input([2, 0, 9, 0, 0, 0, 0, 0, 3], &zone),
            ),
            (
                "padded-small-aim",
                input([3, 0, 10, 0, 120, 0, 0, 0, 3], &zone),
            ),
            (
                "padded-block-128-small-aim",
                input([6, 0, 11, 0, 120, 0, 0, 0, 7], &zone),
            ),
            (
                "padded-4096-small-aim",
                input([3, 0, 18, 0, 120, 0, 0, 0, 2], &zone),
            ),
            (
                "padded-past-the-ceiling",
                input([2, 0, 12, 0, 0, 0x02, 0x58, 0, 1], &zone),
            ),
            (
                "padded-to-the-ceiling",
                input([2, 0, 13, 0, 0, high, low, 1, 1], &zone[..1]),
            ),
            (
                "padded-trailer-1000-ceiling-512",
                input([0xe2, 0, 14, 0, 0, 0, 0, 0, 1], &zone),
            ),
            (
                "padded-four-left-of-65535",
                input([2, 0, 16, 0, 0, 0xff, 0xcd, 10, 3], &zone),
            ),
            (
                "padded-three-left-of-65535",
                input([2, 0, 17, 0, 0, 0xff, 0xce, 10, 3], &zone),
            ),
        ]
    }

    /// The lengths of the messages of an input, each whole.
    fn transfer_pack_lens(bytes: &[u8]) -> Vec<usize> {
        let (choices, question, records) = prepare(bytes).unwrap();
        pack(&choices, &question, &records)
            .into_iter()
            .map(|item| item.unwrap().len())
            .collect()
    }

    /// The length of the padding option of each message of the seed `label`, or `None`, and the
    /// length of each message.
    fn padding_of_seed(label: &str) -> Vec<(Option<usize>, usize)> {
        let (_, bytes) = pack_seeds().into_iter().find(|(l, _)| *l == label).unwrap();
        let (choices, question, records) = prepare(&bytes).unwrap();
        pack(&choices, &question, &records)
            .into_iter()
            .map(|item| {
                let message = item.unwrap();
                let read = Message::parse(&message).unwrap().into_owned();
                let pad = read.edns.as_ref().and_then(|edns| {
                    edns.options()
                        .find(|(code, _)| *code == PADDING)
                        .map(|(_, value)| value.len())
                });
                (pad, message.len())
            })
            .collect()
    }

    /// The seeds of `transfer_pack`, which each pass through it:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
    #[test]
    fn seeds_for_the_transfer_pack_target() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/transfer_pack");
        let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
        if write {
            std::fs::create_dir_all(&dir).unwrap();
        }
        for (label, bytes) in pack_seeds() {
            assert_eq!(transfer_pack_for_fuzzing(&bytes), Ok(()), "{label}");
            let path = dir.join(label);
            if write {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert!(
                std::fs::read(&path).unwrap_or_default() == bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
            );
        }
    }

    /// Every seed and every regression of `transfer_pack` passes the target. The replay is here and
    /// not in `tests/regressions.rs`, because the driver is private to the crate outside fuzz
    /// builds.
    #[test]
    fn every_transfer_pack_input_passes() {
        let mut count = 0;
        for (path, bytes) in super::super::inputs("transfer_pack") {
            assert_eq!(
                transfer_pack_for_fuzzing(&bytes),
                Ok(()),
                "{}",
                path.display()
            );
            count += 1;
        }
        assert!(count >= pack_seeds().len(), "only {count} inputs");
    }

    /// The seeds reach each exit of the writer: many messages, a message alone, and `Oversized`
    /// in a later message and in the first one, with an EDNS EXPIRE of the server too. The control
    /// is the seed of the default aim, which goes in one message.
    #[test]
    fn the_seeds_reach_each_exit_of_the_writer() {
        let outcome = |label: &str| {
            let (_, bytes) = pack_seeds().into_iter().find(|(l, _)| *l == label).unwrap();
            let (choices, question, records) = prepare(&bytes).unwrap();
            let items = pack(&choices, &question, &records);
            (items.len(), items.last().unwrap().is_err())
        };
        assert_eq!(outcome("zone-of-common-types"), (1, false));
        assert!(outcome("small-aim-splits-sets").0 > 2);
        assert_eq!(outcome("alone-of-20000"), (3, false));
        assert_eq!(outcome("fills-65535"), (2, false));
        assert_eq!(outcome("past-65535"), (2, true));
        assert_eq!(outcome("rdlength-65536"), (2, true));
        assert_eq!(outcome("first-message-alone"), (1, true));
        assert_eq!(outcome("expire-seconds"), (1, false));
        assert_eq!(outcome("first-message-alone-with-expire-asked"), (1, true));
        // The room of 235 octets splits the zone into more messages than the same input with no
        // room, and some of them still hold two records or more.
        let (_, roomed) = pack_seeds()
            .into_iter()
            .find(|(label, _)| *label == "trailer-235-splits-sets")
            .unwrap();
        let mut bare = roomed.clone();
        bare[0] &= 0x1f;
        let counts = |bytes: &[u8]| -> Vec<usize> {
            let (choices, question, records) = prepare(bytes).unwrap();
            pack(&choices, &question, &records)
                .into_iter()
                .map(|item| Message::parse(&item.unwrap()).unwrap().answers.len())
                .collect()
        };
        let (with, without) = (counts(&roomed), counts(&bare));
        assert!(with.len() > without.len(), "{with:?} against {without:?}");
        assert!(with.iter().any(|records| *records >= 2), "{with:?}");

        // The padded seeds: each block, the ceiling, and the edges of 65,535.
        let padded = padding_of_seed("padded-message-limit");
        assert!(
            padded
                .iter()
                .all(|(pad, len)| pad.is_some() && len % 468 == 0),
            "{padded:?}"
        );
        for (label, block) in [
            ("padded-small-aim", 468),
            ("padded-block-128-small-aim", 128),
        ] {
            let padded = padding_of_seed(label);
            assert!(padded.len() > 2, "{label}: {padded:?}");
            assert!(
                padded
                    .iter()
                    .all(|(pad, len)| pad.is_some() && len % block == 0),
                "{label}: {padded:?}"
            );
        }
        // Under a ceiling of 4,096 each message pads to its next block, never to the ceiling.
        let under = padding_of_seed("padded-4096-small-aim");
        assert!(under.len() > 2, "{under:?}");
        assert!(
            under
                .iter()
                .all(|(pad, len)| pad.is_some() && len % 468 == 0 && *len < 4096),
            "{under:?}"
        );
        let past = padding_of_seed("padded-past-the-ceiling");
        assert!(
            past.iter().all(|(pad, len)| pad.is_none() && *len > 508),
            "{past:?}"
        );
        assert_eq!(padding_of_seed("padded-to-the-ceiling"), [(Some(18), 512)]);
        let trailer = padding_of_seed("padded-trailer-1000-ceiling-512");
        assert!(trailer.iter().all(|(pad, _)| pad.is_none()), "{trailer:?}");
        assert_eq!(
            padding_of_seed("padded-four-left-of-65535")[1],
            (Some(0), 65_535)
        );
        assert_eq!(
            padding_of_seed("padded-three-left-of-65535")[1],
            (None, 65_532)
        );
    }
}
