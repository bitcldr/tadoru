//! Random apexes and SOA records through `Notify::new` and back through `Received::read`.
//!
//! A seeded generator builds apexes of one to four labels, and SOA records whose owner is the apex
//! in upper case, and whose MNAME and RNAME lie below the apex or elsewhere. Half of those names
//! are labels of 31 to 63 octets up to 255, so that a request passes 512 octets about one time in
//! six. The room is 0 or 0 to 64 octets. The property: the request reads back with its ID and its
//! apex in its case. It holds the SOA, and gives its serial, exactly where the request with the SOA
//! fits in 512 octets less the room, by the general writer. Else it holds the question alone. The
//! request with QR set passes `check_reply` as NOERROR. A writer broken on purpose, which drops the
//! answer section, must fail the property on the hint, so the property can fail.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use dns_proto::Serial;
use dns_proto::notify::{NOTIFY_LIMIT, Notify, Received};
use dns_proto::{
    Class, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Soa, Ttl,
};

/// xorshift64, from fixed seeds, so that a failure repeats.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

const ALPHABET: &[u8] = b"abcxyzABCXYZ0129-_";

/// A label of 1 to `longest` octets, and of at least half of them where `longest` is 63.
fn label(random: &mut Random, longest: usize) -> String {
    let shortest = if longest == 63 { 31 } else { 1 };
    let len = shortest + random.below(longest + 1 - shortest);
    (0..len)
        .map(|_| char::from(ALPHABET[random.below(ALPHABET.len())]))
        .collect()
}

/// `labels` before `suffix`, as long as the name stays inside 255 octets.
fn name(random: &mut Random, labels: usize, longest: usize, suffix: &str) -> Name<'static> {
    let mut text = String::new();
    let mut octets = Name::from_text(suffix).unwrap().wire_len();
    for _ in 0..labels {
        let next = label(random, longest);
        if octets + next.len() + 1 > 255 {
            break;
        }
        octets += next.len() + 1;
        text.push_str(&next);
        text.push('.');
    }
    if text.is_empty() || suffix != "." {
        text.push_str(suffix);
    }
    Name::from_text(&text).unwrap()
}

/// A case: the apex, its SOA, and the room.
fn case(random: &mut Random) -> (Name<'static>, Record<'static>, usize) {
    let depth = 1 + random.below(4);
    let apex = name(random, depth, 20, ".");
    let apex_text = apex.to_string();
    let target = |random: &mut Random| {
        let (depth, longest, suffix) = match random.below(4) {
            0 => (random.below(3), 10, apex_text.as_str()),
            1 => (1 + random.below(3), 10, "example.net."),
            _ => (5, 63, apex_text.as_str()),
        };
        name(random, depth, longest, suffix)
    };
    let soa = RData::Soa(Soa {
        mname: target(random),
        rname: target(random),
        serial: Serial::new(random.below(1 << 32) as u32),
        refresh: random.below(1 << 20) as u32,
        retry: 900,
        expire: 604_800,
        minimum: 300,
    });
    let owner = Name::from_text(&apex_text.to_uppercase()).unwrap();
    let record = Record::new(owner, Class::IN, Ttl::new(3600).unwrap(), soa);
    let room = if random.below(2) == 0 {
        0
    } else {
        random.below(65)
    };
    (apex, record, room)
}

/// The length of the request with `soa`, by the general writer.
fn with_soa(id: u16, apex: &Name<'_>, soa: &Record<'_>) -> usize {
    let question = Question {
        name: apex.clone(),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut message = Message::query(id, Opcode::NOTIFY, question);
    message.flags = message.flags.with_authoritative(true);
    message.answers.push(soa.clone());
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out.len()
}

/// The property, on the octets of a request.
fn holds(
    wire: &[u8],
    notify: &Notify,
    apex: &Name<'_>,
    soa: &Record<'_>,
    room: usize,
) -> Result<(), String> {
    let read = Received::read(wire).map_err(|error| format!("does not read: {error}"))?;
    if read.id() != notify.id() || !read.apex().eq_exact(apex) {
        return Err(format!("{read:?} for {apex}"));
    }
    let RData::Soa(data) = &soa.rdata else {
        return Err("no SOA".to_owned());
    };
    let full = with_soa(notify.id(), apex, soa);
    let (serial, len) = if full <= NOTIFY_LIMIT - room {
        (Some(data.serial), full)
    } else {
        (None, 12 + apex.wire_len() + 4)
    };
    if read.serial() != serial || wire.len() != len {
        return Err(format!(
            "the hint {:?} in {} octets, and {serial:?} in {len} was due",
            read.serial(),
            wire.len()
        ));
    }
    let mut reply = wire.to_vec();
    reply[2] |= 0x80;
    match notify.check_reply(&reply) {
        Ok(Rcode::NOERROR) => Ok(()),
        other => Err(format!("the request with QR set gives {other:?}")),
    }
}

/// `wire` with its answer section dropped: the header with ANCOUNT 0 and the question.
fn without_answer(wire: &[u8], apex: &Name<'_>) -> Vec<u8> {
    let mut bytes = wire[..12 + apex.wire_len() + 4].to_vec();
    bytes[6..8].copy_from_slice(&[0, 0]);
    bytes
}

#[test]
fn a_request_of_notify_reads_back_with_its_hint_where_it_fits() {
    let mut random = Random(0x4E4F_5449_4659_0001);
    let (mut fits, mut over) = (0, 0);
    for round in 0..3000 {
        let (apex, soa, room) = case(&mut random);
        let id = random.below(1 << 16) as u16;
        let notify = Notify::new(id, &apex, Some(&soa), room);
        if let Err(failure) = holds(notify.wire(), &notify, &apex, &soa, room) {
            panic!("round {round}, {apex} {soa} room {room}: {failure}");
        }
        if with_soa(id, &apex, &soa) <= NOTIFY_LIMIT - room {
            fits += 1;
        } else {
            over += 1;
        }
    }
    assert!(fits > 300 && over > 300, "{fits} fit and {over} do not");
}

/// The control: a writer that drops the answer section fails the property on the hint, in every
/// case where the SOA fits.
#[test]
fn a_writer_that_drops_the_answer_section_fails_on_the_hint() {
    let mut random = Random(0x4E4F_5449_4659_0001);
    let (mut fits, mut failed) = (0, 0);
    for _ in 0..3000 {
        let (apex, soa, room) = case(&mut random);
        let id = random.below(1 << 16) as u16;
        let notify = Notify::new(id, &apex, Some(&soa), room);
        let broken = without_answer(notify.wire(), &apex);
        if with_soa(id, &apex, &soa) <= NOTIFY_LIMIT - room {
            fits += 1;
            if let Err(failure) = holds(&broken, &notify, &apex, &soa, room) {
                assert!(failure.starts_with("the hint"), "{failure}");
                failed += 1;
            }
        }
    }
    assert!(fits > 300);
    assert_eq!(failed, fits);
}
