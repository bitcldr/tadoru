//! Fuzz the reader of the journal of a zone: any bytes in, a reading or a refusal out, and never a
//! panic.
//!
//! A journal is a file on a disk that can tear an append or flip a bit, and the start reads it
//! before it serves. So the reader holds the rule of `dns-proto` for bytes off a socket: no input
//! takes the server down.
//!
//! The first octet chooses how the rest is read, by its remainder of four. Zero, the rest is the
//! journal as it is. One, the target writes a valid header and seals the rest as the fields of one
//! frame, with its length, the check of the length and the checksum, and a base one below the
//! sequence the fields hold. Two, the target builds up to four valid transactions from the rest and
//! writes them, and the reading must give them back whole. Each record of them comes from a
//! template of one variant of `RData`, picked by the input, with octets of the input in it. It must
//! read as that variant and write back to its octets, or the target fails. A change holds notes
//! too: a comment of letters, blanks and two-octet letters that the input picks, an expiry time,
//! both, or neither. Three, the first 122
//! octets of the rest, padded with zeros, go behind the magic and get a checksum, so the fields of
//! a header are read behind a checksum that holds. Random octets almost never pass a `blake3`
//! checksum, so without the last three the readers of the fields would see the seeds alone.
//!
//! What this target holds the reader to:
//!
//! - It answers, with a header or the reason it has none, and that reason is the one a second
//!   reading of the layout gives: another magic, a file shorter than a header, or damage. A header
//!   that the second reading finds valid reads.
//! - What it read writes back to the same octets: the header, and each whole transaction, with the
//!   checksum that the reading gave.
//! - Each sequence number is one more than the one before, from the base of the header.
//! - A freeze, a thaw and a base that read hold no record and no note, and a freeze that reads
//!   records one serial: the writer refuses any other, so the reader reads it as damage of its
//!   fields.
//! - The section of notes after the adds reads where a second reading of it reads it (`form`): a
//!   count that is not 0, then each record, a comment as a length of four octets and its octets,
//!   and an expiry time. A comment is text, with no blank at either end and no line feed, and a
//!   time is 0 or within the range of a mark. So a frame with notes has one form, and a frame with
//!   none has no section.
//! - The order of the marks reads as `Outline::state` says, and as a second reading of the marks
//!   gives, the kind and the fields of a refusal included: a freeze stands until the thaw that
//!   follows it at once from its serial, and a thaw that is the first transaction is in order only
//!   past a header base of 0, where a prune dropped its freeze.
//! - The reading stops where it says, and for the reason a second reading of the frame gives:
//!   `Whole` reads every octet. A frame shorter than its length and its check, or whose length
//!   passes its check, says a size a transaction has, and asks for more octets than the file
//!   holds, is `Short`. A length that fails its check, a size no transaction has, and a checksum
//!   that fails are damage of those kinds, and the rest of the damage is in the fields or the
//!   sequence. A length past the largest frame of the writer is no damage: the reader
//!   takes any length.
//! - Where the fields or the sequence decide, the kind of damage is the one that a second reading
//!   of the form gives (`form`), and each frame that read reads there too: a field that does not
//!   read, then a sequence that does not follow, then a record that does not write again to the
//!   octets it was read from, a mark with a record, or a freeze that moves its serial. Each record
//!   is read from a slice that starts at it.
//! - `Frames`, the reader of one frame at a time, reads what the reading read, over a source of
//!   reads of any size, with interrupted reads, from any whole frame, with a ceiling or a failure
//!   of its source at any offset (`check_frames`). The other bits of the first octet and the last
//!   four octets of the input choose them, so an input keeps its meaning as a journal. The frames
//!   are the ones that end at or before the ceiling, each with its octets, and the stop is the
//!   one that a second reading of the layout gives. No octet past the ceiling is read. A source
//!   that fails stops the reading with its error, after the frames that end before the failure.
//! - The outline, the extent and the decoded reading give what the reading gives, or its refusal
//!   of the header (`check_outline`): for each frame its fields, its checksum, the count of its
//!   records of each flag, worked out here, and its length as its length field says. Those
//!   lengths add up, with the header, to where the reading stopped. No bound of a frame comes from
//!   the writer, whose bound a frame that reads can pass.
//!
//! The seeds come from `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::{self, Read};
use std::num::NonZeroU64;
use zone::ZoneId;

use dns_proto::{Name, RData, Record};
use zone::journal::{
    Added, Addition, Counts, Damage, End, Extent, Frames, Header, HeaderError, JournalId, Kind,
    Noted, OrderError, Outline, Reading, Removal, Removed, Stop, Summary, Transaction, decode,
    extent, outline, read,
};
use zone::{Expiry, Notes, RecordComment};

/// The magic of the format, written here a second time.
const MAGIC: &[u8; 8] = b"TADORUJ1";
/// The octets of a header: the magic, the zone id with its length padded to 40, the journal id,
/// the base and its checksum, the flag with its point and the journal replaced, and the checksum.
const HEADER: usize = 8 + 1 + 40 + 16 + 8 + 32 + 1 + 8 + 16 + 32;
/// The smallest transaction after its length and its check.
const SMALLEST: usize = 1 + 8 + 4 + 4 + 8 + 16 + 4 + 4 + 32;
/// The last moment that a mark holds, 9999-12-31T23:59:59Z, in seconds since 1970.
const LAST: u64 = 253_402_300_799;

/// A valid header with `base`, then the fields `body` sealed as one frame.
fn sealed(body: &[u8]) -> Vec<u8> {
    let sequence = body.get(1..9).map_or(1, |octets| {
        u64::from_be_bytes(octets.try_into().unwrap_or([0; 8]))
    });
    let header = Header {
        zone: ZoneId::new("fuzz").expect("an id this target writes"),
        id: JournalId::new([1; 16]),
        base: sequence.wrapping_sub(1),
        base_checksum: [0; 32],
        replacement: None,
    };
    let mut bytes = Vec::new();
    header.write(&mut bytes);
    let length = u32::try_from(body.len() + 32).unwrap_or(u32::MAX);
    let start = bytes.len();
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&blake3::hash(&length.to_be_bytes()).as_bytes()[..4]);
    bytes.extend_from_slice(body);
    let checksum = *blake3::hash(&bytes[start..]).as_bytes();
    bytes.extend_from_slice(&checksum);
    bytes
}

/// Whether the 162 octets of a header are one this format writes, read without `zone`: the
/// magic, the checksum, a zone id of 1 to 40 octets of lower case letters, digits and hyphens with
/// zeros after it, a journal id that is not the id of zeros, and a flag. A flag of zero has zeros
/// after it. A flag of one, a cut, names a journal that is neither the id of zeros nor the journal
/// itself. A flag of two, a remake, has a point of zero and does not name the journal itself. No
/// rule of the base, which the prune moves.
fn valid_header(header: &[u8]) -> bool {
    let (signed, checksum) = header.split_at(HEADER - 32);
    let length = usize::from(signed[8]);
    let (zone, padding) = signed[9..49].split_at(length.min(40));
    // The magic and the length (9), the zone id (40), the journal id (16), the base (8) and its
    // checksum (32) come before the flag, the point (8) and the journal replaced (16).
    let number = |range: core::ops::Range<usize>| {
        signed[range]
            .iter()
            .fold(0u64, |number, octet| number << 8 | u64::from(*octet))
    };
    let zeros = |range: core::ops::Range<usize>| signed[range].iter().all(|octet| *octet == 0);
    let point = number(106..114);
    let itself = signed[114..130] == signed[49..65] && !zeros(114..130);
    let replacement = match signed[105] {
        0 => zeros(106..130),
        1 => !zeros(114..130) && !itself,
        2 => point == 0 && !itself,
        _ => false,
    };
    &signed[..8] == MAGIC
        && checksum == blake3::hash(signed).as_bytes()
        && (1..=40).contains(&length)
        && padding.iter().all(|octet| *octet == 0)
        && !zeros(49..65)
        && zone
            .iter()
            .all(|octet| octet.is_ascii_lowercase() || octet.is_ascii_digit() || *octet == b'-')
        && replacement
}

/// The variant of `rdata`, by a match that names every variant, so a variant that `dns-proto` adds
/// fails to build this target until a template of it joins [`templates`].
fn variant(rdata: &RData<'_>) -> &'static str {
    match rdata {
        RData::A(_) => "A",
        RData::Aaaa(_) => "AAAA",
        RData::Ns(_) => "NS",
        RData::Cname(_) => "CNAME",
        RData::Ptr(_) => "PTR",
        RData::Soa(_) => "SOA",
        RData::Mx { .. } => "MX",
        RData::Txt(_) => "TXT",
        RData::MailName(_) => "a mail name",
        RData::Minfo { .. } => "MINFO",
        RData::Srv { .. } => "SRV",
        RData::Dnskey(_) => "DNSKEY",
        RData::Rrsig(_) => "RRSIG",
        RData::Ds(_) => "DS",
        RData::Nsec(_) => "NSEC",
        RData::Nsec3(_) => "NSEC3",
        RData::Nsec3Param(_) => "NSEC3PARAM",
        RData::Dname(_) => "DNAME",
        RData::Dhcid(_) => "DHCID",
        RData::Hinfo(_) => "HINFO",
        RData::Rp(_) => "RP",
        RData::Naptr(_) => "NAPTR",
        RData::Apl(_) => "APL",
        RData::Caa(_) => "CAA",
        RData::Tlsa(_) => "TLSA",
        RData::Sshfp(_) => "SSHFP",
        RData::Svcb(_) => "SVCB",
        RData::Https(_) => "HTTPS",
        RData::Uri(_) => "URI",
        RData::Zonemd(_) => "ZONEMD",
        RData::Unknown(_) => "an unknown type",
    }
}

/// `text` as a name in wire form.
fn wire_name(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    Name::from_text(text).expect("a name").write(&mut out);
    out
}

/// The templates of the records of mode 2: one of each variant of `RData`, one of each of the
/// five types of a mail name, and data of type 63 too short for the fields of a ZONEMD. Each is its
/// type, the variant it reads as, its data in wire form, and where it has one, an octet of the data
/// that any value keeps valid.
fn templates() -> Vec<(u16, &'static str, Vec<u8>, Option<usize>)> {
    let name = wire_name;
    let mail = name("Mail.home.arpa");
    let soa = [&name("Ns.home.arpa")[..], &mail, &[0; 20]].concat();
    let rrsig = [&[0, 1, 13, 2, 0, 0, 1, 44][..], &[0; 8], &[0, 1], &name("home.arpa"), &[9; 64]];
    let naptr = [&[0, 10, 0, 100][..], b"\x01S\x07SIP+D2U\x00", &name("_sip._udp.home.arpa")];
    let svcb = [&[0, 1][..], &name("Svc.home.arpa"), &[0, 1, 0, 3, 2, b'h', b'2', 0, 3, 0, 2, 1, 187]];
    vec![
        (1, "A", vec![192, 0, 2, 1], Some(3)),
        (28, "AAAA", [&[0x20, 1, 0x0d, 0xb8][..], &[0; 12]].concat(), Some(15)),
        (2, "NS", name("Ns.home.arpa"), None),
        (5, "CNAME", name("Alias.home.arpa"), None),
        (12, "PTR", name("Host.home.arpa"), None),
        (6, "SOA", soa, Some(31)),
        (15, "MX", [&[0, 10][..], &mail].concat(), Some(1)),
        (16, "TXT", b"\x05hello".to_vec(), Some(1)),
        (3, "a mail name", mail.clone(), None),
        (4, "a mail name", mail.clone(), None),
        (7, "a mail name", mail.clone(), None),
        (8, "a mail name", mail.clone(), None),
        (9, "a mail name", mail.clone(), None),
        (14, "MINFO", [&mail[..], &name("Errors.home.arpa")].concat(), None),
        (33, "SRV", [&[0, 0, 0, 5, 0x13, 0xc4][..], &name("Sip.home.arpa")].concat(), Some(5)),
        (48, "DNSKEY", [&[1, 0, 3, 13][..], &[7; 64]].concat(), Some(10)),
        (46, "RRSIG", rrsig.concat(), Some(40)),
        (43, "DS", [&[0x30, 0x39, 13, 2][..], &[3; 32]].concat(), Some(10)),
        (47, "NSEC", [&name("Next.home.arpa")[..], &[0, 1, 0x40]].concat(), None),
        (50, "NSEC3", [&[1, 0, 0, 0, 0, 20][..], &[4; 20], &[0, 1, 0x40]].concat(), Some(10)),
        (51, "NSEC3PARAM", vec![1, 0, 0, 0, 2, 0xab, 0xcd], Some(5)),
        (39, "DNAME", name("Other.arpa"), None),
        (49, "DHCID", [&[0, 2, 1][..], &[5; 32]].concat(), Some(10)),
        (13, "HINFO", b"\x03x86\x05linux".to_vec(), Some(1)),
        (17, "RP", [&mail[..], &name("Info.home.arpa")].concat(), None),
        (35, "NAPTR", naptr.concat(), Some(1)),
        (42, "APL", vec![0, 1, 24, 3, 192, 0, 2], None),
        (257, "CAA", [&[0, 5][..], b"issue", b"ca.example"].concat(), Some(8)),
        (52, "TLSA", [&[3, 1, 1][..], &[6; 32]].concat(), Some(10)),
        (44, "SSHFP", [&[4, 2][..], &[8; 32]].concat(), Some(10)),
        (64, "SVCB", svcb.concat(), Some(svcb.concat().len() - 1)),
        (65, "HTTPS", vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3'], Some(9)),
        (256, "URI", [&[0, 10, 0, 1][..], b"https://home.arpa/"].concat(), None),
        (63, "ZONEMD", [&[0x78, 0x48, 0xB7, 0x8C, 1, 1][..], &[9; 48]].concat(), Some(10)),
        (63, "an unknown type", vec![0, 0, 0, 1, 1], Some(4)),
        (65_280, "an unknown type", vec![1, 2, 3], Some(1)),
    ]
}

/// A record built from the octets that `next` gives: the template of [`templates`] that the first
/// picks, its free octet set where it has one, and an owner and a lifetime from the input. It must
/// read whole as the variant of its template and write back to its octets, or the target fails:
/// no template gives way to another.
fn record(next: &mut impl FnMut() -> u8) -> Record<'static> {
    let templates = templates();
    let (rtype, expected, mut data, free) = templates[usize::from(next()) % templates.len()].clone();
    if let Some(at) = free {
        data[at] = next();
    }
    let mut wire = wire_name(&format!("r{}.Home.arpa", next()));
    wire.extend_from_slice(&rtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1]);
    wire.extend_from_slice(&(u32::from(next()) << 8).to_be_bytes());
    wire.extend_from_slice(&u16::try_from(data.len()).expect("a length").to_be_bytes());
    wire.extend_from_slice(&data);
    let (parsed, length) = Record::parse(&wire, 0).expect("a record of each template reads");
    assert_eq!(length, wire.len(), "the record of type {rtype} reads whole");
    assert_eq!(variant(&parsed.rdata), expected, "the variant of type {rtype}");
    let mut written = Vec::new();
    parsed.write(&mut written).expect("a record that read writes");
    assert_eq!(written, wire, "the record of type {rtype} writes back to its octets");
    parsed.into_owned()
}

/// A note of a record built from the octets that `next` gives: a comment of up to 31 letters,
/// blanks and two-octet letters, cut to the form that the reader of a file keeps, and an expiry
/// time from 0, which is none, to the last that a mark holds.
fn note(next: &mut impl FnMut() -> u8) -> Noted {
    let record = record(next);
    let letters = ["a", " ", "\t", "\r", ";", "=", "é", "z"];
    let text: String = (0..next() % 32)
        .map(|_| letters[usize::from(next()) % letters.len()])
        .collect();
    let text = text.trim_matches([' ', '\t', '\r']);
    let comment = (!text.is_empty())
        .then(|| RecordComment::new(text).expect("a comment cut to form"));
    let expiry = match next() {
        0 => None,
        255 => Expiry::new(LAST),
        octet => Expiry::new(u64::from(octet) << 28),
    };
    Noted {
        record,
        notes: Notes::new(comment, expiry),
    }
}

/// Up to four valid transactions built from `rest`, after a base the first octets choose.
fn built(rest: &[u8]) -> (Header, Vec<Transaction>) {
    let mut octets = rest.iter().copied().chain(core::iter::repeat(0));
    let mut next = || octets.next().unwrap_or(0);
    let base = u64::from(next()) << 8 | u64::from(next());
    let header = Header {
        zone: ZoneId::new("fuzz").expect("an id this target writes"),
        // The id of zeros names no journal, so the reader refuses it as an own id.
        id: JournalId::new([next().max(1); 16]),
        base,
        base_checksum: [next(); 32],
        replacement: None,
    };
    let mut transactions = Vec::new();
    for sequence in base + 1..=base + u64::from(next() % 4) + 1 {
        let kind = [Kind::Change, Kind::Freeze, Kind::Thaw, Kind::Base][usize::from(next() % 4)];
        let removed: Vec<Removed> = (0..next() % 3)
            .map(|_| Removed {
                record: record(&mut next),
                how: [
                    Removal::Deleted,
                    Removal::TurnedOff,
                    Removal::DeletedWhileOff,
                ][usize::from(next() % 3)],
            })
            .collect();
        let added: Vec<Added> = (0..next() % 3)
            .map(|_| Added {
                record: record(&mut next),
                refreshed: NonZeroU64::new(u64::from(next()) * 1000),
                how: [Addition::New, Addition::TurnedOn, Addition::AddedOff]
                    [usize::from(next() % 3)],
            })
            .collect();
        let serial_before = u32::from(next());
        let serial_after = u32::from(next());
        let time = u64::from(next()) << 24;
        let command = [next(); 16];
        // The notes come last, so an input of the build before keeps its shape up to them.
        let noted: Vec<Noted> = (0..next() % 3).map(|_| note(&mut next)).collect();
        // A mark holds no record and no note, and a freeze records one serial.
        let (removed, added, noted) = if kind.is_mark() {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            (removed, added, noted)
        };
        transactions.push(Transaction {
            kind,
            sequence,
            serial_before: dns_proto::Serial::new(serial_before),
            serial_after: if kind == Kind::Freeze {
                dns_proto::Serial::new(serial_before)
            } else {
                dns_proto::Serial::new(serial_after)
            },
            time,
            command,
            removed,
            added,
            noted,
        });
    }
    (header, transactions)
}

/// What the order of the marks of `transactions` after the header base `base` says, read a second
/// time: the freeze that stands, as its sequence, serial and time, or the order that no writer makes,
/// with its fields. A first thaw is in order only past a base of 0, where a prune dropped its freeze.
fn order(transactions: &[Transaction], base: u64) -> Result<Option<(u64, u32, u64)>, OrderError> {
    let mut frozen: Option<&Transaction> = None;
    for (at, transaction) in transactions.iter().enumerate() {
        let sequence = transaction.sequence;
        match (transaction.kind, frozen) {
            (Kind::Freeze, None) => frozen = Some(transaction),
            (Kind::Freeze, Some(freeze)) => {
                return Err(OrderError::FrozenTwice {
                    sequence,
                    freeze: freeze.sequence,
                });
            }
            (Kind::Thaw, Some(freeze)) if freeze.serial_before == transaction.serial_before => {
                frozen = None;
            }
            (Kind::Thaw, Some(freeze)) => {
                return Err(OrderError::ThawSerial {
                    sequence,
                    thaw: transaction.serial_before,
                    freeze: freeze.serial_before,
                });
            }
            (Kind::Thaw, None) if at == 0 && base > 0 => {}
            (Kind::Thaw, None) => return Err(OrderError::ThawWithoutFreeze { sequence }),
            (kind, Some(freeze)) => {
                return Err(OrderError::WhileFrozen {
                    sequence,
                    kind,
                    freeze: freeze.sequence,
                });
            }
            (_, None) => {}
        }
    }
    Ok(frozen.map(|freeze| (freeze.sequence, freeze.serial_before.value(), freeze.time)))
}

/// The state of the marks of `data`, as its outline says it, held to [`order`] over its reading
/// `read`, and to the rule of the marks.
fn check_marks(data: &[u8], read: &Reading) {
    let transactions: Vec<Transaction> = read
        .transactions
        .iter()
        .map(|(transaction, _)| transaction.clone())
        .collect();
    for transaction in &transactions {
        if transaction.kind.is_mark() {
            assert!(
                transaction.removed.is_empty()
                    && transaction.added.is_empty()
                    && transaction.noted.is_empty(),
                "a mark that reads holds no record and no note"
            );
        }
        if transaction.kind == Kind::Freeze {
            assert_eq!(transaction.serial_before, transaction.serial_after);
        }
    }
    let outlined = outline(data).expect("an outline where the reading reads");
    let said = outlined.state().map(|freezing| {
        freezing
            .frozen()
            .map(|frozen| (frozen.sequence, frozen.serial.value(), frozen.since))
    });
    assert_eq!(
        said,
        order(&transactions, read.header.base),
        "the order of the marks"
    );
}

/// The octets of the fields of a frame, read a second time from `at`.
struct Octets<'a> {
    body: &'a [u8],
    at: usize,
}

impl Octets<'_> {
    /// The next `length` octets, at most eight, as a number.
    fn number(&mut self, length: usize) -> Option<u64> {
        let taken = self.body.get(self.at..self.at.checked_add(length)?)?;
        self.at += length;
        Some(
            taken
                .iter()
                .fold(0u64, |number, octet| number << 8 | u64::from(*octet)),
        )
    }

    /// The next `length` octets.
    fn take(&mut self, length: usize) -> Option<&[u8]> {
        let taken = self.body.get(self.at..self.at.checked_add(length)?)?;
        self.at += length;
        Some(taken)
    }

    /// One record, read from a slice that starts at it, and whether it writes again with no
    /// compression to the octets it was read from.
    fn record(&mut self) -> Option<bool> {
        let rest = self.body.get(self.at..)?;
        let (record, length) = Record::parse(rest, 0).ok()?;
        let mut written = Vec::new();
        let same = record.write(&mut written).is_ok() && written == rest[..length];
        self.at += length;
        Some(same)
    }
}

/// Whether `octets` are a comment as the reader of a file keeps it, read a second time: text, not
/// empty, with no space, tab or CR at either end, and no line feed.
fn comment_form(octets: &[u8]) -> bool {
    let blank = |octet: Option<&u8>| octet.is_none_or(|octet| b" \t\r".contains(octet));
    std::str::from_utf8(octets).is_ok()
        && !blank(octets.first())
        && !blank(octets.last())
        && !octets.contains(&b'\n')
}

/// The verdict on the fields `body` of a frame whose checksum holds, after the transaction of
/// `sequence`, read a second time: damage of the fields where a field does not read, then damage of
/// the sequence where it does not follow, then damage of the fields where a record does not write
/// again to the octets it was read from, a mark holds a record or a note, or a freeze moves its
/// serial. A section of notes after the adds has a count that is not 0, and each comment and each
/// time of it reads by [`comment_form`] and the range of a mark, or it is a field that does not
/// read.
fn form(body: &[u8], sequence: u64) -> Result<(), Damage> {
    let mut octets = Octets { body, at: 0 };
    // The kind, the sequence, the serials, then the time and the command, then the removed records
    // each with its flag, the added records each with its time and its flag, and the notes.
    let mut fields = || -> Option<(u64, u64, bool, u64, bool)> {
        let kind = octets.number(1).filter(|kind| *kind <= 3)?;
        let (this, before, after) = (octets.number(8)?, octets.number(4)?, octets.number(4)?);
        octets.number(8)?;
        octets.number(8)?;
        octets.number(8)?;
        let (mut records, mut alike) = (0, true);
        for timed in [false, true] {
            for _ in 0..octets.number(4)? {
                alike &= octets.record()?;
                if timed {
                    octets.number(8)?;
                }
                octets.number(1).filter(|how| *how <= 2)?;
                records += 1;
            }
        }
        let notes = match octets.at < body.len() {
            true => octets.number(4).filter(|count| *count > 0)?,
            false => 0,
        };
        for _ in 0..notes {
            alike &= octets.record()?;
            let length = usize::try_from(octets.number(4)?).ok()?;
            let comment = octets.take(length)?;
            (length == 0 || comment_form(comment)).then_some(())?;
            octets.number(8).filter(|time| *time <= LAST)?;
            records += 1;
        }
        (octets.at == body.len()).then_some((kind, this, before != after, records, alike))
    };
    let (kind, this, moved, records, alike) = fields().ok_or(Damage::Fields)?;
    if Some(this) != sequence.checked_add(1) {
        return Err(Damage::Sequence);
    }
    if !alike || (kind != 0 && records > 0) || (kind == 1 && moved) {
        return Err(Damage::Fields);
    }
    Ok(())
}

/// The fields of the frame at `at` of `data`, whose length and check the reading read.
fn body_at(data: &[u8], at: usize) -> &[u8] {
    let length = u32::from_be_bytes(data[at..at + 4].try_into().expect("four octets"));
    let end = at + 8 + usize::try_from(length).expect("a length");
    &data[at + 8..end - 32]
}

/// Each frame that `reading` read of `data` reads to the second reading of its form too.
fn check_forms(data: &[u8], reading: &Reading) {
    let (mut at, mut before) = (HEADER, reading.header.base);
    for (transaction, _) in &reading.transactions {
        let body = body_at(data, at);
        assert_eq!(form(body, before), Ok(()), "the frame at {at}");
        (at, before) = (at + 8 + body.len() + 32, transaction.sequence);
    }
}

/// Why the frame at `rest` stops a reading, by the layout alone: `None` for short, the damage of
/// the length, the size or the checksum, or `Some(None)` where the fields or the sequence decide.
fn stop(rest: &[u8]) -> Option<Option<Damage>> {
    let (length, check) = (rest.get(..4)?, rest.get(4..8)?);
    if check != &blake3::hash(length).as_bytes()[..4] {
        return Some(Some(Damage::Length));
    }
    let Some(total) = usize::try_from(u32::from_be_bytes(length.try_into().ok()?))
        .ok()
        .filter(|length| *length >= SMALLEST)
        .and_then(|length| length.checked_add(8))
    else {
        return Some(Some(Damage::Size));
    };
    let frame = rest.get(..total)?;
    let (signed, checksum) = frame.split_at(frame.len() - 32);
    if checksum != blake3::hash(signed).as_bytes() {
        return Some(Some(Damage::Checksum));
    }
    Some(None)
}

/// A source of `bytes` from `at` that gives reads of the two sizes of `sizes` in turn, an
/// interrupted read for every third call where `interrupt`, and an error for each call at or past
/// `fail`. It notes the furthest offset where a read was asked, once one was.
struct Chunks<'a> {
    bytes: &'a [u8],
    at: usize,
    sizes: [usize; 2],
    calls: usize,
    interrupt: bool,
    fail: Option<usize>,
    asked: Option<usize>,
}

impl Read for Chunks<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt && self.calls % 3 == 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.asked = Some(self.asked.map_or(self.at, |asked| asked.max(self.at)));
        if self.fail.is_some_and(|fail| self.at >= fail) {
            return Err(io::Error::other("injected"));
        }
        let end = self.fail.unwrap_or(usize::MAX).min(self.bytes.len());
        let length = buffer
            .len()
            .min(self.sizes[self.calls % 2])
            .min(end - self.at);
        buffer[..length].copy_from_slice(&self.bytes[self.at..self.at + length]);
        self.at += length;
        Ok(length)
    }
}

/// What a reading of frames from `start` of `data` must give, with `frames` the whole frames
/// after it that `reading` read, each its offset, its end and its sequence, and with a ceiling:
/// the frames that end at or before it, and the reason and the offset of the stop. Read from the
/// layout a second time, but for the kind of damage of a whole frame, which the reading gives.
fn frames_expected(
    data: &[u8],
    start: usize,
    frames: &[(usize, usize, u64)],
    end: &End,
    ceiling: Option<usize>,
) -> (Vec<(usize, u64)>, Stop, usize) {
    let taken = frames
        .iter()
        .take_while(|(_, end, _)| ceiling.is_none_or(|ceiling| *end <= ceiling))
        .count();
    let at = taken.checked_sub(1).map_or(start, |last| frames[last].1);
    let read = frames[..taken]
        .iter()
        .map(|(offset, _, sequence)| (*offset, *sequence))
        .collect();
    let room = ceiling.map_or(usize::MAX, |ceiling| ceiling.saturating_sub(at));
    let head = data.get(at..at + 8);
    let stop = match head {
        _ if room == 0 => Stop::Whole,
        _ if room < 8 => Stop::Ceiling,
        // A whole frame that passes the ceiling.
        _ if taken < frames.len() => Stop::Ceiling,
        _ if at == data.len() => Stop::Whole,
        None => Stop::Short,
        Some(head) => {
            let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
            let total = usize::try_from(length)
                .unwrap_or(usize::MAX)
                .saturating_add(8);
            match end {
                _ if head[4..] != blake3::hash(&head[..4]).as_bytes()[..4] => {
                    Stop::Damaged(Damage::Length)
                }
                _ if total < SMALLEST + 8 => Stop::Damaged(Damage::Size),
                _ if room < total => Stop::Ceiling,
                _ if data.len() - at < total => Stop::Short,
                End::Damaged { why, .. } => Stop::Damaged(*why),
                end => panic!("a whole frame at {at}, and the reading ended as {end:?}"),
            }
        }
    };
    (read, stop, at)
}

/// The octets of the whole frame at `at` of `data`, its length and check included, as its length
/// field says. The bounds of a frame come from the journal and never from the writer, whose bound a
/// frame that reads can pass.
fn frame_at(data: &[u8], at: usize) -> usize {
    let field: [u8; 4] = data[at..at + 4].try_into().expect("the length of a frame that read");
    8 + u32::from_be_bytes(field) as usize
}

/// Read the journal `data` with [`Frames`] from the frame that `choice` picks, over a source of
/// reads of the sizes it picks, and hold it to [`frames_expected`]: the same frames, each with its
/// octets as `data` holds them, and the same stop. With a ceiling, no octet past it is read. A
/// source that fails gives the reading without the failure where that reading asked for no octet
/// at or past it, and otherwise the frames that end before it, then its error, then nothing.
fn check_frames(data: &[u8], reading: &Reading, choice: &[u8]) {
    let mut frames = Vec::new();
    let mut offset = HEADER;
    for (transaction, _) in &reading.transactions {
        let length = frame_at(data, offset);
        frames.push((offset, offset + length, transaction.sequence));
        offset += length;
    }
    let octet = |at: usize| usize::from(choice.get(at).copied().unwrap_or(0));
    let mode = octet(0);
    let first = (mode >> 2) % (frames.len() + 1);
    let (start, sequence) = match first.checked_sub(1).map(|before| frames[before]) {
        Some((_, end, sequence)) => (end, sequence),
        None => (HEADER, reading.header.base),
    };
    let position = |high: usize, low: usize| (octet(high) << 8 | octet(low)) % (data.len() + 9);
    let ceiling = (mode & 0x40 != 0).then(|| position(1, 2).max(start));
    let fail = (mode & 0x80 != 0).then(|| position(3, 4));
    let source = |fail: Option<usize>| Chunks {
        bytes: data,
        at: start,
        sizes: [((mode >> 2) & 7) + 1, (mode >> 5) * 97 + 1],
        calls: 0,
        interrupt: mode & 0x20 != 0,
        fail,
        asked: None,
    };
    let run = |chunks: &mut Chunks<'_>| {
        let mut reader = Frames::new(chunks, start as u64, sequence);
        if let Some(ceiling) = ceiling {
            reader = reader.with_ceiling(ceiling as u64);
        }
        let mut read = Vec::new();
        let failed = loop {
            match reader.next_frame() {
                Ok(Some(frame)) => {
                    let at = usize::try_from(frame.offset).unwrap_or(usize::MAX);
                    assert_eq!(Some(frame.octets), data.get(at..at + frame.octets.len()));
                    read.push((at, frame.sequence));
                }
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        if failed {
            assert!(matches!(reader.next_frame(), Ok(None)), "a spent reading");
        }
        (read, reader.stopped(), reader.offset() as usize, failed)
    };
    let (read, stop, at) = frames_expected(data, start, &frames[first..], &reading.end, ceiling);
    let mut whole = source(None);
    let ran = run(&mut whole);
    assert_eq!(ran, (read.clone(), Some(stop), at, false), "{ceiling:?}");
    if let Some(ceiling) = ceiling {
        assert!(whole.at <= ceiling, "an octet past the ceiling");
    }
    let Some(fail) = fail else { return };
    let ran = run(&mut source(Some(fail)));
    // The reading without the failure asked for a read at or past it, or was given an octet there.
    let reached = whole.asked.is_some_and(|asked| asked >= fail) || whole.at > fail.max(start);
    if !reached {
        assert_eq!(
            ran,
            (read, Some(stop), at, false),
            "a failure never reached"
        );
        return;
    }
    let before: Vec<(usize, u64)> = frames[first..]
        .iter()
        .filter(|(_, end, _)| *end <= fail)
        .map(|(offset, _, sequence)| (*offset, *sequence))
        .take(read.len())
        .collect();
    assert_eq!(
        (ran.0, ran.1, ran.3),
        (before, None, true),
        "a source that fails at {fail}"
    );
}

/// The outline, the extent and the decoded reading of `data` against its reading `read`: the same
/// refusal of the header, or a summary of each whole frame that gives the fields and the checksum
/// of its transaction, the count of its records of each flag, worked out here, and its length from
/// its length field. The lengths add up, with the header, to where the reading stopped.
fn check_outline(data: &[u8], read: Result<&Reading, HeaderError>) {
    let read = match read {
        Ok(read) => read,
        Err(error) => {
            let refused = [outline(data).err(), extent(data).err(), decode(data).err()];
            assert_eq!(refused, [Some(error); 3], "each reader refuses the header");
            return;
        }
    };
    let (mut at, mut frames) = (HEADER, Vec::new());
    for (transaction, checksum) in &read.transactions {
        let removed = |how| transaction.removed.iter().filter(|r| r.how == how).count() as u32;
        let added = |how| transaction.added.iter().filter(|a| a.how == how).count() as u32;
        let length = frame_at(data, at);
        at += length;
        frames.push(Summary {
            kind: transaction.kind,
            sequence: transaction.sequence,
            serial_before: transaction.serial_before,
            serial_after: transaction.serial_after,
            time: transaction.time,
            command: transaction.command,
            checksum: *checksum,
            length: length as u64,
            counts: Counts {
                deleted: removed(Removal::Deleted),
                turned_off: removed(Removal::TurnedOff),
                deleted_while_off: removed(Removal::DeletedWhileOff),
                new: added(Addition::New),
                turned_on: added(Addition::TurnedOn),
                added_off: added(Addition::AddedOff),
            },
        });
    }
    let expected = Outline {
        header: read.header.clone(),
        frames,
        end: read.end.clone(),
    };
    let outlined = outline(data).expect("an outline where the reading reads");
    assert_eq!(outlined, expected, "the outline gives what the reading gives");
    let stop = match read.end {
        End::Whole => data.len(),
        End::Short { offset } | End::Damaged { offset, .. } => offset,
    };
    assert_eq!(at, stop, "the frames end where the reading stops");
    let decoded = decode(data).expect("a decoded reading where the reading reads");
    assert_eq!(decoded.outline(), &expected, "decode gives the outline");
    let records = read.transactions.iter().map(|(t, _)| t);
    assert!(decoded.frames().map(|(_, t)| t).eq(records), "decode gives the records");
    let sequence = read
        .transactions
        .last()
        .map_or(read.header.base, |(transaction, _)| transaction.sequence);
    let (header, end) = (read.header.clone(), read.end.clone());
    assert_eq!(extent(data).ok(), Some(Extent { header, sequence, end }), "the extent");
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    // The mode and the last four octets of the input choose how the frame reader reads, past the
    // meaning that they have as octets of the journal.
    let choice: Vec<u8> = core::iter::once(*mode)
        .chain(rest.iter().rev().take(4).copied())
        .collect();
    let owned;
    let data = match mode % 4 {
        0 => rest,
        1 => {
            owned = sealed(rest);
            &owned[..]
        }
        3 => {
            let mut header = MAGIC.to_vec();
            header.extend(rest.iter().take(HEADER - 32 - 8));
            header.resize(HEADER - 32, 0);
            let checksum = *blake3::hash(&header).as_bytes();
            header.extend_from_slice(&checksum);
            header.extend(rest.iter().skip(HEADER - 32 - 8));
            owned = header;
            &owned[..]
        }
        _ => {
            let (header, transactions) = built(rest);
            let mut bytes = Vec::new();
            header.write(&mut bytes);
            let mut sums = Vec::new();
            for transaction in &transactions {
                sums.push(
                    transaction
                        .write(&mut bytes)
                        .expect("a transaction this target builds"),
                );
            }
            let read = read(&bytes).expect("a header this target writes");
            check_outline(&bytes, Ok(&read));
            assert_eq!(read.end, End::Whole, "valid transactions read whole");
            assert_eq!(read.header, header);
            check_marks(&bytes, &read);
            check_forms(&bytes, &read);
            check_frames(&bytes, &read, &choice);
            let mut again = Vec::new();
            read.header.write(&mut again);
            assert_eq!(
                read.transactions.len(),
                sums.len(),
                "as many transactions as written"
            );
            let mut back = Vec::new();
            for ((transaction, checksum), sum) in read.transactions.into_iter().zip(&sums) {
                assert_eq!(&checksum, sum, "the checksum that the writer gave");
                transaction
                    .write(&mut again)
                    .expect("a transaction that read writes");
                back.push(transaction);
            }
            assert_eq!(back, transactions, "valid transactions read back as built");
            assert_eq!(
                again, bytes,
                "and to the same octets, each name in its case"
            );
            return;
        }
    };
    let valid = data.get(..HEADER).is_some_and(valid_header);
    let reading = read(data);
    check_outline(data, reading.as_ref().map_err(|error| *error));
    let read = match reading {
        Ok(read) => read,
        Err(error) => {
            assert!(!valid, "a valid header was refused: {error:?}");
            let expected = match data.get(..8) {
                Some(magic) if magic != MAGIC => HeaderError::Magic,
                _ if data.len() < HEADER => HeaderError::Short,
                _ => HeaderError::Damaged,
            };
            assert_eq!(error, expected, "the reason a header does not read");
            return;
        }
    };
    assert!(valid, "a header that is not valid was read");
    check_marks(data, &read);
    let mut again = Vec::new();
    read.header.write(&mut again);
    assert_eq!(again.len(), HEADER);
    let mut sequence = read.header.base;
    for (transaction, checksum) in &read.transactions {
        assert_eq!(Some(transaction.sequence), sequence.checked_add(1));
        sequence = transaction.sequence;
        let written = transaction
            .write(&mut again)
            .expect("a transaction that read writes");
        assert_eq!(&written, checksum, "the checksum of the reading");
    }
    assert_eq!(
        &data[..again.len()],
        &again[..],
        "the reading writes back to the same octets"
    );
    check_forms(data, &read);
    check_frames(data, &read, &choice);
    let offset = again.len();
    match (read.end, stop(&data[offset..])) {
        (End::Whole, _) => assert_eq!(offset, data.len(), "a whole journal ends at its last frame"),
        (End::Short { offset: at }, None) => {
            assert_eq!(at, offset);
            assert!(offset < data.len(), "a short reading where the file ends");
        }
        (End::Damaged { offset: at, why }, Some(Some(expected))) => {
            assert_eq!((at, why), (offset, expected));
        }
        (End::Damaged { offset: at, why }, Some(None)) => {
            assert_eq!(at, offset);
            let before = read
                .transactions
                .last()
                .map_or(read.header.base, |(transaction, _)| transaction.sequence);
            assert_eq!(Err(why), form(body_at(data, at), before), "the kind of damage");
        }
        (end, expected) => {
            panic!("the reading stopped as {end:?}, and the layout says {expected:?}")
        }
    }
});
