//! Fuzz the master file reader: any text in, a zone or a refusal out, and never a panic.
//!
//! A master file is text somebody wrote by hand, and a typing mistake in it must not take the
//! server down. That is the rule `dns-proto` follows for bytes off a socket, and the reason
//! here is the same: the input is not under this code's control.
//!
//! What this target holds the reader to:
//!
//! - It answers. Text is a zone or a refusal, and a refusal on a line names that line and a file
//!   that the input gave.
//! - The text is up to four files. Each of the first three NUL bytes ends one, and the last file
//!   holds the rest of the text, any NUL in it included. The first file is `records.zone`, and the
//!   rest are the files of [`INCLUDED`], which an `$INCLUDE` line of the text can name. A text with
//!   no NUL is one file, as every input was before the reader took includes
//!   (`09-authoritative-zones/04-zone-files.md`). A refusal and a warning about a file that no
//!   include reads each name a file that the input gave.
//! - A zone that read holds no more records than the limit, and holds a SOA at its apex.
//! - The records of a transfer of a zone that read keep the rules of
//!   `tests/support/transfer_rules.rs`: the SOA at both ends and nowhere else, each record of
//!   [`Zone::holds`] once, and the transferable part of the digest (`12-zone-replication/02-axfr.md`).
//! - Every record the zone holds comes back from its owner and its type, record by record. The
//!   expectation comes from [`Zone::holds`], which is the records themselves, rather than from a
//!   second lookup. Review found the earlier oracle read out of `look_up`: a reader that answered
//!   `Missing` for every name agreed with it. Review then found the oracle comparing the type and
//!   the count alone, which a lookup that answered one name's records for another passed.
//! - Every name between an owner and the apex is a name, empty or not. An ANAME owner counts as an
//!   owner here, because the names above it exist too.
//! - A name no line wrote is `Missing` rather than `NoData`, and so is a name from another zone.
//! - The zone covers its own apex, which is what makes `Zones::covering` able to find it.
//! - A name at or below a cut answers the referral, for every type it is asked for here. The
//!   names below a cut belong to the zone below (`09-authoritative-zones/01-zone-lookup.md`).
//! - The text of `records.zone` read as a `stub.zone` gives a learned stub or a refusal, never a
//!   panic. A learned stub holds the rules of a stub, its timers within their bounds, a text that
//!   reads back equal, and a state that follows its age (`07-zone-types.md`).
//! - The text of `records.zone` read as a static stub gives the servers or a refusal, never a
//!   panic. Servers that read are one to eight, each with eight addresses at most, none twice, and
//!   one at least reachable: outside the zone, or with an address. A refusal of a line names a
//!   line (`09-authoritative-zones/07-zone-types.md`).
//! - The export of the zone reads back into the same records, each name in its case, the same
//!   ANAME sets, the same records turned off and the same comments, where it fits the text one
//!   zone reads (`09-authoritative-zones/04-zone-files.md`).
//! - The comment of a record (ADR-334 point 1). In a zone of one file, each record, served or
//!   turned off, has the comment that the oracle of `tests/support/comment_rules.rs` reads from the
//!   last line of its entry, the SOA as the comment of the SOA, and no record has another. The
//!   text with every comment taken out reads as the same zone, with no comment.
//! - The mark `;expires=` (ADR-334 points 1 and 2). The first byte also says whether the zone has
//!   `record_expiry`: its quotient by 3 is odd. With the key, in a zone of one file, each record,
//!   served or turned off, has the expiry time of the mark that the same oracle reads, with the
//!   time that this target reads from its word, and no record has another, the SOA none. The text
//!   reads as the same records without the key, where no record has an expiry time. A refusal of
//!   an `;expires=` mark comes only with the key, and names a line that holds `;expires=`. Any other
//!   refusal with the key is the refusal of the same text without it. A zone that reads serves an
//!   NS of the apex with no expiry time, and a text refused for that rule reads without the key
//!   (ADR-334 point 5).
//! - No record is served and turned off at once, by its owner without case, its type and its data
//!   (ADR-069).
//! - A `;refreshed=` mark changes no record (ADR-156). In a zone of one file, an entry has a mark
//!   exactly where its comment opens with `;refreshed=`, the mark holds the time that an oracle of
//!   this target reads from its text, and the records carry each time at the place of its entry.
//!   The text with each mark made a plain comment of the same length reads as the same zone, with
//!   no time. A refusal of a mark names a line that holds `;refreshed=`.
//! - A zone that a set of one takes, the set takes stopped too, and the zone in it is stopped. A set
//!   reads a stopped zone by its name alone, so a stop never adds a refusal
//!   (`09-authoritative-zones/05-dynamic-updates.md`).
//! - `Zones::unchecked` and then `UncheckedZones::check` give a set of one what `Zones::new` gives:
//!   the same set, or the same refusal (`09-authoritative-zones/01-zone-lookup.md`).
//! - A backslash at the very end of a file that escapes nothing (ADR-173). The reader never refuses
//!   with `Problem::DanglingEscape`. `Zone::check_new_text` of each file of the input refuses with
//!   it alone, where the file ends in an odd run of backslashes, at its last line. In a zone that
//!   read, each file that an `$INCLUDE` reached warns with `ZoneWarning::DanglingEscape` exactly
//!   where that check refuses it, at the same line. Where the byte before that backslash is part of
//!   its word, the input without the backslash reads as the same zone, with no such warning for the
//!   file. The export of a zone never ends so.
//! - A backslash right before a CRLF line end, which escapes the CR (ADR-174). The scan of the
//!   zone crate (`crlf_escapes_for_fuzzing`) names each, and the independent oracle of
//!   `tests/support/escape_rules.rs`, which reads quotes, comments and escapes of its own, names the
//!   same places (review REC-002). `Zone::check_new_text` of each file refuses what the oracle
//!   gives: the first line that ends in a backslash right before its line end, a CRLF or an LF,
//!   with `EscapedLineEnd`, and else the end, with `DanglingEscape` (review REC-001). In a
//!   zone that read, each file that an `$INCLUDE` reached warns with `ZoneWarning::EscapedCrlf` at
//!   the first line and with the count of the scan, exactly (review ECP-004), and a file that no
//!   line reads warns of none. The input with `\013` in place of each such backslash reads as the
//!   same zone, with no such warning for the file. Where the reader refuses with `EscapedLineEnd`,
//!   the line that it names ends in an odd run of backslashes right before its LF, so it never
//!   refuses the case, nor an escaped backslash (review REC-003).
//!   The export never holds it.
//!
//! `docs/04-blocking-and-first-deploy/10-local-zone-lite.md` has the format and the limits.

#![no_main]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dns_proto::{Name, RData, Record, RecordType, Rewrite};
use libfuzzer_sys::fuzz_target;
use zone::{
    Expiry, Files, Found, MAX_RECORDS, MAX_TEXT_BYTES, Problem, Served, Zone, ZoneError, ZoneId,
    ZoneWarning, Zones, crlf_escapes_for_fuzzing, entries_for_fuzzing, marks_for_fuzzing,
};

/// The oracle of a backslash right before a CRLF line end, shared with `zone_rewrite`.
#[path = "../../tests/support/escape_rules.rs"]
mod escape_rules;

/// The rules of a static stub, shared with the replay of the regressions.
#[path = "../../tests/support/stub_rules.rs"]
mod stub_rules;

/// The rule of a second mark, shared with the replay of the regressions.
#[path = "../../tests/support/mark_rules.rs"]
mod mark_rules;

/// The oracle of the comment of a record.
#[path = "../../tests/support/comment_rules.rs"]
mod comment_rules;

/// The rules of the records of a transfer, shared with the replay of the regressions.
#[path = "../../tests/support/transfer_rules.rs"]
mod transfer_rules;

/// How many names above an owner get looked up, across the whole file.
///
/// Every owner is checked record by record, because that cost is the size of the file. The walk up
/// to the apex is not: an owner of 127 labels asks 127 questions, and ten thousand of those make
/// one input take a second. This budget bounds the walk instead of the owners, which review found
/// capped at 64 randomized map entries, where an eleventh record at the wrong owner could go
/// unchecked in one run and fail in the next.
const CLIMBS: usize = 4_096;

/// The types a question asks for. `ANY` is asked on its own, because it answers differently.
const ASKED: [RecordType; 8] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::DNAME,
    RecordType::NS,
    RecordType::PTR,
    RecordType::SOA,
    RecordType::TXT,
];

/// A name one label below `name` that no line wrote, or `None` where even a label of one byte
/// makes it too long. The long label first, then the shortest, so an owner near 255 bytes still
/// has a name below it to ask.
fn below(name: &Name<'_>) -> Option<Name<'static>> {
    ["no-line-wrote-this", "x"]
        .into_iter()
        .find_map(|label| match name.is_root() {
            true => Name::from_text(&format!("{label}.")),
            false => Name::from_text(&format!("{label}.{name}")),
        })
}

/// The names of the files after the first, in the order of the parts of the input. Short and fixed,
/// so a seed and a mutation can name them in an `$INCLUDE` line.
const INCLUDED: [&str; 3] = ["a.zone", "b.zone", "c.zone"];

/// The files of a zone from the text of one input, and their names: the parts between the first
/// three NUL bytes, the first as `records.zone` and the rest under the names of [`INCLUDED`].
/// `tests/regressions.rs` splits an input the same way.
fn files_of(text: &str) -> (Files<'_>, Vec<&'static str>) {
    let mut parts = text.splitn(1 + INCLUDED.len(), '\0');
    let mut files = Files::one(parts.next().unwrap_or_default());
    let mut given = vec![Files::START];
    for (name, part) in INCLUDED.iter().zip(parts) {
        files.insert(name, part);
        given.push(name);
    }
    (files, given)
}

/// What a zone holds, as text that keeps the case of every name: each record with its bytes, and
/// each ANAME set, sorted.
fn content(zone: &Zone) -> (Vec<String>, Vec<String>) {
    let mut records: Vec<String> = zone
        .holds()
        .map(|record| {
            let mut wire = Vec::new();
            record.rdata.write(&mut wire);
            format!(
                "{} {} {} {wire:02X?}",
                record.name,
                record.ttl.seconds(),
                record.record_type()
            )
        })
        .collect();
    // The records turned off are part of what the export must carry back (ADR-069).
    records.extend(zone.turned_off().iter().map(|record| {
        let mut wire = Vec::new();
        record.rdata.write(&mut wire);
        format!(
            "off {} {} {} {wire:02X?}",
            record.name,
            record.ttl.seconds(),
            record.record_type()
        )
    }));
    records.sort();
    let anames = zone
        .anames()
        .iter()
        .map(|owner| {
            let targets: Vec<String> = owner.targets().iter().map(ToString::to_string).collect();
            format!("{} {} {targets:?}", owner.name(), owner.ttl().seconds())
        })
        .collect();
    (records, anames)
}

/// A record as a set tells it from another: the owner without case, the type, and the data in its
/// canonical form, or as written where it has none (RFC 2181 section 5, RFC 4034 section 6.2).
fn identity(record: &Record<'_>) -> (Vec<u8>, RecordType, Vec<u8>) {
    let mut data = Vec::new();
    if record.rdata.write_canonical(&mut data).is_err() {
        data.clear();
        record.rdata.write(&mut data);
    }
    (
        record.name.wire().to_ascii_lowercase(),
        record.record_type(),
        data,
    )
}

/// Whether `error` refuses an `;expires=` mark, or a zone whose marks leave no NS of the apex
/// without an expiry time (ADR-334 point 5).
fn about_an_expiry(error: &ZoneError) -> bool {
    matches!(error, ZoneError::ApexNsExpiry { .. })
        || matches!(
        error,
        ZoneError::Line {
            problem: Problem::ExpiresForm { .. }
                | Problem::ExpiresTwice
                | Problem::ExpiresPlace
                | Problem::ExpiresBeforeRefreshed
                | Problem::ExpiresSoa
                | Problem::ExpiresAname,
            ..
        }
    )
}

/// Whether `error` refuses a `;refreshed=` mark.
fn about_a_mark(error: &ZoneError) -> bool {
    matches!(
        error,
        ZoneError::Line {
            problem: Problem::RefreshedForm { .. }
                | Problem::RefreshedTwice
                | Problem::RefreshedPlace
                | Problem::RefreshedOff
                | Problem::RefreshedSoa
                | Problem::RefreshedAname,
            ..
        }
    )
}

/// The text of the file `name` of the input, as [`files_of`] cuts it.
fn part_of<'t>(text: &'t str, name: &str) -> Option<&'t str> {
    let at = match name {
        Files::START => 0,
        other => 1 + INCLUDED.iter().position(|included| *included == other)?,
    };
    text.splitn(1 + INCLUDED.len(), '\0').nth(at)
}

/// The seconds since 1970 of `YYYY-MM-DDTHH:MM:SSZ` from 1970 to 9999, counted day by day, apart
/// from the parser of the zone, so the target does not check that parser by itself.
fn moment(word: &str) -> Option<u64> {
    let bytes = word.as_bytes();
    let shape = b"0000-00-00T00:00:00Z";
    if bytes.len() != shape.len() {
        return None;
    }
    for (byte, form) in bytes.iter().zip(shape) {
        let fits = match form {
            b'0' => byte.is_ascii_digit(),
            other => byte == other,
        };
        if !fits {
            return None;
        }
    }
    let number = |from: usize, to: usize| -> u64 {
        bytes[from..to]
            .iter()
            .fold(0, |sum, byte| sum * 10 + u64::from(byte - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
    let (hour, minute, second) = (number(11, 13), number(14, 16), number(17, 19));
    let leap = |year: u64| year % 400 == 0 || (year % 4 == 0 && year % 100 != 0);
    let lengths = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let month_index = usize::try_from(month - 1).ok()?;
    if day == 0 || day > lengths[month_index] {
        return None;
    }
    let mut days: u64 = (1970..year).map(|y| if leap(y) { 366 } else { 365 }).sum();
    days += lengths[..month_index].iter().sum::<u64>() + day - 1;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// The rules of the marks of `text`, which read as `zone` with `record_expiry` set to `expiry`
/// (ADR-156).
fn marks_hold(text: &str, apex: &Name<'static>, zone: &Zone, expiry: bool) {
    let Some(seen) = marks_for_fuzzing(&files_of(text).0.with_record_expiry(expiry), apex) else {
        return;
    };
    let start = part_of(text, Files::START).unwrap_or_default();
    let mut expected = Vec::new();
    let mut unmarked = start.to_owned();
    for (at, comment, mark) in &seen.entries {
        let opens = comment.as_ref().is_some_and(|span| {
            start
                .get(span.clone())
                .is_some_and(|comment| comment.starts_with(";refreshed="))
        });
        assert_eq!(opens, mark.is_some(), "a comment and its mark disagree");
        let Some((span, time)) = mark else {
            continue;
        };
        let word = start
            .get(span.clone())
            .and_then(|mark| mark.strip_prefix(";refreshed="))
            .expect("a mark holds its prefix");
        assert_eq!(moment(word), Some(*time), "the time of the mark {word}");
        let comment = comment.as_ref().and_then(|span| start.get(span.clone()));
        assert!(
            !comment.is_some_and(mark_rules::second_mark),
            "a comment with a second mark read: {comment:?}"
        );
        assert_ne!(*time, 0, "a mark of 0");
        expected.push((*at, *time));
        let equals = span.start + ";refreshed".len();
        unmarked.replace_range(equals..equals + 1, ":");
    }
    assert_eq!(
        seen.refreshed, expected,
        "the places and times of the marks"
    );
    if expected.is_empty() {
        return;
    }
    let rest = text.find('\0').map_or("", |at| &text[at..]);
    let whole = format!("{unmarked}{rest}");
    let (files, _) = files_of(&whole);
    let again = Zone::read_files(
        ZoneId::new("fuzzed").expect("an id this target writes"),
        apex.clone(),
        &files,
    )
    .unwrap_or_else(|error| panic!("a mark made a comment is refused: {error}"));
    assert_eq!(content(&again), content(zone), "a mark changed the zone");
    let none = marks_for_fuzzing(&files, apex).expect("the same files read");
    assert!(none.refreshed.is_empty(), "a plain comment gave a time");
}

/// The comment and the expiry time of each record of `zone`, and the comment of its SOA, as text
/// that keeps the case of every name, so two zones compare by their notes.
fn comments(zone: &Zone) -> (Option<String>, Vec<String>) {
    let soa = zone
        .soa_comment()
        .map(|comment| comment.as_str().to_owned());
    let mut notes: Vec<String> = zone
        .notes()
        .into_iter()
        .map(|(record, notes)| {
            let comment = notes.comment().map(|comment| comment.as_str());
            let expiry = notes.expiry().map(Expiry::get);
            format!("{} {comment:?} {expiry:?}", Zone::master_line(record))
        })
        .collect();
    notes.sort();
    (soa, notes)
}

/// The rules of the comment and the expiry time of a record in `text`, which reads as `zone` with
/// `record_expiry` set to `expiry` (ADR-334 points 1 and 2).
fn comments_hold(text: &str, apex: &Name<'static>, zone: &Zone, expiry: bool) {
    let Some(entries) = entries_for_fuzzing(&files_of(text).0.with_record_expiry(expiry), apex)
    else {
        return;
    };
    let start = part_of(text, Files::START).unwrap_or_default();
    let mut noted = 0;
    for (record, span) in &entries {
        let (expected, word) = comment_rules::notes_of(start, span.clone(), expiry);
        let soa = record.record_type() == RecordType::SOA;
        assert!(!(soa && word.is_some()), "a SOA with an expiry time read");
        let time = word.map(|word| moment(&word).filter(|time| *time > 0));
        let time = time.map(|time| time.expect("an expiry time of the one form"));
        assert_eq!(
            zone.expiry_of(record).map(Expiry::get),
            time.filter(|_| !soa),
            "the expiry time of {record:?}"
        );
        noted += usize::from((expected.is_some() || time.is_some()) && !soa);
        let found = match soa {
            true => zone.soa_comment(),
            false => zone.comment_of(record),
        };
        assert_eq!(
            found.map(|comment| comment.as_str()),
            expected.as_deref(),
            "the comment of {record:?}"
        );
        if let Some(comment) = found {
            let text = comment.as_str();
            assert!(!text.is_empty() && text.trim_matches([' ', '\t', '\r']) == text);
        }
    }
    assert_eq!(zone.notes().len(), noted, "a note of no line");
    if noted == 0 && zone.soa_comment().is_none() {
        return;
    }
    // The comments change no record: the text without them reads as the same zone.
    let bare = comment_rules::without_comments(start);
    let again = Zone::read(
        ZoneId::new("fuzzed").expect("an id this target writes"),
        apex.clone(),
        &bare,
    )
    .unwrap_or_else(|error| panic!("the text without its comments is refused: {error}\n{bare:?}"));
    assert_eq!(content(&again), content(zone), "a comment changed the zone");
    assert_eq!(
        comments(&again),
        (None, Vec::new()),
        "a comment with no text"
    );
}

/// The input `text` with the file `name` replaced by `part`, the files joined by NUL bytes as
/// [`files_of`] cuts them.
fn with_part(text: &str, name: &str, part: &str) -> String {
    let at = match name {
        Files::START => 0,
        other => {
            1 + INCLUDED
                .iter()
                .position(|included| *included == other)
                .expect("a file this target names")
        }
    };
    let mut parts: Vec<&str> = text.splitn(1 + INCLUDED.len(), '\0').collect();
    parts[at] = part;
    parts.join("\0")
}

/// The line that `Zone::check_new_text` refuses the file `name` of the input `part` at for a
/// backslash at its very end, or `None`. It checks the text with a blank before each line end, so
/// no backslash right before a line end, which it refuses first, is left (ADR-174 point 3). A
/// refusal is of a backslash at the end alone, and names the file and its last line.
fn refused_end(name: &str, part: &str) -> Option<usize> {
    let id = ZoneId::new("fuzzed").expect("an id this target writes");
    let blank = stub_rules::blank_before_line_ends(part);
    let refused = Zone::check_new_text(&id, name, &blank).err()?;
    let ZoneError::Line {
        file,
        line,
        problem: Problem::DanglingEscape,
        ..
    } = &refused
    else {
        panic!("the check of a new text refused for another reason: {refused}");
    };
    assert_eq!(file, name, "the check named another file");
    let run = part.bytes().rev().take_while(|byte| *byte == b'\\').count();
    assert_eq!(
        run % 2,
        1,
        "a refusal of {name}, which ends in {run} backslashes"
    );
    assert_eq!(
        *line,
        part.matches('\n').count() + 1,
        "a refusal of {name} at a line that is not its last"
    );
    Some(*line)
}

/// Whether the file `part`, in a zone that read, must end in a backslash that escapes nothing, by
/// an oracle apart from the reader: it ends in an odd run of backslashes, and its last line holds
/// no `;` and no `"` after the mark `;off ` that can open it. Then the run is the end of a bare
/// word, whose backslashes pair from the left, and the last one escapes nothing. A zone that read
/// cut each file that it reached to its end, so the cut met that run. Any other text can hold the
/// run in a comment or a quoted string, and the oracle says nothing about it.
fn must_mark(part: &str) -> bool {
    let run = part.bytes().rev().take_while(|byte| *byte == b'\\').count();
    let last = part.rsplit('\n').next().unwrap_or_default();
    let opened = last.trim_start_matches([' ', '\t']);
    let body = opened.strip_prefix(";off ").unwrap_or(last);
    run % 2 == 1 && !body.contains([';', '"'])
}

/// The rules of a backslash at the very end of a file (ADR-173), for the files `names` of the input
/// `text`, read as `zone` at `apex`.
fn dangling_holds(text: &str, apex: &Name<'static>, names: &[&'static str], zone: &Zone) {
    let unread: HashSet<&str> = zone
        .warnings()
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::Unread { file, .. } => Some(file.as_str()),
            _ => None,
        })
        .collect();
    let warned: HashMap<&str, usize> = zone
        .warnings()
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::DanglingEscape { file, line, .. } => Some((file.as_str(), *line)),
            _ => None,
        })
        .collect();
    for name in names {
        let part = part_of(text, name).unwrap_or_default();
        let refused = refused_end(name, part);
        if unread.contains(name) {
            assert!(
                !warned.contains_key(name),
                "a warning of {name}, which no line read"
            );
            continue;
        }
        assert_eq!(
            warned.get(name).copied(),
            refused,
            "the warning and the check disagree about {name}"
        );
        assert!(
            !must_mark(part) || refused.is_some(),
            "{name} ends in a backslash that escapes nothing, and nothing marked it"
        );
        let Some(_) = refused else {
            continue;
        };
        // The backslash is the last byte, and the byte before it is part of the word of the
        // backslash: then the word is the same without it. A blank, a line end or a parenthesis
        // before it makes the backslash a word of its own, which reads as an empty word.
        let kept = &part[..part.len() - 1];
        if kept
            .bytes()
            .next_back()
            .is_none_or(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')'))
        {
            continue;
        }
        let whole = with_part(text, name, kept);
        let (files, _) = files_of(&whole);
        let again = Zone::read_files(
            ZoneId::new("fuzzed").expect("an id this target writes"),
            apex.clone(),
            &files,
        )
        .unwrap_or_else(|error| panic!("the text without the backslash is refused: {error}"));
        assert_eq!(
            content(&again),
            content(zone),
            "the backslash changed the zone"
        );
        assert!(
            !again.warnings().iter().any(
                |warning| matches!(warning, ZoneWarning::DanglingEscape { file, .. } if file == name)
            ),
            "a warning of {name} without its backslash"
        );
    }
}

/// The places of a backslash right before a CRLF line end that the scan names in the file `name` of
/// the input, `part` (ADR-174), held to the independent oracle of `escape_rules`: the same places,
/// and the refusal of the check of a new text that the oracle gives. That is the first line that
/// ends in a backslash right before its line end, a CRLF or an LF, with `EscapedLineEnd`, and else
/// the backslash at the very end, with `DanglingEscape`, and else none (reviews REC-001 and
/// REC-002).
fn crlf_places(name: &str, part: &str) -> Vec<(usize, usize)> {
    let escapes = crlf_escapes_for_fuzzing(part);
    escape_rules::places_hold(part, &escapes);
    let found = escape_rules::escapes_of(part);
    let expected = found
        .line_end
        .map(|line| (line, Problem::EscapedLineEnd))
        .or(found.end.map(|line| (line, Problem::DanglingEscape)));
    let id = ZoneId::new("fuzzed").expect("an id this target writes");
    let checked = match Zone::check_new_text(&id, name, part) {
        Ok(()) => None,
        Err(ZoneError::Line {
            file,
            line,
            problem,
            ..
        }) => {
            assert_eq!(file, name, "the check named another file");
            Some((line, problem))
        }
        Err(other) => panic!("the check of a new text refused for another reason: {other}"),
    };
    assert_eq!(
        checked, expected,
        "the check and the oracle disagree in {name}: {part:?}"
    );
    escapes
}

/// The rules of a backslash right before a CRLF line end (ADR-174), for the files `names` of the
/// input `text`, read as `zone` at `apex`.
fn crlf_holds(text: &str, apex: &Name<'static>, names: &[&'static str], zone: &Zone) {
    let unread: HashSet<&str> = zone
        .warnings()
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::Unread { file, .. } => Some(file.as_str()),
            _ => None,
        })
        .collect();
    let warned: HashMap<&str, (usize, usize)> = zone
        .warnings()
        .iter()
        .filter_map(|warning| match warning {
            ZoneWarning::EscapedCrlf {
                file, line, lines, ..
            } => Some((file.as_str(), (*line, *lines))),
            _ => None,
        })
        .collect();
    for name in names {
        let part = part_of(text, name).unwrap_or_default();
        let escapes = crlf_places(name, part);
        if unread.contains(name) {
            assert!(
                !warned.contains_key(name),
                "a warning of {name}, which no line read"
            );
            continue;
        }
        assert_eq!(
            warned.get(name).copied(),
            escapes.first().map(|&(line, _)| (line, escapes.len())),
            "the warning and the scan disagree about {name}: {part:?}"
        );
        if escapes.is_empty() || text.len() + 3 * escapes.len() > MAX_TEXT_BYTES {
            continue;
        }
        let mended = escape_rules::with_decimal_escapes(part, &escapes);
        let whole = with_part(text, name, &mended);
        let (files, _) = files_of(&whole);
        let again = Zone::read_files(
            ZoneId::new("fuzzed").expect("an id this target writes"),
            apex.clone(),
            &files,
        )
        .unwrap_or_else(|error| panic!("the text with \\013 is refused: {error}"));
        assert_eq!(content(&again), content(zone), "\\013 changed the zone");
        assert!(
            !again.warnings().iter().any(
                |warning| matches!(warning, ZoneWarning::EscapedCrlf { file, .. } if file == name)
            ),
            "a warning of {name} with \\013 in place of each backslash"
        );
    }
}

/// What a zone charges toward [`MAX_RECORDS`]: its records, each ANAME target, and each record
/// turned off.
fn charged(zone: &Zone) -> usize {
    let targets: usize = zone
        .anames()
        .iter()
        .map(|owner| owner.targets().len())
        .sum();
    zone.records() + targets + zone.turned_off().len()
}

/// The records of one type among those of one owner, in the order the zone holds them.
fn of_type<'a>(held: &[&'a Record<'static>], rtype: RecordType) -> Vec<&'a Record<'static>> {
    held.iter()
        .copied()
        .filter(|record| record.record_type() == rtype)
        .collect()
}

fuzz_target!(|data: &[u8]| {
    // The first byte chooses the apex, so a short name, a long one and the root are all
    // exercised. The rest is the file.
    let (choice, text) = data.split_first().unwrap_or((&0, &[]));
    let apex = match choice % 3 {
        0 => Name::from_text("home.arpa"),
        1 => Name::from_text("iot.home.arpa"),
        _ => Name::from_text("."),
    }
    .expect("an apex this target writes");
    let text = String::from_utf8_lossy(text);

    let expiry = (choice / 3) % 2 == 1;
    let id = ZoneId::new("fuzzed").expect("an id this target writes");
    let (files, names) = files_of(&text);
    let files = files.with_record_expiry(expiry);
    stub_rules::stub_holds(
        &apex,
        text.split('\0').next().unwrap_or_default(),
        "the input",
    );
    stub_rules::learned_holds(
        &apex,
        text.split('\0').next().unwrap_or_default(),
        "the input",
    );
    let given = |file: &str| names.contains(&file);
    let zone = match Zone::read_files(id, apex.clone(), &files) {
        Ok(zone) => zone,
        Err(error) => {
            // The rule of the NS of the apex with no expiry time reads the expiry times, so only
            // the key refuses for it, and the same text reads without the key (ADR-334 point 5).
            if matches!(error, ZoneError::ApexNsExpiry { .. }) {
                assert!(expiry, "the rule of the NS of the apex without the key");
                let plain = Zone::read_files(
                    ZoneId::new("fuzzed").expect("an id this target writes"),
                    apex.clone(),
                    &files_of(&text).0,
                );
                assert!(plain.is_ok(), "the text refused for the rule does not read without the key: {plain:?}");
            }
            // The key adds the refusals of an expiry mark alone: any other refusal with the key is
            // the refusal without it.
            if expiry && !about_an_expiry(&error) {
                let plain = Zone::read_files(
                    ZoneId::new("fuzzed").expect("an id this target writes"),
                    apex.clone(),
                    &files_of(&text).0,
                );
                assert_eq!(
                    plain.as_ref().err(),
                    Some(&error),
                    "the key changed a refusal"
                );
            }
            // The reader takes a backslash at the end with a warning, and refuses no file for it
            // (ADR-173). The check of a new text still holds for each file of the input.
            assert!(
                !matches!(
                    error,
                    ZoneError::Line {
                        problem: Problem::DanglingEscape,
                        ..
                    }
                ),
                "the reader refused a backslash at the end: {error}"
            );
            for name in &names {
                refused_end(name, part_of(&text, name).unwrap_or_default());
                crlf_places(name, part_of(&text, name).unwrap_or_default());
            }
            // The reader refuses a backslash before an LF line end, never one before a CRLF line
            // end, which it reads with the CR in the word (ADR-174).
            if let ZoneError::Line {
                line,
                file,
                problem: Problem::EscapedLineEnd,
                ..
            } = &error
            {
                let mut lines = part_of(&text, file).unwrap_or_default().split('\n');
                let written = lines.nth(*line - 1).unwrap_or_default();
                // An odd run of backslashes ends the line before its LF: an even run is escaped
                // backslashes, which a word holds (review REC-003).
                let run = written
                    .bytes()
                    .rev()
                    .take_while(|byte| *byte == b'\\')
                    .count();
                assert!(
                    run % 2 == 1 && lines.next().is_some(),
                    "a refusal of an escaped line end at a line that ends in no backslash before \
                     its LF, or in {run} of them: {written:?}"
                );
            }
            // A refusal about one line says which line, and the file of that line. The rest are
            // about the zone as a whole or about the set of zones, and there is no line to name.
            if let ZoneError::Line { line, file, .. } = &error {
                assert!(*line > 0, "a refusal names line 0: {error}");
                assert!(
                    given(file),
                    "a refusal names a file the input did not give: {error}"
                );
                if about_an_expiry(&error) {
                    assert!(
                        expiry,
                        "a refusal of an expiry time without the key: {error}"
                    );
                    let holds = part_of(&text, file)
                        .and_then(|part| part.split('\n').nth(*line - 1))
                        .is_some_and(|written| written.contains(";expires="));
                    assert!(
                        holds,
                        "a refusal of an expiry time on a line with none: {error}"
                    );
                }
                if about_a_mark(&error) {
                    let holds = part_of(&text, file)
                        .and_then(|part| part.split('\n').nth(*line - 1))
                        .is_some_and(|written| written.contains(";refreshed="));
                    assert!(holds, "a refusal of a mark on a line with none: {error}");
                    if let ZoneError::Line {
                        problem: Problem::RefreshedTwice,
                        ..
                    } = &error
                    {
                        let twice = part_of(&text, file)
                            .and_then(|part| part.split('\n').nth(*line - 1))
                            .is_some_and(mark_rules::twice_holds);
                        assert!(twice, "a second mark refused on a line with none: {error}");
                    }
                }
            }
            // Every refusal reads as a sentence, and the formatting must not panic either.
            assert!(!error.to_string().is_empty());
            return;
        }
    };
    // The apex keeps one NS record that it serves with no expiry time (ADR-334 point 5).
    assert!(
        zone.holds().any(|record| record.name == apex
            && record.record_type() == RecordType::NS
            && zone.expiry_of(record).is_none()),
        "the zone serves no NS of the apex without an expiry time"
    );

    marks_hold(&text, &apex, &zone, expiry);
    comments_hold(&text, &apex, &zone, expiry);
    // The key adds refusals and expiry times alone: without it, the text reads as the same
    // records, and no record has an expiry time.
    if expiry {
        let plain = Zone::read_files(
            ZoneId::new("fuzzed").expect("an id this target writes"),
            apex.clone(),
            &files_of(&text).0,
        )
        .unwrap_or_else(|error| {
            panic!("a text that reads with the key is refused without: {error}")
        });
        assert_eq!(
            content(&plain),
            content(&zone),
            "the key changed the records"
        );
        assert!(
            plain
                .notes()
                .iter()
                .all(|(_, notes)| notes.expiry().is_none()),
            "an expiry time without the key"
        );
    }
    dangling_holds(&text, &apex, &names, &zone);
    crlf_holds(&text, &apex, &names, &zone);

    assert!(
        charged(&zone) <= MAX_RECORDS,
        "{} records passed the limit",
        charged(&zone)
    );
    assert_eq!(zone.apex(), &apex, "the zone moved its own apex");
    for warning in zone.warnings() {
        if let ZoneWarning::Unread { file, .. } = warning {
            assert!(
                given(file),
                "a warning names a file the input did not give: {warning}"
            );
        }
    }

    // The records of a transfer: the SOA at both ends and nowhere else, every record of `holds`
    // once, and the transferable part of the digest (`12-zone-replication/02-axfr.md`).
    let order: Vec<&Record<'static>> = zone.transfer_order().collect();
    let held: Vec<&Record<'static>> = zone.holds().collect();
    if let Some(broken) = transfer_rules::broken(&order, &held, &zone.transferable()) {
        panic!("the transfer of the zone: {broken}");
    }

    // A record is served or turned off, never both, and turned off once, by the identity of a set
    // (ADR-069). The rule is the reader's, so a zone that read holds it.
    let served: HashSet<_> = zone.holds().map(identity).collect();
    let mut off = HashSet::new();
    for record in zone.turned_off() {
        assert!(
            !served.contains(&identity(record)),
            "a record both served and turned off: {record:?}"
        );
        assert!(
            off.insert(identity(record)),
            "a record turned off twice: {record:?}"
        );
        assert!(
            record.name.is_subdomain_of(&apex),
            "a record turned off outside the zone: {record:?}"
        );
        assert_ne!(record.record_type(), RecordType::SOA, "a SOA turned off");
    }

    // The export is the text an operator takes to another server and back, so whatever reads must
    // read back from it, unchanged. An export past the text one zone reads is the one exception:
    // the names of the data are whole in it and its columns padded, so it can be larger than the
    // text it came from. The reader refuses it, and the spec says so.
    let exported = zone.export();
    // The bound that the writers of a zone count its checkpoint by holds the export (ADR-094).
    assert!(
        exported.len() as u64 <= zone.text_bound(),
        "an export of {} octets over its bound of {}",
        exported.len(),
        zone.text_bound()
    );
    if exported.len() <= MAX_TEXT_BYTES {
        let again = Zone::read_files(
            ZoneId::new("fuzzed").expect("an id this target writes"),
            apex.clone(),
            &Files::one(&exported).with_record_expiry(expiry),
        )
        .unwrap_or_else(|error| panic!("the export does not read back: {error}\n{exported}"));
        assert_eq!(
            content(&again),
            content(&zone),
            "the export changed the zone:\n{exported}"
        );
        // A comment of a file never holds a word that starts a second mark after a time or an
        // expiry time, which the reader refuses, so the export keeps every comment and every
        // expiry time (ADR-334 point 1).
        assert_eq!(
            comments(&again),
            comments(&zone),
            "the export changed the comments:\n{exported}"
        );
        // The export never ends in a backslash that escapes nothing (ADR-173), and never holds
        // one right before a CRLF line end (ADR-174).
        assert!(
            !again.warnings().iter().any(|warning| matches!(
                warning,
                ZoneWarning::DanglingEscape { .. } | ZoneWarning::EscapedCrlf { .. }
            )),
            "the export holds a backslash that escapes nothing or the CR of a line end:\n{exported}"
        );
    }

    // A zone that read holds its SOA at the apex, which is what a negative answer carries.
    match zone.look_up(&apex, RecordType::SOA) {
        Found::Data(records) => assert_eq!(records.len(), 1, "one SOA at the apex"),
        other => panic!("a zone without a SOA at its apex: {other:?}"),
    }
    let negative = zone.negative_soa();
    assert_eq!(
        negative.name, apex,
        "the negative answer names another zone"
    );
    assert!(matches!(negative.rdata, RData::Soa(_)));

    // What the zone holds, taken from the records rather than from another lookup. This is the
    // oracle: the lookup has to agree with the file, not with itself.
    let mut owners: HashMap<Name<'static>, Vec<&Record<'static>>> = HashMap::new();
    for record in zone.holds() {
        assert!(
            record.name.is_subdomain_of(&apex),
            "a record at {}, which is outside {apex}",
            record.name
        );
        owners.entry(record.name.clone()).or_default().push(record);
    }

    // The owners of ANAME records, which the zone holds apart from its records.
    let anames: Vec<&Name<'static>> = zone
        .anames()
        .into_iter()
        .map(|owner| owner.name())
        .collect();

    // The cuts, from the records rather than from the zone: each owner below the apex with an NS
    // set. The reader refuses an NS set below a cut, so a name sits below one cut at most.
    let cuts: HashSet<&Name<'static>> = owners
        .iter()
        .filter(|(owner, held)| {
            **owner != apex
                && held
                    .iter()
                    .any(|record| record.record_type() == RecordType::NS)
        })
        .map(|(owner, _)| owner)
        .collect();

    // A name below a cut that no line wrote is the cut's too, so it answers the same referral.
    for cut in &cuts {
        let Some(below) = below(cut) else {
            continue;
        };
        let ns = of_type(&owners[*cut], RecordType::NS);
        for rtype in [RecordType::A, RecordType::ANY, RecordType::DS] {
            match zone.look_up(&below, rtype) {
                Found::Referral(found) => {
                    assert_eq!(found.name(), *cut, "{rtype} at {below} named another cut");
                    assert!(
                        found.ns().iter().eq(ns.iter().copied()),
                        "{rtype} at {below} referred to {:?} for {ns:?}",
                        found.ns()
                    );
                }
                other => panic!("{rtype} at {below}, below the cut {cut}, answered {other:?}"),
            }
        }
    }

    // A name below a DNAME owner that no line wrote is mapped, with the CNAME of RFC 6672 section
    // 3.1, or answers YXDOMAIN where the mapping is longer than a name can be.
    for (owner, held) in &owners {
        for dname in of_type(held, RecordType::DNAME) {
            let RData::Dname(target) = &dname.rdata else {
                panic!("a DNAME at {owner} holds {:?}", dname.rdata);
            };
            let Some(below) = below(owner) else {
                continue;
            };
            match (
                zone.look_up(&below, RecordType::A),
                below.rewritten(owner, target),
            ) {
                (
                    Found::Rewritten {
                        dname: found,
                        alias,
                    },
                    Rewrite::Into(mapped),
                ) => {
                    assert_eq!(found, dname, "{below} was mapped by another DNAME");
                    assert_eq!(alias.name, below, "the CNAME of {below} has another owner");
                    assert_eq!(
                        alias.rdata,
                        RData::Cname(mapped),
                        "{below} was mapped elsewhere"
                    );
                }
                (Found::TooLong(found), Rewrite::TooLong) => {
                    assert_eq!(found, dname, "{below} was refused by another DNAME");
                }
                (other, rewrite) => {
                    panic!("{below}, below a DNAME, answered {other:?} for {rewrite:?}")
                }
            }
        }
    }

    let mut climbs = 0;
    for (owner, held) in &owners {
        // A cut, or an address below one. Every type asked here answers the referral of that cut,
        // with the NS set the file holds there. The DS set of the cut is the one answer this zone
        // gives at it, and it is the DS set of the file.
        //
        // The cut is found by walking up from the owner, so the cost is the depth of the names
        // rather than the owners times the cuts.
        let mut up = Some(owner.clone());
        let mut above = None;
        while let Some(name) = up.filter(|name| *name != apex && name.is_subdomain_of(&apex)) {
            if let Some(cut) = cuts.get(&name) {
                above = Some(*cut);
                break;
            }
            up = name.parent().map(Name::into_owned);
        }
        if let Some(cut) = above {
            let ns = of_type(&owners[cut], RecordType::NS);
            // DS below the cut is the child's question too. At the cut it is this zone's, below.
            let ds_below = (owner != cut).then_some(RecordType::DS);
            for rtype in ASKED.into_iter().chain([RecordType::ANY]).chain(ds_below) {
                match zone.look_up(owner, rtype) {
                    Found::Referral(found) => {
                        assert_eq!(found.name(), cut, "{rtype} at {owner} named another cut");
                        assert!(
                            found.ns().iter().eq(ns.iter().copied()),
                            "{rtype} at {owner} referred to {:?} for {ns:?}",
                            found.ns()
                        );
                    }
                    other => {
                        panic!("{rtype} at {owner}, at or below the cut {cut}, answered {other:?}")
                    }
                }
            }
            if owner == cut {
                // The names above a cut exist, as the names above any owner do.
                let mut above = owner.parent().map(Name::into_owned);
                while let Some(name) = above {
                    if !name.is_subdomain_of(&apex) || climbs >= CLIMBS {
                        break;
                    }
                    climbs += 1;
                    assert_ne!(
                        zone.look_up(&name, RecordType::A),
                        Found::Missing,
                        "{name} is above the cut {owner} and went missing"
                    );
                    above = name.parent().map(Name::into_owned);
                }
                let ds = of_type(held, RecordType::DS);
                match zone.look_up(owner, RecordType::DS) {
                    Found::Data(records) => assert!(
                        records.iter().eq(ds.iter().copied()),
                        "DS at the cut {owner} answered {records:?} for {ds:?}"
                    ),
                    Found::NoData => assert!(ds.is_empty(), "DS at {owner} lost {ds:?}"),
                    other => panic!("DS at the cut {owner} answered {other:?}"),
                }
            }
            continue;
        }

        // ANY answers with everything the name holds, record by record. Review found this
        // comparing the counts, which a lookup answering another owner's one record passed.
        // An ANAME owner carries the same records beside its set.
        let flattened = anames.contains(&owner);
        match zone.look_up(owner, RecordType::ANY) {
            Found::Data(records) if !flattened => assert!(
                records.iter().eq(held.iter().copied()),
                "ANY at {owner} answered {records:?} for {held:?}"
            ),
            Found::Flattened { owner: found, data } if flattened => {
                assert_eq!(found, owner, "ANY at {owner} read the set of {found}");
                assert!(
                    data.iter().eq(held.iter().copied()),
                    "ANY at {owner} answered {data:?} for {held:?}"
                );
            }
            other => panic!("ANY at {owner}, which holds records, answered {other:?}"),
        }

        let aliased = held
            .iter()
            .any(|record| record.record_type() == RecordType::CNAME);
        for rtype in ASKED {
            // The records of this type at this owner, in the order the zone holds them. An answer
            // has to equal these, not merely count the same.
            let want: Vec<&Record<'static>> = held
                .iter()
                .copied()
                .filter(|record| record.record_type() == rtype)
                .collect();
            match zone.look_up(owner, rtype) {
                Found::Data(records) => assert!(
                    records.iter().eq(want.iter().copied()),
                    "{rtype} at {owner} answered {records:?} for {want:?}"
                ),
                Found::Alias(record) => {
                    assert!(
                        want.is_empty(),
                        "{rtype} at {owner} was chased, not answered"
                    );
                    assert!(aliased, "an alias at {owner}, which holds no CNAME");
                    let alias = held
                        .iter()
                        .find(|held| held.record_type() == RecordType::CNAME)
                        .expect("the CNAME the owner holds");
                    assert_eq!(record, *alias, "an alias that is not the one at {owner}");
                }
                // A and AAAA at an ANAME owner, which holds no record of either type.
                Found::Flattened { owner: found, data } => {
                    assert!(
                        flattened,
                        "{rtype} at {owner}, which holds no ANAME, read a set"
                    );
                    assert!(
                        matches!(rtype, RecordType::A | RecordType::AAAA),
                        "{rtype} at {owner} read a set, and only A, AAAA and ANY do"
                    );
                    assert_eq!(found, owner, "{rtype} at {owner} read the set of {found}");
                    assert!(
                        want.is_empty() && data.is_empty(),
                        "{rtype} at {owner} lost {want:?}"
                    );
                }
                Found::NoData => {
                    assert!(
                        want.is_empty(),
                        "{rtype} at {owner} answered NODATA with records"
                    );
                    assert!(!aliased, "{rtype} at {owner} answered NODATA past a CNAME");
                }
                Found::Missing => panic!("{owner} holds records and went missing"),
                // Only a zone this build serves itself makes records for a name, and this one
                // came from a file.
                Found::Made(made) => {
                    panic!("{rtype} at {owner} made {made:?} in a zone read from a file")
                }
                // `owner` is a name the file holds, so it is always the exact match `look_up`
                // finds in `names`, never a name `wildcard_look_up` synthesized one for.
                Found::MadeAlias(made) => {
                    panic!(
                        "{rtype} at {owner} made an alias {made:?}, and the owner is in the file"
                    )
                }
                // The owner is not at or below a cut, and a DNAME maps the names below its owner
                // but never the owner itself (RFC 6672 section 2.3). Nothing holds data below a
                // DNAME owner, because the reader refuses it.
                other @ (Found::Referral(_) | Found::Rewritten { .. } | Found::TooLong(_)) => {
                    panic!("{rtype} at {owner}, which holds records, answered {other:?}")
                }
            }
        }

        // Every name between the owner and the apex is a name, whether or not it holds records
        // (RFC 1034 section 3.1). NODATA and NXDOMAIN are different answers.
        let mut above = owner.parent().map(Name::into_owned);
        while let Some(name) = above {
            if !name.is_subdomain_of(&apex) || climbs >= CLIMBS {
                break;
            }
            climbs += 1;
            assert_ne!(
                zone.look_up(&name, RecordType::A),
                Found::Missing,
                "{name} is above {owner} and went missing"
            );
            above = name.parent().map(Name::into_owned);
        }
    }

    // The owners of ANAME records are names of the zone as well, so they and the names above them
    // exist. An ANAME at or below a cut, beside a CNAME or below a DNAME is refused, so an owner
    // answers MX from its own records. MX is a type that an ANAME leaves to the zone. An address
    // question reads the set of the owner itself.
    for owner in &anames {
        assert!(
            matches!(
                zone.look_up(owner, RecordType::MX),
                Found::Data(_) | Found::NoData
            ),
            "the ANAME owner {owner} is no name of the zone"
        );
        for rtype in [RecordType::A, RecordType::AAAA] {
            match zone.look_up(owner, rtype) {
                Found::Flattened { owner: found, data } => {
                    assert_eq!(found, *owner, "{rtype} at {owner} read the set of {found}");
                    assert!(data.is_empty(), "{rtype} at {owner} carried {data:?}");
                }
                other => panic!("{rtype} at the ANAME owner {owner} answered {other:?}"),
            }
        }
        let mut above = owner.parent().map(Name::into_owned);
        while let Some(name) = above {
            if !name.is_subdomain_of(&apex) || climbs >= CLIMBS {
                break;
            }
            climbs += 1;
            assert_ne!(
                zone.look_up(&name, RecordType::A),
                Found::Missing,
                "{name} is above the ANAME owner {owner} and went missing"
            );
            above = name.parent().map(Name::into_owned);
        }
    }

    // A name no line wrote is not in the zone, and `Missing` says so. A reader that answers
    // NODATA everywhere fails here.
    let absent = match apex.is_root() {
        true => String::from("no-line-wrote-this."),
        false => format!("no-line-wrote-this.{apex}"),
    };
    // A wildcard owner can answer a name no line wrote about that name directly, so this check
    // is only safe where the file holds none. Whether a wildcard answers a given name correctly
    // is what the zone crate's own unit tests hold to RFC 4592, not this fuzz target.
    //
    // A `*` label anywhere in an owner counts, not only the first. `a.b.*.iot.home.arpa.` makes
    // `*.iot.home.arpa.` an empty non-terminal, which RFC 4592 section 4.9 makes a wildcard
    // with no data, so a name no line wrote answers NODATA. The scheduled run found it
    // (`regressions/zone_read/wildcard-in-the-middle`).
    let has_wildcard = owners
        .keys()
        .chain(anames.iter().copied())
        .any(|owner| owner.labels().any(|label| label == b"*".as_slice()));
    // A DNAME at the apex maps every name below it, so a name no line wrote is rewritten.
    let apex_maps = owners.get(&apex).is_some_and(|held| {
        held.iter()
            .any(|record| record.record_type() == RecordType::DNAME)
    });
    if let Some(absent) = Name::from_text(&absent) {
        if !has_wildcard
            && !apex_maps
            && !owners
                .keys()
                .chain(anames.iter().copied())
                .any(|owner| owner.is_subdomain_of(&absent))
        {
            assert_eq!(
                zone.look_up(&absent, RecordType::A),
                Found::Missing,
                "{absent}, which no line wrote"
            );
        }
    }

    // A name from another zone is missing too, whatever this zone holds.
    if let Some(elsewhere) = Name::from_text("elsewhere.invalid") {
        if !elsewhere.is_subdomain_of(&apex) {
            assert_eq!(zone.look_up(&elsewhere, RecordType::A), Found::Missing);
        }
    }

    // The rules of the names and then the rules of the records give what a set built at once
    // gives: the same set, or the same refusal.
    for served in [Served::Upstream, Served::Locally] {
        let unchecked = Zones::unchecked(vec![zone.clone()], served);
        let split = unchecked.and_then(|set| set.check());
        assert_eq!(
            split,
            Zones::new(vec![zone.clone()], served),
            "the two halves and a whole set differ"
        );
    }

    // A zone at the root is refused by the set rather than by the reader. It holds every name,
    // `localhost` included, so a set cannot take one (`12-reverse-forwarding.md`).
    if apex.is_root() {
        for served in [Served::Upstream, Served::Locally] {
            let refused = Zones::new(vec![zone.clone()], served)
                .expect_err("a zone at the root is not a zone a set takes");
            assert!(
                matches!(refused, ZoneError::RootZone { .. }),
                "a root zone was refused for another reason: {refused}"
            );
        }
        return;
    }

    // One zone is a set of one, and it covers the name it is authoritative for.
    let mine = zone.id().clone();
    // The set also checks each NS, MX, SRV and PTR target for an alias, and follows the target of
    // each ANAME, which `Zone::read` leaves to `Zone::check_targets`. In a set of one, the zone
    // itself holds every target that the checks read, so the zone alone and the set agree on them.
    let alone = zone.check_targets();
    // The set walks the chains that a DNAME starts at a name no file holds, which one zone alone
    // does not. So a chain too long, or a loop, is a refusal a set of one can give. It comes before
    // the check of the targets, so nothing says what the targets alone give then. The same holds
    // for the count of the ANAME owners, which comes before the check of their targets.
    let zones = match Zones::new(vec![zone.clone()], Served::Upstream) {
        Ok(zones) => {
            assert_eq!(
                alone,
                Ok(()),
                "the zone alone refused a target that the set took"
            );
            zones
        }
        Err(
            ZoneError::ChainTooLong { .. }
            | ZoneError::ChainLoops { .. }
            | ZoneError::TooManyAnameOwners { .. },
        ) => return,
        Err(
            refused @ (ZoneError::TargetIsAlias { .. }
            | ZoneError::TargetBelowDname { .. }
            | ZoneError::AnameToAname { .. }),
        ) => {
            assert_eq!(
                alone,
                Err(refused),
                "the set of one and the zone alone refused different targets"
            );
            return;
        }
        Err(refused) => panic!("a set of one zone refused it: {refused}"),
    };
    assert!(
        zones.covering(&apex).is_some(),
        "a zone does not cover its own apex"
    );

    // The zone stopped takes its own place, alone and with the rest of a generation. So does a set
    // stopped in place and built again, as the start builds one.
    let reason: Arc<str> = Arc::from("fuzzed");
    let stopped = zone.clone().with_stopped(Arc::clone(&reason));
    for built in [
        zones.with_zone(stopped.clone()),
        zones.with_zones(vec![stopped]),
        zones
            .with_stopped(&[(mine.clone(), reason)])
            .with_zones(Vec::new()),
    ] {
        let built = built.unwrap_or_else(|refused| panic!("a stop added a refusal: {refused}"));
        let held = built.covering(&apex).expect("the zone covers its own apex");
        assert_eq!(
            (held.id(), held.stopped()),
            (&mine, Some("fuzzed")),
            "the zone did not stop in its own place"
        );
        // Its name alone: no record, no name and no ANAME owner.
        assert_eq!(
            (held.records(), held.names(), held.anames().len()),
            (0, 0, 0),
            "a stopped zone kept what it held"
        );
    }

    // And the zones this server answers itself never take the apex of a zone an operator wrote,
    // whatever that apex is. A served zone with the same apex is left out, and `covering` reads the
    // class before the apex length, so a deeper served zone loses as well.
    let zones = Zones::new(vec![zone], Served::Locally).expect("one zone beside the served ones");
    assert_eq!(
        zones.covering(&apex).map(Zone::id),
        Some(&mine),
        "a served zone took {apex} from the zone that holds it"
    );
});
