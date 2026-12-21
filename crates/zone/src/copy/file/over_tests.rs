//! The tests of the line of the transport, `;over=`: a copy over plain TCP writes the text of a
//! build before the line, byte for byte, a copy over TLS or QUIC writes the line after the last
//! line of its form and reads it back, a word that this build does not know reads and serves, and
//! a value that is not a word refuses the text.
//!
//! The fixtures `form2-tcp.zone` and `form3-tcp.zone` were written by the writer of the build
//! before the line, so they are the bytes of every copy on a disk today.

use std::time::Duration;

use super::*;
use crate::zonemd::{HashAlgorithm, Scheme};

const FORM_2_TCP: &str = include_str!("fixtures/form2-tcp.zone");
const FORM_3_TCP: &str = include_str!("fixtures/form3-tcp.zone");
const FORM_2_TLS: &str = include_str!("fixtures/form2-tls.zone");
const FORM_3_QUIC: &str = include_str!("fixtures/form3-quic.zone");

const TCP: StoredOver = StoredOver::Known(CopyOver::Tcp);

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

/// The copy of the fixtures.
fn copy() -> Copy {
    let records = master::read(
        "$TTL 300\n@ IN SOA ns admin 2026112901 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n",
        &apex(),
    )
    .unwrap()
    .records;
    Copy::whole(id(), apex(), records).unwrap()
}

fn key() -> Name<'static> {
    Name::from_text("xfr.example.").unwrap()
}

fn from() -> SocketAddr {
    "10.0.0.53:853".parse().unwrap()
}

/// The mark of a fixture: `verified 1 1` for form 2, `absent` for form 3.
fn mark(key: Option<&Name<'static>>) -> CopyMark {
    match key {
        Some(_) => CopyMark::Absent,
        None => CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        },
    }
}

/// The text that the writer of this build writes for the copy of the fixtures.
fn text(key: Option<&Name<'static>>, over: CopyOver) -> String {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_946_400);
    copy().to_text_keyed(
        from(),
        at,
        at + Duration::from_secs(604_800),
        mark(key),
        key,
        over,
    )
}

/// `text` with `line` put in after its line `after`.
fn inserted(text: &str, after: usize, line: &str) -> String {
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    lines.insert(after, line);
    lines.concat()
}

/// The texts of a build before the line read with their fields and as a copy over TCP. Breaks:
/// a missing line read as `tls`; form 2 with no seventh line of the transport refused.
#[test]
fn a_header_of_a_build_before_the_line_reads_as_tcp() {
    for (text, key) in [(FORM_2_TCP, None), (FORM_3_TCP, Some(key()))] {
        let (header, read) = Copy::read(id(), apex(), text).unwrap();
        assert_eq!(header.serial(), Serial::new(2026112901));
        assert_eq!(header.from(), from());
        assert_eq!(header.mark(), Some(mark(key.as_ref())));
        assert_eq!(header.key(), key.as_ref());
        assert_eq!(header.over(), TCP);
        assert_eq!(read, copy());
    }
}

/// The writer of this build over TCP writes each fixture byte for byte, so a copy over TCP
/// keeps the bytes that every build wrote. Breaks: write `;over=tcp`; write the line before
/// `;zonemd=`.
#[test]
fn a_copy_over_tcp_writes_the_bytes_of_a_build_before_the_line() {
    assert_eq!(text(None, CopyOver::Tcp), FORM_2_TCP);
    assert_eq!(text(Some(&key()), CopyOver::Tcp), FORM_3_TCP);
    assert!(!FORM_2_TCP.contains(";over="));
}

/// A copy over TLS or QUIC, with and without a key, writes the line after the last line of its
/// form, its text is the text over TCP with that one line more, and it reads back as itself: the
/// transport, the key, the mark and the records. Breaks: the reader ignores the line; the line
/// before `;tsig=`.
#[test]
fn a_copy_over_tls_or_quic_writes_its_line_and_reads_it_back() {
    assert_eq!(text(None, CopyOver::Tls), FORM_2_TLS);
    assert_eq!(text(Some(&key()), CopyOver::Quic), FORM_3_QUIC);
    for (over, line) in [
        (CopyOver::Tls, ";over=tls\n"),
        (CopyOver::Quic, ";over=quic\n"),
    ] {
        for key in [None, Some(key())] {
            let written = text(key.as_ref(), over);
            let after = if key.is_some() { 7 } else { 6 };
            let tcp = text(key.as_ref(), CopyOver::Tcp);
            assert_eq!(written, inserted(&tcp, after, line), "{over:?} {key:?}");
            let (header, read) = Copy::read(id(), apex(), &written).unwrap();
            assert_eq!(header.over(), StoredOver::Known(over));
            assert_eq!(header.key(), key.as_ref());
            assert_eq!(header.mark(), Some(mark(key.as_ref())));
            assert_eq!(header.from(), from());
            assert_eq!(read, copy());
        }
    }
}

/// A value of the line that is not a word refuses the text at its line, in form 2 at line 7
/// and in form 3 at line 8. So do a line with no line feed at the end of the text and a line of the
/// transport in form 1, which no build wrote. Breaks: accept any value; drop the check of the
/// length; drop the check of form 1.
#[test]
fn a_value_that_is_not_a_word_refuses_the_text() {
    let long = format!(";over=a{}\n", "b".repeat(16));
    let bad = [
        ";over=\n",
        ";over=TLS\n",
        ";over=tLs\n",
        ";over=tls \n",
        ";over= tls\n",
        ";over=t\u{e9}\n",
        ";over=9tls\n",
        ";over=-tls\n",
        ";over=tls\r\n",
        ";over=tls.quic\n",
        long.as_str(),
    ];
    for (good, line, at) in [
        (FORM_2_TLS, ";over=tls\n", 7),
        (FORM_3_QUIC, ";over=quic\n", 8),
    ] {
        let refused = CopyHeaderError::Field {
            line: at,
            field: CopyField::Over,
        };
        for value in bad {
            let text = good.replace(line, value);
            assert_eq!(CopyHeader::read(&text), Err(refused), "{value:?}");
            assert_eq!(
                Copy::read(id(), apex(), &text).unwrap_err(),
                CopyReadError::Header(refused),
                "{value:?}"
            );
        }
        // The header alone, its line of the transport with no line feed.
        let header: String = good.split_inclusive('\n').take(at).collect();
        let cut = header.strip_suffix('\n').unwrap();
        assert_eq!(CopyHeader::read(cut), Err(refused));
    }
    // Form 1 with a sixth line of the transport.
    let one = FORM_2_TCP.replacen("form 2\n", "form 1\n", 1).replacen(
        ";zonemd=verified 1 1\n",
        ";over=tls\n",
        1,
    );
    assert_eq!(
        CopyHeader::read(&one),
        Err(CopyHeaderError::Field {
            line: 6,
            field: CopyField::Over,
        })
    );
    // The control: the same form 1 with no such line reads.
    let plain =
        FORM_2_TCP
            .replacen("form 2\n", "form 1\n", 1)
            .replacen(";zonemd=verified 1 1\n", "", 1);
    assert_eq!(CopyHeader::read(&plain).unwrap().over(), TCP);
}

/// A word that this build does not know reads as `Unknown`, and the copy reads whole with its
/// other fields, in form 2 and in form 3. `tcp` is one, since no build writes a line for a copy
/// over TCP. Breaks: refuse an unknown word; read `;over=tcp` as `tcp`.
#[test]
fn a_word_that_this_build_does_not_know_reads_and_serves() {
    let longest = format!(";over=a{}\n", "b-9".repeat(5));
    assert_eq!(longest.len(), 6 + 16 + 1);
    let unknown = [";over=tcp\n", ";over=doh9\n", ";over=a\n", longest.as_str()];
    for (good, line, key) in [
        (FORM_2_TLS, ";over=tls\n", None),
        (FORM_3_QUIC, ";over=quic\n", Some(key())),
    ] {
        for value in unknown {
            let text = good.replace(line, value);
            let (header, read) = Copy::read(id(), apex(), &text).unwrap();
            assert_eq!(header.over(), StoredOver::Unknown, "{value:?}");
            assert_eq!(header.key(), key.as_ref());
            assert_eq!(header.mark(), Some(mark(key.as_ref())));
            assert_eq!(header.from(), from());
            assert_eq!(read, copy());
        }
    }
    assert_eq!(StoredOver::Unknown.word(), "unknown");
}

/// Form 3 turned into form 2 still refuses its seventh line, the line of the key, and does not read
/// it as a copy over TCP with no line of the transport. Break: drop the refusal of a line of the
/// key in form 2.
#[test]
fn form_2_with_a_line_of_the_key_and_a_line_of_the_transport_is_refused() {
    let text = FORM_3_QUIC.replacen("form 3\n", "form 2\n", 1);
    assert_eq!(
        CopyHeader::read(&text),
        Err(CopyHeaderError::Field {
            line: 7,
            field: CopyField::Tsig,
        })
    );
}

/// The reader of a master file, as every build has it, reads the line of the transport as a
/// comment: a text over TLS gives the records of the text over TCP. Break: write the line with no
/// `;`.
#[test]
fn the_line_of_the_transport_is_a_comment_to_the_reader_of_a_master_file() {
    let limit = usize::try_from(Copy::MAX_TEXT).unwrap();
    let records = |text: &str| {
        master::read_files(&Files::for_copy(text, limit), &apex())
            .unwrap()
            .records
    };
    assert_eq!(records(FORM_2_TLS), records(FORM_2_TCP));
    assert_eq!(records(FORM_3_QUIC), records(FORM_3_TCP));
}

/// The longest header of eight lines reads, fits [`Copy::MAX_HEADER`], and its lines other
/// than the line of the key fit in 512 octets: form 3, the largest serial, an IPv6 address with a
/// scope id and a port, the latest times, a mark, a key of 255 octets that writes each octet as
/// `\DDD`, and a word of 16 octets. Breaks: `HEADER` one octet below the measure; the line of the
/// transport left out of the measure.
#[test]
fn the_longest_header_of_eight_lines_fits_the_bound() {
    let label = "\\000".repeat(63);
    let key = Name::from_text(&format!("{label}.{label}.{label}.{}.", "\\000".repeat(61))).unwrap();
    let latest = moment(moment_of("9999-12-31T23:59:59Z").unwrap());
    let dated = Dated {
        serial: Serial::new(u32::MAX),
        from: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535"
            .parse()
            .unwrap(),
        transferred: latest,
        expires: latest,
    };
    let mark = CopyMark::Verified {
        scheme: Scheme::Simple,
        algorithm: HashAlgorithm::Sha512,
    };
    let word = format!("a{}", "b".repeat(15));
    let header = header_text(dated, mark, Some(&key), CopyOver::Quic).replacen(
        ";over=quic\n",
        &format!(";over={word}\n"),
        1,
    );
    let lines: Vec<&str> = header.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 8, "{header}");
    assert_eq!(lines[5], ";zonemd=verified 1 2\n");
    assert_eq!(lines[7].len(), 6 + 16 + 1);
    let total: usize = lines.iter().map(|line| line.len()).sum();
    assert_eq!(total, header.len());
    assert!(total <= Copy::MAX_HEADER, "{total} octets");
    let key_line = lines[6].len();
    assert!(key_line <= KEY_LINE, "{key_line} octets");
    assert!(total - key_line <= 512, "{} octets", total - key_line);
    let read = CopyHeader::read(&header).unwrap();
    assert_eq!(read.serial(), Serial::new(u32::MAX));
    assert_eq!(read.key(), Some(&key));
    assert_eq!(read.over(), StoredOver::Unknown);
}

/// A line `;over=tls` among the records is a comment of the records, and the header reads as
/// over TCP. Break: look for the line anywhere in the text.
#[test]
fn a_line_of_the_transport_among_the_records_is_a_comment() {
    for (text, after) in [(FORM_2_TCP, 7), (FORM_3_TCP, 8)] {
        let text = inserted(text, after, ";over=tls\n");
        let (header, read) = Copy::read(id(), apex(), &text).unwrap();
        assert_eq!(header.over(), TCP);
        assert_eq!(read, copy());
    }
}
