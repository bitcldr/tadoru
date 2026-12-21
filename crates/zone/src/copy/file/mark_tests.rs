//! The tests of the mark of a copy, the line `;zonemd=` of form 2: each mark writes and reads
//! back, a copy of form 1 reads with no mark, and a mark that does not read refuses the text.

use std::time::Duration;

use super::*;
use crate::testing::Draw;
use crate::zonemd::ZonemdFailure;

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

fn copy() -> Copy {
    let records = master::read(
        "$TTL 300\n@ IN SOA ns admin 2026112901 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\n",
        &apex(),
    )
    .unwrap()
    .records;
    Copy::whole(id(), apex(), records).unwrap()
}

fn from() -> SocketAddr {
    "10.0.0.53:53".parse().unwrap()
}

/// 2026-11-29T10:00:00Z.
fn transferred() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_946_400)
}

/// 2026-12-06T10:00:00Z.
fn expires() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_551_200)
}

/// The lines of the dated fields, which both forms hold.
const DATED: &str = ";serial=2026112901\n\
                     ;from=10.0.0.53:53\n\
                     ;transferred=2026-11-29T10:00:00Z\n\
                     ;expires=2026-12-06T10:00:00Z\n";

/// The records of the copy in canonical order.
const BODY: &str = "home.arpa. 300 IN NS ns.home.arpa.\n\
                    home.arpa. 300 IN SOA ns.home.arpa. admin.home.arpa. 2026112901 3600 600 \
                    604800 300\n\
                    ns.home.arpa. 300 IN A 192.0.2.1\n\
                    www.home.arpa. 60 IN A 192.0.2.80\n";

/// The text of form 2 with `line` as the value of its mark.
fn marked(line: &str) -> String {
    format!(";tadoru secondary copy, form 2\n{DATED};zonemd={line}\n{BODY}")
}

/// The text of form 1, which an older build wrote, written by hand.
fn older() -> String {
    format!(";tadoru secondary copy, form 1\n{DATED}{BODY}")
}

/// Each mark that a verification can give, with its text in the line.
fn marks() -> [(CopyMark, &'static str); 5] {
    let verified = |algorithm| CopyMark::Verified {
        scheme: Scheme::Simple,
        algorithm,
    };
    [
        (verified(HashAlgorithm::Sha384), "verified 1 1"),
        (verified(HashAlgorithm::Sha512), "verified 1 2"),
        (CopyMark::Absent, "absent"),
        (CopyMark::Unsupported, "unsupported"),
        (CopyMark::Off, "off"),
    ]
}

/// Each mark writes its own line, octet for octet, and reads back with the copy.
#[test]
fn each_mark_writes_and_reads_back() {
    for (mark, line) in marks() {
        let text = copy().to_text(from(), transferred(), expires(), mark);
        assert_eq!(text, marked(line), "{line}");
        assert_eq!(mark.to_string(), line);
        assert_eq!(CopyMark::parse(line), Some(mark));
        let (header, read) = Copy::read(id(), apex(), &text).unwrap();
        assert_eq!(header.mark(), Some(mark), "{line}");
        assert_eq!(read, copy());
        assert_eq!(CopyHeader::read(&text).unwrap(), header);
    }
}

/// A copy of form 1 reads with no mark, as the same copy with the same dated fields as the copy of
/// form 2. A sixth line `;zonemd=` in a text of form 1 is refused: no build wrote one, and a copy
/// of form 2 whose first line was changed to form 1 must not read as a copy with no mark. A line
/// `;zonemd=` further down is a comment of the records, as in any zone file.
#[test]
fn a_copy_of_form_1_reads_with_no_mark() {
    let (header, read) = Copy::read(id(), apex(), &older()).unwrap();
    assert_eq!(header.mark(), None);
    // A build before the line of the transport wrote form 1, over plain TCP.
    assert_eq!(header.over(), StoredOver::Known(CopyOver::Tcp));
    assert_eq!(read, copy());
    let (two, _) = Copy::read(id(), apex(), &marked("absent")).unwrap();
    assert_eq!(
        (
            header.serial(),
            header.from(),
            header.transferred(),
            header.expires()
        ),
        (two.serial(), two.from(), two.transferred(), two.expires())
    );
    let refused = CopyHeaderError::Field {
        line: 6,
        field: CopyField::Zonemd,
    };
    let flipped = marked("verified 1 1").replacen("form 2\n", "form 1\n", 1);
    for text in [
        flipped,
        format!(";tadoru secondary copy, form 1\n{DATED};zonemd=\n{BODY}"),
        format!(";tadoru secondary copy, form 1\n{DATED};zonemd=off"),
    ] {
        assert_eq!(CopyHeader::read(&text), Err(refused), "{text:?}");
        assert_eq!(
            Copy::read(id(), apex(), &text),
            Err(CopyReadError::Header(refused)),
            "{text:?}"
        );
    }
    let (first, rest) = BODY.split_once('\n').unwrap();
    let below =
        format!(";tadoru secondary copy, form 1\n{DATED}{first}\n;zonemd=verified 1 1\n{rest}");
    let (header, read) = Copy::read(id(), apex(), &below).unwrap();
    assert_eq!(header.mark(), None);
    assert_eq!(read, copy());
    // A field of form 1 that does not read is still refused with its line.
    let refused = older().replace(";serial=2026112901\n", ";serial=one\n");
    assert_eq!(
        CopyHeader::read(&refused),
        Err(CopyHeaderError::Field {
            line: 2,
            field: CopyField::Serial
        })
    );
}

/// A mark that does not read refuses the text, named by its line 6: a word that is no mark, a
/// pair that this build does not support, a number with a leading zero or out of range, a space
/// too many or too few, another case, another key, and the line missing or cut.
#[test]
fn a_mark_that_does_not_read_is_refused() {
    let refused = CopyHeaderError::Field {
        line: 6,
        field: CopyField::Zonemd,
    };
    for line in [
        "",
        "verified",
        "verified ",
        "verified 1",
        "verified 1 ",
        "verified 1 1 1",
        "verified 1 1 ",
        " verified 1 1",
        "verified  1 1",
        "verified 1  1",
        "verified\t1 1",
        "verified 0 1",
        "verified 2 1",
        "verified 240 1",
        "verified 1 0",
        "verified 1 3",
        "verified 1 240",
        "verified 01 1",
        "verified 1 01",
        "verified 1 001",
        "verified 257 1",
        "verified 1 258",
        "verified -1 1",
        "verified +1 1",
        "verified 1 a",
        "verified SIMPLE SHA-384",
        "Verified 1 1",
        "VERIFIED 1 1",
        "verified sha384",
        "Absent",
        "absent ",
        " absent",
        "unsupported 1 3",
        "OFF",
        "off\r",
        "on",
        "verify",
        "require",
        "failed",
        "digest",
    ] {
        let text = marked(line);
        assert_eq!(CopyMark::parse(line), None, "{line:?}");
        assert_eq!(CopyHeader::read(&text), Err(refused), "{line:?}");
        assert_eq!(
            Copy::read(id(), apex(), &text),
            Err(CopyReadError::Header(refused)),
            "{line:?}"
        );
    }
    for line in [
        ";zonemd:off",
        "; zonemd=off",
        ";ZONEMD=off",
        ";zonemd =off",
        ";mark=off",
        "zonemd=off",
    ] {
        let text = format!(";tadoru secondary copy, form 2\n{DATED}{line}\n{BODY}");
        assert_eq!(CopyHeader::read(&text), Err(refused), "{line:?}");
    }
    // Form 2 with no line of the mark, the text cut before it, and the line with no line feed.
    let missing = format!(";tadoru secondary copy, form 2\n{DATED}{BODY}");
    let cut = format!(";tadoru secondary copy, form 2\n{DATED}");
    let unended = format!("{cut};zonemd=off");
    for text in [missing, cut, unended] {
        assert_eq!(CopyHeader::read(&text), Err(refused), "{text:?}");
    }
    assert_eq!(
        refused.to_string(),
        "line 6 does not hold `;zonemd=` with a value that reads"
    );
    // The control.
    assert!(Copy::read(id(), apex(), &marked("off")).is_ok());
}

/// `verified <s> <a>` reads for each pair of numbers that this build supports, and for no other,
/// over every pair of octets.
#[test]
fn a_verified_mark_reads_for_each_supported_pair_alone() {
    let mut read = 0;
    for scheme in 0..=u8::MAX {
        for algorithm in 0..=u8::MAX {
            let mark = CopyMark::parse(&format!("verified {scheme} {algorithm}"));
            match (
                Scheme::from_value(scheme),
                HashAlgorithm::from_value(algorithm),
            ) {
                (Some(scheme), Some(algorithm)) => {
                    read += 1;
                    assert_eq!(mark, Some(CopyMark::Verified { scheme, algorithm }));
                }
                _ => assert_eq!(mark, None, "{scheme} {algorithm}"),
            }
        }
    }
    assert_eq!(read, 2);
}

/// Property: a text that reads as a mark is the very text that the mark writes. The texts are
/// drawn in the shape of a mark: a head, then for `verified` a separator, a number, a separator
/// and a number, then a tail, each part drawn from the near misses of a mark. So a reader that
/// took a leading zero, a `+`, another space, another case or a word after the mark fails here.
#[test]
fn a_mark_reads_only_from_the_text_that_it_writes() {
    const HEADS: [&str; 9] = [
        "verified",
        "Verified",
        "VERIFIED",
        "absent",
        "Absent",
        "unsupported",
        "off",
        "Off",
        "",
    ];
    const GAPS: [&str; 5] = [" ", " ", "  ", "\t", ""];
    const NUMBERS: [&str; 12] = [
        "1", "1", "2", "0", "3", "01", "+1", "001", "255", "256", "a", "",
    ];
    const TAILS: [&str; 6] = ["", "", "", " ", "\r", " 1"];
    let pick = |draw: &mut Draw, words: &[&'static str]| words[draw.below(words.len())];
    let (mut read, mut refused) = (0, 0);
    for seed in 1..=20_000u64 {
        let mut draw = Draw(seed);
        let mut text = pick(&mut draw, &HEADS).to_owned();
        if text.eq_ignore_ascii_case("verified") || draw.below(4) == 0 {
            for words in [&GAPS[..], &NUMBERS[..], &GAPS[..], &NUMBERS[..]] {
                text.push_str(pick(&mut draw, words));
            }
        }
        text.push_str(pick(&mut draw, &TAILS));
        match CopyMark::parse(&text) {
            Some(mark) => {
                read += 1;
                assert_eq!(mark.to_string(), text, "seed {seed}");
            }
            None => refused += 1,
        }
    }
    assert!(
        read > 500 && refused > 5_000,
        "{read} read, {refused} refused"
    );
}

/// The mark of each outcome of a verification: a copy that fails has none, because it never
/// loads.
#[test]
fn the_mark_of_each_outcome() {
    let (scheme, algorithm) = (Scheme::Simple, HashAlgorithm::Sha512);
    assert_eq!(
        CopyMark::of(&ZonemdOutcome::Verified { scheme, algorithm }),
        Some(CopyMark::Verified { scheme, algorithm })
    );
    assert_eq!(CopyMark::of(&ZonemdOutcome::Absent), Some(CopyMark::Absent));
    assert_eq!(
        CopyMark::of(&ZonemdOutcome::Unsupported {
            pairs: vec![(1, 240)]
        }),
        Some(CopyMark::Unsupported)
    );
    for failure in [
        ZonemdFailure::Digest { scheme, algorithm },
        ZonemdFailure::Malformed { octets: 5 },
        ZonemdFailure::NoSoa { count: 0 },
    ] {
        assert_eq!(CopyMark::of(&ZonemdOutcome::Failed(failure)), None);
    }
}
