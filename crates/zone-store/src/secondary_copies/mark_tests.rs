//! The tests of the mark of a copy on the disk: each mark that a stage writes reads back at a start,
//! and a copy of form 1, which an older build wrote, reads with no mark.

use std::path::Path;

use zone::zonemd::{HashAlgorithm, Scheme};

use super::*;

fn id() -> ZoneId {
    ZoneId::new("corp").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("corp.example").unwrap()
}

fn from() -> SocketAddr {
    "10.0.0.53:53".parse().unwrap()
}

/// A time `seconds` past 2026-11-29T10:00:00Z.
fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_946_400 + seconds)
}

/// The copy of corp.example at `serial`.
fn copy(serial: u32) -> Copy {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 10.0.0.53\nwww IN A 192.0.2.{serial}\n"
    );
    let zone = zone::Zone::read(id(), apex(), &text).unwrap();
    Copy::whole(id(), apex(), zone.holds().cloned().collect()).unwrap()
}

/// Each mark that a verification can give, with the line that holds it.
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

fn install(root: &Path, serial: u32, mark: CopyMark) {
    stage(root, &id(), &copy(serial), from(), at(0), at(600), mark)
        .unwrap()
        .install()
        .unwrap();
}

/// Each mark goes into the copy file as its sixth line, and a start reads it back with the copy.
/// A later copy replaces the mark with its own, so a mark is never left from the copy before.
#[test]
fn each_mark_writes_and_reads_back() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for (serial, (mark, line)) in (1..).zip(marks()) {
        install(root, serial, mark);
        let text = std::fs::read_to_string(path(root, &id())).unwrap();
        assert_eq!(
            text.split_inclusive('\n').nth(5),
            Some(&format!(";zonemd={line}\n")[..]),
            "{text}"
        );
        assert!(
            text.starts_with(";tadoru secondary copy, form 2\n"),
            "{text}"
        );
        let stored = read(root, &id(), &apex(), Signer::Refused)
            .unwrap()
            .unwrap();
        assert_eq!(stored.header().mark(), Some(mark), "{line}");
        assert_eq!(stored.copy().zone().soa().serial.value(), serial);
        assert_eq!(stored.deadline(), at(600));
    }
}

/// A copy of form 1, the five header lines that an older build wrote, reads with no mark, as the
/// same copy and with the same deadline as the copy of form 2 that it came from. A check of it
/// still gives the deadline.
#[test]
fn a_copy_of_form_1_reads_with_no_mark() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    install(
        root,
        7,
        CopyMark::Verified {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        },
    );
    let marked = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    let text = std::fs::read_to_string(path(root, &id())).unwrap();
    let older = text
        .replacen(
            ";tadoru secondary copy, form 2\n",
            ";tadoru secondary copy, form 1\n",
            1,
        )
        .replacen(";zonemd=verified 1 1\n", "", 1);
    assert_eq!(older.lines().count() + 1, text.lines().count());
    std::fs::write(path(root, &id()), &older).unwrap();
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().mark(), None);
    assert_eq!(stored.copy(), marked.copy());
    assert_eq!(stored.deadline(), at(600));
    assert_eq!(stored.header().serial(), marked.header().serial());
    assert_eq!(stored.header().expires(), marked.header().expires());

    write_checked(
        root,
        &id(),
        &Checked::new(Serial::new(7), at(60), at(900), from()),
    )
    .unwrap();
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!((stored.header().mark(), stored.deadline()), (None, at(900)));
}
