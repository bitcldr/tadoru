//! The tests of the files of the copy of a local root: a signed root staged, installed and read
//! back with the records of its signer, a place that holds no copy of the root, and the file of a
//! secondary at the same zone, which does not read as a root.

use std::path::Path;

use dns_proto::{RData, RecordType};

use super::*;

fn id() -> ZoneId {
    ZoneId::new("root").unwrap()
}

const MARK: CopyMark = CopyMark::Verified {
    scheme: zone::zonemd::Scheme::Simple,
    algorithm: zone::zonemd::HashAlgorithm::Sha384,
};

fn from() -> SocketAddr {
    "192.0.32.132:53".parse().unwrap()
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_946_400 + seconds)
}

/// A small signed root as the text of a copy, each record of its signer in the generic form: the
/// apex with its SOA, its NS, its key, the signature over its SOA, its NSEC, its ZONEMD and the
/// signature over the ZONEMD, then `com.` and the address of its server.
const SIGNED_ROOT: &str = ";tadoru secondary copy, form 2\n;serial=2026113000\n\
    ;from=192.0.32.132:53\n;transferred=2026-11-30T10:00:00Z\n;expires=2026-12-07T10:00:00Z\n\
    ;zonemd=verified 1 1\n\
    . 86400 IN SOA a.root-servers.net. nstld.verisign-grs.com. 2026113000 1800 900 604800 86400\n\
    . 518400 IN NS a.root-servers.net.\n\
    . 172800 IN DNSKEY \\# 8 0101030803010001\n\
    . 86400 IN RRSIG \\# 23 00060800000151806A00000069000000303900ABABABAB\n\
    . 86400 IN RRSIG \\# 23 003F0800000151806A00000069000000303900CDCDCDCD\n\
    . 86400 IN NSEC \\# 14 03434F4D00000722000000000380\n\
    . 86400 IN ZONEMD 2026113000 1 1 \
    3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C3C\n\
    com. 172800 IN NS ns.com.\n\
    ns.com. 172800 IN A 192.0.2.53\n";

fn signed_root() -> RootRecords {
    RootRecords::read(id(), SIGNED_ROOT).unwrap().1
}

/// The exact wire forms of the records of `copy`, sorted.
fn exact(copy: &RootRecords) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = copy
        .received()
        .map(|record| {
            let mut out = Vec::new();
            record.write(&mut out).unwrap();
            out
        })
        .collect();
    forms.sort_unstable();
    forms
}

fn stage_and_install(root: &Path, copy: &RootRecords) {
    stage(root, &id(), copy, from(), at(0), at(604_800), MARK)
        .unwrap()
        .install()
        .unwrap();
}

/// A signed root, staged, installed and read back, is the same copy in each exact form, with each
/// RRSIG, NSEC and DNSKEY as the variant of its type, the same witness digest, its mark and its
/// deadline. A start reads it the same way. Breaks: read the copy of a root through `Copy::read`,
/// which refuses a signed copy, and turn off the flag of a copy in the reader of its records.
#[test]
fn a_signed_root_staged_and_read_back_holds_its_signer_records() {
    let dir = tempfile::tempdir().unwrap();
    let copy = signed_root();
    stage_and_install(dir.path(), &copy);
    let stored = read_root(dir.path(), &id()).unwrap().unwrap();
    assert_eq!(stored.copy(), &copy);
    assert_eq!(exact(stored.copy()), exact(&copy));
    assert_eq!(stored.copy().digest(), copy.digest());
    assert_eq!(stored.header().mark(), Some(MARK));
    assert_eq!(stored.deadline(), at(604_800));
    let signer: Vec<RecordType> = stored
        .copy()
        .received()
        .filter(|record| match record.record_type() {
            RecordType::RRSIG => matches!(record.rdata, RData::Rrsig(_)),
            RecordType::NSEC => matches!(record.rdata, RData::Nsec(_)),
            RecordType::DNSKEY => matches!(record.rdata, RData::Dnskey(_)),
            _ => false,
        })
        .map(|record| record.record_type())
        .collect();
    assert_eq!(signer.len(), 4, "{signer:?}");
    let started = read_root_at_start(dir.path(), &id()).unwrap().unwrap();
    assert_eq!(started.into_copy(), copy);
}

/// No file is no copy. A file that is not text is damaged, and so is a text that is no copy.
/// Break: take a text that is not UTF-8 as no copy.
#[test]
fn a_root_copy_that_is_not_text_or_no_copy_reads_as_damaged() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_root(dir.path(), &id()).unwrap().is_none());
    stage_and_install(dir.path(), &signed_root());
    let file = path(dir.path(), &id());
    std::fs::write(&file, [0xff, 0xfe, 0x00]).unwrap();
    let unread = read_root_at_start(dir.path(), &id()).unwrap_err();
    assert!(matches!(unread, CopyUnread::NotText(_)), "{unread:?}");
    assert!(unread.damaged());
    std::fs::write(&file, "no copy\n").unwrap();
    let unread = read_root_at_start(dir.path(), &id()).unwrap_err();
    assert!(matches!(unread, CopyUnread::Copy { .. }), "{unread:?}");
    assert!(unread.damaged());
}

/// The file of a secondary that a revision before held at the same zone does not read as a root:
/// its SOA is below the root. It is damaged, so a start moves it aside. Break: the read of a root
/// skips the rule of the SOA of `RootRecords::whole`.
#[test]
fn the_file_of_a_secondary_at_the_id_does_not_read_as_a_root() {
    let dir = tempfile::tempdir().unwrap();
    let apex = Name::from_text("corp.example").unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 10.0.0.53\n";
    let zone = zone::Zone::read(id(), apex.clone(), text).unwrap();
    let secondary = Copy::whole(id(), apex, zone.holds().cloned().collect()).unwrap();
    stage(
        dir.path(),
        &id(),
        &secondary,
        from(),
        at(0),
        at(60),
        CopyMark::Absent,
    )
    .unwrap()
    .install()
    .unwrap();
    let unread = read_root_at_start(dir.path(), &id()).unwrap_err();
    let CopyUnread::Copy { source, .. } = &unread else {
        panic!("{unread:?}");
    };
    assert!(
        matches!(
            **source,
            CopyReadError::Refused(zone::copy::CopyError::Zone(
                zone::ZoneError::SoaPlace { .. }
            ))
        ),
        "{source:?}"
    );
    assert!(unread.damaged());
}
