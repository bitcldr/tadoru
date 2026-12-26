//! The tests of the transport of a copy on the disk: a stage over TLS or QUIC names it in the
//! header and in [`Staged::over`], a stage over TCP writes no line, the deadline still moves in
//! place, a copy of a build before the line reads as TCP, and a word that this build does not know
//! reads and serves where a value that is not a word is damage.

use std::path::Path;

use zone::copy::StoredOver;

use super::*;

/// The copy of `home.arpa` over TCP, as the writer of a build before the line wrote it.
const FORM_2_TCP: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../zone/src/copy/file/fixtures/form2-tcp.zone"
));

/// The copy of `home.arpa` over TLS, as this build writes it.
const FORM_2_TLS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../zone/src/copy/file/fixtures/form2-tls.zone"
));

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

fn from() -> SocketAddr {
    "10.0.0.53:853".parse().unwrap()
}

/// A time `seconds` past 2026-11-29T10:00:00Z.
fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_946_400 + seconds)
}

/// The copy of the fixtures.
fn copy() -> Copy {
    let text = "$TTL 300\n@ IN SOA ns admin 2026112901 3600 600 604800 300\n@ IN NS ns\n\
                ns IN A 192.0.2.1\n";
    let zone = zone::Zone::read(id(), apex(), text).unwrap();
    Copy::whole(id(), apex(), zone.holds().cloned().collect()).unwrap()
}

fn key() -> Name<'static> {
    Name::from_text("xfr.example.").unwrap()
}

/// `text` as `secondary.zone` of the zone under `root`.
fn place(root: &Path, text: &str) {
    let file = path(root, &id());
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, text).unwrap();
}

/// A stage over TLS names the transport in [`Staged::over`] before the install, and the copy in
/// place reads it back. Breaks: `Staged::over` gives `tcp`; `stage_keyed` drops the transport.
#[test]
fn a_stage_over_tls_names_its_transport() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let staged = stage_keyed(
        root,
        &id(),
        &copy(),
        from(),
        at(0),
        at(600),
        CopyMark::Absent,
        None,
        CopyOver::Tls,
    )
    .unwrap();
    assert_eq!(staged.over(), CopyOver::Tls);
    staged.install().unwrap();
    let text = std::fs::read_to_string(path(root, &id())).unwrap();
    assert_eq!(text.split_inclusive('\n').nth(6), Some(";over=tls\n"));
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().over(), StoredOver::Known(CopyOver::Tls));
    let stored = read_at_start(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().over(), StoredOver::Known(CopyOver::Tls));
}

/// A stage of a copy over TCP writes no line of the transport, and names `tcp`. Break: `stage`
/// writes `;over=tcp`.
#[test]
fn a_stage_over_tcp_writes_no_line() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let staged = stage(
        root,
        &id(),
        &copy(),
        from(),
        at(0),
        at(604_800),
        CopyMark::Verified {
            scheme: zone::zonemd::Scheme::Simple,
            algorithm: zone::zonemd::HashAlgorithm::Sha384,
        },
    )
    .unwrap();
    assert_eq!(staged.over(), CopyOver::Tcp);
    staged.install().unwrap();
    let text = std::fs::read_to_string(path(root, &id())).unwrap();
    assert_eq!(text, FORM_2_TCP);
    let keyed = stage_keyed(
        root,
        &id(),
        &copy(),
        from(),
        at(0),
        at(600),
        CopyMark::Absent,
        Some(&key()),
        CopyOver::Tcp,
    )
    .unwrap();
    assert_eq!(keyed.over(), CopyOver::Tcp);
    let text = std::fs::read_to_string(keyed.path()).unwrap();
    assert!(!text.contains(";over="), "{text}");
}

/// The deadline of a staged copy over QUIC with a key moves in place: the text after the move
/// is the text before it in every octet but those of the stamp of the deadline, and still reads
/// with its transport. Breaks: the offset of the stamp one octet off; the line of the transport
/// before `;expires=`.
#[test]
fn the_deadline_moves_in_place_in_a_copy_over_quic() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut staged = stage_keyed(
        root,
        &id(),
        &copy(),
        from(),
        at(0),
        at(600),
        CopyMark::Absent,
        Some(&key()),
        CopyOver::Quic,
    )
    .unwrap();
    let before = std::fs::read(staged.path()).unwrap();
    let old = b";expires=2026-11-29T10:10:00Z\n";
    let start = before
        .windows(old.len())
        .position(|window| window == old)
        .unwrap()
        + ";expires=".len();
    staged.set_expires(at(900)).unwrap();
    let after = std::fs::read(staged.path()).unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after[..start], before[..start]);
    assert_eq!(after[start + 20..], before[start + 20..]);
    assert_eq!(&after[start..start + 20], b"2026-11-29T10:15:00Z");
    let text = String::from_utf8(after).unwrap();
    let lines: Vec<&str> = text.split_inclusive('\n').take(8).collect();
    assert_eq!(lines[6..], [";tsig=xfr.example.\n", ";over=quic\n"]);
    let header = CopyHeader::read(&text).unwrap();
    assert_eq!(header.over(), StoredOver::Known(CopyOver::Quic));
    assert_eq!(header.expires(), at(900));
}

/// The copy of a build before the line reads at a start and after it as over TCP, and a line
/// whose value is not a word is a damaged copy, which a start moves aside. Break: accept a value
/// that is not a word.
#[test]
fn a_copy_of_a_build_before_the_line_reads_and_a_bad_value_is_damage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    place(root, FORM_2_TCP);
    let tcp = StoredOver::Known(CopyOver::Tcp);
    let stored = read_at_start(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().over(), tcp);
    assert_eq!(stored.copy(), &copy());
    let stored = read(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().over(), tcp);
    place(root, &FORM_2_TLS.replacen(";over=tls\n", ";over=TLS\n", 1));
    for unread in [
        read(root, &id(), &apex(), Signer::Refused).unwrap_err(),
        read_at_start(root, &id(), &apex(), Signer::Refused).unwrap_err(),
    ] {
        assert!(matches!(unread, CopyUnread::Copy { .. }), "{unread:?}");
        assert!(unread.damaged(), "{unread:?}");
    }
}

/// A word that this build does not know reads at a start as `unknown`: no refusal, so no move
/// aside, and the file keeps its bytes. Break: refuse an unknown word.
#[test]
fn a_word_that_this_build_does_not_know_reads_at_a_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let text = FORM_2_TLS.replacen(";over=tls\n", ";over=doh9\n", 1);
    place(root, &text);
    let stored = read_at_start(root, &id(), &apex(), Signer::Refused)
        .unwrap()
        .unwrap();
    assert_eq!(stored.header().over(), StoredOver::Unknown);
    assert_eq!(stored.copy(), &copy());
    assert_eq!(stored.deadline(), stored.header().expires());
    assert_eq!(std::fs::read_to_string(path(root, &id())).unwrap(), text);
    assert!(!damaged_path(root, &id()).exists());
}
