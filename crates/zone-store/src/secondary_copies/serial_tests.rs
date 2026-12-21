//! The tests of [`stored_serial`], the serial that the header of a copy names with no record
//! read: each arm of the file that stands at `secondary.zone`.

use super::*;

fn id() -> ZoneId {
    ZoneId::new("root").unwrap()
}

/// The header of form 2 at `serial`, then the line of one record.
fn form_2(serial: &str) -> String {
    format!(
        ";tadoru secondary copy, form 2\n;serial={serial}\n;from=192.0.32.132:53\n\
         ;transferred=2026-11-30T10:00:00Z\n;expires=2026-12-07T10:00:00Z\n;zonemd=verified 1 1\n\
         . 86400 IN NS a.root-servers.net.\n"
    )
}

/// Write `content` as the `secondary.zone` of the zone under `dir`.
fn standing(dir: &Path, content: &[u8]) {
    let file = path(dir, &id());
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, content).unwrap();
}

/// A header of form 2 and one of form 1 give their serial, and so does a header whose file is
/// longer than the prefix read, which reads the header alone. The control of the arms below.
#[test]
fn a_header_of_either_form_gives_its_serial() {
    let dir = tempfile::tempdir().unwrap();
    standing(dir.path(), form_2("2026113000").as_bytes());
    assert_eq!(
        stored_serial(dir.path(), &id()).unwrap(),
        Some(Serial::new(2_026_113_000))
    );
    let form_1 = ";tadoru secondary copy, form 1\n;serial=7\n;from=192.0.32.132:53\n\
         ;transferred=2026-11-30T10:00:00Z\n;expires=2026-12-07T10:00:00Z\n\
         . 86400 IN NS a.root-servers.net.\n";
    standing(dir.path(), form_1.as_bytes());
    assert_eq!(
        stored_serial(dir.path(), &id()).unwrap(),
        Some(Serial::new(7))
    );
    let mut long = form_2("9").into_bytes();
    long.resize(long.len() + Copy::MAX_HEADER + 2 * Copy::MAX_LINE, b'x');
    standing(dir.path(), &long);
    assert_eq!(
        stored_serial(dir.path(), &id()).unwrap(),
        Some(Serial::new(9))
    );
}

/// No file, an empty file, a header cut short and a damaged header each give no serial, so a
/// move aside of the copy of one serial moves none of them. Break: a header that does not read
/// taken as a match.
#[test]
fn a_file_with_no_header_that_reads_gives_no_serial() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(stored_serial(dir.path(), &id()).unwrap(), None);
    standing(dir.path(), b"");
    assert_eq!(stored_serial(dir.path(), &id()).unwrap(), None);
    standing(dir.path(), b";tadoru secondary copy, form 2\n;serial=5\n");
    assert_eq!(stored_serial(dir.path(), &id()).unwrap(), None);
    standing(dir.path(), form_2("5x").as_bytes());
    assert_eq!(stored_serial(dir.path(), &id()).unwrap(), None);
    standing(dir.path(), &[0xff; 64]);
    assert_eq!(stored_serial(dir.path(), &id()).unwrap(), None);
}

/// A link and a directory at the name of the copy are refused as the reader of a copy refuses
/// them, and no link is followed. Break: the refusal of the place taken as no copy.
#[test]
fn a_link_or_a_directory_at_the_copy_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("elsewhere");
    std::fs::write(&target, form_2("5")).unwrap();
    let file = path(dir.path(), &id());
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &file).unwrap();
    let linked = stored_serial(dir.path(), &id());
    assert!(matches!(linked, Err(PlaceError::Link(_))), "{linked:?}");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let directory = stored_serial(dir.path(), &id());
    assert!(
        matches!(directory, Err(PlaceError::Directory(_))),
        "{directory:?}"
    );
}

/// A header of form 3 reads to its eighth line, the line of the transport, as the reader of the
/// whole copy reads it: a word gives the serial, and a value that is not a word gives none. Break:
/// the cut after the seventh line feed, which reads the bad line as no line.
#[test]
fn a_header_of_form_3_reads_its_line_of_the_transport() {
    let dir = tempfile::tempdir().unwrap();
    let form_3 = |over: &str| {
        format!(
            ";tadoru secondary copy, form 3\n;serial=11\n;from=192.0.32.132:853\n\
             ;transferred=2026-11-30T10:00:00Z\n;expires=2026-12-07T10:00:00Z\n;zonemd=absent\n\
             ;tsig=xfr.example.\n;over={over}\n. 86400 IN NS a.root-servers.net.\n"
        )
    };
    standing(dir.path(), form_3("quic").as_bytes());
    assert_eq!(
        stored_serial(dir.path(), &id()).unwrap(),
        Some(Serial::new(11))
    );
    standing(dir.path(), form_3("QUIC").as_bytes());
    assert_eq!(stored_serial(dir.path(), &id()).unwrap(), None);
}
