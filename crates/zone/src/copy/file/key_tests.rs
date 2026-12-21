//! The tests of the key of a copy, the line `;tsig=` of form 3: a copy that a key signed writes
//! form 3 and reads its key back, a copy of no key writes form 2 as before, and a line of the key
//! that does not read, or that form 2 holds, refuses the text.

use std::time::Duration;

use super::*;

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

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

fn text(key: Option<&Name<'static>>) -> String {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_946_400);
    copy().to_text_keyed(
        "10.0.0.53:53".parse().unwrap(),
        at,
        at + Duration::from_secs(604_800),
        CopyMark::Absent,
        key,
        CopyOver::Tcp,
    )
}

fn key() -> Name<'static> {
    Name::from_text("xfr.example.").unwrap()
}

#[test]
fn a_copy_that_a_key_signed_writes_form_3_and_reads_its_key_back() {
    let text = text(Some(&key()));
    assert!(
        text.starts_with(
            ";tadoru secondary copy, form 3\n;serial=2026112901\n;from=10.0.0.53:53\n"
        )
    );
    assert!(text.contains(";zonemd=absent\n;tsig=xfr.example.\nhome.arpa. "));
    let (header, read) = Copy::read(id(), apex(), &text).unwrap();
    assert_eq!(header.key(), Some(&key()));
    assert_eq!(header.mark(), Some(CopyMark::Absent));
    assert_eq!(read.zone().soa().serial, Serial::new(2026112901));
}

#[test]
fn a_copy_of_no_key_writes_form_2_as_before() {
    let text = text(None);
    assert_eq!(
        text,
        copy().to_text(
            "10.0.0.53:53".parse().unwrap(),
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_946_400),
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_946_400 + 604_800),
            CopyMark::Absent,
        )
    );
    assert!(text.starts_with(";tadoru secondary copy, form 2\n"));
    assert!(!text.contains(";tsig="));
    let (header, _) = Copy::read(id(), apex(), &text).unwrap();
    assert_eq!(header.key(), None);
}

#[test]
fn a_line_of_the_key_that_does_not_read_refuses_the_text() {
    let good = text(Some(&key()));
    let refused = CopyHeaderError::Field {
        line: 7,
        field: CopyField::Tsig,
    };
    for line in [
        ";tsig=\n",
        ";tsig=XFR.example.\n",
        ";tsig=xfr.example\n",
        ";tsig=.\n",
        ";tsig= xfr.example.\n",
        ";key=xfr.example.\n",
    ] {
        let text = good.replace(";tsig=xfr.example.\n", line);
        assert_eq!(
            CopyHeader::read(&text),
            Err(refused),
            "the line {line:?} reads"
        );
    }
    // Form 3 with no line of the key: the first record stands in its place.
    let text = good.replace(";tsig=xfr.example.\n", "");
    assert_eq!(CopyHeader::read(&text), Err(refused));
    // Form 2 with a line of the key, which no build wrote.
    let text = good.replace("form 3", "form 2");
    assert_eq!(CopyHeader::read(&text), Err(refused));
}

#[test]
fn the_header_holds_the_line_of_the_longest_key() {
    let label = "\\000".repeat(63);
    let name =
        Name::from_text(&format!("{label}.{label}.{label}.{}.", "\\000".repeat(61))).unwrap();
    let text = text(Some(&name));
    let header = text
        .split_inclusive('\n')
        .take(7)
        .map(str::len)
        .sum::<usize>();
    assert!(header <= Copy::MAX_HEADER, "{header} octets");
    let (read, _) = Copy::read(id(), apex(), &text).unwrap();
    assert_eq!(read.key(), Some(&name));
}
