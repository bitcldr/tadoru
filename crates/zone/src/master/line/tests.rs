use super::*;
use crate::{Zone, ZoneId};

fn record(text: &str) -> (Name<'static>, Option<Ttl>, RData<'static>) {
    match read_line(text) {
        Ok(Line::Record {
            owner,
            lifetime,
            rdata,
        }) => (owner, lifetime, rdata),
        other => panic!("{text}: {other:?}"),
    }
}

fn refusal(text: &str) -> LineError {
    read_line(text).expect_err(text)
}

/// A line reads with or without its lifetime and its class, in either order, in the generic form
/// too, and a quoted string holds a semicolon and parentheses.
#[test]
fn a_line_reads_with_or_without_a_lifetime_and_a_class() {
    let a = RData::A(std::net::Ipv4Addr::new(192, 0, 2, 10));
    for (text, lifetime) in [
        ("www.example.com. 300 IN A 192.0.2.10", Some(300)),
        ("www.example.com. IN 300 A 192.0.2.10", Some(300)),
        ("www.example.com. in A 192.0.2.10", None),
        ("www.example.com. CLASS1 1h A 192.0.2.10", Some(3600)),
        ("www.example.com. A 192.0.2.10   ", None),
        ("www.example.com. TYPE1 \\# 4 c000020a", None),
    ] {
        let (owner, stated, rdata) = record(text);
        assert_eq!(
            owner,
            Name::from_text("www.example.com.").unwrap(),
            "{text}"
        );
        assert_eq!(stated, lifetime.and_then(Ttl::new), "{text}");
        assert_eq!(rdata, a, "{text}");
    }
    let (_, _, txt) = record(r#"t.example. TXT "a;b(c)" "d""#);
    let mut wire = Vec::new();
    txt.write(&mut wire);
    assert_eq!(wire, b"\x06a;b(c)\x01d");
    let (_, _, opaque) = record("u.example. TYPE65000 \\# 3 abcdef");
    assert_eq!(opaque.record_type(), RecordType::new(65000));
}

/// The check of the bytes outside words is linear: a line takes at most one step for each octet
/// and one for each word. A line of 2,000 quoted words of ten `;` first, then the lines that made
/// the old check quadratic: 65,541 such words, and 59,998 words with one quoted word of 900,000 `;`
/// (review of task 10, R10A-1). Each answers with its record or a refusal of it.
#[test]
fn the_check_of_a_line_is_linear() {
    let quoted = |count: usize| vec!["\";;;;;;;;;;\""; count].join(" ");
    let small = format!("x.example. TXT {}", quoted(2_000));
    let words = format!("x.example. TXT {}", quoted(65_541));
    let one = format!(
        "x.example. TXT {} \"{}\"",
        vec!["a"; 59_998].join(" "),
        ";".repeat(900_000)
    );
    for text in [small, words, one] {
        super::STEPS.with(|steps| steps.set(0));
        let read = read_line(&text);
        let steps = super::STEPS.with(std::cell::Cell::get);
        let answered = matches!(read, Ok(Line::Record { .. }) | Err(LineError::Record(_)));
        assert!(answered, "a record or a refusal of it");
        assert!(steps >= text.len(), "the check ran: {steps}");
        assert!(
            steps <= 2 * text.len(),
            "{steps} steps for {} octets",
            text.len()
        );
    }
}

/// A backslash at the very end of a line escapes nothing, so the line is refused rather than read
/// without it, and so is an owner. An escaped backslash is an octet of its word (review of task
/// 10, R10AA-003).
#[test]
fn a_dangling_backslash_is_refused() {
    for text in [
        r"x.example. A 192.0.2.1\",
        r"x.example. CNAME t.example.\",
        r"x.example. A 192.0.2.1\\\",
    ] {
        assert_eq!(read_line(text), Err(LineError::DanglingEscape), "{text}");
    }
    assert_eq!(
        read_owner(r"www.example.com.\"),
        Err(LineError::DanglingEscape)
    );
    let (owner, _, _) = record(r"x\\.example. A 192.0.2.1");
    assert_eq!(owner.labels().next(), Some(&b"x\\"[..]));
    assert!(matches!(
        read_line(r"x.example. A 192.0.2.1\\"),
        Err(LineError::Record(_))
    ));
}

/// Each line of another form is refused, with what is wrong.
#[test]
fn each_line_of_another_form_is_refused() {
    let line = "www.example.com. 300 IN A 192.0.2.1";
    for (text, refused) in [
        (String::new(), LineError::Empty),
        (String::from("   "), LineError::Empty),
        (format!("{line}\n"), LineError::LineEnd),
        (format!("{line}\r"), LineError::LineEnd),
        (
            format!("{line}\nb.example. A 192.0.2.2"),
            LineError::LineEnd,
        ),
        (format!(" {line}"), LineError::NoOwner),
        (format!("{line} ; a note"), LineError::Comment),
        (format!("{line};"), LineError::Comment),
        (format!(";off {line}"), LineError::Comment),
        (
            format!("{line} ;refreshed=2026-10-01T00:00:00Z"),
            LineError::Comment,
        ),
        (
            String::from("www.example.com. ( 300 IN A 192.0.2.1 )"),
            LineError::Parenthesis,
        ),
        (
            String::from("( www.example.com. 300 IN A 192.0.2.1 )"),
            LineError::Parenthesis,
        ),
        (String::from("$TTL 300"), LineError::Directive),
        (String::from("$ORIGIN example.com."), LineError::Directive),
        (String::from("$INCLUDE other.zone"), LineError::Directive),
        (String::from("www 300 IN A 192.0.2.1"), LineError::Relative),
        (String::from("@ 300 IN A 192.0.2.1"), LineError::Relative),
    ] {
        assert_eq!(read_line(&text), Err(refused), "{text:?}");
    }
    for (text, wanted) in [
        ("www.example.com. CH A 192.0.2.1", "is not the IN class"),
        ("www.example.com. 300", "holds a name and no record"),
        ("www.example.com. A", "needs more words"),
        ("www.example.com. A 300.0.0.1", "is not an address"),
        (
            "www.example.com. A 192.0.2.1 b.example. A 192.0.2.2",
            "takes fewer words",
        ),
        ("x.example. OPT \\# 0", "not the data of a record"),
        ("x.example. FOO 1", "is not a record type"),
        ("x.example. TYPE65000 1 2", "has no text form"),
        ("x.example. 99999999999 A 192.0.2.1", "is not a lifetime"),
        ("x.example. ANAME", "holds one name"),
        ("x.example. \"A\" 192.0.2.1", "a quoted word"),
    ] {
        let refused = refusal(text);
        assert!(
            matches!(refused, LineError::Record(_)),
            "{text}: {refused:?}"
        );
        assert!(refused.to_string().contains(wanted), "{text}: {refused}");
    }
}

/// A relative name or `@` is refused wherever it is in the data, for each held type that holds a
/// name, and the same line with every name absolute reads. A type with no name in its data is the
/// control.
#[test]
fn a_relative_name_in_the_data_is_refused_for_each_type() {
    for (relative, absolute) in [
        ("NS ns", "NS ns.example."),
        ("NS @", "NS example."),
        ("CNAME target", "CNAME target.example."),
        ("DNAME other", "DNAME other.example."),
        ("PTR host", "PTR host.example."),
        ("MX 10 mail", "MX 10 mail.example."),
        ("SRV 0 5 5060 sip", "SRV 0 5 5060 sip.example."),
        (
            "SOA ns admin.example. 1 3600 600 604800 300",
            "SOA ns.example. admin.example. 1 3600 600 604800 300",
        ),
        (
            "SOA ns.example. admin 1 3600 600 604800 300",
            "SOA ns.example. admin.example. 1 3600 600 604800 300",
        ),
        ("RP admin txt.example.", "RP admin.example. txt.example."),
        ("RP admin.example. txt", "RP admin.example. txt.example."),
        (
            r#"NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp"#,
            r#"NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example."#,
        ),
        ("SVCB 1 svc alpn=h2", "SVCB 1 svc.example. alpn=h2"),
        ("HTTPS 1 web", "HTTPS 1 web.example."),
    ] {
        assert_eq!(
            read_line(&format!("x.example. 300 IN {relative}")),
            Err(LineError::Relative),
            "{relative}"
        );
        record(&format!("x.example. 300 IN {absolute}"));
    }
    for control in [
        r#"TXT "relative" "@""#,
        r#"CAA 0 issue "letsencrypt.org""#,
        r#"URI 10 1 "ftp://ftp1.example.com/public""#,
        "A 192.0.2.1",
    ] {
        record(&format!("x.example. 300 IN {control}"));
    }
}

/// A byte that a backslash escapes stays in its word: `\;`, `\(`, `\)`, `\@` and `\$` in an owner
/// and in a name of the data read as the bytes of a label, and the line of the record that they
/// make reads back to the same record (review of the plan of task 10, T10P-005).
#[test]
fn an_escaped_byte_stays_in_its_word() {
    let text = r"a\;b\(c\)\@d\$e.example. 300 IN MX 10 m\;x\$\@\(\).example.";
    let (owner, _, rdata) = record(text);
    assert_eq!(owner.labels().next(), Some(&b"a;b(c)@d$e"[..]));
    let RData::Mx { exchange, .. } = &rdata else {
        panic!("{rdata:?}");
    };
    assert_eq!(exchange.labels().next(), Some(&b"m;x$@()"[..]));
    let made = dns_proto::Record::new(owner, dns_proto::Class::IN, Ttl::new(300).unwrap(), rdata);
    assert_eq!(Zone::master_line(&made), text);
    record(r"\$TTL.example. A 192.0.2.1");
    record(r"\@.example. A 192.0.2.1");
    assert_eq!(read_line(r"\@ A 192.0.2.1"), Err(LineError::Relative));
}

/// An ANAME, and a record of a type that a signer makes in either form, are named apart, so the
/// route refuses them by their rules. The names of an ANAME follow the rule of every line.
#[test]
fn an_aname_and_a_signer_type_are_named_apart() {
    assert_eq!(
        read_line("x.example. 300 ANAME lb.example.net."),
        Ok(Line::Aname)
    );
    assert_eq!(
        read_line("x.example. aname lb.example.net."),
        Ok(Line::Aname)
    );
    assert_eq!(read_line("x.example. ANAME lb"), Err(LineError::Relative));
    assert_eq!(
        read_line("x ANAME lb.example.net."),
        Err(LineError::Relative)
    );
    for (text, rtype) in [
        ("x.example. DNSKEY 257 3 13 AAAA", RecordType::DNSKEY),
        ("x.example. TYPE46 \\# 0", RecordType::RRSIG),
        ("x.example. NSEC next.example. A", RecordType::NSEC),
        ("x.example. NSEC", RecordType::NSEC),
        ("x.example. NSEC3PARAM 1 0 0 -", RecordType::NSEC3PARAM),
        (
            "x.example. RRSIG A 13 2 300 20261101000000 20261001000000 12345 signer.example. AbCd",
            RecordType::RRSIG,
        ),
    ] {
        assert_eq!(read_line(text), Ok(Line::Signed(rtype)), "{text}");
    }
    // The name of the data of a signer type follows the rule of every name: a relative one is a
    // relative name, not a type that a signer makes (review of task 10, R10A-2).
    for text in [
        "x.example. NSEC next A",
        "x.example. NSEC @ A",
        "x.example. RRSIG A 13 2 300 20261101000000 20261001000000 12345 signer AbCd",
    ] {
        assert_eq!(read_line(text), Err(LineError::Relative), "{text}");
    }
}

/// The owner of a `set_ttl` item is one absolute name.
#[test]
fn an_owner_is_one_absolute_name() {
    assert_eq!(
        read_owner("www.Example.com."),
        Ok(Name::from_text("www.example.com.").unwrap())
    );
    assert_eq!(
        read_owner(r"a\ b.example."),
        Ok(Name::from_text(r"a\ b.example.").unwrap())
    );
    for (text, refused) in [
        ("www", LineError::Relative),
        ("@", LineError::Relative),
        ("a.example. b.example.", LineError::NotOneName),
        ("a.example. 300", LineError::NotOneName),
        ("", LineError::Empty),
        (" a.example.", LineError::NoOwner),
        ("a.example. ;", LineError::Comment),
        ("a.example.\n", LineError::LineEnd),
    ] {
        assert_eq!(read_owner(text), Err(refused), "{text:?}");
    }
}

/// A zone of every held type, a type that only the generic form holds, a record turned off, and
/// labels that need escapes, each held as the reader of a zone file read it.
const EVERY: &str = r#"$TTL 300
@        IN SOA   ns admin ( 7 3600 600 604800 300 )
@        IN NS    ns
@        IN MX    10 mail
@     60 IN TXT   "v=spf1 -all" "say \"hi\"; \200"
@        IN CAA   0 issue "letsencrypt.org"
@        IN HTTPS 1 . alpn="h3,h2" ipv4hint=192.0.2.1
ns       IN A     192.168.1.1
ns       IN AAAA  2001:db8::1
mail     IN A     192.168.1.2
files    IN CNAME ns
_sip._udp IN SRV  0 5 5060 sip
sip      IN A     192.168.1.5
host     IN HINFO "ARM" "Linux"
host     IN RP    admin.home.arpa. info.home.arpa.
host     IN SSHFP 4 2 9D3E11F6A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293AB2E1
_443._tcp IN TLSA 3 1 1 2BB183AF0718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F904A3C
nap      IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.home.arpa.
nets     IN APL   1:192.168.0.0/16 !1:192.168.1.0/24
svc      IN SVCB  1 svc.example.com. alpn=h2 port=8443
ftp      IN URI   10 1 "ftp://ftp1.example.com/public"
dh       IN DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=
10.1     IN PTR   a\;b\(c\)\@d\$e
old      IN DNAME example.net.
lab      IN NS    ns.lab
lab      IN DS    12345 13 2 3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566
ns.lab   IN A     192.168.5.2
unknown  IN TYPE65000 \# 3 ABCDEF
a\;b\(c\)\@d\$e IN A 192.168.1.30
MiXeD    IN A     192.168.1.33
;off gone IN A 192.168.1.34
"#;

/// The line of `Zone::master_line` of each record of a zone, served or turned off, reads back to
/// its record: the owner in its case, the lifetime and the data. The zone holds every type that a
/// zone file reads in text form, so no type of the list is left out.
#[test]
fn every_record_of_a_zone_reads_back_from_its_master_line() {
    let apex = Name::from_text("home.arpa.").unwrap();
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), apex, EVERY).unwrap();
    let mut types: Vec<RecordType> = Vec::new();
    for held in zone.holds().chain(zone.turned_off().iter()) {
        let text = Zone::master_line(held);
        let (owner, lifetime, rdata) = record(&text);
        assert!(owner.eq_exact(&held.name), "{text}");
        assert_eq!(lifetime, Some(held.ttl), "{text}");
        assert_eq!(rdata, held.rdata, "{text}");
        types.push(held.record_type());
    }
    for held in super::super::HELD {
        assert!(types.contains(&held), "{held} is in no line");
    }
    assert!(types.contains(&RecordType::new(65000)));
    assert_eq!(zone.turned_off().len(), 1);
}

/// The seeds of the fuzz target `edit_line`: the master line of each record of [`EVERY`], a line
/// of each refusal and a long line of quoted `;`, written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` and held
/// to the reader here.
#[test]
fn seeds_for_the_edit_line_target() {
    let apex = Name::from_text("home.arpa.").unwrap();
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), apex, EVERY).unwrap();
    // The zone holds its records in no fixed order, so the lines are sorted before they are named.
    let mut lines: Vec<String> = zone
        .holds()
        .chain(zone.turned_off().iter())
        .map(Zone::master_line)
        .collect();
    lines.sort();
    let mut seeds: Vec<(String, String)> = lines
        .into_iter()
        .enumerate()
        .map(|(at, line)| (format!("line-{at:02}"), line))
        .collect();
    for (label, text) in [
        ("relative", "www 300 IN A 192.0.2.1"),
        ("comment", "www.example.com. A 192.0.2.1 ; a note"),
        ("parenthesis", "www.example.com. ( A 192.0.2.1 )"),
        (
            "escapes",
            r"a\;b\(c\)\@d\$e.example. 300 IN MX 10 m\;x\$.example.",
        ),
        ("aname", "x.example. ANAME lb.example.net."),
        ("signed", "x.example. TYPE46 \\# 0"),
        ("directive", "$TTL 300"),
        ("dangling", "x.example. A 192.0.2.1\\"),
    ] {
        seeds.push((label.to_owned(), text.to_owned()));
    }
    // A long line of quoted `;`, which made the check of the bytes outside words quadratic, so a
    // campaign takes inputs of its length (review of task 10, R10A-1).
    seeds.push((
        String::from("long-semicolons"),
        format!("x.example. TXT {}", vec!["\";;;;;;;;;;\""; 8_192].join(" ")),
    ));
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/edit_line");
    for (label, text) in seeds {
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(&label), &text).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(dir.join(&label)).unwrap(),
            text,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
