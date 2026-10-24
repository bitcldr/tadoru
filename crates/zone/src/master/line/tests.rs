use super::*;
use crate::Zone;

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
