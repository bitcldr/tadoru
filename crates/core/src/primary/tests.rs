use super::*;

fn read(text: &str) -> EncryptedPrimary {
    EncryptedPrimary::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn refused(text: &str) -> PrimaryError {
    match EncryptedPrimary::parse(text) {
        Ok(read) => panic!("{text} read as {read:?}"),
        Err(error) => error,
    }
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// Each form reads, with its transport, its name and its address, and the port is 853 for both
/// schemes where the entry names none. Breaks: the default port of HTTPS; the scheme ignored.
#[test]
fn each_form_reads_with_its_port() {
    let named = read("tls://ns1.corp.example (10.0.0.53)");
    assert_eq!(named.protocol(), PrimaryProtocol::Tls);
    assert_eq!(named.address(), &at("10.0.0.53:853"));
    assert_eq!(named.name(), &PeerName::parse("ns1.corp.example").unwrap());
    // The control of the default of QUIC.
    let quic = read("quic://ns2.corp.example (10.0.0.54)");
    assert_eq!(quic.protocol(), PrimaryProtocol::Quic);
    assert_eq!(quic.address(), &at("10.0.0.54:853"));
    for (text, address) in [
        ("quic://ns2.corp.example:8853 (10.0.0.54)", "10.0.0.54:8853"),
        (
            "tls://ns1.corp.example (2001:db8::53)",
            "[2001:db8::53]:853",
        ),
        ("tls://192.0.2.53", "192.0.2.53:853"),
        ("tls://192.0.2.53:8853", "192.0.2.53:8853"),
        ("tls://[2001:db8::53]:8853", "[2001:db8::53]:8853"),
        ("tls://2001:db8::53", "[2001:db8::53]:853"),
        ("quic://[2001:db8::53]", "[2001:db8::53]:853"),
    ] {
        assert_eq!(read(text).address(), &at(address), "{text}");
    }
    let by_address = read("tls://192.0.2.53");
    assert_eq!(
        by_address.name(),
        &PeerName::Address("192.0.2.53".parse().unwrap())
    );
    // A name in capitals and with its last dot reads in lower case, as a certificate compares it.
    assert_eq!(
        read("tls://NS1.Corp.Example. (10.0.0.53)").name(),
        &PeerName::parse("ns1.corp.example").unwrap()
    );
}

/// Each refusal, in the words of a primary, beside an entry that reads. Breaks: each check taken
/// out.
#[test]
fn each_refusal_has_its_words() {
    let cases: &[(&str, PrimaryError)] = &[
        ("https://ns1 (10.0.0.53)", PrimaryError::Scheme),
        ("h3://ns1/dns-query (10.0.0.53)", PrimaryError::Scheme),
        ("tcp://10.0.0.53", PrimaryError::Scheme),
        ("TLS://ns1 (10.0.0.53)", PrimaryError::Scheme),
        ("tls://ns1 (10.0.0.53", PrimaryError::UnclosedList),
        ("tls://ns1 (ns2)", PrimaryError::BadAddress),
        ("tls://ns1 (10.0.0.53:853)", PrimaryError::BadAddress),
        (
            "tls://ns1 (0.0.0.0)",
            PrimaryError::Wildcard("0.0.0.0".parse().unwrap()),
        ),
        (
            "tls://ns1 (::ffff:0.0.0.0)",
            PrimaryError::Wildcard("::ffff:0.0.0.0".parse().unwrap()),
        ),
        ("tls://::", PrimaryError::Wildcard("::".parse().unwrap())),
        (
            "tls://ns1 (fe80::53)",
            PrimaryError::LinkLocal("fe80::53".parse().unwrap()),
        ),
        (
            "tls://[fe80::53]:853",
            PrimaryError::LinkLocal("fe80::53".parse().unwrap()),
        ),
        ("tls:// (10.0.0.53)", PrimaryError::NoName),
        ("tls://ns 1 (10.0.0.53)", PrimaryError::NoName),
        ("tls://ns1/dns-query (10.0.0.53)", PrimaryError::Path),
        ("quic://ns1/x (10.0.0.53)", PrimaryError::Path),
        ("tls://ns1:99999 (10.0.0.53)", PrimaryError::BadPort),
        ("tls://ns1:x (10.0.0.53)", PrimaryError::BadPort),
        (
            "tls://[ns1.example]:853 (10.0.0.53)",
            PrimaryError::BracketedName,
        ),
        ("tls://[192.0.2.53]:853", PrimaryError::BracketedName),
        ("tls://ns_1.example (10.0.0.53)", PrimaryError::BadName),
        ("tls://resolver.123 (10.0.0.53)", PrimaryError::BadName),
        ("tls://ns1:0 (10.0.0.53)", PrimaryError::PortZero),
        ("tls://ns1:53 (10.0.0.53)", PrimaryError::DnsPort("TLS")),
        ("quic://192.0.2.53:53", PrimaryError::DnsPort("QUIC")),
        ("tls://ns1.corp.example", PrimaryError::NoAddress),
        (
            "tls://192.0.2.53 (192.0.2.53)",
            PrimaryError::AddressWithList,
        ),
        ("tls://ns1 (10.0.0.53, 10.0.0.54)", PrimaryError::Count(2)),
    ];
    for (text, error) in cases {
        assert_eq!(&refused(text), error, "{text}");
    }
    // The words of a scheme of DoH name no path, and the words of a primary name no forwarder.
    for text in ["https://ns1 (10.0.0.53)", "h3://ns1/dns-query (10.0.0.53)"] {
        let words = refused(text).to_string();
        assert!(!words.contains("path"), "{words}");
    }
    for (_, error) in cases {
        let words = error.to_string();
        assert!(!words.contains("forwarder"), "{words}");
    }
    assert_eq!(
        PrimaryError::DnsPort("TLS").to_string(),
        "names port 53, which carries plain DNS. DNS over TLS takes another port, 853 by default"
    );
    assert_eq!(
        PrimaryError::Count(2).to_string(),
        "names 2 addresses, and an encrypted primary names one. Write one entry for each primary"
    );
}

/// The scheme is checked first, so a scheme that the reader does not take wins over every other
/// fault of the entry. Break: the scheme read after the head.
#[test]
fn the_scheme_is_checked_first() {
    assert_eq!(refused("https://ns1:53/x (0.0.0.0"), PrimaryError::Scheme);
    assert_eq!(refused("no scheme here"), PrimaryError::Scheme);
}

/// The written form reads back to the same value, for each form.
#[test]
fn the_written_form_reads_back() {
    for text in [
        "tls://ns1.corp.example (10.0.0.53)",
        "quic://ns2.corp.example:8853 (10.0.0.54)",
        "tls://ns1.corp.example (2001:db8::53)",
        "tls://192.0.2.53",
        "tls://192.0.2.53:8853",
        "quic://2001:db8::53",
        "tls://[2001:db8::53]:8853",
    ] {
        let entry = read(text);
        assert_eq!(entry.to_string(), text);
        assert_eq!(read(&entry.to_string()), entry, "{text}");
    }
}
