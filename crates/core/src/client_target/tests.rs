use super::*;

fn read(text: &str, transport: Option<Transport>) -> ClientTarget {
    ClientTarget::parse(text, transport).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn refused(text: &str, transport: Option<Transport>) -> ClientTargetError {
    ClientTarget::parse(text, transport).expect_err(text)
}

fn socket(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// What a test reads off a target: the transport, the port, the path, the addresses, and the host
/// name of the named form.
fn parts(target: &ClientTarget) -> (Transport, u16, Option<&str>, Vec<IpAddr>, Option<&str>) {
    let name = match target {
        ClientTarget::Named(named) => Some(named.name().as_str()),
        ClientTarget::Plain(_) | ClientTarget::Encrypted(_) => None,
    };
    (
        target.transport(),
        target.port(),
        target.path().map(UrlPath::as_str),
        target.addresses().collect(),
        name,
    )
}

/// A plain address is the plain entry of `forwarders`, asked over UDP by default, or TCP.
#[test]
fn a_plain_address_is_asked_over_udp_or_tcp_at_port_53_by_default() {
    let ClientTarget::Plain(plain) = read("192.0.2.1", None) else {
        panic!("a plain target");
    };
    assert_eq!(
        (plain.address(), plain.transport()),
        (socket("192.0.2.1:53"), PlainTransport::Udp)
    );
    assert_eq!(
        read("192.0.2.1", Some(Transport::Udp)),
        read("192.0.2.1", None)
    );
    let ClientTarget::Plain(plain) = read("[2001:db8::1]:5353", Some(Transport::Tcp)) else {
        panic!("a plain target");
    };
    assert_eq!(
        (plain.address(), plain.transport()),
        (socket("[2001:db8::1]:5353"), PlainTransport::Tcp)
    );
    assert_eq!(
        parts(&read("192.0.2.1:8053", Some(Transport::Tcp))),
        (Transport::Tcp, 8053, None, vec![ip("192.0.2.1")], None)
    );
}

/// An encrypted entry reads as `Forwarder::parse` reads it, with its transport's own port.
#[test]
fn an_encrypted_entry_keeps_its_addresses_and_its_port() {
    assert_eq!(
        parts(&read("tls://dns.example (192.0.2.1, 2001:db8::2)", None)),
        (
            Transport::Tls,
            853,
            None,
            vec![ip("192.0.2.1"), ip("2001:db8::2")],
            None
        )
    );
    assert_eq!(
        parts(&read(
            "https://dns.example/dns-query (192.0.2.1)",
            Some(Transport::Https)
        )),
        (
            Transport::Https,
            443,
            Some("/dns-query"),
            vec![ip("192.0.2.1")],
            None
        )
    );
    assert_eq!(
        parts(&read("quic://dns.example:8853 (192.0.2.1)", None)),
        (Transport::Quic, 8853, None, vec![ip("192.0.2.1")], None)
    );
    let ClientTarget::Encrypted(entry) = read("tls://dns.example (192.0.2.1)", None) else {
        panic!("an encrypted entry");
    };
    assert_eq!(
        Forwarder::Encrypted(entry.entry().clone()),
        Forwarder::parse("tls://dns.example (192.0.2.1)").unwrap()
    );
}

/// A host name with no addresses waits for its lookup, alone or after a scheme, and takes the port
/// of its transport where it names none.
#[test]
fn a_host_name_takes_the_default_port_of_each_transport() {
    let cases = [
        ("dns.google", None, (Transport::Udp, 53, None)),
        (
            "dns.google",
            Some(Transport::Udp),
            (Transport::Udp, 53, None),
        ),
        (
            "dns.google",
            Some(Transport::Tcp),
            (Transport::Tcp, 53, None),
        ),
        (
            "dns.google",
            Some(Transport::Tls),
            (Transport::Tls, 853, None),
        ),
        (
            "dns.google",
            Some(Transport::Quic),
            (Transport::Quic, 853, None),
        ),
        ("dns.google:5353", None, (Transport::Udp, 5353, None)),
        (
            "dns.google:853",
            Some(Transport::Tls),
            (Transport::Tls, 853, None),
        ),
        ("tls://dns.google", None, (Transport::Tls, 853, None)),
        (
            "tls://dns.google",
            Some(Transport::Tls),
            (Transport::Tls, 853, None),
        ),
        (
            "quic://dns.google:8853",
            None,
            (Transport::Quic, 8853, None),
        ),
        (
            "https://dns.google/dns-query",
            None,
            (Transport::Https, 443, Some("/dns-query")),
        ),
        (
            "https://dns.google:8443/dns-query{?dns}",
            Some(Transport::Https),
            (Transport::Https, 8443, Some("/dns-query")),
        ),
        // Port 53 over HTTPS is a port of a web server, as for an entry of `forwarders`.
        (
            "https://dns.google:53/q",
            None,
            (Transport::Https, 53, Some("/q")),
        ),
    ];
    for (text, transport, (want, port, path)) in cases {
        assert_eq!(
            parts(&read(text, transport)),
            (want, port, path, Vec::new(), Some("dns.google")),
            "{text} over {transport:?}"
        );
    }
}

/// The name is the name of a certificate: lower case, with no trailing dot.
#[test]
fn a_host_name_is_kept_in_lower_case_with_no_trailing_dot() {
    let ClientTarget::Named(named) = read("DNS.Google.:5353", Some(Transport::Tcp)) else {
        panic!("a named target");
    };
    assert_eq!(named.name().as_str(), "dns.google");
    assert_eq!(named.port(), 5353);
    assert_eq!(
        named.protocol(),
        &ClientTransport::Plain(PlainTransport::Tcp)
    );
}

/// TLS and QUIC refuse port 53 in every form, which RFC 7858 and RFC 9250 keep for plain DNS.
#[test]
fn port_53_is_refused_for_tls_and_quic_in_every_form() {
    let cases = [
        ("tls://dns.google:53", None, "TLS"),
        ("quic://dns.google:53", None, "QUIC"),
        ("dns.google:53", Some(Transport::Tls), "TLS"),
        ("dns.google:53", Some(Transport::Quic), "QUIC"),
        ("tls://dns.example:53 (192.0.2.1)", None, "TLS"),
        ("quic://dns.example:53 (192.0.2.1)", None, "QUIC"),
    ];
    for (text, transport, word) in cases {
        assert_eq!(
            refused(text, transport),
            ClientTargetError::Entry(ForwarderError::DnsPort(word)),
            "{text}"
        );
    }
    // The control: the same names on port 53 over plain DNS are taken.
    assert_eq!(read("dns.google:53", Some(Transport::Tcp)).port(), 53);
    assert_eq!(read("dns.google:53", None).port(), 53);
}

/// An `https` target needs its path, and a `tls` or `quic` target has none.
#[test]
fn an_https_target_needs_its_path() {
    assert_eq!(
        refused("https://dns.google", None),
        ClientTargetError::Entry(ForwarderError::NoPath)
    );
    assert_eq!(
        refused("https://dns.example (192.0.2.1)", None),
        ClientTargetError::Entry(ForwarderError::NoPath)
    );
    assert_eq!(
        refused("dns.google", Some(Transport::Https)),
        ClientTargetError::WithoutUrl { scheme: "https" }
    );
    assert_eq!(
        refused("tls://dns.google/dns-query", None),
        ClientTargetError::Entry(ForwarderError::PathOnNonHttps("tls".to_owned()))
    );
    assert_eq!(
        refused("https://dns.google/q?a=b", None),
        ClientTargetError::Entry(ForwarderError::QueryInPath)
    );
}

/// A last label of digits alone is no name of a certificate, so `resolver.123` is refused in each
/// form.
#[test]
fn a_name_whose_last_label_is_digits_is_refused() {
    assert_eq!(
        refused("resolver.123", None),
        ClientTargetError::PlainNotATarget("resolver.123".into())
    );
    assert_eq!(
        refused("resolver.123:53", Some(Transport::Tcp)),
        ClientTargetError::PlainNotATarget("resolver.123:53".into())
    );
    assert_eq!(
        refused("tls://resolver.123", None),
        ClientTargetError::Entry(ForwarderError::BadName("resolver.123".into()))
    );
    // The control: one letter in the last label makes it a name.
    assert_eq!(parts(&read("resolver.12a", None)).4, Some("resolver.12a"));
}

/// The transport of the request agrees with the text.
#[test]
fn the_transport_agrees_with_the_text() {
    assert_eq!(
        refused("tls://dns.google", Some(Transport::Https)),
        ClientTargetError::SchemeDisagrees {
            scheme: "tls",
            transport: Transport::Https,
        }
    );
    assert_eq!(
        refused("https://dns.example/q (192.0.2.1)", Some(Transport::Udp)),
        ClientTargetError::SchemeDisagrees {
            scheme: "https",
            transport: Transport::Udp,
        }
    );
    for transport in [Transport::Tls, Transport::Https, Transport::Quic] {
        assert_eq!(
            refused("192.0.2.1", Some(transport)),
            ClientTargetError::PlainEncrypted(transport)
        );
    }
}

/// Each other refusal of a target, and the refusals it shares with an entry of `forwarders`.
#[test]
fn every_other_refusal_names_its_rule() {
    let cases = [
        (
            "dns.google:0",
            ClientTargetError::Entry(ForwarderError::PortZero),
        ),
        (
            "tls://dns.google:0",
            ClientTargetError::Entry(ForwarderError::PortZero),
        ),
        (
            "192.0.2.1:0",
            ClientTargetError::Entry(ForwarderError::PlainPortZero(socket("192.0.2.1:0"), 53)),
        ),
        (
            "0.0.0.0",
            ClientTargetError::Entry(ForwarderError::PlainWildcard(socket("0.0.0.0:53"))),
        ),
        (
            "dns.google:x",
            ClientTargetError::Entry(ForwarderError::BadPort("dns.google:x".into())),
        ),
        (
            "dns.google:65536",
            ClientTargetError::Entry(ForwarderError::BadPort("dns.google:65536".into())),
        ),
        (
            "udp://dns.google",
            ClientTargetError::Entry(ForwarderError::BadScheme("udp".into())),
        ),
        (
            "tls://192.0.2.1",
            ClientTargetError::AddressWithNoList {
                scheme: "tls",
                address: ip("192.0.2.1"),
                port: None,
            },
        ),
        (
            "tls://[2001:db8::1]:853",
            ClientTargetError::AddressWithNoList {
                scheme: "tls",
                address: ip("2001:db8::1"),
                port: Some(853),
            },
        ),
        (
            "[dns.google]:53",
            ClientTargetError::PlainNotATarget("[dns.google]:53".into()),
        ),
        (
            "[192.0.2.1]:53",
            ClientTargetError::PlainNotATarget("[192.0.2.1]:53".into()),
        ),
        ("", ClientTargetError::PlainNotATarget("".into())),
        (
            "dns google",
            ClientTargetError::PlainNotATarget("dns google".into()),
        ),
        ("tls://", ClientTargetError::Entry(ForwarderError::NoName)),
        (
            "tls://dns.google (192.0.2.1",
            ClientTargetError::Entry(ForwarderError::UnclosedList),
        ),
    ];
    for (text, error) in cases {
        assert_eq!(refused(text, None), error, "{text}");
    }
}

/// The words of the refusals that are the DNS client's own, and which side of the text each one
/// stands on.
#[test]
fn each_refusal_of_a_target_says_where_its_message_goes() {
    let cases = [
        (
            refused("tls://dns.google", Some(Transport::Quic)),
            "names the scheme tls, and the transport quic. Leave the transport out, or name tls",
            true,
        ),
        (
            refused("192.0.2.1", Some(Transport::Https)),
            "is an address alone, which is asked over udp or tcp. To ask over https, write the \
             name of its certificate and the address after a scheme, as in \
             https://dns.example/dns-query (192.0.2.1)",
            true,
        ),
        (
            refused("192.0.2.1", Some(Transport::Quic)),
            "is an address alone, which is asked over udp or tcp. To ask over quic, write the \
             name of its certificate and the address after a scheme, as in \
             quic://dns.example (192.0.2.1)",
            true,
        ),
        (
            refused("192.0.2.1", Some(Transport::Tls)),
            "is an address alone, which is asked over udp or tcp. To ask over tls, write the \
             name of its certificate and the address after a scheme, as in \
             tls://dns.example (192.0.2.1)",
            true,
        ),
        (
            refused("dns.google", Some(Transport::Https)),
            "names no scheme, and an https target is a URL with its path, as in \
             https://dns.example/dns-query",
            true,
        ),
        (
            refused("tls://192.0.2.1", None),
            "names the address 192.0.2.1 where the name goes, and no addresses. Write the \
             address in parentheses after the entry too, as in tls://192.0.2.1 (192.0.2.1)",
            true,
        ),
        (
            refused("https://[2001:db8::1]/q", None),
            "names the address 2001:db8::1 where the name goes, and no addresses. Write the \
             address in parentheses after the entry too, as in \
             https://[2001:db8::1]/dns-query (2001:db8::1)",
            true,
        ),
        (
            refused("quic://192.0.2.1:8853 ", None),
            "names the address 192.0.2.1 where the name goes, and no addresses. Write the \
             address in parentheses after the entry too, as in quic://192.0.2.1:8853 (192.0.2.1)",
            true,
        ),
        (
            refused("a_b", None),
            "is neither an address nor a host name. A host name holds letters, digits and \
             hyphens, and its last label is not digits alone. Write an IP address or a host name, \
             with a port after it or left out, or an entry that starts with tcp://, tls://, \
             https://, quic:// or h3://",
            true,
        ),
        (
            refused("user@resolver.123", None),
            "is neither an address nor a host name. A host name holds letters, digits and \
             hyphens, and its last label is not digits alone. Write an IP address or a host name, \
             with a port after it or left out, or an entry that starts with tcp://, tls://, \
             https://, quic:// or h3://",
            true,
        ),
        (
            refused("Resolver.ONION.", Some(Transport::Tcp)),
            "resolver.onion is a name under onion, which is reached through Tor alone, and the \
             DNS client goes direct",
            false,
        ),
        (
            refused("tls://dns.google:53", None),
            "names port 53, which carries plain DNS. DNS over TLS takes another port, 853 by \
             default",
            true,
        ),
        (
            refused("192.0.2.1:0", None),
            "192.0.2.1:0 asks for port zero, which nothing listens on. Write the port the \
             resolver holds, or leave the port out to use 53",
            false,
        ),
    ];
    for (error, words, follows) in cases {
        assert_eq!(error.to_string(), words);
        assert_eq!(error.follows_entry(), follows, "{error}");
    }
}

/// A generator of the property tests, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        (self.next() >> 11) % bound
    }

    fn chance(&mut self) -> bool {
        self.below(2) == 0
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len() as u64) as usize]
    }
}

/// A drawn host name in some spelling, and its normal form, written by hand: labels that start
/// with a letter, in mixed case, with a trailing dot or without.
fn draw_name(draws: &mut Draws) -> (String, String) {
    let labels: Vec<String> = (0..=draws.below(3))
        .map(|_| {
            let mut label = String::from("q");
            for _ in 0..draws.below(6) {
                label.push(char::from(
                    b"abcdefghijklmnopqrstuvwxyz0123456789-"[draws.below(37) as usize],
                ));
            }
            if label.ends_with('-') {
                label.push('z');
            }
            label
        })
        .collect();
    let normal = labels.join(".");
    let mut spelled: String = normal
        .chars()
        .map(|letter| match draws.chance() {
            true => letter.to_ascii_uppercase(),
            false => letter,
        })
        .collect();
    if draws.chance() {
        spelled.push('.');
    }
    (spelled, normal)
}

/// The forms of the named target, drawn from their parts, read to the parts that the design says:
/// the default port of each transport, port 0 refused, port 53 refused for TLS and QUIC, and a
/// transport that disagrees with the scheme refused. The expected value comes from the rules of
/// the design, not from the reader.
#[test]
fn a_drawn_named_target_reads_to_the_parts_it_was_written_with() {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let transports = [
        None,
        Some(Transport::Udp),
        Some(Transport::Tcp),
        Some(Transport::Tls),
        Some(Transport::Https),
        Some(Transport::Quic),
        Some(Transport::Http3),
    ];
    let mut taken = 0;
    for _ in 0..20_000 {
        let (spelled, normal) = draw_name(&mut draws);
        let scheme = draws.pick(&["", "tls", "https", "quic", "h3"]);
        let port = match draws.below(5) {
            0 => None,
            1 => Some(0),
            2 => Some(53),
            _ => Some(draws.below(65_536) as u16),
        };
        let path = match scheme {
            "https" | "h3" => *["/dns-query", "/q/a%41", "/"]
                .get(draws.below(3) as usize)
                .unwrap(),
            _ => "",
        };
        let transport = transports[draws.below(7) as usize];
        let mut text = match scheme {
            "" => spelled,
            scheme => format!("{scheme}://{spelled}"),
        };
        if let Some(port) = port {
            text.push_str(&format!(":{port}"));
        }
        text.push_str(path);

        let own = match scheme {
            "tls" => Some(Transport::Tls),
            "https" => Some(Transport::Https),
            "quic" => Some(Transport::Quic),
            "h3" => Some(Transport::Http3),
            _ => None,
        };
        let asked = own.or(transport).unwrap_or(Transport::Udp);
        let default = match asked {
            Transport::Udp | Transport::Tcp => 53,
            Transport::Tls | Transport::Quic => 853,
            Transport::Https | Transport::Http3 => 443,
        };
        let disagrees = match (own, transport) {
            (Some(own), Some(transport)) if own != transport => Some(transport),
            _ => None,
        };
        let expected: Result<(Transport, u16), ClientTargetError> =
            if let Some(transport) = disagrees {
                Err(ClientTargetError::SchemeDisagrees {
                    scheme: match scheme {
                        "tls" => "tls",
                        "https" => "https",
                        "h3" => "h3",
                        _ => "quic",
                    },
                    transport,
                })
            } else if own.is_none() && transport == Some(Transport::Https) {
                Err(ClientTargetError::WithoutUrl { scheme: "https" })
            } else if own.is_none() && transport == Some(Transport::Http3) {
                Err(ClientTargetError::WithoutUrl { scheme: "h3" })
            } else if port == Some(0) {
                Err(ClientTargetError::Entry(ForwarderError::PortZero))
            } else if port == Some(53) && asked == Transport::Tls {
                Err(ClientTargetError::Entry(ForwarderError::DnsPort("TLS")))
            } else if port == Some(53) && asked == Transport::Quic {
                Err(ClientTargetError::Entry(ForwarderError::DnsPort("QUIC")))
            } else {
                Ok((asked, port.unwrap_or(default)))
            };
        let read = ClientTarget::parse(&text, transport);
        match expected {
            Err(error) => assert_eq!(read, Err(error), "{text} over {transport:?}"),
            Ok((asked, port)) => {
                taken += 1;
                let target = read.unwrap_or_else(|error| panic!("{text}: {error}"));
                let want_path = asked.is_http().then_some(path);
                assert_eq!(
                    parts(&target),
                    (asked, port, want_path, Vec::new(), Some(normal.as_str())),
                    "{text} over {transport:?}"
                );
            }
        }
    }
    // The control: the draws reach the forms that are taken, not only the refusals.
    assert!(taken > 5_000, "{taken} taken");
}

/// Any text, from the pieces of every form and of none: the reader never panics. What it takes
/// holds the invariants of a target, and an entry that `Forwarder::parse` reads is that entry.
#[test]
fn any_text_reads_to_a_target_that_holds_its_rules_or_to_a_refusal() {
    let pieces = [
        "tls://",
        "https://",
        "quic://",
        "udp://",
        "://",
        "dns",
        ".",
        "google",
        "Q",
        "-",
        "123",
        ":",
        "53",
        "853",
        "0",
        "65535",
        "99999",
        "[",
        "]",
        "::1",
        "2001:db8::1",
        "192.0.2.1",
        "0.0.0.0",
        "/",
        "dns-query",
        "{?dns}",
        "?",
        "#",
        "%4",
        "%41",
        " ",
        "(",
        ")",
        ",",
        "_",
        "\u{e9}",
        "\t",
        "onion",
        ".onion",
    ];
    let transports = [
        None,
        Some(Transport::Udp),
        Some(Transport::Tcp),
        Some(Transport::Tls),
        Some(Transport::Https),
        Some(Transport::Quic),
    ];
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let mut named = 0;
    for _ in 0..100_000 {
        // Half the texts follow the shape of a target, `[scheme]host[:port][path][ (list)]`, with
        // each part drawn from the pieces, so the reader meets texts near every rule. The rest are
        // pieces in any order.
        let mut text = String::new();
        if draws.chance() {
            text.push_str(draws.pick(&["", "tls://", "https://", "quic://", "udp://"]));
            text.push_str(draws.pick(&["dns.google", "DNS.example.", "192.0.2.1", "[::1]", "a_b"]));
            if draws.chance() {
                text.push(':');
                text.push_str(draws.pick(&["0", "53", "853", "65535", "x"]));
            }
            text.push_str(draws.pick(&["", "/dns-query", "/q{?dns}", "/a?b"]));
            text.push_str(draws.pick(&["", " (192.0.2.1)", " (192.0.2.1, ::1)", " (0.0.0.0)"]));
        }
        let extra = match text.is_empty() {
            true => draws.below(9),
            false => draws.below(2),
        };
        for _ in 0..extra {
            let piece = draws.pick(&pieces);
            let at = draws.below(text.len() as u64 + 1) as usize;
            if text.is_char_boundary(at) {
                text.insert_str(at, piece);
            }
        }
        let transport = transports[draws.below(6) as usize];
        let Ok(target) = ClientTarget::parse(&text, transport) else {
            continue;
        };
        assert_ne!(target.port(), 0, "{text}");
        match &target {
            ClientTarget::Plain(plain) => {
                assert_eq!(
                    Forwarder::parse(&text),
                    Ok(Forwarder::Plain(plain.address())),
                    "{text}"
                );
                assert_eq!(
                    plain.transport().transport(),
                    transport.unwrap_or(Transport::Udp),
                    "{text}"
                );
            }
            ClientTarget::Encrypted(entry) => {
                assert_eq!(
                    Forwarder::parse(&text),
                    Ok(Forwarder::Encrypted(entry.entry().clone())),
                    "{text}"
                );
            }
            ClientTarget::Named(target) => {
                named += 1;
                assert!(Forwarder::parse(&text).is_err(), "{text}");
                assert_eq!(
                    PeerName::parse(target.name().as_str()),
                    Some(PeerName::Host(target.name().clone())),
                    "{text}"
                );
                if matches!(
                    target.protocol().transport(),
                    Transport::Tls | Transport::Quic
                ) {
                    assert_ne!(target.port(), 53, "{text}");
                }
            }
        }
        if let Some(transport) = transport {
            assert_eq!(target.transport(), transport, "{text}");
        }
        if let Some(name) = target.host_name() {
            let name = name.as_str();
            assert!(name != "onion" && !name.ends_with(".onion"), "{text}");
        }
        assert_eq!(
            target.path().is_some(),
            target.transport() == Transport::Https,
            "{text}"
        );
    }
    assert!(named > 100, "{named} named");
}

/// A name under `onion` is refused in every form: alone, after a scheme, and with addresses that
/// pin it, in any case and with a final dot. A label that only holds the word is no such name.
#[test]
fn a_name_under_onion_is_refused_in_every_form() {
    let cases = [
        ("resolver.onion", None),
        ("onion", None),
        ("Resolver.ONION.", Some(Transport::Tcp)),
        ("resolver.onion:5353", Some(Transport::Tls)),
        ("tls://Resolver.ONION.", None),
        ("quic://a.b.onion:8853", None),
        (
            "https://dns4torpnlfs2ifuz2s2yf3fc7rdmsbhm6rw75euj35pac6ap25zgqad.onion/dns-query",
            None,
        ),
        ("https://resolver.onion/q (8.8.8.8)", None),
        (
            "tls://resolver.onion. (192.0.2.1, 2001:db8::1)",
            Some(Transport::Tls),
        ),
        ("https://resolver.onion/q(v1)", None),
    ];
    for (text, transport) in cases {
        assert!(
            matches!(
                ClientTarget::parse(text, transport),
                Err(ClientTargetError::UnderOnion(_))
            ),
            "{text}"
        );
    }
    // The controls: a name that ends in the letters, and a name with the label further left.
    for text in [
        "notonion",
        "onion.example",
        "tls://notonion",
        "tls://onion.example (192.0.2.1)",
        "https://xonion/q",
    ] {
        assert!(ClientTarget::parse(text, None).is_ok(), "{text}");
    }
    // An encrypted entry whose name is an address names no host name.
    assert!(ClientTarget::parse("tls://192.0.2.1 (192.0.2.1)", None).is_ok());
}

/// A path of DoH can hold parentheses. With no addresses it is a host name with that path, and
/// with addresses it is the entry with that path. A list that is written wrong keeps its refusal.
#[test]
fn a_path_with_parentheses_is_a_path_and_a_list_written_wrong_is_refused() {
    assert_eq!(
        parts(&read("https://dns.example/dns-query(v1)", None)),
        (
            Transport::Https,
            443,
            Some("/dns-query(v1)"),
            Vec::new(),
            Some("dns.example")
        )
    );
    assert_eq!(
        parts(&read("https://dns.example/dns-query(v1) (192.0.2.1)", None)),
        (
            Transport::Https,
            443,
            Some("/dns-query(v1)"),
            vec![ip("192.0.2.1")],
            None
        )
    );
    assert_eq!(
        parts(&read("https://dns.example/q()", None)),
        (
            Transport::Https,
            443,
            Some("/q()"),
            Vec::new(),
            Some("dns.example")
        )
    );
    let cases = [
        // A parenthesis with no `)`, with no space and with one.
        (
            "https://dns.example/dns-query(v1",
            ForwarderError::UnclosedList,
        ),
        (
            "https://dns.example/q (192.0.2.1",
            ForwarderError::UnclosedList,
        ),
        // A list after a space that holds no address.
        (
            "https://dns.example/q (v1)",
            ForwarderError::BadAddress("v1".into()),
        ),
        // A list that names an address and something else.
        (
            "https://dns.example/q(192.0.2.1,v1)",
            ForwarderError::BadAddress("v1".into()),
        ),
        (
            "https://dns.example/q(192.0.2.1:853)",
            ForwarderError::BadAddress("192.0.2.1:853".into()),
        ),
        // The same lists with a space or a tab after them (review CT-C2-001).
        (
            "https://dns.example/q(v1,192.0.2.1) ",
            ForwarderError::BadAddress("v1".into()),
        ),
        (
            "https://dns.example/q(192.0.2.1:853) ",
            ForwarderError::BadAddress("192.0.2.1:853".into()),
        ),
        (
            "https://dns.example/q(192.0.2.1,v1)\t",
            ForwarderError::BadAddress("v1".into()),
        ),
        (
            "https://dns.example/q(192.0.2.1:853)\t",
            ForwarderError::BadAddress("192.0.2.1:853".into()),
        ),
        // A transport with no path, where the parenthesis lands in the name.
        (
            "tls://dns.example(v1)",
            ForwarderError::BadAddress("v1".into()),
        ),
        // The wildcard in a list.
        (
            "https://dns.example/q(0.0.0.0)",
            ForwarderError::WildcardAddress(ip("0.0.0.0")),
        ),
    ];
    for (text, error) in cases {
        assert_eq!(
            refused(text, None),
            ClientTargetError::Entry(error),
            "{text}"
        );
    }
    // A host name read again from such a path keeps the other rules of a target.
    assert_eq!(
        refused("https://dns.example/q(v1)", Some(Transport::Tls)),
        ClientTargetError::SchemeDisagrees {
            scheme: "https",
            transport: Transport::Tls,
        }
    );
}

/// No refusal shows the text it refused, in its message or in its `Debug`, and no target shows its
/// path in its `Debug`: the text can hold a user and a password, or a token in a path (reviews
/// CC-P-001 and CC-P-002). The control: the path still reads through `path`.
#[test]
fn no_refusal_and_no_debug_shows_a_secret_of_the_text() {
    let texts = [
        "https://192.0.2.1/SECRET",
        "https://[2001:db8::1]:8443/SECRET",
        "tls://192.0.2.1/SECRET",
        "https://user:SECRET@192.0.2.1/dns-query",
        "SECRET@dns.example",
        "dns.example:SECRET",
        "user:SECRET@dns.example",
        "SECRET bad",
        "https://dns.example:99999/SECRET",
        "https://dns.example/SECRET?x (192.0.2.1)",
        "https://dns.example/SECRET (SECRET)",
        "udp://SECRET@dns.example",
    ];
    for text in texts {
        let error = refused(text, None);
        assert!(!error.to_string().contains("SECRET"), "{text}: {error}");
        assert!(
            !format!("{error:?}").contains("SECRET"),
            "{text}: {error:?}"
        );
    }
    for text in [
        "https://dns.example/SECRET",
        "https://dns.example/SECRET (192.0.2.1)",
    ] {
        let target = read(text, None);
        assert!(
            !format!("{target:?}").contains("SECRET"),
            "{text}: {target:?}"
        );
        assert_eq!(target.path().map(UrlPath::as_str), Some("/SECRET"));
    }
}

/// `tcp://` and an address is a plain target asked over TCP, with or without the transport `tcp`.
/// Another transport disagrees with the scheme.
#[test]
fn a_tcp_entry_is_a_plain_target_over_tcp() {
    for transport in [None, Some(Transport::Tcp)] {
        let ClientTarget::Plain(plain) = read("tcp://192.0.2.1", transport) else {
            panic!("a plain target");
        };
        assert_eq!(
            (plain.address(), plain.transport()),
            (socket("192.0.2.1:53"), PlainTransport::Tcp)
        );
    }
    assert_eq!(
        parts(&read("tcp://[2001:db8::1]:5353", None)),
        (Transport::Tcp, 5353, None, vec![ip("2001:db8::1")], None)
    );
    for transport in [Transport::Udp, Transport::Tls] {
        assert_eq!(
            refused("tcp://192.0.2.1", Some(transport)),
            ClientTargetError::SchemeDisagrees {
                scheme: "tcp",
                transport,
            }
        );
    }
}

/// `tcp://` and a host name is a named target asked over TCP alone, on port 53 or the port that it
/// names, with or without the transport `tcp` (11.05 task 21). Another transport disagrees with the
/// scheme. Port 0, a name that is no name of a certificate, a name under `onion`, a name in
/// brackets and a list of addresses are refused, each by its rule. Breaks: read `tcp://name` as a
/// target over UDP; keep the refusal of `forwarders` for a name.
#[test]
fn a_tcp_entry_with_a_name_is_a_named_target_over_tcp() {
    for (text, port) in [("tcp://dns.example", 53), ("tcp://dns.example:5353", 5353)] {
        for transport in [None, Some(Transport::Tcp)] {
            let target = read(text, transport);
            let ClientTarget::Named(named) = &target else {
                panic!("{text}: {target:?}");
            };
            assert_eq!(
                named.protocol(),
                &ClientTransport::Plain(PlainTransport::Tcp),
                "{text}"
            );
            assert_eq!(
                parts(&target),
                (Transport::Tcp, port, None, vec![], Some("dns.example")),
                "{text}"
            );
        }
    }
    for transport in [Transport::Udp, Transport::Tls, Transport::Http3] {
        assert_eq!(
            refused("tcp://dns.example", Some(transport)),
            ClientTargetError::SchemeDisagrees {
                scheme: "tcp",
                transport,
            }
        );
    }
    assert_eq!(
        refused("tcp://dns.example:0", None),
        ClientTargetError::Entry(ForwarderError::PortZero)
    );
    assert_eq!(
        refused("tcp://resolver.123", None),
        ClientTargetError::PlainNotATarget("resolver.123".into())
    );
    assert_eq!(
        refused("tcp://[dns]", None),
        ClientTargetError::PlainNotATarget("[dns]".into())
    );
    assert!(matches!(
        refused("tcp://x.onion", None),
        ClientTargetError::UnderOnion(_)
    ));
    assert_eq!(
        refused("tcp://dns.example (192.0.2.1)", None),
        ClientTargetError::Entry(ForwarderError::TcpNotAnAddress(
            "dns.example (192.0.2.1)".into()
        ))
    );
}
