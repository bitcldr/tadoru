//! The `h3://` form of an entry, which the reader reads by the rules of `https://` and then refuses
//! until a client of HTTP/3 sends it (`11-console-parity/05-resolver-and-forwarders.md`, task 16).
//! Each case states its result in full, and the twin of `https://` is a further check on top.

use super::*;
use crate::{ClientTarget, ClientTargetError, Transport};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// The entry that the reader built beneath the refusal, by the production reader.
fn beneath(rest: &str) -> EncryptedForwarder {
    let (scheme, entry) = encrypted_entry("h3", rest).unwrap();
    assert_eq!(scheme, Scheme::Http3, "{rest}");
    entry
}

/// An `h3://` entry that passes every rule is refused, and beneath the refusal it has the name, the
/// port, the path and the addresses of the URI of `https`, port 443 where it names none. Port 53
/// reads, as for `https://` (decision 626, Q3). Break: drop the refusal in `encrypted`, or read
/// `h3` with the default port of QUIC.
#[test]
fn an_h3_entry_that_reads_is_refused() {
    let eight = "192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5, 192.0.2.6, 192.0.2.7, \
                 192.0.2.8";
    let cases: [(String, &str, u16, &str, Vec<IpAddr>); 8] = [
        (
            "dns.example/dns-query (192.0.2.1)".into(),
            "dns.example",
            443,
            "/dns-query",
            vec![ip("192.0.2.1")],
        ),
        (
            "dns.example:8443/dns-query (192.0.2.1, 2001:db8::1)".into(),
            "dns.example",
            8443,
            "/dns-query",
            vec![ip("192.0.2.1"), ip("2001:db8::1")],
        ),
        (
            "dns.example:53/dns-query (192.0.2.1)".into(),
            "dns.example",
            53,
            "/dns-query",
            vec![ip("192.0.2.1")],
        ),
        (
            "[2001:db8::53]:8443/q (2001:db8::53)".into(),
            "2001:db8::53",
            8443,
            "/q",
            vec![ip("2001:db8::53")],
        ),
        (
            "192.0.2.1/dns-query (192.0.2.1)".into(),
            "192.0.2.1",
            443,
            "/dns-query",
            vec![ip("192.0.2.1")],
        ),
        (
            "DNS.Example./dns-query{?dns} (192.0.2.1)".into(),
            "dns.example",
            443,
            "/dns-query",
            vec![ip("192.0.2.1")],
        ),
        (
            "dns.example/q(v1) (192.0.2.1)".into(),
            "dns.example",
            443,
            "/q(v1)",
            vec![ip("192.0.2.1")],
        ),
        (
            format!("dns.example/dns-query ({eight})"),
            "dns.example",
            443,
            "/dns-query",
            (1..=8).map(|last| ip(&format!("192.0.2.{last}"))).collect(),
        ),
    ];
    for (rest, name, port, path, listed) in cases {
        let text = format!("h3://{rest}");
        assert_eq!(
            Forwarder::parse(&text),
            Err(ForwarderError::Http3NotYet),
            "{text}"
        );
        let entry = beneath(&rest);
        assert_eq!(entry.name().to_string(), name, "{text}");
        assert_eq!(entry.port(), port, "{text}");
        assert_eq!(
            entry.protocol(),
            &Encryption::https(path).unwrap(),
            "{text}"
        );
        assert_eq!(entry.addresses().listed(), listed.as_slice(), "{text}");
        // The twin: the same text after `https://` reads to the same entry.
        assert_eq!(
            Forwarder::parse(&format!("https://{rest}")),
            Ok(Forwarder::Encrypted(entry)),
            "{text}"
        );
    }
}

/// Each rule of an `https://` entry refuses its `h3://` twin with the same refusal, in the order of
/// the reader: the list and its addresses, a space or no name, the path, the port as text, the
/// name, the port as a number, then the count and a repeat. The entries with two faults hold that
/// order (review H3-P-006). Break: refuse `h3` before its list is read.
#[test]
fn an_h3_entry_keeps_the_refusals_of_https_in_their_order() {
    let nine = (1..=9)
        .map(|last| format!("192.0.2.{last}"))
        .collect::<Vec<_>>()
        .join(", ");
    let cases = [
        (
            "dns.example/dns-query".to_owned(),
            ForwarderError::NoAddressList,
        ),
        (
            "dns.example/dns-query (192.0.2.1".into(),
            ForwarderError::UnclosedList,
        ),
        (
            "dns.example/dns-query ()".into(),
            ForwarderError::BadAddress("".into()),
        ),
        (
            "dns.example/dns-query (192.0.2.1:53)".into(),
            ForwarderError::BadAddress("192.0.2.1:53".into()),
        ),
        (
            "dns.example/dns-query (::ffff:0.0.0.0)".into(),
            ForwarderError::WildcardAddress(ip("::ffff:0.0.0.0")),
        ),
        (" (192.0.2.1)".into(), ForwarderError::NoName),
        (
            "dns example/dns-query (192.0.2.1)".into(),
            ForwarderError::NoName,
        ),
        ("dns.example (192.0.2.1)".into(), ForwarderError::NoPath),
        (
            "dns.example/dns-query?a=1 (192.0.2.1)".into(),
            ForwarderError::QueryInPath,
        ),
        (
            "dns.example/q?a{?dns} (192.0.2.1)".into(),
            ForwarderError::QueryInPath,
        ),
        (
            "dns.example/a#b (192.0.2.1)".into(),
            ForwarderError::BadPath("/a#b".into()),
        ),
        (
            "dns.example:x/dns-query (192.0.2.1)".into(),
            ForwarderError::BadPort("dns.example:x".into()),
        ),
        (
            "dns.example:0/dns-query (192.0.2.1)".into(),
            ForwarderError::PortZero,
        ),
        (
            "dns_x/dns-query (192.0.2.1)".into(),
            ForwarderError::BadName("dns_x".into()),
        ),
        (
            "resolver.123/dns-query (192.0.2.1)".into(),
            ForwarderError::BadName("resolver.123".into()),
        ),
        (
            format!("dns.example/dns-query ({nine})"),
            ForwarderError::TooManyAddresses(9),
        ),
        (
            "dns.example/dns-query (192.0.2.1, 192.0.2.1)".into(),
            ForwarderError::SameAddressTwice(ip("192.0.2.1")),
        ),
        // Two faults: the earlier rule wins.
        (
            "dns.example (x)".into(),
            ForwarderError::BadAddress("x".into()),
        ),
        ("dns_x (192.0.2.1)".into(), ForwarderError::NoPath),
        (
            "dns_x:y/q (192.0.2.1)".into(),
            ForwarderError::BadPort("dns_x:y".into()),
        ),
        (
            format!("dns.example:0/dns-query ({nine})"),
            ForwarderError::PortZero,
        ),
        (
            "dns.example:0/dns-query (192.0.2.1, 192.0.2.1)".into(),
            ForwarderError::PortZero,
        ),
    ];
    for (rest, refused) in cases {
        for scheme in ["h3", "https"] {
            let text = format!("{scheme}://{rest}");
            assert_eq!(Forwarder::parse(&text), Err(refused.clone()), "{text}");
        }
    }
    // The control of `()`: the text reader refuses the empty item, and a list with no item that
    // reaches the constructor is `NoAddress`.
    assert_eq!(
        EncryptedForwarder::new(
            Encryption::https("/q").unwrap(),
            PeerName::parse("dns.example").unwrap(),
            None,
            Vec::new(),
        ),
        Err(ForwarderError::NoAddress)
    );
}

/// Every other form keeps the result it had before `h3` was read, stated in full. The scheme is
/// matched as written, with no trim and no fold of case (review H3-P-004).
#[test]
fn each_other_form_keeps_its_result() {
    let encrypted = |text: &str| match Forwarder::parse(text) {
        Ok(Forwarder::Encrypted(entry)) => entry,
        other => panic!("{text}: {other:?}"),
    };
    assert_eq!(
        Forwarder::parse("192.0.2.1"),
        Ok(Forwarder::Plain("192.0.2.1:53".parse().unwrap()))
    );
    assert_eq!(
        Forwarder::parse("tcp://192.0.2.1"),
        Ok(Forwarder::Tcp("192.0.2.1:53".parse().unwrap()))
    );
    for (text, protocol, port, listed) in [
        (
            "tls://dns.example (192.0.2.1)",
            Encryption::Tls,
            853,
            "192.0.2.1",
        ),
        (
            "https://dns.example/dns-query (192.0.2.2)",
            Encryption::https("/dns-query").unwrap(),
            443,
            "192.0.2.2",
        ),
        (
            "quic://dns.example:8853 (192.0.2.3)",
            Encryption::Quic,
            8853,
            "192.0.2.3",
        ),
    ] {
        let entry = encrypted(text);
        assert_eq!(entry.protocol(), &protocol, "{text}");
        assert_eq!(entry.name().to_string(), "dns.example", "{text}");
        assert_eq!(entry.port(), port, "{text}");
        assert_eq!(entry.addresses().listed(), [ip(listed)], "{text}");
    }
    for scheme in ["udp", "H3", " h3", "h3s", "http3", "h2", "HTTPS"] {
        let text = format!("{scheme}://dns.example/dns-query (192.0.2.1)");
        assert_eq!(
            Forwarder::parse(&text),
            Err(ForwarderError::BadScheme(scheme.into())),
            "{text}"
        );
    }
    assert_eq!(
        Forwarder::parse(""),
        Err(ForwarderError::PlainNotAnAddress(String::new()))
    );
    assert_eq!(
        Forwarder::parse("tls://dns.example (192.0.2.1"),
        Err(ForwarderError::UnclosedList)
    );
    assert_eq!(
        Forwarder::parse("tls://dns.example/q (192.0.2.1)"),
        Err(ForwarderError::PathOnNonHttps("tls".into()))
    );
    assert_eq!(
        Forwarder::parse("quic://dns.example/q (192.0.2.1)"),
        Err(ForwarderError::PathOnNonHttps("quic".into()))
    );
    assert_eq!(
        Forwarder::parse("tcp://dns.example"),
        Err(ForwarderError::TcpNotAnAddress("dns.example".into()))
    );
}

/// The DNS client refuses an `h3://` target in both forms, and with any transport, after every
/// check that its `https://` twin passes. A port that does not read and port 0 keep the refusal of
/// `https`, in both forms (review H3-P-001). A path with parentheses reads as a path, where a list
/// that is wrong keeps the refusal of the list (review H3-P-002). An address where the name goes
/// and a name under `onion` keep the refusals of `https` (review H3-C-001). Break: refuse `h3` at
/// the start of `ClientTarget::parse`, or keep the scheme `https` in `AddressWithNoList`.
#[test]
fn the_dns_client_refuses_an_h3_target_in_both_forms() {
    let refused = |text: &str, transport: Option<Transport>| {
        ClientTarget::parse(text, transport).expect_err(text)
    };
    let not_yet = ClientTargetError::Entry(ForwarderError::Http3NotYet);
    for text in [
        "h3://dns.example/dns-query (192.0.2.1)",
        "h3://dns.example/dns-query",
        "h3://dns.example:53/dns-query (192.0.2.1)",
        "h3://dns.example:53/dns-query",
        "h3://dns.example:8443/dns-query",
        "h3://192.0.2.1/dns-query (192.0.2.1)",
        "h3://dns.example/dns-query(v1)",
        "h3://dns.example/q()",
    ] {
        for transport in [None, Some(Transport::Https), Some(Transport::Quic)] {
            assert_eq!(refused(text, transport), not_yet, "{text} {transport:?}");
        }
    }
    for (rest, error) in [
        ("dns.example:0/dns-query", ForwarderError::PortZero),
        (
            "dns.example:0/dns-query (192.0.2.1)",
            ForwarderError::PortZero,
        ),
        (
            "dns.example:x/dns-query",
            ForwarderError::BadPort("dns.example:x".into()),
        ),
        (
            "dns.example:x/dns-query (192.0.2.1)",
            ForwarderError::BadPort("dns.example:x".into()),
        ),
        ("dns.example/q(192.0.2.1", ForwarderError::UnclosedList),
        ("dns.example/q (x)", ForwarderError::BadAddress("x".into())),
        (
            "dns.example/q(192.0.2.1, x)",
            ForwarderError::BadAddress("x".into()),
        ),
        ("dns.example", ForwarderError::NoPath),
    ] {
        for scheme in ["h3", "https"] {
            let text = format!("{scheme}://{rest}");
            assert_eq!(
                refused(&text, None),
                ClientTargetError::Entry(error.clone()),
                "{text}"
            );
        }
    }
    // The checks of a target that follow the reader: an address with no list, and a name under
    // `onion`, in both forms. Each `https` twin is the control.
    let onion = || PeerName::parse("dns.onion").unwrap();
    let host_of = |name: PeerName| match name {
        PeerName::Host(name) => name,
        PeerName::Address(_) => panic!("an address"),
    };
    for (text, error) in [
        (
            "h3://192.0.2.1/dns-query",
            ClientTargetError::AddressWithNoList {
                scheme: "h3",
                address: ip("192.0.2.1"),
                port: None,
            },
        ),
        (
            "https://192.0.2.1/dns-query",
            ClientTargetError::AddressWithNoList {
                scheme: "https",
                address: ip("192.0.2.1"),
                port: None,
            },
        ),
        (
            "h3://[2001:db8::1]:8443/dns-query",
            ClientTargetError::AddressWithNoList {
                scheme: "h3",
                address: ip("2001:db8::1"),
                port: Some(8443),
            },
        ),
        (
            "h3://dns.onion/dns-query",
            ClientTargetError::UnderOnion(host_of(onion())),
        ),
        (
            "https://dns.onion/dns-query",
            ClientTargetError::UnderOnion(host_of(onion())),
        ),
        (
            "h3://dns.onion/dns-query (192.0.2.1)",
            ClientTargetError::UnderOnion(host_of(onion())),
        ),
        (
            "https://dns.onion/dns-query (192.0.2.1)",
            ClientTargetError::UnderOnion(host_of(onion())),
        ),
    ] {
        assert_eq!(refused(text, None), error, "{text}");
    }
    // The example of the message keeps the scheme and the path of DoH.
    assert!(
        refused("h3://192.0.2.1/tok3n", None)
            .to_string()
            .ends_with("as in h3://192.0.2.1/dns-query (192.0.2.1)"),
        "{}",
        refused("h3://192.0.2.1/tok3n", None)
    );
    // A later caller that passes `h3` to `encrypted_head` gets the refusal after the port.
    assert_eq!(
        encrypted_head("h3", "dns.example/dns-query"),
        Err(ForwarderError::Http3NotYet)
    );
    assert_eq!(
        encrypted_head("h3", "dns.example:0/dns-query"),
        Err(ForwarderError::PortZero)
    );
    // The controls: the named targets of `https`, `tls` and `quic` read as before.
    for (text, transport, port, path) in [
        (
            "https://dns.example/dns-query",
            Transport::Https,
            443,
            Some("/dns-query"),
        ),
        (
            "https://dns.example/dns-query(v1)",
            Transport::Https,
            443,
            Some("/dns-query(v1)"),
        ),
        ("https://dns.example:53/q", Transport::Https, 53, Some("/q")),
        ("tls://dns.example", Transport::Tls, 853, None),
        ("quic://dns.example:8853", Transport::Quic, 8853, None),
        ("dns.example", Transport::Udp, 53, None),
    ] {
        let target = ClientTarget::parse(text, None).unwrap();
        let ClientTarget::Named(named) = &target else {
            panic!("{text}: {target:?}");
        };
        assert_eq!(named.name().as_str(), "dns.example", "{text}");
        assert_eq!(target.transport(), transport, "{text}");
        assert_eq!(target.port(), port, "{text}");
        assert_eq!(target.path().map(UrlPath::as_str), path, "{text}");
    }
    for scheme in ["H3", " h3", "h3s"] {
        let text = format!("{scheme}://dns.example/dns-query");
        assert_eq!(
            refused(&text, None),
            ClientTargetError::Entry(ForwarderError::BadScheme(scheme.into())),
            "{text}"
        );
    }
}

/// The refusal says what to do, follows its entry, and shows no part of it. A path token of an
/// entry that reaches the refusal, in both forms of the DNS client, is in neither `Display` nor
/// `Debug`. A user and a password stop the read earlier, at the port, and stay hidden there too
/// (review H3-P-005).
#[test]
fn the_refusal_of_h3_says_what_to_do_and_shows_nothing_of_the_entry() {
    let error = Forwarder::parse("h3://dns.example/tok3n-a (192.0.2.1)").unwrap_err();
    assert_eq!(error, ForwarderError::Http3NotYet);
    assert!(error.follows_entry());
    assert_eq!(
        error.to_string(),
        "asks over HTTP/3, which this version of Tadoru does not send. If the resolver supports \
         HTTP/2, replace the h3:// prefix with https://"
    );
    let named = ClientTarget::parse("h3://dns.example/tok3n-b", None).unwrap_err();
    assert_eq!(named, ClientTargetError::Entry(ForwarderError::Http3NotYet));
    assert!(named.follows_entry());
    for shown in [
        error.to_string(),
        format!("{error:?}"),
        named.to_string(),
        format!("{named:?}"),
    ] {
        assert!(!shown.contains("tok3n"), "{shown}");
    }
    let user = Forwarder::parse("h3://user:hunter2@dns.example/dns-query (192.0.2.1)").unwrap_err();
    assert_eq!(
        user,
        ForwarderError::BadPort("user:hunter2@dns.example".into())
    );
    for shown in [user.to_string(), format!("{user:?}")] {
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

/// Texts drawn from a fixed sequence never panic the reader. Most fill the five parts of an entry,
/// each from a few right and wrong forms, and the rest join pieces of an entry in any order. After
/// `h3://` each gives the result of the same text after `https://`, where an `https` entry that
/// reads is `Http3NotYet`. The DNS client gives the result of its `https://` twin too, where a
/// target that reads is `Http3NotYet` and an address with no list names `h3`. A bounded property
/// in place of a fuzz target, because `core` has no fuzz workspace. Break: skip the check of the
/// addresses for `h3`, or refuse an `h3` target of the DNS client before its checks, as v1 did.
#[test]
fn the_reader_of_an_h3_entry_follows_https_on_any_text() {
    const NAMES: [&str; 10] = [
        "dns.example",
        "dns.onion",
        "192.0.2.1",
        "[2001:db8::1]",
        "x_y",
        "resolver.123",
        "",
        "dns example",
        "user:pw@dns.example",
        "\u{e9}.example",
    ];
    const PORTS: [&str; 7] = ["", ":443", ":0", ":53", ":x", ":", ":8443"];
    const PATHS: [&str; 10] = [
        "",
        "/",
        "/dns-query",
        "/dns-query{?dns}",
        "/q?a",
        "/a#b",
        "/%2f",
        "/%zz",
        "/q(v1)",
        "/\u{e9}",
    ];
    const SPACES: [&str; 3] = ["", " ", "  "];
    const LISTS: [&str; 9] = [
        "",
        "(192.0.2.1)",
        "(192.0.2.1, 2001:db8::1)",
        "(192.0.2.1",
        "()",
        "(x)",
        "(0.0.0.0)",
        "(192.0.2.1, 192.0.2.1)",
        "(192.0.2.1:53)",
    ];
    const PIECES: [&str; 14] = [
        "dns.example",
        "192.0.2.1",
        ":",
        "443",
        "/",
        "dns-query",
        "{?dns}",
        "?",
        " ",
        "(",
        ")",
        ", ",
        "@",
        "\u{e9}",
    ];
    // A xorshift generator with a fixed seed, so each run reads the same 20000 texts.
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut pick = |from: &[&'static str]| -> &'static str {
        from[usize::try_from(next() % from.len() as u64).unwrap()]
    };
    let (mut read, mut other) = (0, 0);
    let (mut targets, mut no_list, mut onion) = (0, 0, 0);
    for round in 0..20_000 {
        let rest: String = match round % 4 {
            0 => (0..8).map(|_| pick(&PIECES)).collect(),
            _ => [
                pick(&NAMES),
                pick(&PORTS),
                pick(&PATHS),
                pick(&SPACES),
                pick(&LISTS),
            ]
            .concat(),
        };
        let h3 = Forwarder::parse(&format!("h3://{rest}"));
        match Forwarder::parse(&format!("https://{rest}")) {
            Ok(_) => {
                assert_eq!(h3, Err(ForwarderError::Http3NotYet), "{rest}");
                read += 1;
            }
            Err(error) => {
                assert_eq!(h3, Err(error), "{rest}");
                other += 1;
            }
        }
        // The DNS client: the result of the `https://` twin, where a target that reads is
        // `Http3NotYet`, and an address with no list names the scheme `h3` (review H3-K-002).
        let client = ClientTarget::parse(&format!("h3://{rest}"), None);
        let expected = match ClientTarget::parse(&format!("https://{rest}"), None) {
            Ok(_) => {
                targets += 1;
                Err(ClientTargetError::Entry(ForwarderError::Http3NotYet))
            }
            Err(ClientTargetError::AddressWithNoList { address, port, .. }) => {
                no_list += 1;
                Err(ClientTargetError::AddressWithNoList {
                    scheme: "h3",
                    address,
                    port,
                })
            }
            Err(error @ ClientTargetError::UnderOnion(_)) => {
                onion += 1;
                Err(error)
            }
            Err(error) => Err(error),
        };
        assert_eq!(client, expected, "{rest}");
    }
    // The texts hold entries that read and entries that do not, and the DNS client meets targets
    // that read, addresses with no list and names under `onion`.
    assert!(read > 200 && other > 1000, "{read} {other}");
    assert!(
        targets > 200 && no_list > 50 && onion > 50,
        "{targets} {no_list} {onion}"
    );
}
