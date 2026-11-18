//! The checks of the request of the DNS client: each field, its default, and each refusal with its
//! field and its words, written by hand.

use std::net::SocketAddr;

use axum::http::{HeaderMap, HeaderValue, header};
use dns_proto::RecordType;
use serde_json::{Value, json};
use tadoru_core::PlainTransport;

use super::*;

/// The body of `fields`, with a server and a name unless `fields` names its own or removes them
/// with `null`.
fn body(fields: Value) -> DnsClientQuery {
    let mut sent = json!({"server": "192.0.2.53", "name": "www.example.com"});
    for (key, value) in fields.as_object().unwrap() {
        sent[key] = value.clone();
    }
    serde_json::from_value(sent).unwrap()
}

fn checked(fields: Value) -> DnsClientRequest {
    body(fields).check().unwrap()
}

/// The field and the words of the refusal of `fields`, and its problem.
fn refused(fields: Value) -> (&'static str, String) {
    let refusal = body(fields).check().expect_err("refused");
    let field = refusal.field();
    let words = refusal.to_string();
    let problem = Problem::from(refusal);
    assert_eq!(problem.status, 422);
    assert_eq!(problem.kind, "/problems/unusable-query");
    assert_eq!(problem.title, "That is not a query the DNS client can ask");
    assert_eq!(problem.setting.as_deref(), Some(field));
    assert_eq!(problem.detail, words);
    (field, words)
}

/// A body of `server` and `name` alone takes the default of each other field.
#[test]
fn a_body_of_a_server_and_a_name_takes_every_default() {
    let request = checked(json!({"name": "www.Example.com"}));
    assert_eq!(request.question.name().to_string(), "www.Example.com.");
    assert_eq!(request.question.qtype(), RecordType::new(1));
    assert_eq!(request.question.qclass(), Class::new(1));
    let ClientTarget::Plain(plain) = &request.target else {
        panic!("{:?}", request.target)
    };
    assert_eq!(
        plain.address(),
        "192.0.2.53:53".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(plain.transport(), PlainTransport::Udp);
    assert!(request.recursion);
    assert!(!request.checking_disabled);
    let edns = request.edns.unwrap();
    assert_eq!((edns.payload_size.value(), edns.dnssec), (1232, false));
    assert!(request.tcp_after_truncation);
    assert_eq!(request.attempt_time.value(), Duration::from_millis(3000));
}

/// Each field that the body names reaches the request.
#[test]
fn each_field_reaches_the_request() {
    let request = checked(json!({
        "server": "tls://dns.example (192.0.2.1)", "transport": "tls", "type": "txt",
        "class": "ch", "recursion": false, "checking_disabled": true, "dnssec": true,
        "payload_size": 4096, "tcp_after_truncation": false, "timeout_ms": 100,
    }));
    assert_eq!(request.target.transport(), Transport::Tls);
    assert_eq!(request.target.port(), 853);
    assert_eq!(request.question.qtype(), RecordType::new(16));
    assert_eq!(request.question.qclass(), Class::new(3));
    assert!(!request.recursion);
    assert!(request.checking_disabled);
    let edns = request.edns.unwrap();
    assert_eq!((edns.payload_size.value(), edns.dnssec), (4096, true));
    assert!(!request.tcp_after_truncation);
    assert_eq!(request.attempt_time.value(), Duration::from_millis(100));
    // A plain address over TCP, and a type by its number.
    let request = checked(json!({"transport": "tcp", "type": "28"}));
    let ClientTarget::Plain(plain) = &request.target else {
        panic!("{:?}", request.target)
    };
    assert_eq!(plain.transport(), PlainTransport::Tcp);
    assert_eq!(request.question.qtype(), RecordType::new(28));
}

/// `tcp://` and an address is a plain target over TCP, alone or with the transport `tcp`, and
/// another transport beside it is refused under `transport`, as each scheme that disagrees with
/// the transport is, with both named.
#[test]
fn a_tcp_server_is_asked_over_tcp_alone() {
    for fields in [
        json!({"server": "tcp://192.0.2.1:5353"}),
        json!({"server": "tcp://192.0.2.1:5353", "transport": "tcp"}),
    ] {
        let request = checked(fields);
        let ClientTarget::Plain(plain) = &request.target else {
            panic!("{:?}", request.target)
        };
        assert_eq!(plain.transport(), PlainTransport::Tcp);
        assert_eq!(
            plain.address(),
            "192.0.2.1:5353".parse::<SocketAddr>().unwrap()
        );
    }
    let (field, words) = refused(json!({"server": "tcp://192.0.2.1", "transport": "udp"}));
    assert_eq!(field, "transport");
    assert!(
        words.contains("names the scheme tcp, and the transport udp"),
        "{words}"
    );
}

/// `tcp://` and a host name, and `h3://` in both forms, are targets of the request since 11.05
/// task 21, and `h3` is a word of `transport`. A host name with `h3` alone is refused under
/// `transport`, because an `h3` target is a URL. Break: leave `h3` out of the words.
#[test]
fn the_named_tcp_and_the_h3_forms_are_read() {
    let request = checked(json!({"server": "tcp://dns.example:5353", "transport": "tcp"}));
    assert_eq!(request.target.transport(), Transport::Tcp);
    assert_eq!(request.target.port(), 5353);
    for fields in [
        json!({"server": "h3://dns.example/dns-query"}),
        json!({"server": "h3://dns.example/dns-query (192.0.2.1)", "transport": "h3"}),
    ] {
        let request = checked(fields);
        assert_eq!(request.target.transport(), Transport::Http3);
        assert_eq!(request.target.port(), 443);
    }
    let (field, words) = refused(json!({"server": "dns.example", "transport": "h3"}));
    assert_eq!(field, "transport");
    assert!(
        words.contains("an h3 target is a URL with its path"),
        "{words}"
    );
}

/// Each refusal of each field, with its field and its words, in the order of the checks.
#[test]
fn each_refusal_names_its_field_in_its_words() {
    let cases = [
        (
            json!({"transport": "TLS"}),
            "transport",
            "transport: that is not a transport. The transports are udp, tcp, tls, https, quic and \
             h3",
        ),
        (
            json!({"server": null}),
            "server",
            "server: the server is required",
        ),
        (
            json!({"server": "192.0.2.1:0"}),
            "server",
            "server: 192.0.2.1:0 asks for port zero, which nothing listens on. Write the port the \
             resolver holds, or leave the port out to use 53",
        ),
        (
            json!({"server": "dns google"}),
            "server",
            "server: the server is neither an address nor a host name. A host name holds letters, \
             digits and hyphens, and its last label is not digits alone. Write an IP address or a \
             host name, with a port after it or left out, or an entry that starts with tcp://, \
             tls://, https://, quic:// or h3://",
        ),
        (
            json!({"server": "dns.example:53", "transport": "tls"}),
            "server",
            "server: the server names port 53, which carries plain DNS. DNS over TLS takes another \
             port, 853 by default",
        ),
        (
            json!({"server": "tls://dns.example:53"}),
            "server",
            "server: tls://dns.example:53 names port 53, which carries plain DNS. DNS over TLS \
             takes another port, 853 by default",
        ),
        (
            json!({"server": "resolver.onion"}),
            "server",
            "server: resolver.onion is a name under onion, which is reached through Tor alone, \
             and the DNS client goes direct",
        ),
        (
            json!({"server": "tls://dns.example", "transport": "quic"}),
            "transport",
            "transport: tls://dns.example names the scheme tls, and the transport quic. Leave the \
             transport out, or name tls",
        ),
        (
            json!({"server": "192.0.2.1", "transport": "tls"}),
            "transport",
            "transport: the server is an address alone, which is asked over udp or tcp. To ask \
             over tls, write the name of its certificate and the address after a scheme, as in \
             tls://dns.example (192.0.2.1)",
        ),
        (
            json!({"server": "dns.example", "transport": "https"}),
            "transport",
            "transport: the server names no scheme, and an https target is a URL with its path, \
             as in https://dns.example/dns-query",
        ),
        (json!({"name": null}), "name", "name: the name is required"),
        (
            json!({"type": "FOO"}),
            "type",
            "type: that is not a type. Write a name such as AAAA, TYPE65, or a number from 0 to \
             65535",
        ),
        (
            json!({"class": "HS"}),
            "class",
            "class: that is not a class that the DNS client asks. It asks in class IN or CH",
        ),
        (
            json!({"edns": false, "dnssec": true}),
            "dnssec",
            "dnssec: the DO bit lives in the OPT record, so dnssec needs edns. Set edns, or leave \
             dnssec out",
        ),
        (
            json!({"edns": false, "payload_size": 1232}),
            "payload_size",
            "payload_size: a query with no OPT record has no payload size. Leave payload_size \
             out, or set edns",
        ),
        (
            json!({"payload_size": 70000}),
            "payload_size",
            "payload_size: 70000 is outside 512 to 4096",
        ),
        (
            json!({"timeout_ms": 5001}),
            "timeout_ms",
            "timeout_ms: 5001 is outside 100 to 5000",
        ),
    ];
    for (fields, field, words) in cases {
        assert_eq!(
            refused(fields.clone()),
            (field, words.to_owned()),
            "{fields}"
        );
    }
}

/// The first field that breaks a rule answers, in the order of the checks.
#[test]
fn the_first_field_in_the_order_of_the_checks_answers() {
    let all = json!({"transport": "x", "server": null, "name": null, "type": "FOO",
                     "class": "HS", "edns": false, "dnssec": true, "timeout_ms": 1});
    let order = [
        "transport",
        "server",
        "name",
        "type",
        "class",
        "dnssec",
        "timeout_ms",
    ];
    let mut fields = all;
    for field in order {
        assert_eq!(refused(fields.clone()).0, field, "{fields}");
        // Mend this field, and the next one answers.
        let mended = match field {
            "transport" => json!("udp"),
            "server" => json!("192.0.2.53"),
            "name" => json!("example.com"),
            "type" => json!("A"),
            "class" => json!("IN"),
            "dnssec" => json!(false),
            _ => json!(1000),
        };
        fields[field] = mended;
    }
    assert_eq!(checked(fields).attempt_time.value(), Duration::from_secs(1));
    // The text of the class is read before the rule of the question, and `dnssec` before
    // `payload_size` (review CC-A-006).
    assert_eq!(refused(json!({"type": "AXFR", "class": "HS"})).0, "class");
    assert_eq!(refused(json!({"type": "AXFR", "class": "CH"})).0, "type");
    assert_eq!(
        refused(json!({"edns": false, "dnssec": true, "payload_size": 1})).0,
        "dnssec"
    );
}

/// Each text that is not a name in ASCII.
#[test]
fn a_name_that_does_not_read_is_refused() {
    let long_label = format!("{}.example", "a".repeat(64));
    let long_name = vec!["a".repeat(63); 5].join(".");
    for name in [
        "",
        "bücher.example",
        "a..b",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert_eq!(refused(json!({"name": name})).0, "name", "{name}");
    }
    // The control: a name of 63-octet labels and 253 octets in all reads.
    let fits = [
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(63),
        "a".repeat(61),
    ]
    .join(".");
    assert_eq!(
        checked(json!({"name": fits})).question.name().wire_len(),
        255
    );
}

/// Each of the seven refused types, by its name and by its number, and ANY taken.
#[test]
fn each_refused_type_is_refused_by_name_and_by_number() {
    let refused_types = [
        ("AXFR", 252),
        ("IXFR", 251),
        ("OPT", 41),
        ("TKEY", 249),
        ("TSIG", 250),
        ("MAILA", 254),
        ("MAILB", 253),
    ];
    for (name, number) in refused_types {
        let words = format!(
            "type: the DNS client does not ask for {name}: a zone transfer is several messages, \
             and OPT, TKEY, TSIG, MAILA and MAILB are not a question"
        );
        for text in [name.to_owned(), number.to_string(), format!("TYPE{number}")] {
            assert_eq!(
                refused(json!({"type": text})),
                ("type", words.clone()),
                "{text}"
            );
        }
    }
    for text in ["ANY", "255", "any"] {
        assert_eq!(
            checked(json!({"type": text})).question.qtype(),
            RecordType::new(255)
        );
    }
    for text in ["TYPE", "+1", "65536", "-1", " A"] {
        assert_eq!(refused(json!({"type": text})).0, "type", "{text}");
    }
}

/// `IN` and `CH` in any case, and every other class refused.
#[test]
fn the_class_is_in_or_ch() {
    for (text, class) in [("IN", 1), ("in", 1), ("CH", 3), ("Ch", 3)] {
        assert_eq!(
            checked(json!({"class": text})).question.qclass(),
            Class::new(class)
        );
    }
    for text in ["HS", "CLASS3", "3", "ANY", ""] {
        assert_eq!(refused(json!({"class": text})).0, "class", "{text}");
    }
}

/// The bounds of the payload size and of the time, at each edge, and the rules of `edns`.
#[test]
fn each_bound_holds_at_its_edges() {
    for (size, taken) in [
        (511, false),
        (512, true),
        (4096, true),
        (4097, false),
        (65536 + 512, false),
    ] {
        let read = body(json!({"payload_size": size})).check();
        match taken {
            true => assert_eq!(
                read.unwrap().edns.unwrap().payload_size.value(),
                size as u16
            ),
            false => assert_eq!(read.unwrap_err(), QueryRefusal::PayloadSize(size)),
        }
    }
    for (time, taken) in [(99, false), (100, true), (5000, true), (5001, false)] {
        let read = body(json!({"timeout_ms": time})).check();
        match taken {
            true => assert_eq!(
                read.unwrap().attempt_time.value(),
                Duration::from_millis(time)
            ),
            false => assert_eq!(read.unwrap_err(), QueryRefusal::TimeoutMs(time)),
        }
    }
    // DO needs the OPT record. The control: with `edns`, DO is taken.
    assert_eq!(
        body(json!({"edns": false, "dnssec": true}))
            .check()
            .unwrap_err(),
        QueryRefusal::DnssecWithoutEdns
    );
    assert!(checked(json!({"dnssec": true})).edns.unwrap().dnssec);
    // No OPT record, and no payload size: no refusal, and no OPT record (review DC-P-015). A
    // `null` reads as left out.
    assert_eq!(checked(json!({"edns": false})).edns, None);
    assert_eq!(
        checked(json!({"edns": false, "payload_size": null, "dnssec": false})).edns,
        None
    );
    // A size out of its range with no OPT record is refused for the OPT record first.
    assert_eq!(
        body(json!({"edns": false, "payload_size": 1}))
            .check()
            .unwrap_err(),
        QueryRefusal::PayloadWithoutEdns
    );
}

/// A user, a password, a path or a query of `server` never comes back, in the words or in
/// `Debug`. A host and a port that read come back, and a port that does not read makes the whole
/// URL "a URL that does not read", as `config` shows an entry (reviews CC-P-001, CC-P-002 and
/// CC-P-007).
#[test]
fn a_secret_of_the_server_never_comes_back() {
    let cases = [
        // A scheme that the DNS client does not take is no scheme to show (review CC-001).
        (
            "secret123://dns.example",
            "server: the server has a scheme other than tcp, tls, https, quic and h3. tcp:// asks \
             over plain TCP, which is not encrypted, and tls://, https://, quic:// and h3:// are \
             the encrypted forms",
        ),
        (
            "SECRET://dns.example (192.0.2.1)",
            "server: the server has a scheme other than tcp, tls, https, quic and h3. tcp:// asks \
             over plain TCP, which is not encrypted, and tls://, https://, quic:// and h3:// are \
             the encrypted forms",
        ),
        // A `(` in the userinfo does not start the list (review CC-A-001).
        (
            "https://admin:SECRET(@dns.example/dns-query",
            "server: https://dns.example opens a list of addresses and does not close it. End the \
             entry with )",
        ),
        (
            "https://admin:SECRET(@dns.example/dns-query (192.0.2.1)",
            "server: https://dns.example names a port that does not read, and a port is a number \
             from 1 to 65535",
        ),
        (
            "https://user:SECRET@dns.example/SECRET (0.0.0.0)",
            "server: https://dns.example names 0.0.0.0, which is every address rather than one. \
             Name the address of the resolver",
        ),
        (
            "https://dns.example:99999/SECRET",
            "server: a URL that does not read names a port that does not read, and a port is a \
             number from 1 to 65535",
        ),
        (
            "https://dns.example:8443/SECRET?key=SECRET",
            "server: https://dns.example:8443 has a query in its path. The server writes the \
             query of each request itself, so write the path alone",
        ),
        (
            "https://192.0.2.1/SECRET",
            "server: https://192.0.2.1 names the address 192.0.2.1 where the name goes, and no \
             addresses. Write the address in parentheses after the entry too, as in \
             https://192.0.2.1/dns-query (192.0.2.1)",
        ),
        // The scheme and the host of a refused `h3://` target are shown, as for the other
        // encrypted forms (11.05 task 17, review H3-A-002). The address form keeps the refusal of
        // its `https://` twin (review H3-C-001).
        (
            "h3://dns.example:0/SECRET",
            "server: h3://dns.example:0 names port 0, which no server listens on",
        ),
        (
            "h3://user:SECRET@dns.example/SECRET (192.0.2.1)",
            "server: h3://dns.example names a port that does not read, and a port is a number \
             from 1 to 65535",
        ),
        // A refused `tcp://` target with a name shows its scheme and host too (11.05 task 21).
        (
            "tcp://user:SECRET@dns.example",
            "server: tcp://dns.example names a port that does not read, and a port is a number \
             from 1 to 65535",
        ),
        (
            "h3://192.0.2.1/SECRET",
            "server: h3://192.0.2.1 names the address 192.0.2.1 where the name goes, and no \
             addresses. Write the address in parentheses after the entry too, as in \
             h3://192.0.2.1/dns-query (192.0.2.1)",
        ),
        (
            "user@SECRET.example.",
            "server: the server is neither an address nor a host name. A host name holds letters, \
             digits and hyphens, and its last label is not digits alone. Write an IP address or a \
             host name, with a port after it or left out, or an entry that starts with tcp://, \
             tls://, https://, quic:// or h3://",
        ),
        (
            "user:SECRET@dns.example",
            "server: the server names a port that does not read, and a port is a number from 1 \
             to 65535",
        ),
    ];
    for (server, words) in cases {
        let query = body(json!({"server": server}));
        assert!(!format!("{query:?}").contains("SECRET"), "{query:?}");
        let refusal = query.check().unwrap_err();
        assert!(!format!("{refusal:?}").contains("SECRET"), "{refusal:?}");
        let problem = Problem::from(refusal);
        assert_eq!(problem.detail, words, "{server}");
        assert!(!serde_json::to_string(&problem).unwrap().contains("SECRET"));
    }
    // A request that reads shows no path in its `Debug`. The control: the path is there.
    let request = checked(json!({"server": "https://dns.example/SECRET (192.0.2.1)"}));
    assert!(!format!("{request:?}").contains("SECRET"), "{request:?}");
    assert_eq!(
        request.target.path().map(tadoru_core::UrlPath::as_str),
        Some("/SECRET")
    );
}

/// The `Debug` of a request shows no name of the question and no host name of the target, which a
/// log line holds only where `store_names` is on (ADR-338 point 5, review CC-A-004). The control:
/// the request holds both.
#[test]
fn the_debug_of_a_request_shows_no_name() {
    let request = checked(json!({"server": "tls://resolver.example", "name": "private.example"}));
    // The whole `Debug`, by hand: a `Name` shows its octets as numbers there, so a test that only
    // looks for the text of the name passes with the name shown.
    assert_eq!(
        format!("{request:?}"),
        "DnsClientRequest { qtype: RecordType(1), qclass: Class(1), transport: Tls, port: 853, \
         recursion: true, checking_disabled: false, edns: Some(RequestEdns { payload_size: \
         PayloadSize(1232), dnssec: false }), tcp_after_truncation: true, attempt_time: \
         AttemptTime(3s), .. }"
    );
    assert_eq!(request.question.name().to_string(), "private.example.");
    let ClientTarget::Named(named) = &request.target else {
        panic!("a host name")
    };
    assert_eq!(named.name().as_str(), "resolver.example");
}

/// `server` and `name` are required in the schema, and neither is `null` there (review CC-A-006).
#[test]
fn the_schema_requires_the_server_and_the_name() {
    use utoipa::PartialSchema as _;
    let schema = serde_json::to_value(DnsClientQuery::schema()).unwrap();
    assert_eq!(schema["required"], json!(["server", "name"]), "{schema}");
    for field in ["server", "name"] {
        let property = &schema["properties"][field];
        assert!(!property.to_string().contains("null"), "{property}");
    }
    assert!(
        schema["properties"]["transport"]
            .to_string()
            .contains("null"),
        "the control: an optional field is nullable"
    );
}

fn json() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers
}

/// A value of the wrong JSON type is named by its field alone, and its words repeat no value and no
/// key of the body: a URL with a token or a password, in a field of each type, never comes back
/// (review CC-002). The control: serde's own words quote the value.
#[test]
fn a_value_of_the_wrong_type_never_comes_back() {
    let cases = [
        (
            r#"{"server": "192.0.2.1", "name": "a.example", "timeout_ms": "https://dns.example/SECRET"}"#,
            "timeout_ms: the value is not a whole number of 0 or more",
        ),
        (
            r#"{"server": "192.0.2.1", "name": "a.example", "recursion": "https://u:SECRET@dns.example"}"#,
            "recursion: the value is not true or false",
        ),
        (
            r#"{"server": ["https://u:SECRET@dns.example"], "name": "a.example"}"#,
            "server: the value is not a string",
        ),
        (
            r#"{"server": "192.0.2.1", "name": {"SECRET": "SECRET"}}"#,
            "name: the value is not a string",
        ),
        (
            r#"{"server": "192.0.2.1", "name": "a.example", "payload_size": -1}"#,
            "payload_size: the value is not a whole number of 0 or more",
        ),
        (
            r#"{"server": "192.0.2.1", "name": "a.example", "SECRET": 7}"#,
            "the body names a field that a query does not take. The fields are server, transport, \
             name, type, class, recursion, checking_disabled, dnssec, edns, payload_size, \
             tcp_after_truncation, timeout_ms",
        ),
        (
            r#"["SECRET"]"#,
            "the body is a JSON object of the fields of a query",
        ),
    ];
    for (sent, words) in cases {
        let problem = DnsClientQuery::read(&json(), sent.as_bytes()).expect_err(sent);
        assert_eq!(
            (
                problem.status,
                problem.kind.as_str(),
                problem.setting.as_deref()
            ),
            (422, "/problems/unreadable-body", None),
            "{sent}"
        );
        assert_eq!(problem.detail, words, "{sent}");
        assert!(
            !serde_json::to_string(&problem).unwrap().contains("SECRET"),
            "{sent}"
        );
    }
    // A body that does not read as JSON is a 400 whose words quote no part of it either.
    let problem =
        DnsClientQuery::read(&json(), br#"{"server": "https://u:SECRET@x"#).expect_err("cut");
    assert_eq!(problem.status, 400);
    assert!(!problem.detail.contains("SECRET"), "{}", problem.detail);
    // The control: the words of serde quote the value, which is why the route does not use them.
    let serde = serde_json::from_str::<DnsClientQuery>(cases[0].0).unwrap_err();
    assert!(serde.to_string().contains("SECRET"), "{serde}");
}

/// A field that the body does not name, and a value of the wrong JSON type, are refused as every
/// body of the API: `422 unreadable-body`, with no setting.
#[test]
fn an_unknown_field_or_a_wrong_type_is_an_unreadable_body() {
    let headers = json();
    for sent in [
        r#"{"server": "192.0.2.1", "name": "a.example", "id": 7}"#,
        r#"{"server": "192.0.2.1", "name": "a.example", "recursion": "yes"}"#,
        r#"{"server": "192.0.2.1", "name": "a.example", "payload_size": -1}"#,
        r#"{"server": 53, "name": "a.example"}"#,
    ] {
        let problem = DnsClientQuery::read(&headers, sent.as_bytes()).expect_err(sent);
        assert_eq!(problem.status, 422, "{sent}");
        assert_eq!(problem.kind, "/problems/unreadable-body", "{sent}");
        assert_eq!(problem.setting, None, "{sent}");
    }
    // The control: the same body with no extra field reads.
    let read = DnsClientQuery::read(&headers, br#"{"server": "192.0.2.1", "name": null}"#);
    assert_eq!(
        read.unwrap().check().unwrap_err(),
        QueryRefusal::NameMissing
    );
    let read = DnsClientQuery::read(&headers, br#"{"server": "192.0.2.1", "name": "a.example"}"#);
    assert_eq!(read.unwrap().check().unwrap().target.port(), 53);
    // A body that is not JSON by its type.
    let problem = DnsClientQuery::read(&HeaderMap::new(), b"{}").expect_err("no type");
    assert_eq!(problem.status, 415);
}

/// The rule of decision 659 Q1: no type of a target of the DNS client has `Deserialize`, so a value
/// comes from `ClientTarget::parse`, or from code that wraps an `EncryptedForwarder` that it built,
/// and its transport always agrees with its entry. By the orphan rule only `core` could give one,
/// and `core` has no serde. The probe answers at compile time: the inherent constant where the type
/// is `DeserializeOwned`, and the constant of the trait where it is not. Break: derive
/// `Deserialize` on `ClientTarget`, and the test does not build.
#[test]
fn no_type_of_a_target_reads_from_serde() {
    struct Probe<T>(std::marker::PhantomData<T>);
    trait Not {
        const READS: bool = false;
    }
    impl<T> Not for Probe<T> {}
    impl<T: serde::de::DeserializeOwned> Probe<T> {
        #[allow(dead_code)]
        const READS: bool = true;
    }
    // Checked as the test builds: a `Deserialize` on any of the six stops the build here.
    const { assert!(!Probe::<tadoru_core::EncryptedForwarder>::READS) };
    const { assert!(!Probe::<tadoru_core::Encryption>::READS) };
    const { assert!(!Probe::<tadoru_core::NamedTarget>::READS) };
    const { assert!(!Probe::<tadoru_core::PlainTarget>::READS) };
    const { assert!(!Probe::<tadoru_core::ClientTransport>::READS) };
    const { assert!(!Probe::<tadoru_core::ClientTarget>::READS) };
    // The control: a type that reads from serde answers true.
    const { assert!(Probe::<String>::READS) };
}
