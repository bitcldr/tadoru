#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::time::UNIX_EPOCH;

fn parse(text: &str) -> Result<Server, ConfigError> {
    let raw: raw::Server = toml::from_str(text).expect("the test wrote valid TOML");
    Server::validate(raw, Path::new("server.toml"))
}

/// `ecs_send` takes off or two prefix lengths, and `ecs_accept` off or trusted. Both are off
/// by default, which is what RFC 7871 section 11.1 asks for.
#[test]
fn the_client_subnet_settings_are_off_by_default_and_read_strictly() {
    let default = parse("").unwrap();
    assert_eq!(default.ecs_send(), None);
    assert!(!default.ecs_accept());
    let on = parse("ecs_send = \"24/56\"\necs_accept = \"trusted\"").unwrap();
    assert_eq!(
        on.ecs_send(),
        Some(tadoru_core::SendBits { v4: 24, v6: 56 })
    );
    assert!(on.ecs_accept());
    for bad in ["0/56", "33/56", "24/129", "24", "24/x", "on"] {
        assert!(
            parse(&format!("ecs_send = \"{bad}\"")).is_err(),
            "{bad} is refused"
        );
    }
    assert!(parse("ecs_accept = \"always\"").is_err());
    let round = Server::validate(raw::Server::from(&on), std::path::Path::new("server.toml"));
    assert_eq!(round.unwrap(), on, "the file writes back what it read");
}

/// `ecs_network` takes one network of each family that routes on the internet and fits in the
/// bits of `ecs_send`, and writes it back through the shape of the file. Each refusal names
/// `ecs_network` and says what is wrong, also where `ecs_send` causes it. Break: drop each
/// check in turn, or read the network address without the check of routing.
#[test]
fn ecs_network_takes_one_public_network_of_each_family() {
    let file = |send: &str, network: &str| {
        parse(&format!("{send}ecs_network = [{network}]")).map(|read| read.ecs_network())
    };
    let on = "ecs_send = \"24/56\"\n";
    let read = file(on, r#""2a00:1450:4000::/40", "93.184.216.0/24""#).unwrap();
    assert_eq!(
        read.networks()
            .map(|net| net.to_string())
            .collect::<Vec<_>>(),
        vec!["93.184.216.0/24", "2a00:1450:4000::/40"]
    );
    // A wide network whose first address routes is taken. Its network address is what goes out.
    assert!(file(on, r#""172.0.0.0/8""#).is_ok());
    // The networks inside 2001::/23 that the IANA registry marks as globally reachable.
    for public in [
        "2001:4:112::/48",
        "2001:20::/28",
        "2001:3::/32",
        "2001::/32",
    ] {
        assert!(file(on, &format!("\"{public}\"")).is_ok(), "{public}");
    }
    assert!(file(on, "").unwrap().is_empty());
    assert!(
        file("", "").unwrap().is_empty(),
        "an empty list needs no ecs_send"
    );
    assert!(parse("").unwrap().ecs_network().is_empty());
    let shape = parse(&format!(
        "{on}ecs_network = [\"93.184.216.0/24\", \"2a00:1450:4000::/40\"]"
    ))
    .unwrap();
    let round = Server::validate(raw::Server::from(&shape), Path::new("server.toml")).unwrap();
    assert_eq!(round, shape, "the file writes back what it read");

    let refused = [
        (
            on,
            r#""93.184.216.1/24""#,
            "93.184.216.1/24 has bits set past its first 24. Write the network as 93.184.216.0/24",
        ),
        (
            on,
            r#""a network""#,
            "a network is not an address or a prefix",
        ),
        (
            on,
            r#""::ffff:93.184.216.0/120""#,
            "::ffff:93.184.216.0/120 is an IPv4 network written as IPv6. Write it as IPv4",
        ),
        (
            on,
            r#""10.1.0.0/16""#,
            "10.1.0.0/16 does not route on the internet, so authoritative servers can ignore it",
        ),
        (
            on,
            r#""172.16.0.0/12""#,
            "172.16.0.0/12 does not route on the internet",
        ),
        (
            on,
            r#""192.168.1.0/24""#,
            "192.168.1.0/24 does not route on the internet",
        ),
        (
            on,
            r#""100.64.0.0/24""#,
            "100.64.0.0/24 does not route on the internet",
        ),
        (
            on,
            r#""198.51.100.0/24""#,
            "198.51.100.0/24 does not route on the internet",
        ),
        (
            on,
            r#""fd00::/8""#,
            "fd00::/8 does not route on the internet",
        ),
        (
            on,
            r#""2001:db8:5::/48""#,
            "2001:db8:5::/48 does not route on the internet",
        ),
        (
            on,
            r#""0.0.0.0/0""#,
            "0.0.0.0/0 does not route on the internet",
        ),
        (
            on,
            r#""100:0:0:1::/64""#,
            "100:0:0:1::/64 does not route on the internet",
        ),
        (
            on,
            r#""5f00::/16""#,
            "5f00::/16 does not route on the internet",
        ),
        (
            on,
            r#""2001:2:1::/48""#,
            "2001:2:1::/48 does not route on the internet",
        ),
        (
            on,
            r#""2001:10::/28""#,
            "2001:10::/28 does not route on the internet",
        ),
        (
            on,
            r#""2001:1::/48""#,
            "2001:1::/48 does not route on the internet",
        ),
        (
            on,
            r#""192.88.99.2""#,
            "192.88.99.2 does not route on the internet",
        ),
        (
            on,
            r#""192.0.0.8""#,
            "192.0.0.8 does not route on the internet",
        ),
        (
            on,
            r#""3fff::/20""#,
            "3fff::/20 does not route on the internet",
        ),
        (
            on,
            r#""3fff:5::/48""#,
            "3fff:5::/48 does not route on the internet",
        ),
        (
            on,
            r#""2001:2::/48""#,
            "2001:2::/48 does not route on the internet",
        ),
        (
            on,
            r#""fec0::/10""#,
            "fec0::/10 does not route on the internet",
        ),
        (
            on,
            r#""64:ff9b:1::/48""#,
            "64:ff9b:1::/48 does not route on the internet",
        ),
        (
            on,
            r#""100::/64""#,
            "100::/64 does not route on the internet",
        ),
        (
            on,
            r#""93.184.216.0/24", "9.9.9.0/24""#,
            "93.184.216.0/24 and 9.9.9.0/24 are both IPv4 networks. Name at most one network of each family",
        ),
        (
            on,
            r#""2a00:1450::/32", "2a00:1451::/32""#,
            "are both IPv6 networks",
        ),
        (
            on,
            r#""93.184.216.0/24", "2a00:1450::/32", "9.9.9.0/24""#,
            "are both IPv4 networks",
        ),
        (
            "",
            r#""93.184.216.0/24""#,
            "names a network, and ecs_send is off, so no query carries it. Empty ecs_network, or turn on ecs_send",
        ),
        (
            "ecs_send = \"off\"\n",
            r#""93.184.216.0/24""#,
            "ecs_send is off",
        ),
        (
            on,
            r#""93.184.216.0/25""#,
            "93.184.216.0/25 is longer than the 24 bits of an IPv4 address that ecs_send sends. Shorten the network, or raise ecs_send",
        ),
        (
            on,
            r#""93.184.216.7""#,
            "93.184.216.7 is longer than the 24 bits of an IPv4 address",
        ),
        (
            on,
            r#""2a00:1450:4000::/57""#,
            "is longer than the 56 bits of an IPv6 address",
        ),
    ];
    for (send, network, words) in refused {
        let error = file(send, network).expect_err(network);
        assert_eq!(
            error.setting.as_deref(),
            Some("ecs_network"),
            "{network}: {error}"
        );
        assert!(error.to_string().contains(words), "{network}: {error}");
    }
}

#[test]
fn an_empty_file_is_the_defaults() {
    assert_eq!(parse("").unwrap(), Server::default());
}

/// The mode and the list are one value. A file that asks to walk and names forwarders says two
/// things, and an empty list beside `recurse` says the same thing twice.
#[test]
fn recursion_beside_forwarders_is_refused() {
    assert_eq!(
        parse("resolution = \"recurse\"").unwrap().resolving(),
        &Resolving::Recurse
    );
    assert_eq!(
        parse("resolution = \"recurse\"\nforwarders = []")
            .unwrap()
            .resolving(),
        &Resolving::Recurse
    );
    let error = parse("resolution = \"recurse\"\nforwarders = [\"9.9.9.9\"]").unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("resolution"));
    let error = parse("resolution = \"iterate\"").unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("resolution"));
    assert!(error.to_string().contains("forward or recurse"), "{error}");
    assert_eq!(
        parse("forwarders = [\"9.9.9.9\"]").unwrap().resolving(),
        &Resolving::Forward(vec![tadoru_core::Forwarder::Plain(
            "9.9.9.9:53".parse().unwrap()
        )]),
        "forward is the default"
    );
}

/// A root hint is an address of a host on a network, named once, and a list holds one at
/// least. Left out, the server uses its own list.
#[test]
fn root_hints_are_held_to_what_the_walk_asks() {
    assert_eq!(parse("").unwrap().root_hints(), None);
    let hints = parse("root_hints = [\"192.0.2.53\", \"2001:db8::53\"]").unwrap();
    assert_eq!(hints.root_hints().map(<[IpAddr]>::len), Some(2));

    for (text, setting) in [
        ("root_hints = []", "root_hints"),
        ("root_hints = [\"127.0.0.1\"]", "root_hints[0]"),
        (
            "root_hints = [\"192.0.2.53\", \"192.0.2.53\"]",
            "root_hints[1]",
        ),
        ("root_hints = [\"a.root-servers.net\"]", "root_hints[0]"),
        ("root_hints = [\"192.0.2.53:53\"]", "root_hints[0]"),
    ] {
        let error = parse(text).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some(setting), "{text}: {error}");
    }
}

#[test]
fn aggressive_nsec_is_on_unless_turned_off() {
    assert!(parse("").unwrap().aggressive_nsec());
    assert!(!parse("aggressive_nsec = false").unwrap().aggressive_nsec());
}

#[test]
fn dnssec_sha1_takes_the_forward_words() {
    assert_eq!(parse("").unwrap().dnssec_sha1(), Sha1::Insecure);
    assert_eq!(
        parse("dnssec_sha1 = \"validate\"").unwrap().dnssec_sha1(),
        Sha1::Validate
    );
    assert_eq!(
        parse("dnssec_sha1 = \"insecure\"").unwrap().dnssec_sha1(),
        Sha1::Insecure
    );
    let error = parse("dnssec_sha1 = \"off\"").unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("dnssec_sha1"));
    assert!(
        error.to_string().contains("validate or insecure"),
        "{error}"
    );
}

#[test]
fn minimization_is_one_of_three_modes() {
    assert_eq!(parse("").unwrap().minimization(), Minimization::Relaxed);
    assert_eq!(
        parse("qname_minimization = \"strict\"")
            .unwrap()
            .minimization(),
        Minimization::Strict
    );
    assert_eq!(
        parse("qname_minimization = \"off\"")
            .unwrap()
            .minimization(),
        Minimization::Off
    );
    let error = parse("qname_minimization = \"on\"").unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("qname_minimization"));
}

#[test]
fn the_delegation_store_has_a_floor() {
    assert_eq!(parse("").unwrap().delegation_bytes(), 8 * 1024 * 1024);
    let error = parse("delegation_bytes = 1024").unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("delegation_bytes"));
}

#[test]
fn every_value_set_reaches_the_domain_type() {
    let server = parse(
        r#"
            forwarders = ["1.1.1.1", "9.9.9.9:5353"]
            resolution_deadline_ms = 5000
            upstream_timeout_ms = 1500
            max_retries = 4
            latency_alpha = 35
            cache_bytes = 134217728
            minimum_ttl = 30
            maximum_ttl = 3600
            failure_ttl = 120
            store_names = false
            store_clients = false
            rebind_protection = false
            rebind_allow = ["nas.example.com"]
            local_zones = false
            "#,
    )
    .unwrap();

    assert_eq!(
        server.forwarders()[0],
        tadoru_core::Forwarder::Plain("1.1.1.1:53".parse().unwrap())
    );
    assert_eq!(
        server.forwarders()[1],
        tadoru_core::Forwarder::Plain("9.9.9.9:5353".parse().unwrap())
    );
    assert_eq!(server.resolution_deadline, Duration::from_millis(5000));
    assert_eq!(server.upstream_timeout, Duration::from_millis(1500));
    assert_eq!(server.max_retries, 4);
    assert_eq!(server.latency_alpha, 35);
    assert_eq!(server.cache_bytes, 134_217_728);
    assert_eq!(server.minimum_ttl, 30);
    assert_eq!(server.maximum_ttl, 3600);
    assert_eq!(server.failure_ttl, 120);
    assert!(!server.store_names);
    assert!(!server.store_clients);
    assert!(!server.rebinding.is_on());
    assert_eq!(
        server.rebinding.allowed(),
        [dns_proto::Name::from_text("nas.example.com").unwrap()]
    );
    assert_eq!(server.local_zones(), zone::Served::Upstream);
}

/// An entry that is not a name is refused, naming the setting and the entry.
///
/// A label of seventy characters, because a name holds sixty-three per label. An empty entry
/// is refused as well, and this one is the mistake an operator makes by pasting a URL.
#[test]
fn a_rebind_exception_that_is_not_a_name_is_refused() {
    let long = "x".repeat(70);
    let error = parse(&format!("rebind_allow = [\"{long}.example.com\"]")).unwrap_err();
    let message = error.to_string();
    assert!(message.contains("rebind_allow"), "{message}");
    assert!(message.contains(&long), "{message}");
    assert!(parse("rebind_allow = [\"\"]").is_err(), "an empty entry");
}

/// The cap is a cap. A list of exceptions this long is a list that means something else.
#[test]
fn too_many_rebind_exceptions_are_refused() {
    let names: Vec<String> = (0..=Server::MAX_REBIND_ALLOW)
        .map(|n| format!("\"n{n}.example.com\""))
        .collect();
    let text = format!("rebind_allow = [{}]", names.join(", "));
    let error = parse(&text).unwrap_err();
    assert!(error.to_string().contains("rebind_allow"));
    let text = format!("rebind_allow = [{}]", names[..names.len() - 1].join(", "));
    assert_eq!(
        parse(&text).unwrap().rebinding.allowed().len(),
        Server::MAX_REBIND_ALLOW,
        "the cap itself is permitted"
    );
}

/// The prefixes an operator calls inside, read and kept in the order they were written.
#[test]
fn the_prefixes_this_network_calls_inside_are_read() {
    let server = parse(
        r#"
            rebind_inside = ["2001:db8:1234::/56", "198.51.7.0/24", "198.51.100.7"]
            "#,
    )
    .unwrap();
    let written: Vec<String> = server
        .rebinding
        .inside()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        written,
        ["2001:db8:1234::/56", "198.51.7.0/24", "198.51.100.7"]
    );
    // A missing setting is an empty list rather than a default prefix.
    assert!(parse("").unwrap().rebinding.inside().is_empty());

    // And the list survives the way back to the file's own shape, which is what the write path
    // and `GET /api/server` both answer with. A value that reads and does not write back is a
    // setting an operator loses on their next edit.
    let text = toml::to_string(&raw::Server::from(&server)).unwrap();
    assert_eq!(parse(&text).unwrap().rebinding, server.rebinding);
    assert!(text.contains("2001:db8:1234::/56"), "{text}");
}

/// Every refusal, each read for the reason it gives rather than for failing.
///
/// The word beside each entry is the part of the message that says which rule refused it. A
/// test that asks only whether the parse failed passes on an entry refused for the wrong
/// reason, and two of these entries are refused by rules that arrived later than they did.
///
/// The zero-length prefix is the one worth its own line. It holds every address of its family,
/// so a server that took it refuses every answer that carries one.
#[test]
fn a_rebind_prefix_that_cannot_work_is_refused() {
    for (text, because) in [
        (
            "rebind_inside = [\"not an address\"]",
            "not an address or a prefix",
        ),
        (
            "rebind_inside = [\"192.168.1.42/24\"]",
            "not an address or a prefix",
        ),
        (
            "rebind_inside = [\"0.0.0.0/0\"]",
            "every address of its family",
        ),
        ("rebind_inside = [\"::/0\"]", "every address of its family"),
        (
            "rebind_inside = [\"::ffff:10.0.0.0/104\"]",
            "holds an IPv4 address",
        ),
        // The range the first version of this rule walked past. It holds every mapped IPv4
        // address and its own base address converts to nothing, so the refusal reads the
        // overlap rather than the entry's own address.
        (
            "rebind_inside = [\"::fffe:0:0/95\"]",
            "holds an IPv4 address",
        ),
        ("rebind_inside = [\"::1\"]", "holds an IPv4 address"),
        ("rebind_inside = [\"::/64\"]", "holds an IPv4 address"),
        (
            "rebind_inside = [\"10.0.0.0/8\", \"10.0.0.0/8\"]",
            "named twice",
        ),
    ] {
        let error = parse(text).unwrap_err().to_string();
        assert!(error.contains("rebind_inside"), "{text}: {error}");
        assert!(error.contains(because), "{text}: {error}");
    }
    let many: Vec<String> = (0..=Server::MAX_REBIND_INSIDE)
        .map(|n| format!("\"2001:db8:{n:x}::/64\""))
        .collect();
    let error = parse(&format!("rebind_inside = [{}]", many.join(", ")))
        .unwrap_err()
        .to_string();
    assert!(error.contains("rebind_inside"), "{error}");
    let text = format!("rebind_inside = [{}]", many[..many.len() - 1].join(", "));
    assert_eq!(
        parse(&text).unwrap().rebinding.inside().len(),
        Server::MAX_REBIND_INSIDE,
        "the cap itself is permitted"
    );
}

/// The NAT64 prefixes, read and held to the six lengths RFC 6052 defines.
#[test]
fn the_nat64_prefixes_are_read() {
    let server = parse(r#"rebind_nat64 = ["64:ff9b::/96", "2001:db8:122:300::/56"]"#).unwrap();
    let written: Vec<String> = server
        .rebinding
        .nat64()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(written, ["64:ff9b::/96", "2001:db8:122:300::/56"]);
    assert!(parse("").unwrap().rebinding.nat64().is_empty());

    // And it survives the way back to the file's own shape.
    let text = toml::to_string(&raw::Server::from(&server)).unwrap();
    assert_eq!(parse(&text).unwrap().rebinding, server.rebinding);
}

/// A prefix the check cannot read an address out of is refused, with the reason.
///
/// Every length RFC 6052 section 2.2 does not define, because the embedded octets are defined
/// for six lengths and nowhere else. An IPv4 entry is refused for the same reason: there is
/// nothing to translate.
#[test]
fn a_nat64_prefix_of_another_length_is_refused() {
    for text in [
        "rebind_nat64 = [\"64:ff9b::/95\"]",
        "rebind_nat64 = [\"64:ff9b::/97\"]",
        "rebind_nat64 = [\"64:ff9b::/128\"]",
        "rebind_nat64 = [\"::/0\"]",
        "rebind_nat64 = [\"10.0.0.0/8\"]",
    ] {
        let error = parse(text).unwrap_err().to_string();
        assert!(error.contains("rebind_nat64"), "{text}: {error}");
        assert!(error.contains("RFC 6052"), "{text}: {error}");
    }
    // Each of the six is accepted, at a prefix that masks clean for that length.
    for text in [
        "2001:db8::/32",
        "2001:db8:100::/40",
        "2001:db8:122::/48",
        "2001:db8:122:300::/56",
        "2001:db8:122:344::/64",
        "64:ff9b::/96",
    ] {
        let server = parse(&format!("rebind_nat64 = [\"{text}\"]")).unwrap();
        assert_eq!(server.rebinding.nat64().len(), 1, "{text}");
    }
    // A name given twice, and one more than the file carries.
    let twice = parse(r#"rebind_nat64 = ["64:ff9b::/96", "64:ff9b::/96"]"#)
        .unwrap_err()
        .to_string();
    assert!(twice.contains("named twice"), "{twice}");

    // Every other length is refused, rather than the four a list of examples would cover. A
    // seventh length added to the code with nothing added here passed the earlier version of
    // this test, and the reading ignores a length it does not know.
    for prefix in (0..=128u8).filter(|prefix| !NAT64_PREFIX_LENGTHS.contains(prefix)) {
        let text = format!("rebind_nat64 = [\"2000::/{prefix}\"]");
        assert!(parse(&text).is_err(), "{text} was accepted");
    }

    // The rest of the refusals, each with the reason it gives. Review found every one of them.
    for (text, because) in [
        // The well-known prefix at another length, which no translator uses.
        (r#"rebind_nat64 = ["64:ff9b::/32"]"#, "well-known prefix"),
        // The reserved octet filled, at the one length that reaches it.
        (r#"rebind_nat64 = ["64:ff9b:0:0:ff00::/96"]"#, "reserves"),
        // Every part of IPv6 that is not a translator's to use. The IPv4-in-IPv6 space, a
        // multicast group, link-local, unique-local and loopback. The NAT64 rule is read first,
        // so an entry in one of these serves an address the built-in ranges refuse.
        (r#"rebind_nat64 = ["::ffff:0:0/96"]"#, "translator can have"),
        (r#"rebind_nat64 = ["ff0e::/32"]"#, "translator can have"),
        (r#"rebind_nat64 = ["fe80::/64"]"#, "translator can have"),
        (r#"rebind_nat64 = ["fc00::/32"]"#, "translator can have"),
        (r#"rebind_nat64 = ["::/96"]"#, "translator can have"),
        // Prefixes whose addresses carry an IPv4 address already.
        (
            r#"rebind_nat64 = ["2002:a9fe:a9fe::/96"]"#,
            "6to4 or Teredo",
        ),
        (r#"rebind_nat64 = ["2001::/32"]"#, "6to4 or Teredo"),
        (r#"rebind_nat64 = ["2001:2::/48"]"#, "6to4 or Teredo"),
        // Two that nest, where the answer would follow the file order. Both ways round, because
        // the check reads the list as it grows.
        (
            r#"rebind_nat64 = ["2001:db8:122::/48", "2001:db8:122:344::/64"]"#,
            "the same addresses",
        ),
        (
            r#"rebind_nat64 = ["2001:db8:122:344::/64", "2001:db8:122::/48"]"#,
            "the same addresses",
        ),
        // A NAT64 prefix that swallows a `rebind_inside` entry turns that entry off.
        (
            "rebind_inside = [\"2001:db8:122:344::/64\"]\nrebind_nat64 = [\"2001:db8:122::/48\"]",
            "which rebind_inside names",
        ),
    ] {
        let error = parse(text).unwrap_err().to_string();
        assert!(error.contains("rebind_nat64"), "{text}: {error}");
        assert!(error.contains(because), "{text}: {error}");
    }

    // The local-use prefix of RFC 8215 is accepted, and so is a NAT64 prefix inside a
    // `rebind_inside` one, which is where a network-specific prefix lives.
    for text in [
        r#"rebind_nat64 = ["64:ff9b:1::/48"]"#,
        "rebind_inside = [\"2001:db8:1234::/56\"]\nrebind_nat64 = [\"2001:db8:1234:5::/96\"]",
    ] {
        assert_eq!(parse(text).unwrap().rebinding.nat64().len(), 1, "{text}");
    }

    // The cap itself is permitted, and one past it is not.
    let many: Vec<String> = (0..=Server::MAX_REBIND_NAT64)
        .map(|n| format!("\"2001:db8:{n:x}::/48\""))
        .collect();
    let error = parse(&format!("rebind_nat64 = [{}]", many.join(", ")))
        .unwrap_err()
        .to_string();
    assert!(error.contains("rebind_nat64"), "{error}");
    let text = format!("rebind_nat64 = [{}]", many[..many.len() - 1].join(", "));
    assert_eq!(
        parse(&text).unwrap().rebinding.nat64().len(),
        Server::MAX_REBIND_NAT64,
        "the cap itself is permitted"
    );
}

/// Every range, at the last permitted value and the first value past it.
///
/// `context` holds the companion setting where a cross-field rule would
/// otherwise decide the outcome: the default `upstream_timeout_ms` is 2000,
/// so a deadline of 100 is refused by that rule rather than by its range,
/// and the test would pass while proving nothing about the range.
#[test]
fn every_range_is_tested_at_both_ends() {
    struct Case {
        setting: &'static str,
        inside: &'static str,
        outside: Option<&'static str>,
        context: &'static str,
    }
    let case = |setting, inside, outside, context| Case {
        setting,
        inside,
        outside,
        context,
    };

    let cases = [
        case(
            "resolution_deadline_ms",
            "100",
            Some("99"),
            "upstream_timeout_ms = 100",
        ),
        case(
            "resolution_deadline_ms",
            "10000",
            Some("10001"),
            "upstream_timeout_ms = 100",
        ),
        case(
            "upstream_timeout_ms",
            "100",
            Some("99"),
            "resolution_deadline_ms = 10000",
        ),
        // No case past the top of upstream_timeout_ms. The deadline's own
        // ceiling is 10000 and the timeout must not outlive it, so a
        // timeout of 10001 is refused by the cross-field rule first. The
        // range's top end is unreachable, and a case here would assert the
        // other rule while looking like it asserted this one.
        case("max_retries", "10", Some("11"), ""),
        case("max_retries", "0", None, ""),
        case(
            "forwarder_timeout_ms",
            "100",
            Some("99"),
            "resolution_deadline_ms = 10000",
        ),
        // No case past the top of forwarder_timeout_ms, for the reason of upstream_timeout_ms:
        // the deadline's ceiling refuses 10001 first.
        case("forwarder_retries", "10", Some("11"), ""),
        case("forwarder_retries", "0", None, ""),
        case("forwarder_concurrency", "1", Some("0"), ""),
        case("forwarder_concurrency", "2", Some("3"), ""),
        case("recursion_parallel", "1", Some("0"), ""),
        case("recursion_parallel", "3", Some("4"), ""),
        case("latency_alpha", "1", Some("0"), ""),
        case("latency_alpha", "100", Some("101"), ""),
        // Zero is the smallest a count can be, so there is nothing below it
        // to write down. The type is the check.
        case("minimum_ttl", "0", None, ""),
        case(
            "minimum_ttl",
            "86400",
            Some("86401"),
            "maximum_ttl = 604800",
        ),
        case("maximum_ttl", "60", Some("59"), ""),
        case("maximum_ttl", "604800", Some("604801"), ""),
        case("failure_ttl", "1", Some("0"), ""),
        case("failure_ttl", "300", Some("301"), ""),
        // Zero is the default and keeps none, so there is nothing below it to refuse.
        case("denial_without_soa_ttl", "0", None, ""),
        case("denial_without_soa_ttl", "300", Some("301"), ""),
        case("stale_ttl", "604800", Some("604801"), ""),
        case("stale_answer_ttl", "1", Some("0"), ""),
        case("stale_answer_ttl", "300", Some("301"), ""),
        case("stale_reset_ttl", "1", Some("0"), ""),
        case("stale_reset_ttl", "300", Some("301"), ""),
        case("stale_max_wait_ms", "1800", Some("1801"), ""),
        case("prefetch_trigger_percent", "50", Some("51"), ""),
        case("prefetch_minimum_ttl", "1", Some("0"), ""),
        case(
            "prefetch_minimum_ttl",
            "86400",
            Some("86401"),
            "maximum_ttl = 604800",
        ),
        case("lame_interval_minutes", "30", Some("29"), ""),
        case("lame_interval_minutes", "1440", Some("1441"), ""),
        case("rate_queries_per_minute", "1000000", Some("1000001"), ""),
        case(
            "rate_udp_queries_per_minute",
            "1000000",
            Some("1000001"),
            "",
        ),
        case("rate_udp_queries_per_minute", "0", None, ""),
        case("rate_resolutions_per_minute", "100000", Some("100001"), ""),
        case("rate_resolutions_in_flight", "1000", Some("1001"), ""),
        case("rate_connections", "1000", Some("1001"), ""),
        case("rate_window_minutes", "1", Some("0"), ""),
        case("rate_window_minutes", "60", Some("61"), ""),
        case("rate_window_minutes", "60", Some("256"), ""),
        case("rate_prefix", "\"8/32\"", Some("\"7/32\""), ""),
        case("rate_prefix", "\"32/128\"", Some("\"33/128\""), ""),
        case("rate_prefix", "\"24/32\"", Some("\"24/31\""), ""),
        case("rate_prefix", "\"24/128\"", Some("\"24/129\""), ""),
        case("edns_answer_payload", "512", Some("511"), ""),
        case("edns_answer_payload", "4096", Some("4097"), ""),
        case("edns_upstream_payload", "512", Some("511"), ""),
        case("edns_upstream_payload", "4096", Some("4097"), ""),
        case("max_concurrent_resolutions", "1", Some("0"), ""),
        case("max_concurrent_resolutions", "1024", Some("1025"), ""),
        case("cache_bytes", "32768", Some("32767"), ""),
    ];

    for Case {
        setting,
        inside,
        outside,
        context,
    } in cases
    {
        let permitted = format!("{context}\n{setting} = {inside}");
        assert!(
            parse(&permitted).is_ok(),
            "{setting} = {inside} was refused with {context:?}"
        );

        let Some(outside) = outside else { continue };
        let refused = format!("{context}\n{setting} = {outside}");
        let error = parse(&refused).expect_err("a value past the end of the range was permitted");
        assert!(
            error.to_string().contains(setting),
            "the message did not name {setting}: {error}"
        );
    }
}

/// `rate_window_minutes` reads 1 to 60, 1 where it is absent, and refuses the rest with the
/// words of the other ranges. 256 does not fit the byte that holds the value, so it is checked
/// before it narrows. Break: narrow before the check, and 256 reads as 0.
#[test]
fn the_window_of_the_rate_limits_is_one_to_sixty_minutes() {
    assert_eq!(parse("").unwrap().rate_window_minutes(), 1);
    assert_eq!(
        parse("rate_window_minutes = 5")
            .unwrap()
            .rate_window_minutes(),
        5
    );
    assert_eq!(
        parse("rate_window_minutes = 60")
            .unwrap()
            .rate_window_minutes(),
        60
    );
    for outside in [0, 61, 256] {
        let error = parse(&format!("rate_window_minutes = {outside}"))
            .expect_err("a window outside its range");
        assert_eq!(error.setting.as_deref(), Some("rate_window_minutes"));
        let text = error.to_string();
        assert!(
            text.contains(&format!("{outside} minutes is outside 1 to 60 minutes")),
            "{text}"
        );
    }
}

/// `rate_udp_queries_per_minute` reads 0 to 1000000. Without it, the bar of UDP is the value of
/// `rate_queries_per_minute`, whatever that one says, and the shape of the file names no key,
/// so a later change of `rate_queries_per_minute` still reaches it. A value written is kept
/// and written back, 0 included. Breaks: a fixed default of 1000; `Some` in the shape of the
/// file where the file names none.
#[test]
fn the_bar_of_udp_takes_the_other_bar_unless_it_is_written() {
    assert_eq!(parse("").unwrap().rate_udp_queries_per_minute(), 1000);
    let other = parse("rate_queries_per_minute = 300").unwrap();
    assert_eq!(other.rate_udp_queries_per_minute(), 300);
    let shape = raw::Server::from(&other);
    assert_eq!(shape.rate_udp_queries_per_minute, None);
    let text = toml::to_string(&shape).unwrap();
    assert!(!text.contains("rate_udp_queries_per_minute"), "{text}");
    assert_eq!(
        parse("rate_queries_per_minute = 0")
            .unwrap()
            .rate_udp_queries_per_minute(),
        0
    );
    for written in [0, 100, 1_000_000] {
        let server = parse(&format!(
            "rate_queries_per_minute = 300\nrate_udp_queries_per_minute = {written}"
        ))
        .unwrap();
        assert_eq!(server.rate_udp_queries_per_minute(), written);
        assert_eq!(server.rate_queries_per_minute(), 300);
        let shape = raw::Server::from(&server);
        assert_eq!(shape.rate_udp_queries_per_minute, Some(written));
    }
    // `tadoru config show` prints the bar in use, written or not. Break: drop its case in
    // `setting_value_of`, and the read of a file without it is refused.
    let shown = |text: &str| {
        crate::setting_value_of(FILE, text, "rate_udp_queries_per_minute")
            .unwrap()
            .and_then(|value| value.as_integer())
    };
    assert_eq!(shown("rate_queries_per_minute = 300\n"), Some(300));
    assert_eq!(shown(""), Some(1000));
    assert_eq!(shown("rate_udp_queries_per_minute = 50\n"), Some(50));
    let error = parse("rate_udp_queries_per_minute = 1000001").expect_err("past its range");
    assert_eq!(
        error.setting.as_deref(),
        Some("rate_udp_queries_per_minute")
    );
    assert!(
        error
            .to_string()
            .contains("1000001 is outside 0 to 1000000"),
        "{error}"
    );
}

/// `rate_prefix` reads two lengths in the form of its pattern, 24/56 where it is absent, and
/// writes them back without leading zeros. It refuses each value outside the form or the ranges
/// with the setting named and the words of both ranges. Breaks: `1..=32` for
/// `8..=32`; a read by `u8::from_str` alone, which takes `+24` and ` 24`.
#[test]
fn the_rate_prefix_reads_two_lengths() {
    let read = |value: &str| {
        parse(&format!("rate_prefix = \"{value}\""))
            .map(|server| (server.rate_prefix().v4(), server.rate_prefix().v6()))
    };
    assert_eq!(parse("").unwrap().rate_prefix(), RatePrefix::DEFAULT);
    assert_eq!(read("32/128").unwrap(), (32, 128));
    assert_eq!(read("8/32").unwrap(), (8, 32));
    assert_eq!(read("20/44").unwrap(), (20, 44));
    assert_eq!(read("024/056").unwrap(), (24, 56));
    let written = |value: &str| {
        parse(&format!("rate_prefix = \"{value}\""))
            .unwrap()
            .rate_prefix()
            .to_string()
    };
    assert_eq!(written("024/056"), "24/56");
    assert_eq!(written("32/128"), "32/128");
    for refused in [
        "7/56",
        "33/56",
        "24/31",
        "24/129",
        "256/56",
        "24",
        "24/",
        "/56",
        "a/56",
        "+24/56",
        " 24/56",
        "24/56 ",
        "24 /56",
        "24/56/1",
        "",
        "0024/56",
        "24/0056",
        "\u{ff12}4/56",
        "24/\u{0665}6",
    ] {
        let error = read(refused).expect_err(refused);
        assert_eq!(error.setting.as_deref(), Some("rate_prefix"), "{refused:?}");
        let text = error.to_string();
        assert!(
            text.contains(&format!(
                "is \"{refused}\", and it takes two prefix lengths such as \"24/56\": 8 to 32 \
                 bits of an IPv4 address and 32 to 128 of an IPv6 one"
            )),
            "{refused:?}: {text}"
        );
    }
}

/// A timeout longer than the deadline never fires, so the second upstream
/// is never tried.
#[test]
fn a_timeout_longer_than_the_deadline_is_refused() {
    let error = parse("resolution_deadline_ms = 1000\nupstream_timeout_ms = 2000")
        .expect_err("the timeout outlives the deadline");
    let text = error.to_string();
    assert!(text.contains("upstream_timeout_ms"), "{text}");
    assert!(text.contains("resolution_deadline_ms"), "{text}");
}

/// A wait of a forwarder past the deadline never ends, so the next forwarder is never asked.
/// It is refused as `upstream_timeout_ms` is, and a wait equal to the deadline passes. Break:
/// drop the check, and 1001 under a deadline of 1000 passes.
#[test]
fn a_forwarder_timeout_longer_than_the_deadline_is_refused() {
    for (text, deadline) in [
        (
            "resolution_deadline_ms = 1000\nupstream_timeout_ms = 500\nforwarder_timeout_ms = 1001",
            "1000",
        ),
        ("forwarder_timeout_ms = 3001", "3000"),
    ] {
        let error = parse(text).expect_err("the wait outlives the deadline");
        assert_eq!(
            error.setting.as_deref(),
            Some("forwarder_timeout_ms"),
            "{error}"
        );
        let message = error.to_string();
        assert!(message.contains("resolution_deadline_ms"), "{message}");
        assert!(message.contains(deadline), "{message}");
    }
    // The control: at the deadline, each passes.
    for text in [
        "resolution_deadline_ms = 1000\nupstream_timeout_ms = 500\nforwarder_timeout_ms = 1000",
        "forwarder_timeout_ms = 3000",
    ] {
        let server = parse(text).unwrap_or_else(|error| panic!("{text:?}: {error}"));
        assert_eq!(server.forwarder_timeout(), server.resolution_deadline());
    }
}

/// Without its keys, a forwarder waits `upstream_timeout_ms` and takes `max_retries`, and the
/// shape of the file names neither key, so a later change of the two reaches the forwarder.
/// Breaks: a fixed default of 2000 and 2, or `Some` in the shape of the file.
#[test]
fn without_its_keys_a_forwarder_takes_the_timeout_and_the_retries_of_today() {
    let server = parse("upstream_timeout_ms = 1500\nmax_retries = 4").unwrap();
    assert_eq!(server.forwarder_timeout(), Duration::from_millis(1500));
    assert_eq!(server.forwarder_retries(), 4);
    let shape = raw::Server::from(&server);
    assert_eq!(
        (shape.forwarder_timeout_ms, shape.forwarder_retries),
        (None, None)
    );
    let text = toml::to_string(&shape).unwrap();
    assert!(
        !text.contains("forwarder_timeout_ms") && !text.contains("forwarder_retries"),
        "{text}"
    );
    let fresh = parse("").unwrap();
    assert_eq!(
        (fresh.forwarder_timeout(), fresh.forwarder_retries()),
        (Duration::from_millis(2000), 2)
    );
}

/// `forwarder_concurrency` reads 1 where the file names none and 2 where it says so, and the
/// shape of the file writes the value back, so a file with the key parses, writes back and
/// parses to the same value. 0 and 3 are refused by the test of every range. Break: read 2 as
/// one at a time.
#[test]
fn forwarder_concurrency_is_one_by_default_and_two_where_set() {
    let fresh = parse("").unwrap();
    assert_eq!(fresh.forwarder_concurrency(), Concurrency::One);
    assert_eq!(raw::Server::from(&fresh).forwarder_concurrency, Some(1));
    let two = parse("forwarder_concurrency = 2").unwrap();
    assert_eq!(two.forwarder_concurrency(), Concurrency::Two);
    let shape = raw::Server::from(&two);
    assert_eq!(shape.forwarder_concurrency, Some(2));
    let again = parse(&toml::to_string(&shape).unwrap()).unwrap();
    assert_eq!(again.forwarder_concurrency(), Concurrency::Two);
}

/// `denial_without_soa_ttl` reads 0 where the file names none, which keeps no bare denial, and
/// the value the file names from 0 to 300. The shape of the file writes it back, so it parses to
/// the same value again. 301 is refused by the test of every range. Break: a default of 30.
#[test]
fn denial_without_soa_ttl_is_0_by_default_and_reads_its_value() {
    let fresh = parse("").unwrap();
    assert_eq!(fresh.denial_without_soa_ttl(), 0);
    assert_eq!(raw::Server::from(&fresh).denial_without_soa_ttl, Some(0));
    for seconds in [0, 60, 300] {
        let read = parse(&format!("denial_without_soa_ttl = {seconds}")).unwrap();
        assert_eq!(read.denial_without_soa_ttl(), seconds);
        let shape = raw::Server::from(&read);
        assert_eq!(shape.denial_without_soa_ttl, Some(seconds));
        let again = parse(&toml::to_string(&shape).unwrap()).unwrap();
        assert_eq!(again.denial_without_soa_ttl(), seconds);
    }
}

/// `recursion_parallel` reads 1 where the file names none, and 2 and 3 where it says so. The
/// shape of the file writes the value back, so a file with the key parses, writes back and
/// parses to the same value. 0 and 4 are refused by the test of every range. Break: read 3 as 2.
#[test]
fn recursion_parallel_is_one_by_default_and_reads_its_value() {
    let fresh = parse("").unwrap();
    assert_eq!(fresh.recursion_parallel(), RecursionParallel::One);
    assert_eq!(raw::Server::from(&fresh).recursion_parallel, Some(1));
    for (text, parallel) in [
        ("1", RecursionParallel::One),
        ("2", RecursionParallel::Two),
        ("3", RecursionParallel::Three),
    ] {
        let read = parse(&format!("recursion_parallel = {text}")).unwrap();
        assert_eq!(read.recursion_parallel(), parallel, "{text}");
        let shape = raw::Server::from(&read);
        assert_eq!(shape.recursion_parallel, Some(parallel.count()));
        let again = parse(&toml::to_string(&shape).unwrap()).unwrap();
        assert_eq!(again.recursion_parallel(), parallel, "{text}");
    }
}

/// With its keys, a forwarder takes them, and `upstream_timeout_ms` and `max_retries` keep
/// their own values. The shape of the file names both keys. Break: read the old pair in the
/// accessors.
#[test]
fn a_forwarder_takes_its_own_keys_and_the_others_keep_their_values() {
    let server = parse(
        "upstream_timeout_ms = 1500\nmax_retries = 4\n\
         forwarder_timeout_ms = 700\nforwarder_retries = 0",
    )
    .unwrap();
    assert_eq!(server.forwarder_timeout(), Duration::from_millis(700));
    assert_eq!(server.forwarder_retries(), 0);
    assert_eq!(server.upstream_timeout(), Duration::from_millis(1500));
    assert_eq!(server.max_retries(), 4);
    let shape = raw::Server::from(&server);
    assert_eq!(
        (shape.forwarder_timeout_ms, shape.forwarder_retries),
        (Some(700), Some(0))
    );
}

/// A floor above the ceiling is two rules that cannot both hold.
#[test]
fn a_ttl_floor_above_the_ceiling_is_refused() {
    let error =
        parse("minimum_ttl = 3600\nmaximum_ttl = 300").expect_err("the floor is above the ceiling");
    let text = error.to_string();
    assert!(text.contains("minimum_ttl"), "{text}");
    assert!(text.contains("maximum_ttl"), "{text}");
    // Equal is a policy, not a mistake: every answer keeps one lifetime.
    assert!(parse("minimum_ttl = 300\nmaximum_ttl = 300").is_ok());
}

/// A name in the test's own words, so a failure reads as the name rather than as an unwrap.
fn name(text: &str) -> dns_proto::Name<'static> {
    dns_proto::Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"))
}

/// Every part of a `[[forward]]` reaches the domain type, and `dnssec` defaults to `validate`.
///
/// Two entries, in the order the file wrote them, and the shorter suffix is written first. The
/// set keeps that order, because a refusal about an entry names its place in the file. The
/// longest suffix wins at the lookup instead, which the last assertion reads.
#[test]
fn a_forward_reaches_the_domain_type() {
    let server = parse(
        r#"
            [[forward]]
            suffix = "lan"
            to = ["10.0.0.1"]

            [[forward]]
            suffix = "home.lan"
            to = ["192.168.1.1", "192.168.1.2:5353"]
            dnssec = "insecure"
            note = "the router holds these names"
            "#,
    )
    .unwrap();

    let forwards: Vec<&tadoru_core::Forward> = server.forwards().iter().collect();
    assert_eq!(forwards.len(), 2);
    assert_eq!(forwards[0].suffix(), &name("lan"), "the file order");
    assert_eq!(forwards[0].note(), None, "an entry with no note has none");
    assert_eq!(
        forwards[0].dnssec(),
        &tadoru_core::Dnssec::Validate,
        "the default where the entry names no word"
    );
    assert_eq!(forwards[1].suffix(), &name("home.lan"));
    let to: Vec<String> = forwards[1].to().map(ToString::to_string).collect();
    assert_eq!(to.len(), 2);
    assert!(to[0].ends_with(":53"), "the default port: {to:?}");
    assert!(to[1].ends_with(":5353"), "{to:?}");
    assert_eq!(forwards[1].dnssec().as_str(), "insecure");
    assert_eq!(forwards[1].note(), Some("the router holds these names"));
    // The deeper suffix answers for a name inside both, whichever order the file used, and it
    // comes back with its place in the file.
    assert_eq!(
        server
            .forwards()
            .for_name(&name("tablet.home.lan"))
            .map(|(at, forward)| (at, forward.suffix().clone())),
        Some((1, name("home.lan")))
    );
}

/// A file with no `[[forward]]` forwards no suffix, which is what the default is.
///
/// The file shape still names the key, with an empty list. `GET /api/server` answers with that
/// shape, so a field that disappeared would be a field the schema names and the answer omits.
/// Review found the earlier `None`, and this is the assertion that keeps it gone.
#[test]
fn no_forward_is_permitted_and_means_no_suffix_forwarding() {
    let server = parse("").unwrap();
    assert!(server.forwards().is_empty());
    assert_eq!(
        raw::Server::from(&server).forward.map(|held| held.len()),
        Some(0),
        "the answer names the setting with an empty list"
    );
    assert!(
        toml::to_string(&raw::Server::from(&server))
            .expect("the file shape writes")
            .contains("forward = []"),
        "an empty list is TOML an operator can read back"
    );
}

/// Every refusal one `[[forward]]` can earn, each naming the entry and the key.
///
/// The setting is asserted rather than the rendered line, so moving a name into the problem
/// text cannot keep this green. The position is in the setting, because an entry has no id and
/// its place in the file is the only way to point at it.
#[test]
fn every_forward_refusal_names_the_entry_and_the_key() {
    struct Case {
        text: &'static str,
        setting: &'static str,
        says: &'static str,
    }
    let case = |text, setting, says| Case {
        text,
        setting,
        says,
    };

    let cases = [
        case(
            "[[forward]]\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "is missing",
        ),
        case(
            "[[forward]]\nsuffix = \"\"\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "is not a name",
        ),
        case(
            "[[forward]]\nsuffix = \".\"\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "forwarders",
        ),
        case(
            "[[forward]]\nsuffix = \"localhost\"\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "loopback",
        ),
        case(
            "[[forward]]\nsuffix = \"db.LOCALHOST\"\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "loopback",
        ),
        case(
            "[[forward]]\nsuffix = \"invalid\"\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "NXDOMAIN",
        ),
        case(
            "[[forward]]\nsuffix = \"nope.invalid\"\nto = [\"10.0.0.1\"]\n",
            "forward[0].suffix",
            "NXDOMAIN",
        ),
        case(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\n\
             [[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.2\"]\n",
            "forward[1].suffix",
            "forward[0]",
        ),
        case(
            "[[forward]]\nsuffix = \"home.lan\"\n",
            "forward[0].to",
            "is missing",
        ),
        case(
            "[[forward]]\nsuffix = \"home.lan\"\nto = []\n",
            "forward[0].to",
            "holds no address",
        ),
        // The index of the address, because this refusal is about one of up to eight
        // rather than about the list. The three above are about the list itself.
        case(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"router.example.com\"]\n",
            "forward[0].to[0]",
            "is not an address",
        ),
        case(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\ndnssec = \"off\"\n",
            "forward[0].dnssec",
            "validate or insecure",
        ),
        // A note says why validation is off, so an entry that validates has nothing for it to
        // explain. Both spellings of validating: the default, and the word written out.
        case(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\nnote = \"why\"\n",
            "forward[0].note",
            "a forward that validates",
        ),
        case(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\n\
             dnssec = \"validate\"\nnote = \"why\"\n",
            "forward[0].note",
            "a forward that validates",
        ),
    ];

    for Case {
        text,
        setting,
        says,
    } in cases
    {
        let Err(error) = parse(text) else {
            panic!("{text} was permitted");
        };
        assert_eq!(error.setting.as_deref(), Some(setting), "{text}");
        let said = error.to_string();
        assert!(said.contains(says), "{said} does not say {says:?}");
    }
}

/// `test` is forwardable, and the two reserved names are not.
///
/// RFC 6761 section 6.2 lets an administrator configure `test` otherwise, and a `[[forward]]`
/// for it is how they do so. Sections 6.3 and 6.4 leave no such room for the other two.
#[test]
fn the_test_name_can_be_forwarded_and_the_reserved_ones_cannot() {
    let server = parse("[[forward]]\nsuffix = \"test\"\nto = [\"10.0.0.1\"]\n").unwrap();
    assert_eq!(server.forwards().len(), 1);
    for reserved in Server::NOT_FORWARDED.map(|(name, _)| name) {
        let text = format!("[[forward]]\nsuffix = \"{reserved}\"\nto = [\"10.0.0.1\"]\n");
        assert!(parse(&text).is_err(), "{reserved} was permitted");
    }
}

/// A forward at `resolver.arpa` or under it is refused in any case, and one for the wider
/// `arpa` is accepted, because `resolver.arpa` still wins over it on the query path.
#[test]
fn a_forward_under_resolver_arpa_is_refused_and_one_for_arpa_is_not() {
    for suffix in ["resolver.arpa", "_dns.resolver.arpa", "Resolver.ARPA"] {
        let text = format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"10.0.0.1\"]\n");
        let refused = parse(&text).expect_err("resolver.arpa stays here");
        assert_eq!(
            refused.setting.as_deref(),
            Some("forward[0].suffix"),
            "{suffix}"
        );
        assert!(
            refused.to_string().contains("encrypted endpoints"),
            "{refused}"
        );
    }
    let server = parse("[[forward]]\nsuffix = \"arpa\"\nto = [\"10.0.0.1\"]\n").unwrap();
    assert_eq!(server.forwards().len(), 1);
}

/// Every reserved name is a name this build reads.
///
/// [`suffix_of`] skips a literal it cannot parse, so a typo in that table would drop the
/// refusal instead of failing. This is the test that holds the table to real names.
#[test]
fn every_name_that_cannot_be_forwarded_is_a_name() {
    for (reserved, _) in Server::NOT_FORWARDED {
        assert!(
            dns_proto::Name::from_text(reserved).is_some(),
            "{reserved} is not a name this build reads"
        );
    }
}

/// A note is bounded in bytes, and the bound itself is permitted.
///
/// Bytes rather than characters, because what has to fit an answer is bytes. So the case past
/// the bound is written in characters that take two bytes each, which a count of characters
/// would let through.
#[test]
fn a_note_past_the_bound_or_holding_a_control_character_is_refused() {
    // Every case carries `insecure`, because a note on a forward that validates is its own
    // refusal and would stand in for the one each case is about.
    let entry = |note: &str| {
        format!(
            "[[forward]]\nsuffix = \"home.lan\"\nto = [\"10.0.0.1\"]\n\
             dnssec = \"insecure\"\nnote = \"{note}\"\n"
        )
    };
    let inside = "n".repeat(Server::MAX_NOTE_BYTES);
    assert_eq!(
        parse(&entry(&inside))
            .unwrap()
            .forwards()
            .iter()
            .next()
            .unwrap()
            .note(),
        Some(inside.as_str()),
        "the bound itself is permitted"
    );

    let outside = "é".repeat(Server::MAX_NOTE_BYTES / 2 + 1);
    assert_eq!(outside.chars().count(), Server::MAX_NOTE_BYTES / 2 + 1);
    assert!(outside.len() > Server::MAX_NOTE_BYTES, "two bytes each");
    let error = parse(&entry(&outside)).expect_err("a note past the bound");
    assert_eq!(error.setting.as_deref(), Some("forward[0].note"));
    assert!(error.to_string().contains("bytes"), "{error}");

    let error = parse(&entry("one\\ntwo")).expect_err("a line break in published text");
    assert_eq!(error.setting.as_deref(), Some("forward[0].note"));
    assert!(error.to_string().contains("control character"), "{error}");
}

/// The one entry of a negative trust anchor, with `until` as the test writes it.
fn anchor(suffix: &str, until: &str) -> String {
    format!("[[negative_trust_anchor]]\nsuffix = \"{suffix}\"\nuntil = {until}\n")
}

/// `until` is a TOML date and time in the file and a string in JSON, and both name one moment.
/// The offset counts: 20:00 at +02:00 is 18:00 in UTC.
#[test]
fn a_negative_anchor_reaches_the_domain_type() {
    let at = UNIX_EPOCH + Duration::from_secs(1_790_877_600); // 2026-10-01T18:00:00Z
    for until in [
        "2026-10-01T18:00:00Z",
        "\"2026-10-01T18:00:00Z\"",
        "2026-10-01T20:00:00+02:00",
        "2026-10-01 18:00:00z",
    ] {
        let server = parse(&anchor("broken.example", until)).unwrap();
        let entry = server.negative_anchors().iter().next().unwrap();
        assert_eq!(entry.suffix(), &name("broken.example"), "{until}");
        assert_eq!(entry.until(), at, "{until}");
        assert_eq!(entry.note(), None);
        assert!(
            entry.probe(),
            "the probe is on unless the entry says otherwise"
        );
    }

    let text = format!(
        "{}note = \"their key rollover failed\"\nprobe = false\n",
        anchor("broken.example", "2026-10-01T18:00:00.5Z")
    );
    let server = parse(&text).unwrap();
    let entry = server.negative_anchors().iter().next().unwrap();
    assert_eq!(entry.until(), at + Duration::from_millis(500));
    assert_eq!(entry.note(), Some("their key rollover failed"));
    assert!(!entry.probe());
}

#[test]
fn no_negative_anchor_is_permitted_and_means_every_name_validates() {
    assert!(parse("").unwrap().negative_anchors().is_empty());
    assert!(
        parse("negative_trust_anchor = []")
            .unwrap()
            .negative_anchors()
            .is_empty()
    );
}

/// Each refusal of the file read names the entry and the key, so the operator finds the line.
#[test]
fn every_negative_anchor_refusal_names_the_entry_and_the_key() {
    let good = anchor("good.example", "2026-10-01T18:00:00Z");
    let cases = [
        (
            "[[negative_trust_anchor]]\nuntil = 2026-10-01T18:00:00Z\n".to_owned(),
            "negative_trust_anchor[1].suffix",
            "is missing",
        ),
        (
            anchor("bad..name", "2026-10-01T18:00:00Z"),
            "negative_trust_anchor[1].suffix",
            "is not a name",
        ),
        (
            anchor(".", "2026-10-01T18:00:00Z"),
            "negative_trust_anchor[1].suffix",
            "dnssec_validation = false",
        ),
        (
            anchor("GOOD.example.", "2026-11-01T18:00:00Z"),
            "negative_trust_anchor[1].suffix",
            "negative_trust_anchor[0] already names",
        ),
        (
            "[[negative_trust_anchor]]\nsuffix = \"x.example\"\n".to_owned(),
            "negative_trust_anchor[1].until",
            "is missing",
        ),
        (
            anchor("x.example", "2026-10-01T18:00:00"),
            "negative_trust_anchor[1].until",
            "no offset",
        ),
        (
            anchor("x.example", "2026-10-01"),
            "negative_trust_anchor[1].until",
            "both a date and a time",
        ),
        (
            anchor("x.example", "18:00:00"),
            "negative_trust_anchor[1].until",
            "both a date and a time",
        ),
        (
            anchor("x.example", "\"tomorrow\""),
            "negative_trust_anchor[1].until",
            "not a date and time",
        ),
        (
            anchor("x.example", "1969-12-31T23:59:59Z"),
            "negative_trust_anchor[1].until",
            "before 1970",
        ),
        (
            anchor("x.example", "\"2026-02-30T18:00:00Z\""),
            "negative_trust_anchor[1].until",
            "not a date and time",
        ),
        (
            format!(
                "{}note = \"one\\ntwo\"\n",
                anchor("x.example", "2026-10-01T18:00:00Z")
            ),
            "negative_trust_anchor[1].note",
            "control character",
        ),
    ];
    for (entry, setting, says) in cases {
        let error = parse(&format!("{good}{entry}")).expect_err(&entry);
        assert_eq!(error.setting.as_deref(), Some(setting), "{entry}");
        assert!(error.to_string().contains(says), "{entry}: {error}");
    }

    // A key the entry does not have is refused by the file read, with its name.
    let text = format!("{good}probes = true\n");
    let error = toml::from_str::<raw::Server>(&text).expect_err("a misspelled key");
    assert!(error.to_string().contains("probes"), "{error}");
}

/// The first and the last moment the file can name read, and one past either end is refused.
#[test]
fn until_is_held_to_what_the_file_can_write_back() {
    for (until, kept) in [
        ("1970-01-01T00:00:00Z", true),
        ("1970-01-01T00:30:00+01:00", false),
        ("9999-12-31T23:59:59.999999999Z", true),
        ("9999-12-31T23:30:00-01:00", false),
    ] {
        let result = parse(&anchor("x.example", until));
        assert_eq!(result.is_ok(), kept, "{until}: {result:?}");
    }
}

/// The cap is a cap, and the cap itself is permitted.
#[test]
fn too_many_negative_anchors_are_refused() {
    let entry = |at: usize| anchor(&format!("s{at}.example"), "2026-10-01T18:00:00Z");
    let text: String = (0..=Server::MAX_NEGATIVE_ANCHORS).map(entry).collect();
    let error = parse(&text).expect_err("one entry past the cap");
    assert_eq!(error.setting.as_deref(), Some("negative_trust_anchor"));
    let text: String = (0..Server::MAX_NEGATIVE_ANCHORS).map(entry).collect();
    assert_eq!(
        parse(&text).unwrap().negative_anchors().len(),
        Server::MAX_NEGATIVE_ANCHORS
    );
}

/// The write path takes an `until` 7 days ahead and refuses one a second later, and 8 days. It
/// refuses a new entry that already ended. An unchanged entry that ended does not refuse an edit
/// of another setting, and a new note is a changed entry. While the grace policy applies, each
/// new or changed entry is refused, and an unchanged one is not.
#[test]
fn the_write_path_holds_until_to_a_week_ahead() {
    use tadoru_core::{Clock, NegativeAnchor, NegativeAnchors};
    let file = Path::new("server.toml");
    let now = UNIX_EPOCH + Duration::from_secs(1_790_877_600);
    let week = Server::LONGEST_NEGATIVE_ANCHOR;
    let entry = |suffix: &str, until: SystemTime, note: Option<&str>| {
        NegativeAnchor::new(name(suffix), until, note.map(str::to_owned), true)
    };
    let ended = entry("old.example", now - Duration::from_secs(86_400), None);
    let running = NegativeAnchors::new(vec![ended.clone()]);
    let check = |written: Vec<NegativeAnchor>, clock: Option<Clock>| {
        check_written_anchors(&running, &NegativeAnchors::new(written), now, clock, file)
    };
    let refused = |written: Vec<NegativeAnchor>, clock: Option<Clock>, says: &str| {
        let error = check(written, clock).expect_err(says);
        assert_eq!(
            error.setting.as_deref(),
            Some("negative_trust_anchor[1].until")
        );
        assert!(error.problem.contains(says), "{}", error.problem);
    };

    assert!(
        check(
            vec![ended.clone(), entry("x.example", now + week, None)],
            None
        )
        .is_ok()
    );
    refused(
        vec![
            ended.clone(),
            entry("x.example", now + week + Duration::from_secs(1), None),
        ],
        None,
        "at most 7 days after it is written",
    );
    refused(
        vec![
            ended.clone(),
            entry("x.example", now + 8 * Duration::from_secs(86_400), None),
        ],
        None,
        "so by 2026-10-08T18:00:00Z",
    );
    refused(
        vec![ended.clone(), entry("x.example", now, None)],
        None,
        "is 2026-10-01T18:00:00Z, which is not in the future",
    );
    assert!(
        check(vec![ended.clone()], None).is_ok(),
        "an unchanged entry that ended refuses nothing"
    );
    let noted = entry("old.example", ended.until(), Some("written again"));
    let error = check(vec![noted], None).expect_err("a new note is a changed entry");
    assert_eq!(
        error.setting.as_deref(),
        Some("negative_trust_anchor[0].until")
    );

    let fresh = entry("x.example", now + Duration::from_secs(3_600), None);
    for clock in [Clock::Wrong, Clock::Unconfirmed] {
        refused(
            vec![ended.clone(), fresh.clone()],
            Some(clock),
            &format!("the clock of this machine is {}", clock.as_str()),
        );
        assert!(check(vec![ended.clone()], Some(clock)).is_ok());
    }
    for clock in [Clock::Synchronized, Clock::Assumed] {
        assert!(check(vec![ended.clone(), fresh.clone()], Some(clock)).is_ok());
    }
}

/// A moment writes back in UTC, and what it writes reads as the same moment.
#[test]
fn a_moment_writes_back_as_the_same_moment_in_utc() {
    for (written, back) in [
        ("2026-10-01T20:00:00+02:00", "2026-10-01T18:00:00Z"),
        ("2028-02-29T23:59:60Z", "2028-03-01T00:00:00Z"),
        ("2026-10-01T18:00:00.25Z", "2026-10-01T18:00:00.25Z"),
        ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
        ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"),
    ] {
        let at = moment(Path::new("server.toml"), "until", written).unwrap();
        assert_eq!(moment_text(at), back, "{written}");
        assert_eq!(moment(Path::new("server.toml"), "until", back).unwrap(), at);
    }
}

#[test]
fn too_many_forwards_and_too_many_destinations_are_refused() {
    let entry = |at: usize| format!("[[forward]]\nsuffix = \"s{at}.lan\"\nto = [\"10.0.0.1\"]\n");
    let text: String = (0..=Server::MAX_FORWARDS).map(entry).collect();
    let error = parse(&text).expect_err("one entry past the cap");
    assert_eq!(error.setting.as_deref(), Some("forward"));
    let text: String = (0..Server::MAX_FORWARDS).map(entry).collect();
    assert_eq!(parse(&text).unwrap().forwards().len(), Server::MAX_FORWARDS);

    let destination = |at: usize| format!("\"10.0.0.{at}\"");
    let to: Vec<String> = (1..=Server::MAX_DESTINATIONS + 1)
        .map(destination)
        .collect();
    let text = format!(
        "[[forward]]\nsuffix = \"home.lan\"\nto = [{}]\n",
        to.join(", ")
    );
    let error = parse(&text).expect_err("one address past the cap");
    assert_eq!(error.setting.as_deref(), Some("forward[0].to"));
    let text = format!(
        "[[forward]]\nsuffix = \"home.lan\"\nto = [{}]\n",
        to[..to.len() - 1].join(", ")
    );
    assert_eq!(
        parse(&text)
            .unwrap()
            .forwards()
            .iter()
            .next()
            .unwrap()
            .to()
            .count(),
        Server::MAX_DESTINATIONS
    );
}

/// The list is bounded by entries and by addresses, and a refusal says which count it read.
#[test]
fn forwarders_hold_at_most_the_bound() {
    let list = |count: usize| {
        let entries: Vec<String> = (1..=count).map(|at| format!("\"192.0.2.{at}\"")).collect();
        format!("forwarders = [{}]", entries.join(", "))
    };
    let most = Server::MAX_FORWARDERS;
    assert_eq!(parse(&list(most)).unwrap().forwarders().len(), most);
    let error = parse(&list(most + 1)).unwrap_err().to_string();
    assert!(error.contains("forwarders"), "{error}");
    assert!(
        error.contains(&format!("holds {} entries", most + 1)),
        "{error}"
    );

    // Few entries, many addresses: encrypted entries of `first` and `second` addresses.
    let pair = |first: usize, second: usize| {
        let entry = |from: usize, count: usize| {
            let addresses: Vec<String> = (from..from + count)
                .map(|at| format!("192.0.2.{at}"))
                .collect();
            format!("\"tls://dns{from}.example.net ({})\"", addresses.join(", "))
        };
        format!("forwarders = [{}, {}]", entry(1, first), entry(100, second))
    };
    assert_eq!(parse(&pair(4, 4)).unwrap().forwarders().len(), 2);
    let error = parse(&pair(4, 5)).unwrap_err().to_string();
    assert!(error.contains("holds 9 addresses in all"), "{error}");
}

#[test]
fn no_forwarders_is_permitted_and_means_no_forwarding() {
    assert!(parse("forwarders = []").unwrap().forwarders().is_empty());
}

#[test]
fn a_forwarder_that_is_a_name_is_refused() {
    let error = parse(r#"forwarders = ["dns.example.com"]"#).expect_err("a name is not an address");
    assert!(error.to_string().contains("forwarders"), "{error}");
}

/// The encrypted forms read into their entries, with the port of each transport where the
/// entry names none.
#[test]
fn the_encrypted_forms_of_a_forwarder_are_read() {
    let server = parse(
        r#"forwarders = [
                "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)",
                "https://cloudflare-dns.com/dns-query (1.1.1.1, 1.0.0.1)",
                "quic://dns.adguard-dns.com:8853 (94.140.14.14)",
                "https://dns.google/dns-query{?dns} (8.8.8.8)",
                "tls://[2606:4700:4700::1111]:8853 (2606:4700:4700::1111)",
                "https://dns.example/a(b) (192.0.2.1)",
            ]"#,
    )
    .unwrap();
    let written: Vec<String> = server
        .forwarders()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        written,
        [
            "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)",
            "https://cloudflare-dns.com/dns-query (1.1.1.1, 1.0.0.1)",
            "quic://dns.adguard-dns.com:8853 (94.140.14.14)",
            "https://dns.google/dns-query (8.8.8.8)",
            "tls://[2606:4700:4700::1111]:8853 (2606:4700:4700::1111)",
            "https://dns.example/a(b) (192.0.2.1)",
        ]
    );
    // An HTTPS entry can name port 53, and TLS and QUIC cannot.
    assert!(parse(r#"forwarders = ["https://dns.example.net:53/dns-query (192.0.2.1)"]"#).is_ok());
}

/// Each of the eight refusals of an encrypted forwarder, by the words its message carries, and
/// naming the entry.
#[test]
fn each_refusal_of_an_encrypted_forwarder_names_the_entry() {
    let refused = |entry: &str, words: &str| {
        let text = format!("forwarders = [{entry:?}]");
        let error = parse(&text).expect_err(entry);
        let message = error.to_string();
        assert!(message.contains(words), "{entry}: {message}");
        assert!(message.contains("forwarders[0]"), "{entry}: {message}");
    };
    // 1. A scheme that is not tcp, tls, https, quic or h3.
    refused(
        "udp://dns.example.net (192.0.2.1)",
        "other than tcp, tls, https, quic and h3",
    );
    // 2. A name with no parentheses after it.
    refused("tls://dns.example.net", "never looks a forwarder up");
    // 3. An https entry with no path.
    refused("https://dns.example.net (192.0.2.1)", "/dns-query");
    // 4. An https entry with a query string. `{?dns}` is the exception, read above.
    refused(
        "https://dns.example.net/dns-query?dns=x (192.0.2.1)",
        "has a query",
    );
    // 5. A name that is not a host name and not an address.
    refused("tls://dns_example.net (192.0.2.1)", "neither a host name");
    refused(
        "tls://resolver.123 (192.0.2.1)",
        "last label is not digits alone",
    );
    // 6. A wildcard address, or a port of zero. The address of this machine is the cross-file
    // check, which `cross_file.rs` holds.
    refused("tls://dns.example.net (0.0.0.0)", "every address");
    refused("tls://dns.example.net (::ffff:0.0.0.0)", "every address");
    refused("tls://dns.example.net:0 (192.0.2.1)", "port 0");
    // 7. A list that mixes plain and encrypted entries.
    let mixed = parse(r#"forwarders = ["9.9.9.9", "tls://dns.quad9.net (9.9.9.9)"]"#)
        .expect_err("a mixed list");
    assert!(
        mixed.to_string().contains("mixes plain and encrypted"),
        "{mixed}"
    );
    // 8. Port 53 for tls and quic.
    refused("tls://dns.example.net:53 (192.0.2.1)", "port 53");
    refused("quic://dns.example.net:53 (192.0.2.1)", "port 53");
    // And the shapes around them: an address with a port, no closing parenthesis, a port that
    // is not a number, a path on a tls entry.
    refused("tls://dns.example.net (192.0.2.1:853)", "with no port");
    refused("tls://dns.example.net (192.0.2.1", "does not close it");
    refused("tls://dns.example.net:x (192.0.2.1)", "is a number");
    refused("tls://dns.example.net/dns-query (192.0.2.1)", "has a path");
    refused("tls:// dns.example.net (192.0.2.1)", "where the name goes");
    refused("tls:// (192.0.2.1)", "where the name goes");
}

/// An encrypted refusal follows the entry, and a plain one starts with its own words, with no
/// doubled address. The full message is held, so the split cannot move quietly.
#[test]
fn the_message_of_a_forwarder_refusal_follows_the_entry_only_where_it_should() {
    let message = |entry: &str| {
        parse(&format!("forwarders = [{entry:?}]"))
            .expect_err(entry)
            .to_string()
    };
    let encrypted = message("udp://x (192.0.2.1)");
    assert!(
        encrypted.ends_with(
            "the entry has a scheme other than tcp, tls, https, quic and h3. tcp:// asks over \
             plain TCP, which is not encrypted, and tls://, https://, quic:// and h3:// are the \
             encrypted forms"
        ),
        "{encrypted}"
    );
    let wildcard = message("0.0.0.0");
    assert!(
        wildcard.ends_with(
            ": 0.0.0.0:53 is every address rather than one. As a destination it means this \
             machine, so a query sent there comes back here and waits for itself. Name the \
             resolver to ask"
        ),
        "{wildcard}"
    );
    let zero = message("9.9.9.9:0");
    assert!(
        zero.ends_with(
            ": 9.9.9.9:0 asks for port zero, which nothing listens on. Write the port the \
             resolver holds, or leave the port out to use 53"
        ),
        "{zero}"
    );
}

/// A refused encrypted entry of `forwarders` and of `[[forward]] to` shows its scheme and its
/// host alone, never a user, a password, a path token, a query or a percent-encoded form of
/// one, each with its own sentinel, whatever the rule that refuses it, a scheme that does not
/// read included. Breaks: the entry quoted whole before the rule; the scheme, the name, the
/// port or the path quoted in the rule.
#[test]
fn a_refused_forwarder_shows_its_scheme_and_host_alone() {
    let entries = [
        (
            "tls://user:hunter2-a@dns.example (192.0.2.1)",
            "tls://dns.example",
        ),
        (
            "tls://user:hunter2-b@dns.example:x (192.0.2.1)",
            "a URL that does not read",
        ),
        (
            "https://dns.example/hunter2-c?t=hunter2-d (192.0.2.1)",
            "https://dns.example",
        ),
        (
            "https://dns.example:0/%68unter2-e (192.0.2.1)",
            "https://dns.example:0",
        ),
        (
            "https://dns.example/hunter2-f (hunter2-g)",
            "https://dns.example",
        ),
        (
            "tls://hunter2-h_bad (192.0.2.1)",
            "a URL that does not read",
        ),
        (
            "https://dns.example/a b%68unter2-i (192.0.2.1)",
            "https://dns.example",
        ),
        // A `(` in the userinfo, which does not start the list. With no list,
        // a cut at the last `(` shows `https://admin:1234`.
        (
            "https://admin:1234(@dns.example/dns-query",
            "https://dns.example",
        ),
        (
            "https://admin:hunter2-m(@dns.example/dns-query (192.0.2.1)",
            "https://dns.example",
        ),
        (
            "tls://user(hunter2-n:x@dns.example:0 (192.0.2.1)",
            "tls://dns.example:0",
        ),
        // A scheme that holds a credential or a control character.
        ("user:hunter2-j@://dns.example (192.0.2.1)", "the entry"),
        ("hunter2-k\t://dns.example (192.0.2.1)", "the entry"),
        (
            "hunter2-l\nINFO forged://dns.example (192.0.2.1)",
            "the entry",
        ),
        // A scheme that reads but is not known: its text is a secret.
        ("hunter2-o://dns.example (192.0.2.1)", "the entry"),
        ("udp://dns.example (192.0.2.1)", "the entry"),
        // The known schemes still show. The text is not trimmed, as the reader does not trim.
        ("tcp://192.0.2.1:x", "a tcp:// entry"),
        (
            "quic://user:hunter2-p@dns.example:53 (192.0.2.1)",
            "quic://dns.example:53",
        ),
        (" tls://dns.example (192.0.2.1)", "the entry"),
        ("tcp://user:hunter2-s@192.0.2.1", "a tcp:// entry"),
        // A plain text that is no address, or that mimics a scheme.
        ("admin:hunter2-q@dns.example", "the entry"),
        (
            "https:/admin:hunter2-r@dns.example/tok3n (192.0.2.1)",
            "the entry",
        ),
    ];
    let forward_of = |to: &str| format!("[[forward]]\nsuffix = \"corp.example\"\nto = [{to:?}]\n");
    for (entry, shown) in entries {
        for text in [format!("forwarders = [{entry:?}]"), forward_of(entry)] {
            let refused = parse(&text).expect_err(entry).to_string();
            assert!(refused.contains(&format!("{shown} ")), "{entry}: {refused}");
            assert!(!refused.contains("hunter2"), "{entry}: {refused}");
            assert!(!refused.contains("%68"), "{entry}: {refused}");
            assert!(
                !refused.contains("tcp://192.0.2.1 names"),
                "{entry}: {refused}"
            );
        }
    }
}

/// A `[[forward]]` reads every form of `forwarders` in `to`, and a revision writes each back as
/// it read it. A `to` that mixes plain and encrypted destinations is refused, and so is one of
/// more than 8 addresses in all. The refusals of an encrypted form name the destination.
#[test]
fn a_forward_reads_the_encrypted_forms() {
    let forward_of = |to: &str| format!("[[forward]]\nsuffix = \"corp.example\"\nto = {to}\n");
    for destination in [
        "tls://dns.quad9.net (9.9.9.9)",
        "https://dns.google/dns-query (8.8.8.8, 8.8.4.4)",
        "quic://dns.adguard-dns.com:8853 (94.140.14.14)",
        "https://dns.example/a(b (192.0.2.1)",
    ] {
        let server = parse(&forward_of(&format!("[{destination:?}]"))).expect(destination);
        let forward = server.forwards().iter().next().expect("one forward");
        assert!(
            matches!(forward.first(), tadoru_core::Forwarder::Encrypted(_)),
            "{destination}"
        );
        assert_eq!(forward.first().to_string(), destination);
        let written = toml::to_string(&raw::Server::from(&server)).unwrap();
        let again = parse(&written).expect("the written file reads");
        assert_eq!(again.forwards(), server.forwards(), "{destination}");
    }

    let refused = |to: &str, setting: &str, said: &str| {
        let error = parse(&forward_of(to)).expect_err(to);
        assert_eq!(error.setting.as_deref(), Some(setting), "{to}: {error}");
        assert!(error.to_string().contains(said), "{to}: {error}");
    };
    refused(
        "[\"192.168.1.1\", \"tls://dns.quad9.net (9.9.9.9)\"]",
        "forward[0].to",
        "mixes plain and encrypted",
    );
    let addresses = |from: u8, to: u8| -> String {
        (from..=to)
            .map(|last| format!("192.0.2.{last}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let nine = format!(
        "[\"tls://a.example ({})\", \"tls://b.example ({})\"]",
        addresses(1, 5),
        addresses(6, 9)
    );
    refused(&nine, "forward[0].to", "holds 9 addresses in all");
    let eight = format!(
        "[\"tls://a.example ({})\", \"tls://b.example ({})\"]",
        addresses(1, 5),
        addresses(6, 8)
    );
    assert!(parse(&forward_of(&eight)).is_ok());
    refused(
        "[\"tls://dns.example.net/dns-query (192.0.2.1)\"]",
        "forward[0].to[0]",
        "has a path",
    );
    refused(
        "[\"ldap://resolver (192.0.2.1)\"]",
        "forward[0].to[0]",
        "the entry has a scheme other than",
    );
    // A name rustls refuses, and the IPv4 wildcard written as an IPv6 address.
    refused(
        "[\"tls://resolver.123 (192.0.2.1)\"]",
        "forward[0].to[0]",
        "last label is not digits alone",
    );
    refused(
        "[\"tls://dns.example.net (::ffff:0.0.0.0)\"]",
        "forward[0].to[0]",
        "every address",
    );
}

/// A `tcp://` entry is a plain entry of its own form, in `forwarders` and in the `to` of a
/// `[[forward]]`: it reads, a revision writes it back with its port, and it reads back the
/// same. It counts as one of the 8 of a list, a list of it and plain entries is one list, and
/// a list of it and an encrypted entry of any scheme is refused as mixed, under the name of
/// the list.
#[test]
fn a_tcp_entry_is_plain_in_both_lists() {
    let in_forwarders = |entries: &[String]| format!("forwarders = {entries:?}\n");
    let in_forward =
        |entries: &[String]| format!("[[forward]]\nsuffix = \"corp.example\"\nto = {entries:?}\n");
    let tcp = |count: u8| -> Vec<String> {
        (1..=count)
            .map(|last| format!("tcp://192.0.2.{last}"))
            .collect()
    };
    for (file, list) in [
        (&in_forwarders as &dyn Fn(&[String]) -> String, "forwarders"),
        (&in_forward, "forward[0].to"),
    ] {
        let eight = parse(&file(&tcp(8))).expect("eight tcp entries");
        let written = toml::to_string(&raw::Server::from(&eight)).unwrap();
        assert!(written.contains("tcp://192.0.2.1:53"), "{written}");
        let again = parse(&written).expect("the written file reads");
        assert_eq!(again.forwarders(), eight.forwarders());
        assert_eq!(again.forwards(), eight.forwards());
        let nine = parse(&file(&tcp(9))).expect_err("nine");
        assert_eq!(nine.setting.as_deref(), Some(list), "{nine}");
        assert!(nine.to_string().contains('9'), "{nine}");
        let with_plain = vec!["tcp://192.0.2.1".to_owned(), "192.0.2.2".to_owned()];
        assert!(parse(&file(&with_plain)).is_ok(), "{list}: tcp and plain");
        for encrypted in [
            "tls://dns.example (192.0.2.9)",
            "https://dns.example/dns-query (192.0.2.9)",
            "quic://dns.example (192.0.2.9)",
        ] {
            let mixed = vec!["tcp://192.0.2.1".to_owned(), encrypted.to_owned()];
            let error = parse(&file(&mixed)).expect_err(encrypted);
            assert_eq!(error.setting.as_deref(), Some(list), "{encrypted}");
            assert!(
                error.to_string().contains("mixes plain and encrypted"),
                "{error}"
            );
        }
    }
    assert_eq!(
        parse(&in_forwarders(&tcp(1))).unwrap().forwarders(),
        [tadoru_core::Forwarder::Tcp("192.0.2.1:53".parse().unwrap())]
    );
}

/// A refused `tcp://` entry is named by its index, follows the entry as "a tcp:// entry",
/// and shows no user or password that the text held.
#[test]
fn a_refused_tcp_entry_names_its_place_and_no_secret() {
    let error = parse("forwarders = [\"192.0.2.1\", \"tcp://user:hunter2@192.0.2.1\"]\n")
        .expect_err("a user");
    assert_eq!(error.setting.as_deref(), Some("forwarders[1]"));
    let said = error.to_string();
    assert!(
        said.contains("a tcp:// entry names no IP address. A tcp entry is tcp://"),
        "{said}"
    );
    assert!(!said.contains("hunter2"), "{said}");
    let wildcard = parse("forwarders = [\"tcp://0.0.0.0\"]\n").expect_err("a wildcard");
    assert!(
        wildcard
            .to_string()
            .contains("0.0.0.0:53 is every address rather than one"),
        "{wildcard}"
    );
}

/// An `h3://` entry is taken in `forwarders` and in the `to` of a `[[forward]]`, as DNS over
/// HTTPS on HTTP/3, and the file writes it back as it read it. A wrong `h3://`
/// entry gets the refusal of its rule, which starts with the scheme and the host and shows no
/// user or password. Break: read `h3` as `https` in `Forwarder::parse`.
#[test]
fn an_h3_entry_is_taken_in_both_lists() {
    let server = parse(
        "forwarders = [\"h3://dns.example/tok3n (192.0.2.1)\"]\n\
         [[forward]]\nsuffix = \"corp.example\"\n\
         to = [\"h3://dns.example:8443/dns-query (192.0.2.2)\"]\n",
    )
    .expect("an h3 entry");
    let [tadoru_core::Forwarder::Encrypted(entry)] = server.forwarders() else {
        panic!("{:?}", server.forwarders());
    };
    assert_eq!(
        entry.protocol(),
        &tadoru_core::Encryption::http3("/tok3n").unwrap()
    );
    assert_eq!(entry.name().to_string(), "dns.example");
    assert_eq!(entry.port(), 443);
    assert_eq!(
        entry.addresses().listed(),
        ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
    );
    let to: Vec<_> = server
        .forwards()
        .iter()
        .flat_map(|forward| forward.to())
        .collect();
    assert_eq!(
        to.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["h3://dns.example:8443/dns-query (192.0.2.2)"]
    );
    let round = Server::validate(raw::Server::from(&server), Path::new("server.toml")).unwrap();
    assert_eq!(round, server, "the file writes back what it read");
    let said = |file: &str| {
        let error = parse(file).expect_err(file);
        assert_eq!(error.setting.as_deref(), Some("forwarders[0]"), "{error}");
        error.to_string()
    };
    let user = said("forwarders = [\"h3://user:hunter2@dns.example/dns-query (192.0.2.1)\"]\n");
    assert!(user.contains("names a port that does not read"), "{user}");
    assert!(!user.contains("hunter2"), "{user}");
    let no_path = said("forwarders = [\"h3://dns.example (192.0.2.1)\"]\n");
    assert!(
        no_path.contains("h3://dns.example has no path"),
        "{no_path}"
    );
}

/// Every plain entry reads as before, and a plain list holds no encrypted entry.
#[test]
fn a_plain_list_reads_as_before() {
    let server = parse(r#"forwarders = ["1.1.1.1", "9.9.9.9:5353", "[2620:fe::fe]:53"]"#).unwrap();
    assert_eq!(
        server.forwarders(),
        [
            tadoru_core::Forwarder::Plain("1.1.1.1:53".parse().unwrap()),
            tadoru_core::Forwarder::Plain("9.9.9.9:5353".parse().unwrap()),
            tadoru_core::Forwarder::Plain("[2620:fe::fe]:53".parse().unwrap()),
        ]
    );
}

/// Anything this crate can turn into the shape of a file, it reads back
/// unchanged.
///
/// Both values come through `parse`, so neither is a struct literal that
/// skipped the checks. A `Duration` assigned directly could hold
/// microseconds and lose them on the way out; one that came from a file
/// cannot, because the file writes milliseconds.
#[test]
fn a_server_survives_a_round_trip_through_the_file_shape() {
    let far_end = "
            forwarders = [\"1.1.1.1\", \"[2001:db8::1]:5353\"]
            resolution_deadline_ms = 10000
            upstream_timeout_ms = 100
            max_retries = 0
            forwarder_timeout_ms = 10000
            forwarder_retries = 10
            forwarder_concurrency = 2
            recursion_parallel = 3
            latency_alpha = 100
            cache_bytes = 32768
            minimum_ttl = 300
            maximum_ttl = 300
            failure_ttl = 300
            denial_without_soa_ttl = 300
            stale_ttl = 7200
            stale_answer_ttl = 11
            stale_reset_ttl = 13
            stale_max_wait_ms = 17
            prefetch_trigger_percent = 19
            prefetch_minimum_ttl = 23
            store_names = false
            store_clients = false
            dnssec_sha1 = \"validate\"
            aggressive_nsec = false

            [[forward]]
            suffix = \"home.lan\"
            to = [\"192.168.1.1\", \"[2001:db8::1]:5353\"]
            dnssec = \"insecure\"
            note = \"the vendor's chain is broken: touché, and a space or two\"

            [[forward]]
            suffix = \"1.168.192.in-addr.arpa\"
            to = [\"192.168.1.1\"]

            [[negative_trust_anchor]]
            suffix = \"broken.example\"
            until = 2026-10-01T20:00:00.125+02:00
            note = \"their key rollover failed\"
            probe = false

            [[negative_trust_anchor]]
            suffix = \"other.example\"
            until = \"2026-10-02T18:00:00Z\"
        ";

    for server in [Server::default(), parse(far_end).unwrap()] {
        let text = toml::to_string(&raw::Server::from(&server)).unwrap();
        let back = parse(&text).unwrap();
        assert_eq!(back, server, "round trip changed it\n{text}");
    }
}

#[test]
fn a_misspelled_key_is_an_error_naming_the_key() {
    let text = "forwarder = []";
    let source = toml::from_str::<raw::Server>(text).expect_err("a typo");
    let error = ConfigError::unparsable(Path::new("server.toml"), &source, text);
    assert!(error.to_string().contains("forwarder"), "{error}");
}

/// The room of the rows and the days of the counts are two bounds apart: any days of counts
/// go with any room, so ten years of counts load beside the least room, and a file that the
/// rule of a quarter of the room refused loads. Each keeps its range: 64 to 262,144 MiB and 30
/// to 3650 days, and one past an end is refused by its own key. The default room is 1024 MiB.
/// Breaks: keep the quarter of the room in `log_room`; keep the top of 65,536 MiB.
#[test]
fn the_days_of_the_counts_take_any_room_of_the_rows() {
    for fits in [
        "retention_mib = 64\nstats_retention_days = 3650",
        "retention_mib = 64\nstats_retention_days = 274",
        "stats_retention_days = 3650",
        "retention_mib = 65537",
        "retention_mib = 262144\nstats_retention_days = 30",
    ] {
        if let Err(error) = parse(fits) {
            panic!("{fits:?} is refused: {error}");
        }
    }
    let least = parse("retention_mib = 64\nstats_retention_days = 3650").unwrap();
    assert_eq!(
        (least.retention_mib(), least.stats_retention_days()),
        (64, 3650)
    );
    assert_eq!(Server::default().retention_mib(), 1024);
    assert_eq!(parse("").unwrap().retention_mib(), 1024);
    for (text, setting) in [
        ("retention_mib = 63", "retention_mib"),
        ("retention_mib = 262145", "retention_mib"),
        ("stats_retention_days = 29", "stats_retention_days"),
        ("stats_retention_days = 3651", "stats_retention_days"),
    ] {
        let error = parse(text).expect_err(text);
        assert_eq!(error.setting.as_deref(), Some(setting), "{text:?}");
    }
}

/// Each value reaches its own setting, and goes back out under its own key. Two different
/// numbers, so a swap of the two shows. Break: swap the fields in `validate`.
#[test]
fn the_room_and_the_days_of_the_counts_reach_their_own_settings() {
    let server = parse("retention_mib = 300\nstats_retention_days = 1000").unwrap();
    assert_eq!(
        (server.retention_mib(), server.stats_retention_days()),
        (300, 1000)
    );
    let written = raw::Server::from(&server);
    assert_eq!(
        (written.retention_mib, written.stats_retention_days),
        (Some(300), Some(1000))
    );
}
