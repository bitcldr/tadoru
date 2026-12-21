//! The classifier of an address of a hop, and the form of a name through the proxy.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use super::*;

/// The rebinding settings of the `server.toml` text `text`.
fn declared(text: &str) -> Rebinding {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    settings::Server::validate(raw, std::path::Path::new("server.toml"))
        .unwrap()
        .rebinding()
        .clone()
}

fn plain() -> Rebinding {
    Rebinding::default()
}

fn of(text: &str) -> Class {
    class(text.parse().unwrap(), &plain())
}

/// Each range at its edges and one address outside it, in each family. Break: drop a range, or read
/// a range one bit too wide or too narrow.
#[test]
fn each_range_has_its_class() {
    for (text, want) in [
        ("0.0.0.0", Class::Never),
        ("0.255.255.255", Class::Never),
        ("169.254.169.254", Class::Never),
        ("224.0.0.1", Class::Never),
        ("239.255.255.255", Class::Never),
        ("240.0.0.1", Class::Never),
        ("255.255.255.255", Class::Never),
        ("127.0.0.1", Class::Inside),
        ("10.0.0.1", Class::Inside),
        ("10.255.255.255", Class::Inside),
        ("172.16.0.0", Class::Inside),
        ("172.31.255.255", Class::Inside),
        ("172.32.0.0", Class::Public),
        ("192.168.1.1", Class::Inside),
        ("100.64.0.0", Class::Inside),
        ("100.127.255.255", Class::Inside),
        ("100.128.0.0", Class::Public),
        ("192.0.0.8", Class::Inside),
        ("192.0.2.1", Class::Inside),
        ("198.18.0.1", Class::Inside),
        ("198.19.255.255", Class::Inside),
        ("198.20.0.0", Class::Public),
        ("198.51.100.1", Class::Inside),
        ("203.0.113.1", Class::Inside),
        ("192.88.99.1", Class::Inside),
        ("8.8.8.8", Class::Public),
        ("1.1.1.1", Class::Public),
        ("::", Class::Never),
        ("ff02::1", Class::Never),
        ("fe80::1", Class::Never),
        ("::1", Class::Inside),
        ("fc00::1", Class::Inside),
        ("fd12:3456::1", Class::Inside),
        ("100::1", Class::Inside),
        ("5f00::1", Class::Inside),
        ("2001:db8::1", Class::Inside),
        ("3fff::1", Class::Inside),
        ("3fff:fff::1", Class::Inside),
        ("3fff:1000::1", Class::Public),
        ("2001:2::1", Class::Inside),
        ("2001:10::1", Class::Inside),
        ("2001:1::1", Class::Public),
        ("2001:1::4", Class::Inside),
        ("2001:3::1", Class::Public),
        ("2001:4:112::1", Class::Public),
        ("2001:20::1", Class::Public),
        ("2001:3f::1", Class::Public),
        ("2001:200::1", Class::Public),
        ("2606:4700::1111", Class::Public),
        ("64:ff9b:1::808:808", Class::Never),
    ] {
        assert_eq!(of(text), want, "{text}");
    }
}

/// An address that carries another is judged by both, and the worse wins: the metadata address,
/// the unspecified address, multicast and broadcast in each translated form are never reached, and
/// a public one through the well-known NAT64 prefix is. Break: read the outer address alone (the
/// case of `64:ff9b::a9fe:a9fe` with `sendable` that review found).
#[test]
fn a_translated_address_is_judged_by_what_it_carries() {
    for text in [
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::0:0",
        "64:ff9b::e000:1",
        "64:ff9b::ffff:ffff",
        "2002:a9fe:a9fe::1",
        "2002:e000:1::1",
        // Teredo whose client, inverted, is 0.0.0.0 or whose server is link-local.
        "2001:0:808:808::ffff:ffff",
        "2001:0:a9fe:a9fe::f7f7:f7f7",
    ] {
        assert_eq!(of(text), Class::Never, "{text}");
    }
    assert_eq!(of("64:ff9b::808:808"), Class::Public);
    assert_eq!(of("64:ff9b::a00:1"), Class::Inside);
    assert_eq!(of("::ffff:10.0.0.1"), Class::Inside);
    assert_eq!(of("::ffff:8.8.8.8"), Class::Public);
    // 6to4 and Teredo are never public, whatever they carry.
    assert_eq!(of("2002:808:808::1"), Class::Inside);
    assert_eq!(of("2001:0:808:808::f7f7:f7f7"), Class::Inside);
}

/// The prefixes of `rebind_inside` are inside, in both families; a prefix of `rebind_nat64` is
/// judged by what it carries at its length, and the worse of that and `rebind_inside` wins. Break:
/// leave out either list, or let a NAT64 prefix hide an inside one.
#[test]
fn the_declared_prefixes_count() {
    let named = declared(
        "rebind_inside = [\"2001:db9:1234::/48\", \"8.8.4.0/24\"]\n\
         rebind_nat64 = [\"2001:db9:64::/96\", \"2001:db9:1234:64::/96\"]\n",
    );
    let class_of = |text: &str| class(text.parse::<IpAddr>().unwrap(), &named);
    assert_eq!(class_of("2001:db9:1234::1"), Class::Inside);
    assert_eq!(class_of("2001:db9:1235::1"), Class::Public);
    assert_eq!(class_of("8.8.4.4"), Class::Inside);
    assert_eq!(class_of("::ffff:8.8.4.4"), Class::Inside);
    assert_eq!(class_of("2001:db9:64::808:808"), Class::Public);
    assert_eq!(class_of("2001:db9:64::a00:1"), Class::Inside);
    assert_eq!(class_of("2001:db9:64::a9fe:a9fe"), Class::Never);
    assert_eq!(class_of("2001:db9:1234:64::808:808"), Class::Inside);
    // A local-use prefix that `rebind_nat64` lays out is read. (A length that RFC 6052 does not
    // lay out is refused by `config`, and the classifier reads it as `Never` where one arrives.)
    let local = declared("rebind_nat64 = [\"64:ff9b:1::/96\"]\n");
    assert_eq!(
        class("64:ff9b:1::808:808".parse().unwrap(), &local),
        Class::Public
    );
}

/// `private` allows inside and never what is never reached, loopback included. Break: let `private`
/// allow every address.
#[test]
fn private_allows_inside_and_not_never() {
    assert!(Class::Public.allowed(false) && Class::Public.allowed(true));
    assert!(!Class::Inside.allowed(false) && Class::Inside.allowed(true));
    assert!(!Class::Never.allowed(false) && !Class::Never.allowed(true));
}

/// The four spellings of one IPv4 address have one class, for a spread of addresses over the whole
/// space. Break: read one spelling differently.
#[test]
fn every_spelling_of_an_ipv4_address_has_its_class() {
    let mut value: u32 = 0x9e37_79b9;
    for _ in 0..20_000 {
        value = value.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let four = std::net::Ipv4Addr::from(value);
        let want = class(IpAddr::V4(four), &plain());
        let mapped = IpAddr::V6(four.to_ipv6_mapped());
        assert_eq!(class(mapped, &plain()), want, "{four}");
        let [a, b, c, d] = four.octets();
        let nat64 = std::net::Ipv6Addr::new(
            0x64,
            0xff9b,
            0,
            0,
            0,
            0,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
        );
        assert_eq!(class(IpAddr::V6(nat64), &plain()), want, "{four}");
        if a != 0 {
            let compatible = IpAddr::V6(four.to_ipv6_compatible());
            assert_eq!(class(compatible, &plain()), want, "{four}");
        }
        // 6to4 is that class or inside, never public.
        let six_to_four = std::net::Ipv6Addr::new(
            0x2002,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
            0,
            0,
            0,
            0,
            1,
        );
        assert_eq!(
            class(IpAddr::V6(six_to_four), &plain()),
            want.max(Class::Inside),
            "{four}"
        );
    }
}

/// Every IPv6 address outside `2000::/3` that carries no IPv4 address is not public.
#[test]
fn nothing_outside_global_unicast_is_public() {
    let mut value: u128 = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
    for _ in 0..20_000 {
        value = value
            .wrapping_mul(0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645)
            .wrapping_add(0x5851_f42d_4c95_7f2d_1405_7b7e_f767_814f);
        let six = std::net::Ipv6Addr::from(value);
        if six.octets()[0] & 0xe0 == 0x20 {
            continue;
        }
        assert_ne!(class(IpAddr::V6(six), &plain()), Class::Public, "{six}");
    }
}

/// The form of a name through the proxy: a single label, the special names and a name that ends in a
/// number name the house; an ordinary name does not. Break: drop an arm.
#[test]
fn the_form_of_a_name_names_the_house() {
    for host in [
        "nas",
        "nas.",
        "localhost",
        "a.localhost",
        "printer.local",
        "x.home.arpa",
        "home.arpa",
        "box.internal",
        "0x7f000001",
        "a.0x1",
        "a.0X",
        "a.17",
        "",
    ] {
        assert!(names_the_house(host), "{host}");
    }
    for host in [
        "lists.example",
        "cdn.jsdelivr.net",
        "a.0xg",
        "local.example",
        "a.b1",
    ] {
        assert!(!names_the_house(host), "{host}");
    }
}

/// A reference reading of a host as `inet_aton` reads it: one to four parts of decimal, octal or
/// hexadecimal. Every host that it reads as an address is a name of the house by its form, or an
/// address the classifier reads. Break: miss a numeric form.
#[test]
fn every_host_inet_aton_reads_is_caught() {
    fn part(text: &str) -> Option<u64> {
        let (digits, radix) =
            if let Some(rest) = text.strip_prefix("0x").or(text.strip_prefix("0X")) {
                (rest, 16)
            } else if text.len() > 1 && text.starts_with('0') {
                (&text[1..], 8)
            } else {
                (text, 10)
            };
        if digits.is_empty() {
            return (radix == 16).then_some(0);
        }
        u64::from_str_radix(digits, radix).ok()
    }
    fn aton(host: &str) -> bool {
        let parts: Vec<&str> = host.split('.').collect();
        !parts.is_empty() && parts.len() <= 4 && parts.iter().all(|text| part(text).is_some())
    }
    let atoms = [
        "0",
        "1",
        "127",
        "0x7f",
        "0177",
        "0x",
        "255",
        "017700000001",
        "0xa9fe",
        "a",
        "x1",
    ];
    for a in atoms {
        for b in atoms {
            for host in [
                a.to_owned(),
                format!("{a}.{b}"),
                format!("{a}.{b}.1"),
                format!("x.{a}"),
            ] {
                if !aton(&host) {
                    continue;
                }
                let caught = names_the_house(&host)
                    || host
                        .parse::<IpAddr>()
                        .is_ok_and(|at| class(at, &plain()) != Class::Public);
                assert!(caught, "{host}");
            }
        }
    }
}

/// A declared NAT64 prefix inside 6to4, Teredo, `2001::/23` or a documentation range does not end
/// the reading: the worst of every reading wins, whatever the order.
/// `config` refuses such a prefix now, so the prefixes are named here as a test names them. Break:
/// return at the match of a declared prefix.
#[test]
fn a_declared_nat64_prefix_keeps_every_other_reading() {
    let six = |text: &str| text.parse::<std::net::Ipv6Addr>().unwrap();
    let nat64 = |prefix: &str, length: u8| Declared::new(Vec::new(), vec![(six(prefix), length)]);
    let of = |text: &str, declared: &Declared| class_in(text.parse().unwrap(), declared);
    // 6to4 that carries 169.254.169.254, read as NAT64 that carries 8.8.8.8.
    assert_eq!(
        of("2002:a9fe:a9fe::808:808", &nat64("2002:a9fe:a9fe::", 96)),
        Class::Never
    );
    // Teredo whose client, inverted, is 0.0.0.0.
    assert_eq!(
        of("2001:0:808:808::ffff:ffff", &nat64("2001::", 32)),
        Class::Never
    );
    // Teredo with a public server and client is inside at least.
    assert_eq!(
        of("2001:0:808:808::f7f7:f7f7", &nat64("2001::", 32)),
        Class::Inside
    );
    // 2001::/23 and the documentation ranges stay inside under a declared prefix.
    assert_eq!(of("2001:2::808:808", &nat64("2001:2::", 96)), Class::Inside);
    assert_eq!(
        of("2001:db8::808:808", &nat64("2001:db8::", 96)),
        Class::Inside
    );
    assert_eq!(of("3fff::808:808", &nat64("3fff::", 96)), Class::Inside);
    // A prefix of rebind_inside and a NAT64 prefix on one address: inside.
    let both = Declared::new(
        vec![(IpAddr::V6(six("2001:db9:1234::")), 48)],
        vec![(six("2001:db9:1234:64::"), 96)],
    );
    assert_eq!(of("2001:db9:1234:64::808:808", &both), Class::Inside);
    // A declared prefix of a global range is read by what it carries.
    assert_eq!(
        of("2001:db9:64::808:808", &nat64("2001:db9:64::", 96)),
        Class::Public
    );
    assert_eq!(
        of("2001:db9:64::a9fe:a9fe", &nat64("2001:db9:64::", 96)),
        Class::Never
    );
    // A length that RFC 6052 does not lay out carries nothing: never.
    assert_eq!(
        of("2001:db9:64::808:808", &nat64("2001:db9:64::", 80)),
        Class::Never
    );
}

/// A host that reads as a number in another form than four decimal parts is ambiguous; a plain
/// dotted quad, a name and an IPv6 literal are not. Break: let a hexadecimal
/// integer through.
#[test]
fn a_host_that_reads_as_a_number_is_ambiguous() {
    for host in [
        "0xa9fea9fe",
        "0x0",
        "0xe0000001",
        "0xffffffff",
        "2851995134",
        "0251.0376.0251.0376",
        "169.254",
        "10.1",
        "a.0x1",
        "010.0.0.1",
        "0xa9fea9fe.",
    ] {
        assert!(ambiguous_number(host), "{host}");
    }
    for host in [
        "169.254.169.254",
        "8.8.8.8",
        "lists.example",
        "0xg.example",
        "::1",
        "::ffff:10.0.0.1",
        "64:ff9b::a00:1",
        "a.b1",
    ] {
        assert!(!ambiguous_number(host), "{host}");
    }
}
