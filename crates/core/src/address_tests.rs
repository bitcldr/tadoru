use super::*;

fn address(text: &str) -> IpAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("{text} is an address"))
}

fn range(text: &str) -> IpNet {
    IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
}

/// Each range of RFC 6890 and of the later entries of the IANA registries, by hand from the column
/// "Global": its first and its last address, and whether it holds an address that is not global.
/// Teredo and 6to4 carry "N/A" there and read as global. Multicast comes from its own registry. The
/// anycast blocks inside `2001::/23` and `192.0.0.0/24` are global, and the block around them is
/// not. Breaks: drop a row of a table, flip its answer, let the shorter prefix win, or read the
/// last address of a block one too short.
#[test]
fn each_range_of_rfc_6890_is_classed() {
    let rows = [
        ("0.0.0.0/8", "0.0.0.0", "0.255.255.255", false),
        ("10.0.0.0/8", "10.0.0.0", "10.255.255.255", false),
        ("100.64.0.0/10", "100.64.0.0", "100.127.255.255", false),
        ("127.0.0.0/8", "127.0.0.0", "127.255.255.255", false),
        ("169.254.0.0/16", "169.254.0.0", "169.254.255.255", false),
        ("172.16.0.0/12", "172.16.0.0", "172.31.255.255", false),
        ("192.0.0.0/24", "192.0.0.0", "192.0.0.255", false),
        ("192.0.0.0/29", "192.0.0.0", "192.0.0.7", false),
        ("192.0.0.9", "192.0.0.9", "192.0.0.9", true),
        ("192.0.0.10", "192.0.0.10", "192.0.0.10", true),
        ("192.0.2.0/24", "192.0.2.0", "192.0.2.255", false),
        ("192.88.99.0/24", "192.88.99.0", "192.88.99.255", true),
        ("192.168.0.0/16", "192.168.0.0", "192.168.255.255", false),
        ("198.18.0.0/15", "198.18.0.0", "198.19.255.255", false),
        ("198.51.100.0/24", "198.51.100.0", "198.51.100.255", false),
        ("203.0.113.0/24", "203.0.113.0", "203.0.113.255", false),
        ("224.0.0.0/4", "224.0.0.0", "239.255.255.255", false),
        ("240.0.0.0/4", "240.0.0.0", "255.255.255.254", false),
        (
            "255.255.255.255",
            "255.255.255.255",
            "255.255.255.255",
            false,
        ),
        ("::1", "::1", "::1", false),
        ("::", "::", "::", false),
        ("64:ff9b::/96", "64:ff9b::", "64:ff9b::ffff:ffff", true),
        (
            "64:ff9b:1::/48",
            "64:ff9b:1::",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        ("100::/64", "100::", "100::ffff:ffff:ffff:ffff", false),
        // Its first address is in Teredo, so the first one past Teredo stands for it.
        (
            "2001::/23",
            "2001:1::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "2001::/32",
            "2001::",
            "2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
            true,
        ),
        ("2001:1::1", "2001:1::1", "2001:1::1", true),
        ("2001:1::2", "2001:1::2", "2001:1::2", true),
        ("2001:1::3", "2001:1::3", "2001:1::3", true),
        (
            "2001:3::/32",
            "2001:3::",
            "2001:3:ffff:ffff:ffff:ffff:ffff:ffff",
            true,
        ),
        (
            "2001:4:112::/48",
            "2001:4:112::",
            "2001:4:112:ffff:ffff:ffff:ffff:ffff",
            true,
        ),
        (
            "2001:20::/28",
            "2001:20::",
            "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            true,
        ),
        (
            "2001:30::/28",
            "2001:30::",
            "2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            true,
        ),
        (
            "2001:2::/48",
            "2001:2::",
            "2001:2:0:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "2001:db8::/32",
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "2001:10::/28",
            "2001:10::",
            "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "2002::/16",
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            true,
        ),
        (
            "3fff::/20",
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "5f00::/16",
            "5f00::",
            "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "fc00::/7",
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "fe80::/10",
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
        (
            "ff00::/8",
            "ff00::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            false,
        ),
    ];
    for (block, first, last, global) in rows {
        assert_eq!(is_global(address(first)), global, "{first} of {block}");
        assert_eq!(is_global(address(last)), global, "{last} of {block}");
        assert_eq!(holds_non_global(range(block)), !global, "{block}");
    }
}

/// The addresses just outside a block are global, so no block reaches past its end, and an
/// address that no block holds is global. Breaks: read a block one bit wider, or read an address
/// with no block as not global.
#[test]
fn the_neighbours_of_a_block_are_global() {
    for outside in [
        "1.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.0",
        "192.0.3.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "223.255.255.255",
        "8.8.8.8",
        "1.1.1.1",
        "2001:200::",
        "2001:db7:ffff::",
        "2001:db9::",
        "2003::1",
        "2606:4700::1",
        "3ffe:ffff::1",
        "4000::1",
        "fbff:ffff::1",
        "fec0::1",
    ] {
        assert!(is_global(address(outside)), "{outside}");
    }
}

/// An IPv4-mapped address is the IPv4 address it holds. Break: read it as an IPv6 address, which
/// is in the mapped block and never global.
#[test]
fn a_mapped_address_is_read_as_its_ipv4_address() {
    assert!(!is_global(address("::ffff:10.0.0.5")));
    assert!(!is_global(address("::ffff:100.64.0.1")));
    assert!(is_global(address("::ffff:8.8.8.8")));
}

/// A range holds an address that is not global where any part of it does, also where its first
/// address is global. A range that holds Teredo alone holds none, and one a step wider holds the
/// rest of `2001::/23`. Breaks: read the first address of the range alone, or skip the bound past
/// the end of a block.
#[test]
fn a_range_holds_an_address_that_is_not_global_anywhere_in_it() {
    for (text, holds) in [
        ("0.0.0.0/0", true),
        ("::/0", true),
        ("96.0.0.0/4", true),
        ("100.0.0.0/8", true),
        ("8.0.0.0/7", false),
        ("1.2.3.4", false),
        ("192.88.99.0/24", false),
        ("192.88.0.0/16", false),
        ("192.0.0.0/16", true),
        ("2000::/3", true),
        ("2400::/6", false),
        ("2001::/32", false),
        ("2001::/31", true),
        ("2001::/33", false),
        ("2001:1::/126", true),
        ("2001:1::2/127", false),
        ("2001:0:8000::/33", false),
        ("2002::/15", false),
        ("2600::/7", false),
    ] {
        assert_eq!(holds_non_global(range(text)), holds, "{text}");
    }
}

/// The public IPv4 spans are `0.0.0.0/0` less `224.0.0.0/3`, `0.0.0.0/8`, `10.0.0.0/8`,
/// `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12` and `192.168.0.0/16`,
/// worked out by hand, and the IPv6 span is `2000::/4`.
#[test]
fn the_public_spans_are_worked_out_by_hand() {
    let v4: Vec<(u128, u128)> = [
        (0x0100_0000, 0x09ff_ffff),
        (0x0b00_0000, 0x643f_ffff),
        (0x6480_0000, 0x7eff_ffff),
        (0x8000_0000, 0xa9fd_ffff),
        (0xa9ff_0000, 0xac0f_ffff),
        (0xac20_0000, 0xc0a7_ffff),
        (0xc0a9_0000, 0xdfff_ffff),
    ]
    .into_iter()
    .map(|(first, last): (u32, u32)| (u128::from(first), u128::from(last)))
    .collect();
    assert_eq!(public_spans(true), v4);
    let v6: u128 = "2000::".parse::<std::net::Ipv6Addr>().unwrap().into();
    let end: u128 = "2fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .into();
    assert_eq!(public_spans(false), [(v6, end)]);
}

/// A list holds every public address of a family where its ranges leave no public gap: the whole
/// family, two halves, all of `2000::/3`, or the public space with the private ranges left out.
/// A list with one public gap, the private ranges, or the other family does not. Breaks: return
/// early on the first span, or read a range of the other family.
#[test]
fn a_list_holds_every_public_address_only_with_no_public_gap() {
    let list = |texts: &[&str]| texts.iter().map(|text| range(text)).collect::<Vec<_>>();
    for (texts, v4, holds) in [
        (&["0.0.0.0/0"][..], true, true),
        (&["0.0.0.0/1", "128.0.0.0/1"], true, true),
        (
            &[
                "1.0.0.0/8",
                "2.0.0.0/7",
                "4.0.0.0/6",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/2",
                "192.0.0.0/3",
            ],
            true,
            true,
        ),
        (&["0.0.0.0/1"], true, false),
        (
            &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            true,
            false,
        ),
        (&["::/0"], true, false),
        (&["::/0"], false, true),
        (&["2000::/3"], false, true),
        (&["2000::/4"], false, true),
        (&["2000::/5"], false, false),
        (&["fd00::/8", "64:ff9b::/96"], false, false),
    ] {
        assert_eq!(
            holds_every_public_address(&list(texts), v4),
            holds,
            "{texts:?} v4 {v4}"
        );
    }
}
