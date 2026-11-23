//! The seeds of the fuzz target `client_header`, written and replayed here, the replay of its
//! regressions, and the cases that the oracle must tell apart.

use std::net::IpAddr;
use std::path::PathBuf;

#[path = "../support/client_header.rs"]
mod oracle;

fn fuzz_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join("client_header")
}

/// The octets of an input of the first header, `x-forwarded-for`, with the fields as lines.
fn input(fields: &str) -> Vec<u8> {
    let mut data = vec![0];
    data.extend_from_slice(fields.as_bytes());
    data
}

/// Each seed, by its name, and the client that it must name, or `None` for nobody.
fn seeds() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    let mut decoy = input("203.0.113.7");
    decoy[0] |= 4;
    let mut other_header = input("2001:db8::1");
    other_header[0] = 1 | 4;
    let mut high_octet = input("192.0.2.1");
    high_octet.splice(1..1, *b"\xe9");
    vec![
        ("plain-v4", input("192.0.2.1"), Some("192.0.2.1")),
        ("plain-v6", input("2001:db8::1"), Some("2001:db8::1")),
        (
            "upper-v6",
            input("2001:DB8:0:0:0:0:0:A"),
            Some("2001:db8::a"),
        ),
        (
            "last-entry",
            input("198.51.100.5, 203.0.113.9"),
            Some("203.0.113.9"),
        ),
        (
            "last-field",
            input("198.51.100.5\n203.0.113.9"),
            Some("203.0.113.9"),
        ),
        ("blanks", input("1.2.3.4 ,\t 5.6.7.8\t "), Some("5.6.7.8")),
        ("empty-last-entry", input("192.0.2.1,"), None),
        ("empty-field", input("192.0.2.1\n"), None),
        ("no-field", vec![0], None),
        (
            "mapped",
            input("::ffff:192.0.2.1"),
            Some("::ffff:192.0.2.1"),
        ),
        ("compatible", input("::192.0.2.1"), None),
        ("compatible-hex", input("::c000:201"), None),
        ("unspecified", input("::"), Some("::")),
        ("loopback", input("::1"), Some("::1")),
        (
            "tail-v4",
            input("64:ff9b::192.0.2.33"),
            Some("64:ff9b::c000:221"),
        ),
        ("port", input("192.0.2.1:53"), None),
        ("bracketed", input("[2001:db8::1]"), None),
        ("bracketed-port", input("[2001:db8::1]:443"), None),
        ("name", input("example.test"), None),
        ("zone", input("fe80::1%eth0"), None),
        ("leading-zero", input("192.0.2.01"), None),
        ("too-big", input("192.0.2.256"), None),
        ("short-v4", input("192.0.2"), None),
        ("two-gaps", input("1::2::3"), None),
        ("nine-groups", input("1:2:3:4:5:6:7:8:9"), None),
        ("gap-of-none", input("1:2:3:4:5:6:7:8::"), None),
        (
            "gap-of-one",
            input("1:2:3:4:5:6:7::"),
            Some("1:2:3:4:5:6:7:0"),
        ),
        ("long-group", input("12345::1"), None),
        ("inner-blank", input("192.0.2.1 5"), None),
        ("high-octet", high_octet, None),
        ("decoy-after", decoy, Some("203.0.113.7")),
        ("other-header", other_header, Some("2001:db8::1")),
    ]
}

/// The seeds of the target: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the
/// files. Each holds the oracle and names what it was written for.
#[test]
fn client_header_seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for (name, bytes, client) in seeds() {
        oracle::check(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        let input = oracle::decode(&bytes).expect("a seed decodes");
        let named = api::guard::named_client(&oracle::map(&input), input.name);
        let wanted: Option<IpAddr> = client.map(|text| text.parse().expect("an address"));
        assert_eq!(named, wanted, "{name}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &bytes).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(bytes),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p api seeds"
        );
    }
}

/// The second reader says what the seeds say by itself, so a seed does not pass only because
/// both readers share a mistake.
#[test]
fn the_second_reader_names_the_clients_of_the_seeds() {
    for (name, bytes, client) in seeds() {
        let input = oracle::decode(&bytes).expect("a seed decodes");
        let wanted: Option<IpAddr> = client.map(|text| text.parse().expect("an address"));
        assert_eq!(oracle::expected(&input), wanted, "{name}");
    }
}

/// The second reader refuses what `std` refuses, where the two parse alone: the spellings that a
/// proxy could write and that no address is.
#[test]
fn the_second_reader_parses_as_std_does_on_a_set_of_spellings() {
    let spellings = [
        "0.0.0.0",
        "255.255.255.255",
        "1.2.3.4.5",
        "1..2.3",
        "+1.2.3.4",
        "0x1.2.3.4",
        "::",
        "::1",
        ":1",
        "1:",
        ":::",
        "1::",
        "::1:2:3:4:5:6:7",
        "::1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:1.2.3.4",
        "1:2:3:4:5:6:7:1.2.3.4",
        "1::1.2.3.4",
        "1.2.3.4::1",
        "::ffff:1.2.3.4",
        "::FFFF:1.2.3.4",
        "ffff::1.2.3.04",
        "0:0:0:0:0:0:0:0",
        "00000::1",
        "g::1",
    ];
    for text in spellings {
        let data = input(text);
        let input = oracle::decode(&data).expect("an input");
        let by_std = text
            .parse::<IpAddr>()
            .ok()
            .filter(|address| !dns_proto::ip_net::embeds_ipv4_address(address.to_canonical()));
        assert_eq!(oracle::expected(&input), by_std, "{text}");
    }
}

/// Every file under `regressions/client_header/` holds the oracle. The target has found no crash,
/// so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_client_header_regression_holds() {
    let dir = fuzz_dir("regressions");
    assert!(
        super::inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in super::inputs(&dir) {
        if let Err(error) = oracle::check(&bytes) {
            panic!("{name}: {error}");
        }
    }
}
