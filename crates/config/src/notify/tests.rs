use std::net::SocketAddr;
use std::path::Path;

use crate::error::ConfigError;
use crate::raw;
use crate::zone_defaults::ZoneDefaults;

/// A file that holds `[zones]` and nothing else.
#[derive(serde::Deserialize)]
struct File {
    zones: Option<raw::ZoneDefaults>,
}

/// `[zones]` with `notify` of `entries`, as TOML strings, read and checked.
fn read(entries: &[&str]) -> Result<ZoneDefaults, ConfigError> {
    let list: Vec<String> = entries.iter().map(|entry| format!("{entry:?}")).collect();
    let text = format!("[zones]\nnotify = [{}]\n", list.join(", "));
    let file: File = toml::from_str(&text).unwrap();
    ZoneDefaults::validate(file.zones, Path::new("server.toml"))
}

/// The targets of a list that the check takes.
fn targets(entries: &[&str]) -> Vec<SocketAddr> {
    read(entries)
        .unwrap_or_else(|error| panic!("{entries:?}: {error}"))
        .notify()
        .targets()
        .to_vec()
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// Each entry that names no target is refused at its place, with words of its own that name a
/// secondary and never a resolver. The entry before it is a good one, so the place is
/// `zones.notify[1]` and not the first.
#[test]
fn each_entry_that_is_no_target_is_refused_at_its_place() {
    let cases: [(&str, &str); 16] = [
        ("0.0.0.0", "is every address rather than one"),
        ("::", "is every address rather than one"),
        ("[::ffff:0.0.0.0]:53", "is every address rather than one"),
        ("224.0.0.251", "is a multicast address"),
        ("[ff02::fb]:5353", "is a multicast address"),
        ("255.255.255.255", "is the broadcast address"),
        ("::ffff:255.255.255.255", "is the broadcast address"),
        ("192.0.2.54:0", "asks for port zero"),
        ("tls://192.0.2.54", "is a tls address"),
        ("ns1.example.net", "is not an address"),
        ("192.0.2.53:53", "which the list already names"),
        ("::192.0.2.54", "in the old compatible IPv6 form"),
        ("[::224.0.0.251]:53", "is a multicast address"),
        ("::255.255.255.255", "is the broadcast address"),
        ("fe80::54", "is a link-local address with no link"),
        ("[fe80::54]:5300", "is a link-local address with no link"),
    ];
    for (entry, words) in cases {
        let error = read(&["192.0.2.53", entry]).unwrap_err();
        assert_eq!(
            error.setting.as_deref(),
            Some("zones.notify[1]"),
            "{entry}: {error}"
        );
        let problem = &error.problem;
        assert!(problem.contains(words), "{entry}: {problem}");
        assert!(problem.contains("secondary"), "{entry}: {problem}");
        assert!(!problem.contains("resolver"), "{entry}: {problem}");
    }
}

/// An entry twice is refused also where the second is the IPv6 form of the first, because both
/// read as one target. The control: the same address on another port is a second target.
#[test]
fn an_entry_twice_is_refused_in_either_form() {
    let error = read(&["192.0.2.53", "[::ffff:192.0.2.53]:53"]).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("zones.notify[1]"), "{error}");
    assert!(
        error.problem.contains("which the list already names"),
        "{error}"
    );
    assert_eq!(
        targets(&["192.0.2.53", "192.0.2.53:5300"]),
        [at("192.0.2.53:53"), at("192.0.2.53:5300")]
    );
}

/// Seventeen entries are refused on the list, before any entry is read. Sixteen pass.
#[test]
fn a_list_holds_sixteen_entries() {
    let many: Vec<String> = (1..=17).map(|n| format!("192.0.2.{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let error = read(&many).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("zones.notify"), "{error}");
    assert!(
        error
            .problem
            .contains("holds 17 entries, and a list notifies 16 secondaries at most"),
        "{error}"
    );
    assert_eq!(targets(&many[..16]).len(), 16);
}

/// The controls of the refusals: a loopback address, an IPv6 address with a port, and an IPv6
/// address without one each pass, in the order of the file. An entry with no port gets 53.
#[test]
fn a_loopback_address_and_an_ipv6_address_with_a_port_pass() {
    assert_eq!(
        targets(&[
            "127.0.0.1",
            "[2001:db8::53]:5300",
            "2001:db8::54",
            "[::1]:5399"
        ]),
        [
            at("127.0.0.1:53"),
            at("[2001:db8::53]:5300"),
            at("[2001:db8::54]:53"),
            at("[::1]:5399"),
        ]
    );
}

/// An IPv4 address in the old compatible IPv6 form is refused with the IPv4 address to write, with
/// a port and without one. The controls pass: `::1`, which is loopback, the mapped form, which
/// reads as IPv4, and a native IPv6 address.
#[test]
fn the_compatible_ipv6_form_is_refused_with_its_ipv4_address() {
    for entry in ["::192.0.2.54", "[::192.0.2.54]:5300"] {
        let error = read(&[entry]).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("zones.notify[0]"), "{error}");
        assert!(
            error
                .problem
                .ends_with("which no secondary listens on. Write 192.0.2.54"),
            "{entry}: {error}"
        );
    }
    assert_eq!(
        targets(&["::1", "::ffff:192.0.2.54", "2001:db8::54"]),
        [at("[::1]:53"), at("192.0.2.54:53"), at("[2001:db8::54]:53")]
    );
}

/// A link-local target keeps the number of its link, with a port and without one, so one address
/// on two links is two targets. The control: a global IPv6 address drops its scope, so `%2` and no
/// scope are still one target twice.
#[test]
fn a_link_local_target_keeps_its_link() {
    let held: Vec<String> = targets(&["[fe80::53%2]:53", "[fe80::53%3]:53", "fe80::54%2"])
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        held,
        ["[fe80::53%2]:53", "[fe80::53%3]:53", "[fe80::54%2]:53"]
    );
    let error = read(&["[2001:db8::53%2]:53", "[2001:db8::53]:53"]).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("zones.notify[1]"), "{error}");
    assert!(
        error.problem.contains("which the list already names"),
        "{error}"
    );
}

/// An IPv4 address in its IPv6 form reads as the IPv4 address, with a port and without one.
#[test]
fn an_ipv4_address_in_its_ipv6_form_reads_as_ipv4() {
    assert_eq!(
        targets(&["::ffff:192.0.2.53", "[::ffff:192.0.2.54]:5300"]),
        [at("192.0.2.53:53"), at("192.0.2.54:5300")]
    );
}

/// No key and `notify = []` both notify nobody, and `GET /api/server` answers `[]` for either.
/// A list is answered in the order of the file, each entry with its port.
#[test]
fn the_list_is_answered_as_it_reads() {
    let none = ZoneDefaults::validate(None, Path::new("server.toml")).unwrap();
    assert!(none.notify().is_empty());
    assert_eq!(raw::ZoneDefaults::from(&none).notify, Some(Vec::new()));
    let empty = read(&[]).unwrap();
    assert!(empty.notify().is_empty());
    let two = read(&["192.0.2.53", "[2001:db8::53]:5300"]).unwrap();
    assert_eq!(
        raw::ZoneDefaults::from(&two).notify,
        Some(vec![
            String::from("192.0.2.53:53"),
            String::from("[2001:db8::53]:5300")
        ])
    );
}

/// Three files say that this release sends no NOTIFY, in the same words: the type of the
/// setting, the default `server.toml` and the manual page. The lines of each are joined, so a
/// wrap of the words does not hide them.
#[test]
fn three_files_say_that_no_notify_goes_yet() {
    const WORDS: &str = "This release reads and checks the list, and sends no NOTIFY yet.";
    let joined = |text: &str| -> String {
        text.lines()
            .map(|line| {
                line.trim_start()
                    .trim_start_matches("///")
                    .trim_start_matches("#:")
                    .trim()
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manual = std::fs::read_to_string(root.join("../../manual/configuration.md")).unwrap();
    for (file, text) in [
        ("raw.rs", joined(include_str!("../raw.rs"))),
        (
            "server.toml",
            joined(crate::ConfigFile::Server.default_text()),
        ),
        ("manual/configuration.md", joined(&manual)),
    ] {
        assert!(text.contains(WORDS), "{file} does not say {WORDS:?}");
    }
}

/// A `Set` of `zones.notify` that checks to the list of the file keeps the text, as `GET
/// /api/server` answers it: each entry with its port, and `[]` for the default file. The control:
/// another list is written.
#[test]
fn a_set_of_the_same_list_keeps_the_text() {
    let set = |text: &str, value: &str| {
        crate::edit_text(
            Path::new("server.toml"),
            text,
            &crate::Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: String::from("zones.notify"),
                value: value.to_string(),
            },
        )
        .unwrap()
    };
    let text = "[zones]\nnotify = [\"192.0.2.53\", \"[2001:db8::53]:53\"]\n";
    assert_eq!(set(text, r#"["192.0.2.53:53", "[2001:db8::53]:53"]"#), text);
    let shipped = crate::ConfigFile::Server.default_text();
    assert_eq!(set(shipped, "[]"), shipped);
    let other = set(text, r#"["192.0.2.54"]"#);
    assert!(other.contains("notify = [\"192.0.2.54\"]"), "{other}");
}
