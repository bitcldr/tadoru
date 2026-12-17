//! The rules of the table of public forwarders that a test can hold.
//! `faults` is
//! the check, and each rule has a broken profile that it refuses.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use tadoru_core::{Encryption, Forwarder, Transport};

use super::{FORWARDERS, Filter, ForwarderProfile, MAX_PROFILES, Stated, TransportEntries, over};
use crate::catalog::tests::{RIVALS, https, leak, real_date, rival, rivals_in, today};
use crate::{Server, raw};

/// The text of `forwarders.rs`, comments and all, so the rule on rival names reads every line.
const FILE: &str = include_str!("../forwarders.rs");

/// The text of this file, which the rule on rival names covers too.
const TESTS: &str = include_str!("tests.rs");

/// A rule that a profile, or the table, breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fault {
    TooMany(usize),
    IdTwice(&'static str),
    /// The id is not lower-case letters, digits and inner hyphens.
    BadId(&'static str),
    /// The operator or the service is empty, after a trim.
    Empty {
        id: &'static str,
        field: &'static str,
    },
    /// A text is past [`ForwarderProfile::MAX_TEXT`] bytes.
    TooLong {
        id: &'static str,
        field: &'static str,
    },
    NotHttps {
        id: &'static str,
        field: &'static str,
    },
    NotADate(&'static str),
    /// `as_of` is after today.
    Ahead(&'static str),
    FilterTwice {
        id: &'static str,
        filter: Filter,
    },
    NoTransport(&'static str),
    TooManyTransports(&'static str),
    TransportTwice {
        id: &'static str,
        transport: Transport,
    },
    NoEntries {
        id: &'static str,
        transport: Transport,
    },
    TooManyEntries {
        id: &'static str,
        transport: Transport,
    },
    /// The check of `server.toml` refuses the entries as its `forwarders`.
    NotForwarders {
        id: &'static str,
        transport: Transport,
    },
    /// The entry reads as an entry of another transport.
    OtherTransport {
        id: &'static str,
        entry: &'static str,
    },
    /// An encrypted transport lists more than one entry.
    EncryptedSplit {
        id: &'static str,
        transport: Transport,
    },
    /// The entry reaches the destination of an entry before it, in this profile or another.
    EntryTwice(&'static str),
    /// `RIVALS[index]` is in a field or in the text of the file.
    Rival(usize),
}

/// Where an entry sends its queries: two entries are the same where the reader gives them the
/// same transport, name, port, path and set of addresses. The order of the addresses does not
/// count.
#[derive(Debug, PartialEq, Eq)]
enum Destination {
    Socket(Transport, SocketAddr),
    Encrypted {
        protocol: Encryption,
        name: String,
        port: u16,
        addresses: Vec<IpAddr>,
    },
}

/// The transport and the destination of `entry`, as the reader of an entry gives them. An `h3://`
/// entry is of `Transport::Http3`.
fn read(entry: &str) -> Option<(Option<Transport>, Destination)> {
    let read = match Forwarder::parse(entry).ok()? {
        Forwarder::Plain(socket) => (
            Some(Transport::Udp),
            Destination::Socket(Transport::Udp, socket),
        ),
        Forwarder::Tcp(socket) => (
            Some(Transport::Tcp),
            Destination::Socket(Transport::Tcp, socket),
        ),
        Forwarder::Encrypted(encrypted) => {
            let transport = match encrypted.protocol() {
                Encryption::Tls => Some(Transport::Tls),
                Encryption::Https { .. } => Some(Transport::Https),
                Encryption::Quic => Some(Transport::Quic),
                Encryption::Http3 { .. } => Some(Transport::Http3),
            };
            let mut addresses = encrypted.addresses().listed().to_vec();
            addresses.sort_unstable();
            let destination = Destination::Encrypted {
                protocol: encrypted.protocol().clone(),
                name: encrypted.name().to_string(),
                port: encrypted.port(),
                addresses,
            };
            (transport, destination)
        }
    };
    Some(read)
}

/// `entries` as the `forwarders` of a `server.toml`, checked.
fn checked(entries: &[&str]) -> Result<Server, crate::ConfigError> {
    let raw = raw::Server {
        forwarders: Some(entries.iter().map(|entry| (*entry).to_owned()).collect()),
        ..raw::Server::default()
    };
    Server::validate(raw, Path::new("server.toml"))
}

/// Whether `id` is lower-case letters and digits, with a hyphen only between two of them.
fn plain_id(id: &str) -> bool {
    let part = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    !id.is_empty()
        && id
            .split('-')
            .all(|word| !word.is_empty() && word.chars().all(part))
}

/// Every rule that `table` breaks, with `file` as the text of the table.
fn faults(table: &[ForwarderProfile], file: &str) -> Vec<Fault> {
    let mut faults = Vec::new();
    let today = today();
    if table.len() > MAX_PROFILES {
        faults.push(Fault::TooMany(table.len()));
    }
    let mut seen: Vec<Destination> = Vec::new();
    for (at, profile) in table.iter().enumerate() {
        let id = profile.id;
        let before = table.get(..at).unwrap_or_default();
        if before.iter().any(|other| other.id == id) {
            faults.push(Fault::IdTwice(id));
        }
        if !plain_id(id) {
            faults.push(Fault::BadId(id));
        }
        for (field, text) in [("operator", profile.operator), ("service", profile.service)] {
            if text.trim().is_empty() {
                faults.push(Fault::Empty { id, field });
            }
        }
        let texts = [
            ("id", profile.id),
            ("operator", profile.operator),
            ("service", profile.service),
            ("privacy", profile.privacy),
            ("homepage", profile.homepage),
            ("as_of", profile.as_of),
        ];
        let entries = profile
            .entries
            .iter()
            .flat_map(|list| list.entries.iter().map(|entry| ("entries", *entry)));
        for (field, text) in texts.into_iter().chain(entries) {
            if text.len() > ForwarderProfile::MAX_TEXT {
                faults.push(Fault::TooLong { id, field });
            }
            faults.extend(rivals_in(text).into_iter().map(Fault::Rival));
        }
        for (field, text) in [("privacy", profile.privacy), ("homepage", profile.homepage)] {
            if !https(text) {
                faults.push(Fault::NotHttps { id, field });
            }
        }
        if !real_date(profile.as_of) {
            faults.push(Fault::NotADate(id));
        } else if profile.as_of > today.as_str() {
            faults.push(Fault::Ahead(id));
        }
        for (index, &filter) in profile.filters.iter().enumerate() {
            if profile
                .filters
                .get(..index)
                .unwrap_or_default()
                .contains(&filter)
            {
                faults.push(Fault::FilterTwice { id, filter });
            }
        }
        if profile.entries.is_empty() {
            faults.push(Fault::NoTransport(id));
        }
        if profile.entries.len() > ForwarderProfile::MAX_TRANSPORTS {
            faults.push(Fault::TooManyTransports(id));
        }
        for (index, list) in profile.entries.iter().enumerate() {
            faults.extend(list_faults(profile, index, list, &mut seen));
        }
    }
    faults.extend(rivals_in(file).into_iter().map(Fault::Rival));
    faults
}

/// The rules that the entries of one transport of `profile` break, the one at `index`. `seen`
/// holds the destination of every entry before them in the table.
fn list_faults(
    profile: &ForwarderProfile,
    index: usize,
    list: &TransportEntries,
    seen: &mut Vec<Destination>,
) -> Vec<Fault> {
    let (id, transport) = (profile.id, list.transport);
    let mut faults = Vec::new();
    let before = profile.entries.get(..index).unwrap_or_default();
    if before.iter().any(|other| other.transport == transport) {
        faults.push(Fault::TransportTwice { id, transport });
    }
    if list.entries.is_empty() {
        faults.push(Fault::NoEntries { id, transport });
        return faults;
    }
    if list.entries.len() > TransportEntries::MAX_ENTRIES {
        faults.push(Fault::TooManyEntries { id, transport });
    }
    let encrypted = transport.is_encrypted();
    if encrypted && list.entries.len() > 1 {
        faults.push(Fault::EncryptedSplit { id, transport });
    }
    if checked(list.entries).is_err() {
        faults.push(Fault::NotForwarders { id, transport });
    }
    for &entry in list.entries {
        let Some((read, destination)) = read(entry) else {
            continue;
        };
        if read != Some(transport) {
            faults.push(Fault::OtherTransport { id, entry });
        }
        if seen.contains(&destination) {
            faults.push(Fault::EntryTwice(entry));
        } else {
            seen.push(destination);
        }
    }
    faults
}

/// A profile that breaks no rule, for the tests to break one field of.
const GOOD: ForwarderProfile = ForwarderProfile {
    id: "example-secure",
    operator: "Example",
    service: "Example Secure",
    filters: &[Filter::Malware],
    dnssec: Stated::Yes,
    ecs: Stated::Unknown,
    entries: &[
        over(Transport::Udp, &["192.0.2.1", "198.51.100.1"]),
        over(
            Transport::Tls,
            &["tls://dns.example.net (192.0.2.1, 198.51.100.1)"],
        ),
    ],
    privacy: "https://example.net/privacy",
    homepage: "https://example.net/",
    as_of: "2026-10-01",
};

/// A second good profile, with an id and entries of its own.
const OTHER: ForwarderProfile = ForwarderProfile {
    id: "example-open",
    filters: &[],
    entries: &[over(Transport::Udp, &["192.0.2.2"])],
    ..GOOD
};

/// `lists` as the `entries` of a profile.
fn entries(lists: Vec<TransportEntries>) -> &'static [TransportEntries] {
    Vec::leak(lists)
}

/// `entries` as a list of the `'static` life of the table.
fn texts(entries: Vec<String>) -> &'static [&'static str] {
    Vec::leak(entries.into_iter().map(leak).collect())
}

#[test]
fn the_table_holds_every_rule() {
    assert_eq!(faults(FORWARDERS, FILE), []);
    assert_eq!(rivals_in(TESTS), Vec::<usize>::new());
    assert_eq!(faults(&[GOOD, OTHER], ""), []);
}

/// Each entry is written as the server shows it, with its port and its parentheses, so the console
/// that adds a service already in use does not add it twice. Break: write `9.9.9.9`
/// for `9.9.9.9:53`.
#[test]
fn an_entry_is_written_as_the_server_shows_it() {
    let mut plain = 0;
    for profile in FORWARDERS {
        for list in profile.entries() {
            for entry in list.entries() {
                let Ok(parsed) = Forwarder::parse(entry) else {
                    panic!("{}: {entry} does not read", profile.id());
                };
                plain += usize::from(matches!(parsed, Forwarder::Plain(_)));
                assert_eq!(*entry, parsed.to_string(), "{}", profile.id());
            }
        }
    }
    assert!(plain > 0);
}

/// The comment of evidence above the profile `id` in `file`: the lines between the end of the
/// profile before it, or the start of the table, and its `ForwarderProfile {`.
fn comment_above<'a>(file: &'a str, id: &str) -> &'a str {
    let Some(at) = file.find(&format!("id: \"{id}\",")) else {
        panic!("{id} is not in the table");
    };
    let head = &file[..at];
    let Some(start) = head
        .rfind("\n    },\n")
        .or_else(|| head.find("pub const FORWARDERS"))
    else {
        panic!("{id} has no start");
    };
    &head[start..]
}

/// What the comment of evidence of each profile that lists `h3://` or `quic://` entries lacks, as
/// the id and the missing part. Each such comment names the date of the read, which is `as_of`,
/// a page that is `https`, and the word of the transport as the page puts it.
fn missing_evidence(table: &[ForwarderProfile], file: &str) -> Vec<(&'static str, &'static str)> {
    let mut missing = Vec::new();
    for profile in table {
        let words = profile
            .entries
            .iter()
            .filter_map(|list| match list.transport {
                Transport::Http3 => Some("HTTP/3"),
                Transport::Quic => Some("QUIC"),
                _ => None,
            });
        let comment = comment_above(file, profile.id);
        let read = format!("read on {}", profile.as_of);
        for word in words {
            if !comment.contains(&read) {
                missing.push((profile.id, "the date of the read"));
            }
            if !comment.contains("https://") {
                missing.push((profile.id, "a page"));
            }
            if !comment.contains(word) {
                missing.push((profile.id, word));
            }
        }
    }
    missing
}

/// A profile with an `h3://` or `quic://` entry records the page that names that transport, and the
/// date of the read, as the evidence of the table asks. Break: delete the comment of the evidence
/// of the h3 entry, or give `as_of` another date.
#[test]
fn an_h3_or_quic_entry_has_its_evidence_above_it() {
    assert_eq!(missing_evidence(FORWARDERS, FILE), []);
    let new_transports = FORWARDERS
        .iter()
        .flat_map(|profile| profile.entries())
        .filter(|list| matches!(list.transport(), Transport::Http3 | Transport::Quic))
        .count();
    assert!(new_transports > 0);

    let Some(h3) = FORWARDERS.iter().find(|profile| {
        profile
            .entries()
            .iter()
            .any(|list| list.transport() == Transport::Http3)
    }) else {
        panic!("no profile lists h3");
    };
    let without = FILE.replacen("HTTP/3", "HTTP-3", usize::MAX);
    assert_eq!(
        missing_evidence(FORWARDERS, &without),
        [(h3.id(), "HTTP/3")]
    );
    let other_date = ForwarderProfile {
        as_of: "2026-01-01",
        ..*h3
    };
    assert_eq!(
        missing_evidence(&[other_date], FILE),
        [(h3.id(), "the date of the read")]
    );
}

#[test]
fn each_list_of_the_table_is_the_forwarders_that_it_names() {
    for profile in FORWARDERS {
        for list in profile.entries() {
            let server = checked(list.entries())
                .unwrap_or_else(|error| panic!("{} {:?}: {error}", profile.id(), list.transport()));
            let read: Vec<Forwarder> = list
                .entries()
                .iter()
                .filter_map(|entry| Forwarder::parse(entry).ok())
                .collect();
            assert_eq!(read.len(), list.entries().len(), "{}", profile.id());
            assert_eq!(server.forwarders(), read.as_slice(), "{}", profile.id());
        }
    }
}

#[test]
fn entries_that_server_toml_refuses_are_refused() {
    for (transport, entry) in [
        (Transport::Udp, "0.0.0.0"),
        (Transport::Udp, "192.0.2.1:0"),
        (Transport::Udp, "dns.example.net"),
        (Transport::Tls, "tls://dns.example.net:53 (192.0.2.1)"),
        (Transport::Tls, "tls://dns.example.net"),
        (Transport::Https, "https://dns.example.net (192.0.2.1)"),
    ] {
        let profile = ForwarderProfile {
            entries: entries(vec![over(transport, texts(vec![entry.to_owned()]))]),
            ..GOOD
        };
        assert_eq!(
            faults(&[profile], ""),
            [Fault::NotForwarders {
                id: "example-secure",
                transport
            }],
            "{entry}"
        );
    }
}

#[test]
fn an_entry_of_another_transport_is_refused() {
    for (transport, entry) in [
        (Transport::Udp, "tcp://192.0.2.1"),
        (Transport::Tcp, "192.0.2.1"),
        (Transport::Tls, "quic://dns.example.net (192.0.2.1)"),
        (Transport::Https, "tls://dns.example.net (192.0.2.1)"),
        (
            Transport::Quic,
            "https://dns.example.net/dns-query (192.0.2.1)",
        ),
        // An entry of HTTP/3 under HTTPS, and one of HTTPS under HTTP/3: the two versions of DoH
        // are two transports.
        (
            Transport::Https,
            "h3://dns.example.net/dns-query (192.0.2.1)",
        ),
        (
            Transport::Http3,
            "https://dns.example.net/dns-query (192.0.2.1)",
        ),
    ] {
        let profile = ForwarderProfile {
            entries: entries(vec![over(transport, texts(vec![entry.to_owned()]))]),
            ..GOOD
        };
        assert_eq!(
            faults(&[profile], ""),
            [Fault::OtherTransport {
                id: "example-secure",
                entry
            }],
            "{entry}"
        );
    }
    // The control: each entry under its own transport.
    let own = ForwarderProfile {
        entries: entries(vec![
            over(Transport::Udp, &["192.0.2.1"]),
            over(Transport::Tcp, &["tcp://192.0.2.1"]),
            over(Transport::Tls, &["tls://dns.example.net (192.0.2.1)"]),
            over(
                Transport::Https,
                &["https://dns.example.net/dns-query (192.0.2.1)"],
            ),
            over(Transport::Quic, &["quic://dns.example.net (192.0.2.1)"]),
            over(
                Transport::Http3,
                &["h3://dns.example.net/dns-query (192.0.2.1)"],
            ),
        ]),
        ..GOOD
    };
    assert_eq!(faults(&[own], ""), []);
}

#[test]
fn an_encrypted_transport_with_two_entries_is_refused() {
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        let scheme = transport.label();
        let list = texts(
            ["dns.example.net", "dns.example.org"]
                .into_iter()
                .map(|name| format!("{scheme}://{name}/dns-query (192.0.2.1)"))
                .map(|entry| match transport {
                    Transport::Https | Transport::Http3 => entry,
                    _ => entry.replace("/dns-query", ""),
                })
                .collect(),
        );
        let profile = ForwarderProfile {
            entries: entries(vec![over(transport, list)]),
            ..GOOD
        };
        assert_eq!(
            faults(&[profile], ""),
            [Fault::EncryptedSplit {
                id: "example-secure",
                transport
            }],
            "{scheme}"
        );
    }
    // The control: a plain transport lists each address as an entry of its own, as GOOD does.
    let tcp = ForwarderProfile {
        entries: entries(vec![over(
            Transport::Tcp,
            &["tcp://192.0.2.1", "tcp://192.0.2.2"],
        )]),
        ..GOOD
    };
    assert_eq!(faults(&[tcp], ""), []);
}

#[test]
fn an_entry_in_two_places_is_refused() {
    // The same address in a second profile, with its port written out.
    let port = ForwarderProfile {
        entries: entries(vec![over(Transport::Udp, &["192.0.2.1:53"])]),
        ..OTHER
    };
    assert_eq!(
        faults(&[GOOD, port], ""),
        [Fault::EntryTwice("192.0.2.1:53")]
    );
    // The same encrypted entry, with its addresses in another order.
    let order = ForwarderProfile {
        entries: entries(vec![over(
            Transport::Tls,
            &["tls://dns.example.net (198.51.100.1, 192.0.2.1)"],
        )]),
        ..OTHER
    };
    assert_eq!(
        faults(&[GOOD, order], ""),
        [Fault::EntryTwice(
            "tls://dns.example.net (198.51.100.1, 192.0.2.1)"
        )]
    );
    // One address twice in one list.
    let twice = ForwarderProfile {
        entries: entries(vec![over(Transport::Udp, &["192.0.2.9", "192.0.2.9"])]),
        ..OTHER
    };
    // The check of `server.toml` takes the list, so this rule alone refuses it.
    assert_eq!(faults(&[twice], ""), [Fault::EntryTwice("192.0.2.9")]);
    // The controls: another port, another protocol, another path, another set of addresses, and
    // the address of a plain entry over TCP alone are other destinations.
    let others = ForwarderProfile {
        entries: entries(vec![
            over(Transport::Tcp, &["tcp://192.0.2.1"]),
            over(
                Transport::Tls,
                &["tls://dns.example.net:8853 (192.0.2.1, 198.51.100.1)"],
            ),
            over(Transport::Quic, &["quic://dns.example.net (192.0.2.1)"]),
            over(
                Transport::Https,
                &["https://dns.example.net/dns-query (192.0.2.1)"],
            ),
        ]),
        ..OTHER
    };
    let path = ForwarderProfile {
        id: "example-path",
        entries: entries(vec![over(
            Transport::Https,
            &["https://dns.example.net/other (192.0.2.1)"],
        )]),
        ..OTHER
    };
    let set = ForwarderProfile {
        id: "example-set",
        entries: entries(vec![over(
            Transport::Tls,
            &["tls://dns.example.net (192.0.2.1)"],
        )]),
        ..OTHER
    };
    assert_eq!(faults(&[GOOD, others, path, set], ""), []);
}

#[test]
fn an_id_twice_or_not_plain_is_refused() {
    let same_id = ForwarderProfile {
        id: "example-secure",
        ..OTHER
    };
    assert_eq!(
        faults(&[GOOD, same_id], ""),
        [Fault::IdTwice("example-secure")]
    );
    for id in [
        "",
        "Example",
        "-example",
        "example-",
        "exa--mple",
        "a b",
        "a_b",
        "é",
    ] {
        assert_eq!(
            faults(&[ForwarderProfile { id, ..GOOD }], ""),
            [Fault::BadId(id)],
            "{id:?}"
        );
    }
    for id in ["a", "9", "quad9-secure", "a-b-c"] {
        assert_eq!(faults(&[ForwarderProfile { id, ..GOOD }], ""), [], "{id:?}");
    }
}

#[test]
fn an_empty_operator_or_service_is_refused() {
    for operator in ["", " "] {
        assert_eq!(
            faults(&[ForwarderProfile { operator, ..GOOD }], ""),
            [Fault::Empty {
                id: "example-secure",
                field: "operator"
            }]
        );
    }
    for service in ["", "\t"] {
        assert_eq!(
            faults(&[ForwarderProfile { service, ..GOOD }], ""),
            [Fault::Empty {
                id: "example-secure",
                field: "service"
            }]
        );
    }
}

#[test]
fn a_text_past_two_hundred_bytes_is_refused() {
    let long = |at_most: usize| "a".repeat(at_most);
    let page = |bytes: usize| leak(format!("https://example.net/{}", long(bytes - 20)));
    // Eight addresses of 39 bytes each, so the entry passes the reader and is past the bound.
    let addresses: Vec<String> = (1..=8)
        .map(|at| format!("2001:0db8:ffff:ffff:ffff:ffff:ffff:{at:04x}"))
        .collect();
    let entry = format!("tls://dns.example.net ({})", addresses.join(", "));
    assert!(entry.len() > 200, "{}", entry.len());
    let cases = [
        (
            ForwarderProfile {
                id: leak(long(201)),
                ..GOOD
            },
            "id",
        ),
        (
            ForwarderProfile {
                operator: leak(long(201)),
                ..GOOD
            },
            "operator",
        ),
        (
            ForwarderProfile {
                service: leak(long(201)),
                ..GOOD
            },
            "service",
        ),
        (
            ForwarderProfile {
                privacy: page(201),
                ..GOOD
            },
            "privacy",
        ),
        (
            ForwarderProfile {
                homepage: page(201),
                ..GOOD
            },
            "homepage",
        ),
        (
            ForwarderProfile {
                entries: entries(vec![over(Transport::Tls, texts(vec![entry]))]),
                ..GOOD
            },
            "entries",
        ),
    ];
    for (profile, field) in cases {
        let id = profile.id;
        assert_eq!(
            faults(&[profile], ""),
            [Fault::TooLong { id, field }],
            "{field}"
        );
    }
    // The control: 200 bytes is in.
    let at_bound = ForwarderProfile {
        id: leak(long(200)),
        operator: leak(long(200)),
        service: leak(long(200)),
        privacy: page(200),
        homepage: page(200),
        ..GOOD
    };
    assert_eq!(faults(&[at_bound], ""), []);
}

#[test]
fn a_page_without_https_is_refused() {
    for privacy in ["http://example.net/privacy", "example.net/privacy", ""] {
        assert_eq!(
            faults(&[ForwarderProfile { privacy, ..GOOD }], ""),
            [Fault::NotHttps {
                id: "example-secure",
                field: "privacy"
            }],
            "{privacy:?}"
        );
    }
    for homepage in ["http://example.net/", "https://", "https://exa mple.net/"] {
        assert_eq!(
            faults(&[ForwarderProfile { homepage, ..GOOD }], ""),
            [Fault::NotHttps {
                id: "example-secure",
                field: "homepage"
            }],
            "{homepage:?}"
        );
    }
}

#[test]
fn a_date_that_is_not_real_or_ahead_is_refused() {
    for as_of in ["2026-02-29", "2026-13-01", "2026/10/01", ""] {
        assert_eq!(
            faults(&[ForwarderProfile { as_of, ..GOOD }], ""),
            [Fault::NotADate("example-secure")],
            "{as_of:?}"
        );
    }
    let year: u32 = today()
        .get(..4)
        .and_then(|year| year.parse().ok())
        .unwrap_or_default();
    let next_year = leak(format!("{}-01-01", year + 1));
    assert_eq!(
        faults(
            &[ForwarderProfile {
                as_of: next_year,
                ..GOOD
            }],
            ""
        ),
        [Fault::Ahead("example-secure")]
    );
    let as_of = leak(today());
    assert_eq!(faults(&[ForwarderProfile { as_of, ..GOOD }], ""), []);
}

#[test]
fn a_filter_twice_is_refused() {
    let twice = ForwarderProfile {
        filters: &[Filter::Ads, Filter::Malware, Filter::Ads],
        ..GOOD
    };
    assert_eq!(
        faults(&[twice], ""),
        [Fault::FilterTwice {
            id: "example-secure",
            filter: Filter::Ads
        }]
    );
    let all = ForwarderProfile {
        filters: &[Filter::Malware, Filter::Adult, Filter::Ads],
        ..GOOD
    };
    assert_eq!(faults(&[all], ""), []);
}

#[test]
fn the_transports_of_a_profile_keep_their_rules() {
    let id = "example-secure";
    let none = ForwarderProfile {
        entries: &[],
        ..GOOD
    };
    assert_eq!(faults(&[none], ""), [Fault::NoTransport(id)]);
    let twice = ForwarderProfile {
        entries: entries(vec![
            over(Transport::Udp, &["192.0.2.1"]),
            over(Transport::Udp, &["192.0.2.2"]),
        ]),
        ..GOOD
    };
    let transport = Transport::Udp;
    assert_eq!(
        faults(&[twice], ""),
        [Fault::TransportTwice { id, transport }]
    );
    let empty = ForwarderProfile {
        entries: entries(vec![over(Transport::Udp, &[])]),
        ..GOOD
    };
    assert_eq!(faults(&[empty], ""), [Fault::NoEntries { id, transport }]);
    // Literal counts, so a smaller bound than 4 fails as a larger one does.
    let plain = |count: usize| ForwarderProfile {
        entries: entries(vec![over(
            Transport::Udp,
            texts((1..=count).map(|at| format!("192.0.2.{at}")).collect()),
        )]),
        ..GOOD
    };
    assert_eq!(faults(&[plain(4)], ""), []);
    assert_eq!(
        faults(&[plain(5)], ""),
        [Fault::TooManyEntries { id, transport }]
    );
    // Only five transports are known, so a seventh list names one again. Each list has an address
    // of its own, so no entry stands twice.
    let lists = |count: usize| ForwarderProfile {
        entries: entries(
            (1..=count)
                .map(|at| {
                    let entry = format!("tcp://192.0.2.{at}");
                    over(Transport::Tcp, texts(vec![entry]))
                })
                .collect(),
        ),
        ..GOOD
    };
    let transport = Transport::Tcp;
    let again = |times: usize| vec![Fault::TransportTwice { id, transport }; times];
    assert_eq!(faults(&[lists(6)], ""), again(5));
    let mut seven = vec![Fault::TooManyTransports(id)];
    seven.extend(again(6));
    assert_eq!(faults(&[lists(7)], ""), seven);
}

#[test]
fn a_rival_name_in_any_text_field_is_refused() {
    for index in 0..RIVALS.len() {
        let name = rival(index);
        let entry = format!("tls://{name}.example.net (192.0.2.1, 198.51.100.1)");
        let profiles = [
            ForwarderProfile {
                id: leak(format!("{name}-secure")),
                ..GOOD
            },
            ForwarderProfile {
                operator: leak(name.to_uppercase()),
                ..GOOD
            },
            ForwarderProfile {
                service: leak(format!("The {name} service")),
                ..GOOD
            },
            ForwarderProfile {
                privacy: leak(format!("https://{name}.example/privacy")),
                ..GOOD
            },
            ForwarderProfile {
                homepage: leak(format!("https://example.net/{name}")),
                ..GOOD
            },
            ForwarderProfile {
                entries: entries(vec![over(Transport::Tls, texts(vec![entry]))]),
                ..GOOD
            },
        ];
        for profile in profiles {
            assert_eq!(faults(&[profile], ""), [Fault::Rival(index)], "{profile:?}");
        }
        let file = format!("// The evidence, read from {name}.\n");
        assert_eq!(faults(&[GOOD], &file), [Fault::Rival(index)]);
    }
}

#[test]
fn more_than_sixty_profiles_are_refused() {
    let table = |count: usize| -> Vec<ForwarderProfile> {
        (0..count)
            .map(|at| ForwarderProfile {
                id: leak(format!("example-{at}")),
                entries: entries(vec![over(
                    Transport::Udp,
                    texts(vec![format!("192.0.2.{at}")]),
                )]),
                ..GOOD
            })
            .collect()
    };
    // Literal counts, so a smaller bound than 60 fails as a larger one does.
    assert_eq!(faults(&table(60), ""), []);
    assert_eq!(faults(&table(61), ""), [Fault::TooMany(61)]);
}

#[test]
fn each_filter_and_each_stated_value_has_its_word() {
    let filters: Vec<&str> = [Filter::Malware, Filter::Adult, Filter::Ads]
        .into_iter()
        .map(Filter::word)
        .collect();
    assert_eq!(filters, ["malware", "adult", "ads"]);
    let stated: Vec<&str> = [Stated::Yes, Stated::No, Stated::Unknown]
        .into_iter()
        .map(Stated::word)
        .collect();
    assert_eq!(stated, ["yes", "no", "unknown"]);
}
