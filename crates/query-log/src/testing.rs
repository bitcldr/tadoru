//! Short ways to build rows in tests, here and in the tests of other crates (`test-support`).
//!
//! Every row goes through [`QueryRow::new`], with both privacy settings on. A test of a setting
//! that is off calls the constructor itself.

#![allow(clippy::expect_used, reason = "a test fails where a fixture is wrong")]

use dns_proto::{InfoCode, Name, Rcode, RecordType};
use tadoru_core::{
    ClientName, Destination, Fault, GroupName, PeerName, Undecided, Unsigned, Validation,
};

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::{Privacy, QueryFacts, QueryRow, Retention, Source, StoredRow, TelemetryStore};

/// The row of `facts`, with both privacy settings on.
pub fn row(facts: QueryFacts<'_>) -> QueryRow {
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// [`QueryFacts::new`] with the type and the code as numbers, and 0 as no question.
pub fn facts(at: i64, qtype: u16, rcode: u16, source: Source) -> QueryFacts<'static> {
    QueryFacts::new(at, self::qtype(qtype), self::rcode(rcode), source)
}

/// The type of a question, or `None` for 0.
pub fn qtype(value: u16) -> Option<RecordType> {
    (value != 0).then(|| RecordType::new(value))
}

/// A response code.
pub fn rcode(value: u16) -> Rcode {
    Rcode::new(value).expect("a code of 12 bits")
}

/// A name from its text. A label of plain letters longer than 63 octets is split into labels of
/// 63, so the long name of a test of a bound stays a name of about the same length.
pub fn name(text: &str) -> Name<'static> {
    if let Some(name) = Name::from_text(text) {
        return name;
    }
    let split: Vec<String> = text
        .split('.')
        .map(|label| {
            label
                .as_bytes()
                .chunks(63)
                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                .collect::<Vec<_>>()
                .join(".")
        })
        .collect();
    Name::from_text(&split.join(".")).unwrap_or_else(|| panic!("no name holds {text}"))
}

/// The name with the longest text that a name can have: 250 octets in four labels, each octet
/// one that the text writes as an escape of three digits, so 1004 characters. The first four
/// octets spell `key`, five bits each, so the names of different keys differ.
pub fn longest_name(key: u32) -> Name<'static> {
    escaped_name(key, 250)
}

/// A name of `octets` octets (4 to 250) in labels of 63, each written as an escape, so its text
/// is four characters an octet and a dot a label. The first four octets spell `key`.
pub fn escaped_name(key: u32, octets: usize) -> Name<'static> {
    let all: Vec<u32> = (0..4)
        .map(|shift| (key >> (5 * shift)) & 31)
        .chain(std::iter::repeat_n(0, octets.saturating_sub(4)))
        .collect();
    let text: String = all
        .chunks(63)
        .map(|label| {
            let escaped: String = label.iter().map(|octet| format!("\\{octet:03}")).collect();
            escaped + "."
        })
        .collect();
    name(&text)
}

/// The upstream with the longest text: a host of 253 octets and the port with the most digits.
pub fn longest_upstream() -> Destination {
    let label = |octets: usize| "u".repeat(octets);
    upstream(&format!(
        "{}.{}.{}.{}:65535",
        label(63),
        label(63),
        label(63),
        label(61)
    ))
}

/// A client name.
pub fn client(text: &str) -> ClientName {
    ClientName::new(text).expect("a client name")
}

/// A group name.
pub fn group(text: &str) -> GroupName {
    GroupName::new(text).expect("a group name")
}

/// An upstream from the text that its column holds: an address and a port, or a host and a port.
pub fn upstream(text: &str) -> Destination {
    if let Ok(address) = text.parse() {
        return Destination::Address(address);
    }
    // A host with no port, such as the marker of a test, takes the port of DNS.
    let (host, port) = text.rsplit_once(':').unwrap_or((text, "53"));
    Destination::of(
        &PeerName::parse(host).unwrap_or_else(|| panic!("no host name is {host}")),
        port.parse().expect("a port"),
    )
}

/// A DNSSEC state whose word is `word`.
pub fn dnssec(word: &str) -> Validation {
    match word {
        "unchecked" => Validation::Unchecked,
        "secure" => Validation::Secure,
        "insecure" => Validation::Insecure(Unsigned::Proved),
        "bogus" => Validation::Bogus(Fault::Signature),
        "indeterminate" => Validation::Indeterminate(Undecided::Clock),
        other => panic!("no state has the word {other}"),
    }
}

/// Extended DNS Error codes from their numbers.
pub fn codes(codes: Vec<u16>) -> Vec<InfoCode> {
    codes.into_iter().map(InfoCode::new).collect()
}

/// What a read gives back of `row` once the writer wrote it, with both switches on: through a
/// store of its own, so the columns are the ones the writer writes. For a test of a caller that
/// makes rows and does not keep a store.
pub fn stored(row: QueryRow) -> StoredRow {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "query-log-stored-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("a directory for the store");
    let telemetry = TelemetryStore::open(&dir, Retention::default()).expect("a store");
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    telemetry.log.record(row);
    let reader = telemetry.store.reader().expect("a reader");
    let stop = Instant::now() + Duration::from_secs(30);
    while reader.count().unwrap_or(0) < 1 {
        assert!(Instant::now() < stop, "the row was not written in 30 s");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut rows = reader
        .between(i64::MIN, i64::MAX, None, 1)
        .expect("a read")
        .rows;
    drop(reader);
    drop(telemetry);
    let _ = std::fs::remove_dir_all(&dir);
    rows.pop().expect("the row")
}
